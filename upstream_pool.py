"""Bounded, task-owned upstream session pool for the dynamic gateway.

Isolation assumption
---------------------
An AEGIS gateway process serves exactly one trusted principal (the
``--subject`` or the authenticated agent identity).  A pool belongs to one
gateway instance and is keyed by the canonical target fingerprint
(``sha`` of the resolved inventory entry).  That entry contains the target
origin and its credential reference (``token_env``/``token_file``/``auth``),
so a session is never shared across targets or credential references, and
nothing is shared across processes.

Task ownership
--------------
MCP sessions (and the anyio task groups behind them) are task-bound.  Every
session is opened, used and closed by one dedicated worker task.  Callers
submit small jobs to that worker and await the result; they never touch the
session object themselves.  A lease gives one caller exclusive use of one
worker, so jobs from different requests never interleave on a session.

Bounded by construction
-----------------------
At most ``AEGIS_UPSTREAM_POOL_SIZE`` leases exist at once (semaphore
backpressure), each worker has a one-slot inbox, and no queue is unbounded.
Idle workers close their session after ``AEGIS_UPSTREAM_IDLE_SECONDS``.
"""
import asyncio
from collections import deque
from contextlib import asynccontextmanager

from action_registry import sha
from aegis_limits import BACKEND_IDLE_SECONDS, MAX_CONNECTIONS, setting
from generic_policy import need

HEALTH_TIMEOUT = min(5, BACKEND_IDLE_SECONDS)
SHUTDOWN_TIMEOUT = 5


def configured_pool_size():
    return setting("UPSTREAM_POOL_SIZE", 8, minimum=1, maximum=MAX_CONNECTIONS)


def configured_idle_seconds():
    return setting("UPSTREAM_IDLE_SECONDS", 60, minimum=1)


class _Job:
    """One unit of work executed inside the owning worker task."""
    __slots__ = ("function", "future", "abandoned")

    def __init__(self, function):
        self.function = function
        self.future = asyncio.get_running_loop().create_future()
        self.abandoned = False


class Lease:
    """Exclusive use of one pooled worker for the duration of one request."""

    def __init__(self, pool, worker):
        self._pool = pool
        self._worker = worker
        self._job = None
        self._closed = False

    async def run(self, function):
        """Run ``function(session)`` in the worker task and return its result."""
        need(not self._closed, "upstream lease closed")
        need(self._job is None or self._job.future.done(), "upstream lease is busy")
        job = _Job(function)
        self._job = job
        await self._worker.inbox.put(job)
        # Shield the worker: cancelling the caller must not cancel work that
        # was already handed to the upstream (it may have executed).
        return await asyncio.shield(job.future)

    def close(self):
        if self._closed:
            return
        self._closed = True
        job = self._job
        if job is not None and not job.future.done():
            # The worker finishes the job and checks itself back in.
            job.abandoned = True
            return
        if job is not None and not job.future.cancelled():
            # Mark a stored exception as retrieved even if the caller was
            # cancelled before awaiting it.
            job.future.exception()
        self._pool._checkin(self._worker)


class _Worker:
    """Owns exactly one upstream session for its whole task lifetime."""

    def __init__(self, pool, factory):
        self.pool = pool
        self.factory = factory
        self.inbox = asyncio.Queue(maxsize=1)
        self.task = None
        self._context = None
        self._session = None
        self._fresh = False
        self._validated = False

    def start(self):
        # Workers must not inherit request-scoped context from the task that
        # happens to trigger their creation.
        import contextvars
        self.task = asyncio.create_task(self._run(), name="aegis-upstream-worker",
                                       context=contextvars.Context())

    async def _open(self):
        context = self.factory()
        session = await context.__aenter__()
        self._context, self._session, self._fresh = context, session, True

    async def _close(self):
        context, self._context = self._context, None
        self._session = None
        self._fresh = False
        if context is not None:
            try:
                await context.__aexit__(None, None, None)
            except Exception:
                pass

    async def _health(self):
        """Validate a reused session; a failed check reconnects before use."""
        if self._session is None:
            await self._open()
        if self._fresh:
            self._fresh = False
            return
        try:
            await asyncio.wait_for(self._session.send_ping(), timeout=HEALTH_TIMEOUT)
        except asyncio.CancelledError:
            raise
        except Exception:
            # Nothing was dispatched yet, so replacing the session is safe.
            await self._close()
            await self._open()

    @staticmethod
    def _settle(job, value=None, error=None):
        if job.future.done():
            return
        if error is None:
            job.future.set_result(value)
        else:
            job.future.set_exception(error)
            if job.abandoned:
                job.future.exception()

    async def _serve(self, job):
        try:
            # Validate/reconnect once per lease, in the worker task, before
            # the first upstream operation.  Never swap a session between the
            # request's catalog check and its dispatch.
            if not self._validated or self._session is None:
                await self._health()
                self._validated = True
            result = await job.function(self._session)
        except asyncio.CancelledError as exc:
            print("JOB INNER CANCEL", self.task.cancelling(), flush=True)
            if self.task is not None and self.task.cancelling():
                self._settle(job, error=RuntimeError("upstream worker stopped"))
                raise
            self._settle(job, error=exc)
            await self._close()
        except Exception as exc:
            print("JOB ERROR", type(exc).__name__, flush=True)
            self._settle(job, error=exc)
            # A failed exchange may have left the session unusable.  Never
            # retry the request itself; reconnect for the next one.
            await self._close()
        else:
            self._settle(job, value=result)
        finally:
            if not job.future.done():
                self._settle(job, error=RuntimeError("upstream worker stopped"))

    async def _run(self):
        try:
            while not self.pool._closed:
                try:
                    job = await asyncio.wait_for(self.inbox.get(), timeout=self.pool.idle)
                except asyncio.TimeoutError:
                    # Only expire if still unclaimed; a concurrent _take may
                    # have removed us from the idle deque already.
                    if not self.pool._expire(self):
                        continue
                    try:
                        job = self.inbox.get_nowait()
                    except asyncio.QueueEmpty:
                        return
                if job is None:
                    return
                if job.future.cancelled():
                    continue
                await self._serve(job)
                if job.abandoned:
                    self.pool._checkin(self)
        finally:
            await self._close()
            self.pool._gone(self)


class UpstreamPool:
    """One bounded pool of task-owned sessions for one target fingerprint."""

    def __init__(self, factory, *, size=None, idle_seconds=None):
        self.factory = factory
        self.size = configured_pool_size() if size is None else int(size)
        self.idle = configured_idle_seconds() if idle_seconds is None else float(idle_seconds)
        need(self.size >= 1, "upstream pool size must be positive")
        need(self.idle > 0, "upstream idle timeout must be positive")
        self._slots = asyncio.Semaphore(self.size)
        self._idle = deque()
        self._workers = set()
        self._waiters = deque()
        self._closed = False

    def _spawn(self):
        worker = _Worker(self, self.factory)
        self._workers.add(worker)
        worker.start()
        return worker

    def _pump(self):
        while self._waiters:
            waiter = self._waiters[0]
            if waiter.done():
                self._waiters.popleft()
                continue
            if self._idle:
                self._waiters.popleft()
                waiter.set_result(self._idle.popleft())
                continue
            if len(self._workers) < self.size:
                self._waiters.popleft()
                waiter.set_result(self._spawn())
                continue
            break

    async def _take(self):
        waiter = asyncio.get_running_loop().create_future()
        self._waiters.append(waiter)
        self._pump()
        try:
            return await waiter
        except asyncio.CancelledError:
            if waiter.done() and not waiter.cancelled():
                self._checkin(waiter.result())
            else:
                try:
                    self._waiters.remove(waiter)
                except ValueError:
                    pass
            raise

    def _checkin(self, worker):
        worker._validated = False
        if self._closed:
            self._stop(worker)
            return
        self._idle.append(worker)
        self._pump()

    def _expire(self, worker):
        try:
            self._idle.remove(worker)
        except ValueError:
            return False
        return True

    @staticmethod
    def _stop(worker):
        try:
            worker.inbox.put_nowait(None)
        except asyncio.QueueFull:
            # Busy worker: it observes the closed pool after the current job.
            pass

    def _gone(self, worker):
        self._workers.discard(worker)
        try:
            self._idle.remove(worker)
        except ValueError:
            pass
        self._pump()

    @asynccontextmanager
    async def lease(self):
        need(not self._closed, "upstream pool closed")
        await self._slots.acquire()
        try:
            worker = await self._take()
        except BaseException:
            self._slots.release()
            raise
        lease = Lease(self, worker)
        try:
            yield lease
        finally:
            lease.close()
            self._slots.release()

    async def aclose(self):
        if self._closed:
            return
        self._closed = True
        for waiter in self._waiters:
            if not waiter.done():
                waiter.set_exception(RuntimeError("upstream pool closed"))
        self._waiters.clear()
        workers = list(self._workers)
        for worker in workers:
            self._stop(worker)
        tasks = [worker.task for worker in workers if worker.task is not None]
        if tasks:
            _, pending = await asyncio.wait(tasks, timeout=SHUTDOWN_TIMEOUT)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)


class UpstreamPools:
    """Process-local registry of pools keyed by the target fingerprint."""

    def __init__(self, *, size=None, idle_seconds=None):
        self._size = size
        self._idle = idle_seconds
        self._pools = {}
        self._closed = False

    @staticmethod
    def fingerprint(target):
        return sha(target)

    @asynccontextmanager
    async def lease(self, target, factory):
        need(not self._closed, "upstream pool closed")
        key = self.fingerprint(target)
        pool = self._pools.get(key)
        if pool is None:
            pool = UpstreamPool(factory, size=self._size, idle_seconds=self._idle)
            self._pools[key] = pool
        async with pool.lease() as lease:
            yield lease

    async def aclose(self):
        self._closed = True
        pools = list(self._pools.values())
        self._pools.clear()
        if pools:
            await asyncio.gather(*(pool.aclose() for pool in pools), return_exceptions=True)

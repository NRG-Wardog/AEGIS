"""Pool lifecycle regressions: bounded, task-owned, fail-closed reuse."""

import asyncio
import json
import os
import tempfile
import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from generic_policy import need
from upstream_pool import UpstreamPool, UpstreamPools
from dynamic_connectors import PooledConnector, RESTSession


async def eventually(predicate, timeout=2):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() > deadline:
            raise AssertionError("condition not reached")
        await asyncio.sleep(0.01)


class FakeBackend:
    """In-memory session factory; no network or MCP transport involved."""

    def __init__(self):
        self.opened = []
        self.broken = False
        self.tools = {
            "op": {
                "description": "v1",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "required": [],
                    "additionalProperties": False,
                },
            }
        }

    @asynccontextmanager
    async def session(self):
        session = FakeSession(self)
        self.opened.append(session)
        try:
            yield session
        finally:
            session.closed = True


class FakeSession:
    def __init__(self, backend):
        self.backend = backend
        self.closed = False
        self.pings = 0

    async def send_ping(self):
        self.pings += 1
        if self.backend.broken:
            self.backend.broken = False  # one-shot transport failure
            raise RuntimeError("session broken")
        return SimpleNamespace()

    async def list_tools(self, params=None):
        if self.backend.broken:
            raise RuntimeError("session broken")
        return SimpleNamespace(
            tools=[SimpleNamespace(name=name, **spec) for name, spec in self.backend.tools.items()],
            nextCursor=None,
        )

    async def call_tool(self, name, arguments):
        if self.backend.broken:
            raise RuntimeError("session broken")
        return SimpleNamespace(isError=False, content=[], name=name, arguments=arguments)

    async def echo(self, value):
        return value


class PoolTests(unittest.IsolatedAsyncioTestCase):
    async def test_bounded_capacity_applies_backpressure(self):
        backend = FakeBackend()
        pool = UpstreamPool(backend.session, size=2, idle_seconds=10)
        self.addAsyncCleanup(pool.aclose)
        first, second, third = pool.lease(), pool.lease(), pool.lease()
        await first.__aenter__()
        await second.__aenter__()
        waiter = asyncio.create_task(third.__aenter__())
        await asyncio.sleep(0.05)
        self.assertFalse(waiter.done(), "third lease exceeded pool capacity")
        await first.__aexit__(None, None, None)
        await asyncio.wait_for(waiter, timeout=2)
        await second.__aexit__(None, None, None)
        await third.__aexit__(None, None, None)

    async def test_reuses_healthy_worker(self):
        backend = FakeBackend()
        pool = UpstreamPool(backend.session, size=1, idle_seconds=10)
        self.addAsyncCleanup(pool.aclose)
        async with pool.lease() as lease:
            self.assertEqual(await lease.run(lambda session: session.echo("one")), "one")
        async with pool.lease() as lease:
            self.assertEqual(await lease.run(lambda session: session.echo("two")), "two")
        self.assertEqual(len(backend.opened), 1, "healthy session was not reused")
        self.assertGreaterEqual(backend.opened[0].pings, 1, "reused session was not validated")

    async def test_idle_worker_expires(self):
        backend = FakeBackend()
        pool = UpstreamPool(backend.session, size=1, idle_seconds=0.05)
        self.addAsyncCleanup(pool.aclose)
        async with pool.lease() as lease:
            await lease.run(lambda session: session.echo(1))
        session = backend.opened[0]
        await eventually(lambda: session.closed)
        async with pool.lease() as lease:
            await lease.run(lambda session: session.echo(2))
        self.assertEqual(len(backend.opened), 2, "expired session was reused")

    async def test_reconnects_after_failed_health_check(self):
        backend = FakeBackend()
        pool = UpstreamPool(backend.session, size=1, idle_seconds=10)
        self.addAsyncCleanup(pool.aclose)
        async with pool.lease() as lease:
            await lease.run(lambda session: session.echo("first"))
        backend.broken = True
        async with pool.lease() as lease:
            self.assertEqual(await lease.run(lambda session: session.echo("second")), "second")
        self.assertEqual(len(backend.opened), 2, "broken session was not replaced")
        self.assertTrue(backend.opened[0].closed)

    async def test_reconnects_after_failed_job_without_retry(self):
        backend = FakeBackend()
        pool = UpstreamPool(backend.session, size=1, idle_seconds=10)
        self.addAsyncCleanup(pool.aclose)
        async with pool.lease() as lease:
            await lease.run(lambda session: session.echo("first"))
        attempts = []

        async def failing(session):
            attempts.append(session)
            raise ConnectionError("broken")

        with self.assertRaises(ConnectionError):
            async with pool.lease() as lease:
                await lease.run(failing)
        self.assertEqual(len(attempts), 1, "a possibly executed request was retried")
        async with pool.lease() as lease:
            self.assertEqual(await lease.run(lambda session: session.echo("after")), "after")
        self.assertEqual(len(backend.opened), 2, "next request did not get a fresh session")
        self.assertTrue(backend.opened[0].closed)

    async def test_cancellation_keeps_worker_consistent(self):
        backend = FakeBackend()
        pool = UpstreamPool(backend.session, size=1, idle_seconds=10)
        self.addAsyncCleanup(pool.aclose)
        gate, started = asyncio.Event(), asyncio.Event()

        async def slow(session):
            started.set()
            await gate.wait()
            return "done"

        async def caller():
            async with pool.lease() as lease:
                return await lease.run(slow)

        task = asyncio.create_task(caller())
        await started.wait()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        gate.set()
        async with pool.lease() as lease:
            self.assertEqual(await lease.run(lambda session: session.echo("after")), "after")
        self.assertEqual(len(backend.opened), 1, "cancellation discarded a healthy session")

    async def test_targets_never_share_sessions(self):
        backend = FakeBackend()
        pools = UpstreamPools(size=1, idle_seconds=10)
        self.addAsyncCleanup(pools.aclose)
        first = {"kind": "mcp", "url": "http://one/mcp", "token_env": "ONE"}
        second = {"kind": "mcp", "url": "http://two/mcp", "token_env": "TWO"}
        seen = []

        async def record(session, value):
            seen.append(session)
            return await session.echo(value)

        async with pools.lease(first, backend.session) as lease:
            await lease.run(lambda session: record(session, 1))
        async with pools.lease(second, backend.session) as lease:
            await lease.run(lambda session: record(session, 2))
        async with pools.lease(first, backend.session) as lease:
            await lease.run(lambda session: record(session, 3))
        self.assertEqual(len(backend.opened), 2)
        self.assertIs(seen[0], seen[2])
        self.assertIsNot(seen[0], seen[1])

    async def test_schema_change_fails_closed(self):
        backend = FakeBackend()
        expected = json.loads(json.dumps(backend.tools["op"]))
        connector = PooledConnector(
            size=1, idle_seconds=10, factory=lambda target: backend.session()
        )
        self.addAsyncCleanup(connector.aclose)
        target = {"kind": "mcp", "url": "http://example/mcp", "token_env": "TOKEN"}
        async with connector.connect(target) as (upstream, catalog, paths):
            self.assertEqual(catalog["op"], expected)
            await upstream.call_tool("op", {})
        backend.tools = {
            "op": {
                "description": "v2",
                "inputSchema": {
                    "type": "object",
                    "properties": {"x": {"type": "integer"}},
                    "required": ["x"],
                    "additionalProperties": False,
                },
            }
        }
        async with connector.connect(target) as (upstream, catalog, paths):
            self.assertNotEqual(catalog["op"], expected, "catalog was not refreshed per request")
            with self.assertRaises(ValueError):
                need(catalog.get("op") == expected, "upstream action schema changed")
        self.assertEqual(len(backend.opened), 1, "schema refresh did not reuse the session")

    async def test_environment_configures_bounds(self):
        backend = FakeBackend()
        with patch.dict(
            os.environ, {"AEGIS_UPSTREAM_POOL_SIZE": "3", "AEGIS_UPSTREAM_IDLE_SECONDS": "7"}
        ):
            pool = UpstreamPool(backend.session)
        self.addAsyncCleanup(pool.aclose)
        self.assertEqual(pool.size, 3)
        self.assertEqual(pool.idle, 7.0)

    async def test_close_stops_workers_and_sessions(self):
        backend = FakeBackend()
        pool = UpstreamPool(backend.session, size=2, idle_seconds=10)
        async with pool.lease() as lease:
            await lease.run(lambda session: session.echo(1))
        async with pool.lease() as lease:
            await lease.run(lambda session: session.echo(2))
        await pool.aclose()
        self.assertTrue(all(session.closed for session in backend.opened))
        self.assertEqual(pool._workers, set(), "worker tasks survived shutdown")

    async def test_rest_contract_cache_invalidates_on_spec_change(self):
        from tests_sandbox.test_http_contract import document

        raw = document()
        with tempfile.TemporaryDirectory() as temp:
            spec = Path(temp) / "openapi.json"
            spec.write_text(json.dumps(raw), encoding="utf-8")
            target = {
                "kind": "rest",
                "origin": "http://127.0.0.1:9",
                "spec": str(spec),
                "token_env": "TOKEN",
            }
            session = RESTSession(target, http=None)
            catalog, paths = session.catalog()
            self.assertIn("create", catalog)
            again_catalog, again_paths = session.catalog()
            self.assertIs(paths, again_paths, "unchanged spec was recompiled")
            changed = json.loads(json.dumps(raw))
            changed["paths"]["/v1/items"]["post"]["description"] = "changed contract"
            changed["paths"]["/v1/items"]["post"]["requestBody"]["content"]["application/json"][
                "schema"
            ]["properties"]["amount"]["minimum"] = 2
            spec.write_text(json.dumps(changed), encoding="utf-8")
            new_catalog, new_paths = session.catalog()
            self.assertIsNot(paths, new_paths, "changed spec was served from cache")
            self.assertNotEqual(catalog["create"], new_catalog["create"])
            self.assertNotEqual(paths["create"], new_paths["create"])


if __name__ == "__main__":
    unittest.main()

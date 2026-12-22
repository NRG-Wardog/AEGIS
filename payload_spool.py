"""Quota-accounted immutable request staging. No caller-selected filesystem path."""

import asyncio
import hashlib
import tempfile
import os
import threading
from aegis_limits import (
    SPOOL_MEMORY_BYTES,
    SPOOL_QUOTA_BYTES,
    MAX_REQUEST_BYTES,
    UPLOAD_IDLE_SECONDS,
    UPLOAD_TOTAL_SECONDS,
    MAX_JSON_BYTES,
)


class PayloadLimit(ValueError):
    pass


class Quota:
    def __init__(self, limit):
        self.limit, self.used, self.lock = limit, 0, threading.Lock()

    def reserve(self, n):
        with self.lock:
            if self.used + n > self.limit:
                raise PayloadLimit("staging quota exceeded")
            self.used += n

    def release(self, n):
        with self.lock:
            self.used -= n


QUOTA = Quota(SPOOL_QUOTA_BYTES)


class Spool:
    def __init__(self, quota=QUOTA):
        self.quota = quota
        self.file = tempfile.SpooledTemporaryFile(
            max_size=SPOOL_MEMORY_BYTES, mode="w+b", dir=os.environ.get("AEGIS_SPOOL_DIR") or None
        )
        self.size = 0
        self.hash = hashlib.sha256()
        self.sealed = False
        self.closed = False
        self.children = []

    def write(self, data):
        if self.sealed or self.closed:
            raise ValueError("payload is sealed")
        self.quota.reserve(len(data))
        try:
            if self.file.write(data) != len(data):
                raise OSError("short staging write")
        except BaseException:
            self.quota.release(len(data))
            raise
        self.size += len(data)
        self.hash.update(data)

    def seal(self):
        self.sealed = True
        self.file.seek(0)
        return self

    def read(self, limit=MAX_JSON_BYTES):
        if self.size > limit:
            raise PayloadLimit("structured payload exceeds parser budget")
        self.file.seek(0)
        return self.file.read()

    def chunks(self):
        self.file.seek(0)
        while True:
            data = self.file.read(64 * 1024)
            if not data:
                break
            yield data

    async def aiter(self):
        for data in self.chunks():
            yield data

    def child(self):
        s = Spool(self.quota)
        self.children.append(s)
        return s

    def close(self):
        if self.closed:
            return
        self.closed = True
        for c in self.children:
            c.close()
        try:
            self.file.close()
        finally:
            self.quota.release(self.size)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


async def stage(receive, headers, limit=MAX_REQUEST_BYTES, quota=QUOTA):
    from generic_policy import need

    lengths = headers.get(b"content-length", [])
    transfer = headers.get(b"transfer-encoding", [])
    need(
        len(lengths) <= 1 and len(transfer) <= 1 and not (lengths and transfer), "ambiguous framing"
    )
    need(not transfer or transfer == [b"chunked"], "unsupported transfer encoding")
    need(not headers.get(b"content-encoding"), "encoded request body unsupported")
    size = None
    if lengths:
        raw = lengths[0]
        need(raw.isdigit() and len(raw) <= 19, "invalid content length")
        size = int(raw)
        need(raw == str(size).encode(), "noncanonical content length")
        if limit and size > limit:
            raise PayloadLimit("request too large")
    result = Spool(quota)
    try:
        async with asyncio.timeout(UPLOAD_TOTAL_SECONDS or None):
            while True:
                event = await asyncio.wait_for(receive(), timeout=UPLOAD_IDLE_SECONDS)
                need(event.get("type") == "http.request", "disconnected request")
                data = event.get("body", b"")
                if limit and result.size + len(data) > limit:
                    raise PayloadLimit("request too large")
                need(
                    size is None or result.size + len(data) <= size, "body exceeds declared length"
                )
                result.write(data)
                if not event.get("more_body", False):
                    break
        need(size is None or result.size == size, "content length mismatch")
        return result.seal()
    except BaseException:
        result.close()
        raise

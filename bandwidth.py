"""Optional process-wide ASGI ingress/egress pacing.

Not a distributed quota. Pacing bounds sustained bytes/sec, not HTTP
message size. Disabled when zero. Never bypass the policy boundary.
"""

import asyncio
import time


class TransportLimited(Exception):
    """Retryable transport budget exhaustion; map to 429, never to a grant."""


class TransportUnavailable(Exception):
    """The shared pacing authority cannot be consulted; fail closed."""


class Pacer:
    def __init__(self, rate, clock=time.monotonic, sleep=asyncio.sleep):
        self.rate = rate
        self.clock = clock
        self.sleep = sleep
        self.next_at = 0.0
        self.lock = asyncio.Lock()

    async def charge(self, n):
        if not self.rate or not n:
            return
        async with self.lock:
            now = self.clock()
            self.next_at = max(now, self.next_at) + n / self.rate
            delay = self.next_at - now
        if delay > 0:
            await self.sleep(delay)


def middleware(app, ingress, egress):
    async def paced(scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await app(scope, receive, send)

        def frame_bytes(event):
            data = event.get("bytes")
            return len(data) if data is not None else len((event.get("text") or "").encode("utf-8"))

        async def read():
            event = await receive()
            if event["type"] == "http.request":
                await ingress.charge(len(event.get("body", b"")))
            elif event["type"] == "websocket.receive":
                await ingress.charge(frame_bytes(event))
            return event

        async def write(event):
            if event["type"] == "http.response.body":
                await egress.charge(len(event.get("body", b"")))
            elif event["type"] == "websocket.send":
                await egress.charge(frame_bytes(event))
            await send(event)

        return await app(scope, read, write)

    return paced

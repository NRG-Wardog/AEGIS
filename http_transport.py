"""HTTP parsing and dispatch. This layer never decides policy."""

import asyncio
import base64
import json
from dataclasses import dataclass
from mcp.types import CallToolResult, TextContent
from starlette.responses import Response, JSONResponse
from generic_policy import need, strict_json
from http_contract import METHODS, encode_arguments
from protocol_parser import HTTPRequest
from payload_spool import stage, PayloadLimit
from payload_codecs import encode
from aegis_limits import MAX_MCP_BYTES, MAX_RESPONSE_BYTES, MAX_BUFFERED_RESPONSE_BYTES

MAX_RESPONSE = MAX_BUFFERED_RESPONSE_BYTES
SAFE_RESPONSE_HEADERS = {"content-type", "content-language", "etag", "last-modified"}


@dataclass(frozen=True)
class HTTPResult:
    status: int
    body: bytes
    headers: dict

    def as_mcp(self):
        content_type = self.headers.get("content-type", "").split(";")[0].lower()
        if not self.body:
            payload = None
        elif content_type == "application/json" or content_type.endswith("+json"):
            try:
                payload = strict_json(self.body.decode("utf-8"))
            except (ValueError, UnicodeError):
                payload = {"base64": base64.b64encode(self.body).decode("ascii")}
        else:
            payload = {
                "base64": base64.b64encode(self.body).decode("ascii"),
                "content_type": content_type,
            }
        return CallToolResult(
            isError=not 200 <= self.status < 300,
            content=[
                TextContent(
                    type="text",
                    text=json.dumps(
                        {"backend_status": self.status, "result": payload}, allow_nan=False
                    ),
                )
            ],
        )


class HTTPUpstream:
    def __init__(self, contracts, origin, client):
        self.contracts, self.origin, self.client = contracts, origin, client

    async def dispatch(self, name, args, *, parts=None, respond=None):
        c = self.contracts[name]
        path, query, headers, body = encode_arguments(c, args)
        headers = {**headers, "Accept": "*/*", "Accept-Encoding": "identity"}
        kwargs = {"params": query, "headers": headers}
        if body is not None:
            payload = encode(c, body, parts or {})
            headers.update(payload.pop("headers", {}))
            kwargs.update(payload)
        async with self.client.stream(c["method"], self.origin + path, **kwargs) as r:
            need(
                200 <= r.status_code <= 599 and not 300 <= r.status_code < 400,
                "unsupported upstream status",
            )
            need(
                r.headers.get("content-encoding", "identity").lower() == "identity",
                "encoded response unsupported",
            )
            # HEAD must describe the GET representation; the body is still
            # suppressed by the ingress.
            allowed = SAFE_RESPONSE_HEADERS | (
                {"content-length", "content-range"} if c["method"] == "HEAD" else set()
            )
            safe = {k: v for k, v in r.headers.items() if k in allowed}
            limit = MAX_RESPONSE_BYTES if respond else MAX_BUFFERED_RESPONSE_BYTES
            declared = r.headers.get("content-length")
            if declared is not None and limit and c["method"] != "HEAD":
                need(
                    declared.isdecimal() and int(declared) <= limit,
                    "upstream response exceeds budget",
                )
            if respond is not None:

                async def chunks():
                    size = 0
                    async for part in r.aiter_bytes(64 * 1024):
                        size += len(part)
                        need(not limit or size <= limit, "upstream response exceeds budget")
                        yield part

                await respond(r.status_code, safe, chunks())
                return HTTPResult(r.status_code, b"", safe)
            data = bytearray()
            async for part in r.aiter_bytes(64 * 1024):
                data.extend(part)
                need(len(data) <= limit, "buffered response too large")
            return HTTPResult(r.status_code, bytes(data), safe)

    async def call_tool(self, name, arguments):
        return (await self.dispatch(name, arguments)).as_mcp()


async def read_body(receive, headers, *, limit=MAX_MCP_BYTES):
    payload = await stage(receive, headers, limit=limit)
    with payload:
        return payload.read(limit)


def response_headers(headers, decision):
    return {
        **headers,
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "X-AEGIS-Decision": decision,
    }


class HTTPIngress:
    all_paths = True

    async def handle(self, scope, receive, send, headers, proxy):
        method = scope.get("method", "")
        if method not in METHODS:
            return await JSONResponse({"error": "unsupported HTTP method"}, status_code=405)(
                scope, receive, send
            )
        from bandwidth import TransportLimited, TransportUnavailable

        try:
            payload = await stage(receive, headers)
        except PayloadLimit:
            return await JSONResponse(
                {"error": "request exceeds configured resource budget"}, status_code=413
            )(scope, receive, send)
        except TransportLimited:
            return await JSONResponse(
                {"error": "transport rate limited"}, status_code=429, headers={"Retry-After": "1"}
            )(scope, receive, send)
        except TransportUnavailable:
            return await JSONResponse({"error": "transport pacing unavailable"}, status_code=503)(
                scope, receive, send
            )
        except (ValueError, TypeError, UnicodeError, TimeoutError, OSError):
            return await JSONResponse({"error": "invalid HTTP request"}, status_code=400)(
                scope, receive, send
            )
        started = False
        aborted = False

        async def respond(status, headers, chunks):
            nonlocal started, aborted
            raw = [
                (k.lower().encode("ascii"), v.encode("latin-1"))
                for k, v in response_headers(headers, "allow").items()
            ]
            started = True
            await send({"type": "http.response.start", "status": status, "headers": raw})
            if method == "HEAD" or status in (204, 205):
                return
            disconnected = asyncio.Event()

            async def watch():
                # The request body is fully staged, so this is the only reader.
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        disconnected.set()
                        return

            watcher = asyncio.create_task(watch())
            try:
                async for chunk in chunks:
                    if disconnected.is_set():
                        break
                    await send({"type": "http.response.body", "body": chunk, "more_body": True})
            finally:
                watcher.cancel()
                try:
                    await watcher
                except asyncio.CancelledError:
                    pass
                if disconnected.is_set():
                    aborted = True

        with payload:
            request = HTTPRequest(
                method, scope["path"], scope.get("query_string", b""), headers, payload
            )
            result = await proxy.call_http(request, respond=respond)
            if started:
                if aborted:
                    return
                if not isinstance(result, HTTPResult):
                    # Status already committed. Abort; never emit a false success
                    # or a second response after a partial downstream stream.
                    raise RuntimeError("authorized upstream stream interrupted")
                await send({"type": "http.response.body", "body": b"", "more_body": False})
                return
            if isinstance(result, HTTPResult):
                return await Response(
                    content=b"" if method == "HEAD" or result.status in (204, 205) else result.body,
                    status_code=result.status,
                    headers=response_headers(result.headers, "allow"),
                )(scope, receive, send)
            return await JSONResponse(
                result.payload,
                status_code=result.status,
                headers=response_headers({}, getattr(result, "decision", "deny")),
            )(scope, receive, send)

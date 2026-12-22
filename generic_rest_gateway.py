"""Native JSON HTTP + MCP ingress, using the single AEGIS Proxy admission path.

REST upstream is fixed by trusted OpenAPI configuration, not agent input.
HTTP responses deliberately use an AEGIS JSON result envelope.
"""

import argparse
import asyncio
import json
import os
from pathlib import Path
from types import SimpleNamespace
import httpx
from mcp.types import Tool, TextContent, CallToolResult
from starlette.responses import JSONResponse
from generic_policy import need, strict_json, read_registry, load_registry
from generic_mcp_gateway import MAX_SUBJECT_CHARS, Proxy, Audit, build_server, serve_http
from policy_custody import public_key, HighWater
from operations import Operations
from deployment_state import require_runtime
from audit_chain import read_key
from rest_registry import read_spec, origin

MAX_BODY = 128 * 1024
BODY_TOTAL_SECONDS = 30
BODY_IDLE_SECONDS = 5


class RestUpstream:
    def __init__(self, raw, routes, backend, client):
        self.raw, self.routes, self.backend, self.client = raw, routes, origin(backend), client
        self.paths = {v: k for k, v in routes.items()}

    async def list_tools(self, params=None):
        need(params is None, "unexpected REST catalog pagination")
        return SimpleNamespace(
            tools=[Tool(name=n, **s) for n, s in sorted(self.raw["tools"].items())], nextCursor=None
        )

    async def call_tool(self, name, arguments):
        need(name in self.paths, "unknown HTTP action")
        async with self.client.stream(
            "POST",
            self.backend + self.paths[name],
            json=arguments,
            headers={"Accept": "application/json"},
        ) as r:
            data = bytearray()
            async for part in r.aiter_bytes():
                data.extend(part)
                need(len(data) <= MAX_BODY, "HTTP upstream response too large")
            # Redirects are never followed, and a failed response is not retried.
            if not 200 <= r.status_code < 300:
                result = {"backend_status": r.status_code, "backend_error": True}
                failed = True
            else:
                need(
                    r.headers.get("content-type", "").split(";")[0].strip().lower()
                    == "application/json",
                    "unexpected HTTP response type",
                )
                result = {
                    "backend_status": r.status_code,
                    "result": strict_json(data.decode("utf-8")),
                }
                failed = False
        return CallToolResult(
            isError=failed,
            content=[TextContent(type="text", text=json.dumps(result, allow_nan=False))],
        )


class RestIngress:
    def __init__(self, routes):
        self.routes = routes

    async def handle(self, scope, receive, send, headers, proxy):
        path = scope.get("path", "")
        raw = scope.get("raw_path", b"")
        if (
            not path.isascii()
            or (self.routes is not None and path not in self.routes)
            or raw != path.encode("ascii")
            or scope.get("query_string")
        ):
            return await JSONResponse({"error": "unknown or noncanonical route"}, status_code=404)(
                scope, receive, send
            )
        if scope.get("method") != "POST":
            return await JSONResponse({"error": "POST required"}, status_code=405)(
                scope, receive, send
            )
        try:
            lengths = headers.get(b"content-length", [])
            types = headers.get(b"content-type", [])
            need(len(lengths) == 1 and not headers.get(b"transfer-encoding"), "ambiguous framing")
            length = int(lengths[0])
            need(0 < length <= MAX_BODY and lengths[0] == str(length).encode(), "invalid body size")
            need(
                len(types) == 1 and types[0].split(b";")[0].strip().lower() == b"application/json",
                "JSON required",
            )
            need(not headers.get(b"content-encoding"), "encoded requests unsupported")
            data = bytearray()
            # Per-read timeout alone permits an endless trickle. Bound the
            # whole legacy 128 KiB read with a total deadline.
            async with asyncio.timeout(BODY_TOTAL_SECONDS):
                while True:
                    event = await asyncio.wait_for(receive(), timeout=BODY_IDLE_SECONDS)
                    need(event.get("type") == "http.request", "request disconnected")
                    data.extend(event.get("body", b""))
                    need(len(data) <= length, "body exceeds declared length")
                    if not event.get("more_body", False):
                        break
            need(len(data) == length, "body length mismatch")
            args = strict_json(data.decode("utf-8"))
            need(isinstance(args, dict), "JSON object required")
        except (ValueError, TypeError, UnicodeError, TimeoutError):
            return await JSONResponse({"error": "invalid request body"}, status_code=400)(
                scope, receive, send
            )
        result = await (
            proxy.call_http(path, args)
            if self.routes is None
            else proxy.call(self.routes[path], args)
        )
        if self.routes is None:
            return await JSONResponse(result.payload, status_code=result.status)(
                scope, receive, send
            )
        payload = strict_json(result.content[0].text)
        if result.isError:
            status = payload.get("status", 502)
            # Preserve gateway-owned client and authority errors; an upstream
            # payload can never manufacture an authorization status.
            if status not in (400, 401, 403, 404, 405, 409, 413, 429, 503):
                status = 502
            return await JSONResponse(payload, status_code=status)(scope, receive, send)
        return await JSONResponse(payload, status_code=200)(scope, receive, send)


async def run(a):
    registry = read_registry(a.registry)
    # Reconstruct raw trusted context to retain the exact normalized schema.
    context = {
        "type": "object",
        "properties": registry["context"],
        "required": list(registry["context"]),
        "additionalProperties": False,
    }
    need(set(registry["context"]) <= {"subject", "request_approved"}, "unsupported trusted context")
    if "subject" in registry["context"]:
        need(registry["context"]["subject"]["type"] == "string", "subject must be string")
    if "request_approved" in registry["context"]:
        need(
            registry["context"]["request_approved"]["type"] == "boolean", "approval must be boolean"
        )
    raw, routes = read_spec(a.spec, a.backend, context)
    need(load_registry(raw) == registry, "HTTP route binding does not match approved registry")
    require_runtime(a.authority_db, a.watermark, a.audit)
    token = os.getenv("AEGIS_HTTP_BACKEND_TOKEN", "")
    headers = {"Authorization": "Bearer " + token} if token else {}
    async with httpx.AsyncClient(
        headers=headers, timeout=10, trust_env=False, follow_redirects=False
    ) as client:
        upstream = RestUpstream(raw, routes, a.backend, client)
        proxy = Proxy(
            upstream,
            registry,
            a.db,
            lambda: {},
            Audit(a.audit, read_key(a.audit_key)),
            verifier=public_key(a.verify_key),
            watermark=HighWater(a.watermark),
            subject=a.subject,
            authority=Operations(a.authority_db),
            production=True,
        )
        await proxy.checked_catalog()
        with proxy.live.admission(registry):
            pass
        await serve_http(build_server(proxy), a, proxy, rest_adapter=RestIngress(routes))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in (
        "registry",
        "db",
        "spec",
        "audit",
        "audit-key",
        "verify-key",
        "watermark",
        "authority-db",
    ):
        p.add_argument("--" + name, required=True, type=Path)
    p.add_argument("--backend", required=True)
    p.add_argument("--subject", required=True)
    p.add_argument("--http-port", type=int, default=8766)
    p.add_argument("--allowed-host", action="append", default=[])
    a = p.parse_args()
    a.http_host = "127.0.0.1"
    a.tls_cert = a.tls_key = None
    need(0 < len(a.subject) <= MAX_SUBJECT_CHARS, "invalid trusted subject")
    paths = [x.resolve() for x in (a.db, a.audit, a.watermark, a.authority_db)]
    need(len(set(paths)) == len(paths), "runtime DB paths must be distinct")
    asyncio.run(run(a))


if __name__ == "__main__":
    main()

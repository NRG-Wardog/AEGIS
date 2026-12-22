"""Registry-driven enforcing MCP proxy for a trusted stdio MCP backend.

The operator launches this process in a trusted execution boundary, not in the
untrusted agent's OS identity. Upstream command/config/credentials and context
are never supplied by an MCP tool call. Only flat, required primitive argument
schemas are currently supported. Unknown or changed catalogs fail closed.
"""

import argparse
import asyncio
import json
import os
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent, CallToolResult

from action_registry import canonical, sha
from generic_policy import load_registry, read_registry, validate_values, need, strict_json
from generic_store import GenericLive
from policy_custody import public_key, HighWater
from operations import Operations
from deployment_state import require_runtime
import audit_chain
from aegis_limits import MAX_ACTIONS, MAX_DISCOVERY_PAGES, MAX_CONNECTIONS

DISCOVERY_PAGE_SECONDS = 5
UPSTREAM_CALL_SECONDS = 15
READINESS_SECONDS = 6
SQLITE_BUSY_SECONDS = 3
MAX_CONTEXT_CHARS = 65536
MIN_AGENT_TOKEN_CHARS = 24
MAX_SUBJECT_CHARS = 128


async def catalog_for(session):
    from mcp.types import PaginatedRequestParams

    catalog, cursors = {}, set()
    cursor = None
    for _ in range(MAX_DISCOVERY_PAGES):
        result = await asyncio.wait_for(
            session.list_tools(params=PaginatedRequestParams(cursor=cursor))
            if cursor
            else session.list_tools(),
            timeout=DISCOVERY_PAGE_SECONDS,
        )
        for tool in result.tools:
            need(
                tool.name not in catalog and len(catalog) < MAX_ACTIONS,
                "duplicate or oversized tool catalog",
            )
            catalog[tool.name] = {
                "description": tool.description or "",
                "inputSchema": tool.inputSchema,
            }
        cursor = result.nextCursor
        if not cursor:
            return catalog
        need(cursor not in cursors, "cyclic tool pagination")
        cursors.add(cursor)
    raise ValueError("tool pagination limit")


def context_from_file(path, schema):
    if not schema:
        return {}
    need(path is not None, "trusted context provider missing")
    with open(path, encoding="utf-8") as stream:
        raw = stream.read(MAX_CONTEXT_CHARS + 1)
        need(len(raw) <= MAX_CONTEXT_CHARS, "trusted context size limit")
        values = strict_json(raw)
    return validate_values(schema, values)


def error(code, reason, **details):
    return CallToolResult(
        isError=True,
        content=[
            TextContent(
                type="text",
                text=json.dumps({"status": code, "denied": reason, **details}, sort_keys=True),
            )
        ],
    )


class Audit:
    """Operator-owned local evidence. Arguments are identified by digest, not copied."""

    def __init__(self, path, key=None):
        self.path = path
        self.key = key
        with closing(sqlite3.connect(path, timeout=SQLITE_BUSY_SECONDS)) as db, db:
            if key is not None:
                audit_chain.initialize(db)
                audit_chain.verify(db, key)
            db.execute("""CREATE TABLE IF NOT EXISTS decisions (
                id TEXT PRIMARY KEY, time_ns INTEGER NOT NULL, policy_version INTEGER,
                action TEXT NOT NULL, request_digest TEXT NOT NULL, outcome TEXT NOT NULL,
                reason TEXT NOT NULL, dispatch TEXT NOT NULL,
                subject TEXT, approval TEXT, facts TEXT NOT NULL DEFAULT '{}')""")
            columns = {row[1] for row in db.execute("PRAGMA table_info(decisions)")}
            for column, definition in (
                ("subject", "TEXT"),
                ("approval", "TEXT"),
                ("facts", "TEXT NOT NULL DEFAULT '{}'"),
            ):
                if column not in columns:
                    db.execute(f"ALTER TABLE decisions ADD COLUMN {column} {definition}")

    def record(
        self,
        event,
        version,
        name,
        args,
        outcome,
        reason,
        *,
        subject=None,
        approval=None,
        facts=None,
    ):
        with closing(sqlite3.connect(self.path, timeout=SQLITE_BUSY_SECONDS)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            request_digest = (
                audit_chain.request_tag(self.key, subject, name, args)
                if self.key is not None
                else sha({"subject": subject, "action": name, "args": args})
            )
            at = time.time_ns()
            dispatch = "admitted" if outcome == "ALLOW" else "not_dispatched"
            recorded = canonical(facts or {})
            db.execute(
                """INSERT INTO decisions(id,time_ns,policy_version,action,request_digest,outcome,reason,dispatch,subject,approval,facts)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    event,
                    at,
                    version,
                    name,
                    request_digest,
                    outcome,
                    reason,
                    dispatch,
                    subject,
                    approval,
                    recorded,
                ),
            )
            if self.key is not None:
                audit_chain.append(
                    db,
                    self.key,
                    {
                        "type": "decision",
                        "id": event,
                        "time_ns": at,
                        "version": version,
                        "action": name,
                        "request_digest": request_digest,
                        "outcome": outcome,
                        "reason": reason,
                        "dispatch": dispatch,
                        "subject": subject,
                        "approval": approval,
                        "facts": strict_json(recorded),
                    },
                )

    def temporal_events(self, since_ns):
        with closing(sqlite3.connect(self.path, timeout=SQLITE_BUSY_SECONDS)) as db:
            rows = db.execute(
                """SELECT id,time_ns,subject,action,outcome,facts FROM decisions
                WHERE time_ns>=? ORDER BY time_ns,id""",
                (since_ns,),
            ).fetchall()
        return [
            {
                "id": r[0],
                "time_ns": r[1],
                "subject": r[2],
                "action": r[3],
                "outcome": r[4],
                "facts": strict_json(r[5] or "{}"),
            }
            for r in rows
        ]

    def finish(self, event, status):
        with closing(sqlite3.connect(self.path, timeout=SQLITE_BUSY_SECONDS)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute(
                "UPDATE decisions SET dispatch=? WHERE id=?", (status, event)
            ).rowcount
            if changed and self.key is not None:
                audit_chain.append(
                    db,
                    self.key,
                    {"type": "dispatch", "id": event, "time_ns": time.time_ns(), "status": status},
                )


class Proxy:
    def __init__(
        self,
        upstream,
        registry,
        db,
        context_provider,
        audit=None,
        *,
        verifier=None,
        watermark=None,
        subject="local-agent",
        authority=None,
        production=False,
    ):
        self.upstream = upstream
        self.registry = registry
        self.live = GenericLive(db, verifier=verifier, watermark=watermark)
        self.context_provider = context_provider
        self.audit = audit
        self.subject = subject
        self.authority = authority
        self.production = production
        self.lock = asyncio.Lock()

    async def checked_catalog(self):
        catalog = await catalog_for(self.upstream)
        current = load_registry(catalog)
        # Descriptions are part of the approved identity, as they can change
        # the author's interpretation. Context comes from trusted configuration.
        need(current["tools"] == self.registry["tools"], "upstream catalog changed")
        return catalog

    async def list_tools(self):
        async with self.lock:
            catalog = await self.checked_catalog()
            return [
                Tool(
                    name=name,
                    description=entry["description"],
                    inputSchema={
                        "type": "object",
                        "properties": self.registry["tools"][name]["args"],
                        "required": list(self.registry["tools"][name]["args"]),
                        "additionalProperties": False,
                    },
                )
                for name, entry in sorted(catalog.items())
            ]

    async def call(self, name, arguments):
        async with self.lock:
            event = uuid.uuid4().hex
            try:
                # Check the actual backend on every new call, including when
                # the current policy was compiled against a different schema.
                await self.checked_catalog()
            except Exception:
                self._record_rejection(event, name, "catalog_unavailable")
                return error(503, "catalog_or_policy_unavailable")
            try:
                arguments = self._validated_arguments(name, arguments)
            except (ValueError, TypeError):
                # Malformed or unmappable caller input is a 4xx, never an
                # authority outage, and never a grant.
                self._record_rejection(event, name, "invalid_request")
                return error(400, "invalid_request")
            try:
                denial = self._admit(event, name, arguments)
            except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError):
                self._record_admission_failure(event, name)
                return error(503, "policy_or_context_unavailable")
            if denial is not None:
                return denial
            return await self._forward(event, name, arguments)

    def _validated_arguments(self, name, arguments):
        if name not in self.registry["tools"]:
            raise ValueError("unknown action")
        if arguments is None:
            arguments = {}
        validate_values(self.registry["tools"][name]["args"], arguments)
        return arguments

    def _record_rejection(self, event, name, reason):
        """Best-effort evidence for a request refused before policy evaluation."""
        if self.audit is None:
            return
        try:
            self.audit.record(
                event,
                None,
                name if name in self.registry["tools"] else "<unknown>",
                {},
                "DENY",
                reason,
                subject=self.subject,
            )
        except (sqlite3.Error, ValueError, TypeError):
            pass

    def _admit(self, event, name, arguments):
        """Authorize under a pinned policy snapshot. Return the denial, or None."""
        with self.live.admission(self.registry) as (version, rules):
            from enforcement_core import authorize

            allowed, reason, pending = authorize(
                self.registry,
                rules,
                version,
                self.subject,
                name,
                arguments,
                self.authority,
                self.audit,
                event,
                context={} if self.production else self.context_provider(),
            )
            if not allowed:
                return error(403, reason, **({"request_id": pending} if pending else {}))
            # Authorization linearization point. SQLite read transaction
            # prevents a replacement commit before this decision. Once
            # admitted, an effect may finish after a policy update.
        return None

    def _record_admission_failure(self, event, name):
        if self.audit is None:
            return
        try:
            self.audit.finish(event, "admission_failed")
            # If admission failed before the normal decision event,
            # preserve a denied incident rather than silently dropping it.
            with closing(sqlite3.connect(self.audit.path, timeout=SQLITE_BUSY_SECONDS)) as db:
                recorded = db.execute("SELECT 1 FROM decisions WHERE id=?", (event,)).fetchone()
            if not recorded:
                self.audit.record(
                    event,
                    None,
                    name,
                    {},
                    "DENY",
                    "policy_or_context_unavailable",
                    subject=self.subject,
                )
        except (sqlite3.Error, ValueError, TypeError):
            pass

    async def _forward(self, event, name, arguments):
        """Dispatch an admitted call exactly once and close out its audit record."""
        try:
            result = await asyncio.wait_for(
                self.upstream.call_tool(name, arguments), timeout=UPSTREAM_CALL_SECONDS
            )
        except (Exception, asyncio.CancelledError) as exc:
            if self.audit is not None:
                try:
                    self.audit.finish(event, "unknown")
                except sqlite3.Error:
                    pass
            if isinstance(exc, asyncio.CancelledError):
                raise
            return error(503, "upstream_outcome_unknown")
        if self.audit is not None:
            try:
                self.audit.finish(event, "backend_error" if result.isError else "backend_returned")
            except sqlite3.Error:
                # The action may already have executed. Never retry it here.
                return error(503, "upstream_completed_audit_unavailable")
        return result


def build_server(proxy):
    app = Server("aegis-generic-policy-gateway")

    @app.list_tools()
    async def list_tools():
        return await proxy.list_tools()

    @app.call_tool(validate_input=False)
    async def call_tool(name, arguments):
        return await proxy.call(name, arguments)

    return app


async def _refuse(scope, receive, send, message, status):
    from starlette.responses import Response

    await Response(message, status_code=status)(scope, receive, send)


def _replay_body(body, receive):
    """Hand an already validated request body to the next ASGI consumer once."""
    delivered = False

    async def replay():
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


class _HTTPBoundary:
    """ASGI trust boundary: capacity, then credential, then protocol routing."""

    def __init__(
        self, args, proxy, *, manager, hosts, identify, current_identity, rest_adapter=None
    ):
        self.args = args
        self.proxy = proxy
        self.manager = manager
        self.hosts = hosts
        self.identify = identify
        self.current_identity = current_identity
        self.rest_adapter = rest_adapter
        self.slots = asyncio.Semaphore(MAX_CONNECTIONS)

    async def __call__(self, scope, receive, send):
        kind = scope["type"]
        if kind == "lifespan":
            await self._lifespan(receive, send)
        elif kind == "websocket":
            await self._websocket(scope, receive, send)
        elif kind == "http":
            if self.slots.locked():
                await _refuse(scope, receive, send, "gateway busy", 503)
                return
            async with self.slots:
                await self._authenticated(scope, receive, send)

    async def _lifespan(self, receive, send):
        while True:
            event = await receive()
            if event["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif event["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return

    async def _websocket(self, scope, receive, send):
        if (
            not getattr(self.args, "websocket", False)
            or not hasattr(self.proxy, "call_websocket")
            or self.slots.locked()
        ):
            await send({"type": "websocket.close", "code": 1008})
            return
        from websocket_transport import handle

        contract = None
        contract_path = getattr(self.args, "websocket_contract", None)
        if contract_path is not None:
            from websocket_contract import read_contract

            contract = read_contract(contract_path)
        async with self.slots:
            await handle(
                scope,
                receive,
                send,
                self.proxy,
                self.identify,
                self.hosts,
                contract=contract,
            )

    async def _authenticated(self, scope, receive, send):
        from protocol_parser import header_map

        headers = header_map(scope)
        try:
            identity = await self.identify(headers, scope)
        except (ValueError, TypeError, OSError, KeyError, AttributeError):
            await _refuse(scope, receive, send, "unauthorized", 401)
            return
        marker = self.current_identity.set(identity)
        try:
            await self._route(scope, receive, send, headers)
        finally:
            self.current_identity.reset(marker)

    async def _route(self, scope, receive, send, headers):
        if headers.get(b"origin"):
            await _refuse(scope, receive, send, "browser origins not accepted", 403)
            return
        from protocol_parser import classify

        try:
            protocol = classify(
                scope,
                rest=self.rest_adapter is not None,
                all_paths=getattr(self.rest_adapter, "all_paths", False),
            )
        except ValueError:
            await _refuse(scope, receive, send, "noncanonical endpoint", 400)
            return
        if protocol == "control" and scope.get("method") == "GET":
            await self._control(scope, receive, send, headers)
        elif protocol == "http":
            await self._rest(scope, receive, send, headers)
        elif protocol == "mcp":
            await self._mcp(scope, receive, send, headers)
        else:
            await _refuse(scope, receive, send, "not found", 404)

    async def _control(self, scope, receive, send, headers):
        from starlette.responses import JSONResponse
        from protocol_parser import host_allowed

        if not host_allowed(headers, self.hosts):
            await _refuse(scope, receive, send, "invalid host", 421)
            return
        if scope["path"] == "/healthz":
            await JSONResponse({"healthy": True})(scope, receive, send)
            return
        try:
            async with asyncio.timeout(READINESS_SECONDS):
                version, paused = await self._readiness()
            await JSONResponse(
                {"ready": not paused, "policy_version": version, "paused": paused},
                status_code=503 if paused else 200,
            )(scope, receive, send)
        except Exception:
            await JSONResponse({"ready": False}, status_code=503)(scope, receive, send)

    async def _readiness(self):
        proxy = self.proxy
        if hasattr(proxy, "readiness"):
            version, paused = await proxy.readiness()
            return version, paused
        async with proxy.lock:
            await proxy.checked_catalog()
            with proxy.live.admission(proxy.registry) as (version, _):
                paused = (
                    proxy.authority.status()["paused"]
                    if isinstance(proxy.authority, Operations)
                    else False
                )
        return version, paused

    async def _rest(self, scope, receive, send, headers):
        from protocol_parser import host_matches

        host = headers.get(b"host", [])
        value = host[0].decode("ascii", errors="replace") if len(host) == 1 else ""
        if not host_matches(value, self.hosts):
            await _refuse(scope, receive, send, "invalid host", 421)
            return
        await self.rest_adapter.handle(scope, receive, send, headers, self.proxy)

    async def _mcp(self, scope, receive, send, headers):
        if scope.get("method") not in ("GET", "POST", "DELETE"):
            await _refuse(scope, receive, send, "unsupported MCP method", 405)
            return
        if scope.get("method") == "POST":
            from http_transport import read_body

            try:
                body = await read_body(receive, headers)
                parsed = strict_json(body.decode("utf-8"))
                need(isinstance(parsed, dict), "MCP JSON-RPC object required")
            except (ValueError, TypeError, UnicodeError, TimeoutError):
                await _refuse(scope, receive, send, "invalid MCP request", 400)
                return
            receive = _replay_body(body, receive)
        await self.manager.handle_request(scope, receive, send)


async def _serve_http2(app, args):
    from hypercorn.asyncio import serve as hypercorn_serve
    from hypercorn.config import Config
    from aegis_limits import MAX_WS_MESSAGE_BYTES
    import ssl

    config = Config()
    config.bind = [f"{args.http_host}:{args.http_port}"]
    config.certfile = str(args.tls_cert)
    config.keyfile = str(args.tls_key)
    config.alpn_protocols = ["h2", "http/1.1"]
    config.h2_max_concurrent_streams = MAX_CONNECTIONS
    config.websocket_max_message_size = MAX_WS_MESSAGE_BYTES
    if getattr(args, "client_ca", None):
        config.ca_certs = str(args.client_ca)
        config.verify_mode = ssl.CERT_REQUIRED
    await hypercorn_serve(app, config)


async def serve_http(app, args, proxy, *, rest_adapter=None):
    """Trusted HTTP boundary, with agent-only bearer credential."""
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    from mcp.server.transport_security import TransportSecuritySettings
    import uvicorn

    token = os.environ.get("AEGIS_AGENT_TOKEN", "")
    auth_config = getattr(args, "auth_config", None)
    from auth_providers import authenticate, CURRENT, auth_entries

    if auth_config is not None:
        auth_entries(auth_config)
    else:
        need(
            len(token) >= MIN_AGENT_TOKEN_CHARS and token.isascii(),
            "set a strong AEGIS_AGENT_TOKEN",
        )
    hosts = args.allowed_host or ["127.0.0.1:*", "localhost:*"]
    manager = StreamableHTTPSessionManager(
        app=app,
        stateless=True,
        json_response=True,
        security_settings=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=[]
        ),
    )
    from aegis_limits import MAX_WS_MESSAGE_BYTES

    async def identify(headers, scope):
        return await asyncio.to_thread(
            authenticate,
            headers,
            scope,
            config=auth_config,
            legacy_token=token,
            legacy_subject=getattr(proxy, "subject", "agent"),
        )

    boundary = _HTTPBoundary(
        args,
        proxy,
        manager=manager,
        hosts=hosts,
        identify=identify,
        current_identity=CURRENT,
        rest_adapter=rest_adapter,
    )
    from aegis_limits import INGRESS_BYTES_PER_SECOND, EGRESS_BYTES_PER_SECOND
    from bandwidth import middleware
    from distributed_bandwidth import configured

    redis_client, ingress, egress = await configured(
        INGRESS_BYTES_PER_SECOND, EGRESS_BYTES_PER_SECOND
    )
    paced = middleware(boundary, ingress, egress)
    config = uvicorn.Config(
        paced,
        host=args.http_host,
        port=args.http_port,
        lifespan="off",
        access_log=False,
        limit_concurrency=MAX_CONNECTIONS,
        ws_max_size=MAX_WS_MESSAGE_BYTES,
        timeout_keep_alive=5,
        log_level="warning",
        proxy_headers=False,
        ssl_certfile=str(args.tls_cert) if args.tls_cert else None,
        ssl_keyfile=str(args.tls_key) if args.tls_key else None,
    )
    try:
        async with manager.run():
            if getattr(args, "http2", False):
                await _serve_http2(paced, args)
            else:
                if getattr(args, "client_ca", None):
                    import ssl

                    config.ssl_cert_reqs = ssl.CERT_REQUIRED
                    config.ssl_ca_certs = str(args.client_ca)
                await uvicorn.Server(config).serve()

    finally:
        if redis_client is not None:
            await redis_client.aclose()


def _require_production_inputs(args, registry):
    """Production refuses any state or context that is not operator-provisioned."""
    require_runtime(args.authority_db, args.watermark, args.audit)
    need(
        set(registry["context"]) <= {"subject", "request_approved"},
        "production context requires an implemented trusted provider",
    )
    need(args.context is None, "static context file is disabled in production")
    if "subject" in registry["context"]:
        need(registry["context"]["subject"]["type"] == "string", "subject must be a string")
    if "request_approved" in registry["context"]:
        need(
            registry["context"]["request_approved"]["type"] == "boolean" and args.authority_db,
            "request_approved requires trusted authority database",
        )


async def serve(args):
    registry = read_registry(args.registry)
    if args.production:
        _require_production_inputs(args, registry)
    # Explicit environment allowlist. Do not propagate all host credentials.
    keys = {"PATH", "SYSTEMROOT", "WINDIR", "HOME", "USERPROFILE", "TMP", "TEMP"}
    keys.update(args.upstream_env)
    env = {k: os.environ[k] for k in keys if k in os.environ}
    async with stdio_client(
        StdioServerParameters(command=args.command[0], args=args.command[1:], env=env)
    ) as (up_read, up_write):
        async with ClientSession(up_read, up_write) as upstream:
            await upstream.initialize()
            proxy = Proxy(
                upstream,
                registry,
                args.db,
                lambda: context_from_file(args.context, registry["context"]),
                Audit(args.audit, audit_chain.read_key(args.audit_key) if args.audit_key else None)
                if args.audit
                else None,
                verifier=public_key(args.verify_key) if args.verify_key else None,
                watermark=HighWater(args.watermark) if args.watermark else None,
                subject=args.subject,
                authority=Operations(args.authority_db) if args.authority_db else None,
                production=args.production,
            )
            await proxy.checked_catalog()
            # Do not expose an apparently usable proxy without an approved policy.
            with proxy.live.admission(registry):
                pass
            app = build_server(proxy)
            if args.http:
                await serve_http(app, args, proxy)
            else:
                async with stdio_server() as (read, write):
                    await app.run(read, write, app.create_initialization_options())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", required=True, type=Path)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--context", type=Path)
    parser.add_argument("--audit", type=Path, help="operator-owned decision audit SQLite path")
    parser.add_argument("--verify-key", type=Path)
    parser.add_argument("--watermark", type=Path)
    parser.add_argument("--subject")
    parser.add_argument("--authority-db", type=Path)
    parser.add_argument("--audit-key", type=Path)
    parser.add_argument(
        "--production", action="store_true", help="require signed policy, rollback state and audit"
    )
    parser.add_argument("--upstream-env", action="append", default=[])
    parser.add_argument(
        "--http", action="store_true", help="authenticated Streamable HTTP transport"
    )
    parser.add_argument("--http-host", default="127.0.0.1")
    parser.add_argument("--http-port", type=int, default=8766)
    parser.add_argument("--allowed-host", action="append", default=[])
    parser.add_argument("--tls-cert", type=Path)
    parser.add_argument("--tls-key", type=Path)
    parser.add_argument(
        "--internal-http",
        action="store_true",
        help="allow cleartext ONLY on an externally isolated private transport network",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.command and args.command[0] == "--":
        args.command = args.command[1:]
    if not args.command:
        parser.error("trusted backend command required")
    state_paths = [
        p.resolve()
        for p in (args.db, args.watermark, args.audit, args.authority_db)
        if p is not None
    ]
    if len(state_paths) != len(set(state_paths)):
        parser.error("policy, audit, watermark and approval databases must be distinct")
    if args.production and not (
        args.verify_key and args.watermark and args.audit and args.audit_key and args.authority_db
    ):
        parser.error(
            "production requires --verify-key, --watermark, --audit, --audit-key and --authority-db"
        )
    if args.production and not args.subject:
        parser.error("production requires explicit --subject")
    args.subject = args.subject or "local-agent"
    if not 0 < len(args.subject) <= MAX_SUBJECT_CHARS:
        parser.error("invalid trusted subject")
    if bool(args.tls_cert) != bool(args.tls_key):
        parser.error("TLS certificate and private key must be supplied together")
    if (
        args.production
        and args.http
        and args.http_host not in ("127.0.0.1", "::1", "localhost")
        and not args.tls_cert
        and not args.internal_http
    ):
        parser.error(
            "non-loopback production HTTP requires TLS or explicit isolated internal transport"
        )
    if args.verify_key and not args.watermark:
        parser.error("signed mode requires persistent --watermark")
    asyncio.run(serve(args))


if __name__ == "__main__":
    main()

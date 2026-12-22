"""One endpoint, one admission engine, hot signed routing snapshots.

The gateway has no business-specific actions. The operator inventory is read
for every new request; a binding only becomes active after signed publication.
"""

import argparse
import asyncio
import uuid
from pathlib import Path
from types import SimpleNamespace
from mcp.types import Tool
from action_registry import sha
from generic_policy import need
from generic_mcp_gateway import Audit, error, build_server, serve_http
from protocol_parser import parse_mcp, normalized, HTTPRequest, ClientError
from http_transport import HTTPIngress
from dynamic_store import DynamicLive
from dynamic_catalog import targets
from dynamic_connectors import connect, PooledConnector
from enforcement_core import authorize
from auth_providers import CURRENT
from trusted_context import resolve
from policy_custody import public_key, HighWater
from operations import Operations
from deployment_state import require_runtime
from audit_chain import read_key


class DynamicProxy:
    def __init__(self, live, inventory, subject, authority, audit, connector=connect):
        self.live, self.inventory, self.subject = live, inventory, subject
        self.authority, self.audit, self.connector = authority, audit, connector
        self.lock = asyncio.Lock()
        self.require_identity = False

    def target(self, binding):
        t = targets(self.inventory).get(binding["target"])
        need(
            t is not None and sha(t) == binding["target_sha256"] and t["kind"] == binding["kind"],
            "target removed or changed",
        )
        need(
            t.get("ingress_prefix", "/api/" + binding["target"])
            == binding.get("ingress_prefix", "/api/" + binding["target"]),
            "ingress binding changed",
        )
        return t

    async def readiness(self):
        async with self.lock:
            with self.live.admission() as (v, registry, rules, manifest):
                for b in manifest["bindings"].values():
                    self.target(b)
                return v, self.authority.status()["paused"]

    async def list_tools(self):
        async with self.lock:
            with self.live.admission() as (_, registry, _, manifest):
                return [
                    Tool(name=n, description=s["description"], inputSchema=s["inputSchema"])
                    for n, s in sorted(manifest["registry"]["tools"].items())
                    if not manifest["bindings"][n].get("http_contract", {}).get("files")
                    and "xml_mapping" not in manifest["bindings"][n].get("http_contract", {})
                ]

    async def call_http(self, request, respond=None):
        return await self.process(request, respond=respond)

    async def call(self, name, arguments):
        return await self.process(parse_mcp(name, arguments))

    async def call_websocket(self, name, arguments):
        return await self.process(parse_mcp(name, arguments), transport="websocket")

    def denied_event(self, event, action, version, reason, subject):
        try:
            self.audit.record(event, version, action, {}, "DENY", reason, subject=subject)
        except Exception:
            pass

    async def process(self, request, respond=None, transport=None):
        http = isinstance(request, HTTPRequest)
        identity = CURRENT.get()
        if self.require_identity and identity is None:
            return (
                SimpleNamespace(
                    status=401,
                    payload={"status": 401, "denied": "authenticated identity unavailable"},
                    decision="deny",
                )
                if http
                else error(401, "authenticated identity unavailable")
            )
        subject = identity.subject if identity else self.subject
        event = uuid.uuid4().hex
        version = None
        action = "<unknown>"
        admitted = False
        recorded = False

        def reject(code, reason, **details):
            return (
                SimpleNamespace(
                    status=code,
                    payload={"status": code, "denied": reason, **details},
                    decision="unknown" if admitted else "deny",
                )
                if http
                else error(code, reason, **details)
            )

        try:
            # Pin the selected catalog before opening an upstream session.
            # Recheck revision and binding under a fresh read transaction
            # immediately before admission. Never route using mixed versions.
            with self.live.admission() as (v, reg, _, manifest):
                version = v
                req = normalized(request, reg, manifest)
                action, args, binding = req.action, req.arguments, req.binding
                target = self.target(binding)
                expected = manifest["registry"]["tools"][action]
            from content_inspection import facts

            measured = await facts(req.payload, reg["context"])
            from external_context import lookup

            measured.update(await lookup(subject, action, args, reg["context"]))
            async with asyncio.timeout(None if http else 35):
                async with self.connector(target) as (upstream, catalog, paths):
                    need(
                        catalog.get(binding["operation"]) == expected,
                        "upstream action schema changed",
                    )
                    if binding["kind"] == "rest":
                        need(
                            "http_contract" in binding
                            and paths.get(binding["operation"]) == binding["http_contract"],
                            "upstream HTTP contract changed; rediscover and publish",
                        )
                    with self.live.admission() as (current, registry, rules, active):
                        need(
                            current == version and active["bindings"].get(action) == binding,
                            "deployment changed; retry request",
                        )
                        need(self.target(binding) == target, "target changed during admission")
                        allowed, reason, pending = authorize(
                            registry,
                            rules,
                            current,
                            subject,
                            action,
                            args,
                            self.authority,
                            self.audit,
                            event,
                            context=lambda: resolve(
                                registry["context"],
                                subject,
                                action,
                                args,
                                self.audit,
                                transport or ("http" if http else "mcp"),
                                measured=measured,
                            ),
                        )
                        recorded = True
                        if not allowed:
                            return reject(
                                403, reason, **({"request_id": pending} if pending else {})
                            )
                        admitted = True
                    # Admission is linearized before dispatch, not after it.
                    # Do not retry once a request may have executed.
                    if binding["kind"] == "rest":
                        response = await upstream.dispatch(
                            binding["operation"],
                            args,
                            parts=req.payload,
                            respond=respond if http else None,
                        )
                        self.audit.finish(
                            event, "backend_error" if response.status >= 400 else "backend_returned"
                        )
                        return response if http else response.as_mcp()
                    result = await asyncio.wait_for(
                        upstream.call_tool(binding["operation"], args), timeout=15
                    )
                    self.audit.finish(
                        event, "backend_error" if result.isError else "backend_returned"
                    )
                    if http:
                        # The transport status is gateway-owned; an upstream
                        # payload cannot manufacture an authorization status.
                        return SimpleNamespace(
                            status=502 if result.isError else 200,
                            decision="allow",
                            payload={
                                "backend_error": bool(result.isError),
                                "content": [c.model_dump(mode="json") for c in result.content],
                            },
                        )
                    return result
        except asyncio.CancelledError:
            if admitted:
                try:
                    self.audit.finish(event, "unknown")
                except Exception:
                    pass
            raise
        except ClientError:
            # Malformed or unmappable caller input is a 4xx, never a service
            # outage. Nothing has been admitted at this point.
            if not recorded:
                self.denied_event(event, action or "<unknown>", version, "invalid_request", subject)
            return reject(400, "invalid_request")
        except Exception:
            if admitted:
                try:
                    self.audit.finish(event, "unknown")
                except Exception:
                    pass
                return reject(503, "upstream_outcome_unknown")
            if not recorded:
                self.denied_event(
                    event, action or "<unknown>", version, "catalog_or_policy_unavailable", subject
                )
            return reject(503, "catalog_or_policy_unavailable")


async def run(a):
    connector = PooledConnector()
    try:
        if getattr(a, "pg_state", False):
            from deployment_state import require_state
            from pg_state import from_env

            require_state(a.watermark, {"policy_watermark"})
            state = from_env(a.verify_key, a.audit_key, HighWater(a.watermark))
            state.status()
            state.verify_audit()
            if a.audit_checkpoint is not None:
                if a.audit_checkpoint.exists():
                    state.verify_checkpoint(a.audit_checkpoint)
                state.write_checkpoint(a.audit_checkpoint)
            proxy = DynamicProxy(state, a.targets, a.subject, state, state, connector.connect)
        else:
            require_runtime(a.authority_db, a.watermark, a.audit)
            live = DynamicLive(a.db, public_key(a.verify_key), HighWater(a.watermark))
            proxy = DynamicProxy(
                live,
                a.targets,
                a.subject,
                Operations(a.authority_db),
                Audit(a.audit, read_key(a.audit_key)),
                connector.connect,
            )
        proxy.require_identity = bool(a.auth_config)
        # A new gateway may start before the first publication, but /readyz and all
        # tool calls remain fail-closed until a valid signed revision is available.
        await serve_http(build_server(proxy), a, proxy, rest_adapter=HTTPIngress())
    finally:
        await connector.aclose()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("targets", "audit-key", "verify-key", "watermark"):
        p.add_argument("--" + name, required=True, type=Path)
    for name in ("db", "audit", "authority-db"):
        p.add_argument("--" + name, type=Path)
    p.add_argument(
        "--pg-state", action="store_true", help="use AEGIS_STATE_DSN shared PostgreSQL authority"
    )
    p.add_argument(
        "--audit-checkpoint",
        type=Path,
        help="independent keyed checkpoint outside the shared database",
    )
    p.add_argument("--subject", required=True)
    p.add_argument("--http-port", type=int, default=8766)
    p.add_argument("--allowed-host", action="append", default=[])
    p.add_argument("--http-host", default="127.0.0.1")
    p.add_argument("--tls-cert", type=Path)
    p.add_argument("--tls-key", type=Path)
    p.add_argument("--auth-config", type=Path)
    p.add_argument("--client-ca", type=Path)
    p.add_argument("--http2", action="store_true")
    p.add_argument("--websocket", action="store_true")
    p.add_argument(
        "--websocket-contract", type=Path, help="operator-owned declarative WS protocol contract"
    )
    a = p.parse_args()
    need(bool(a.tls_cert) == bool(a.tls_key), "TLS cert/key must be paired")
    need(a.websocket_contract is None or a.websocket, "WebSocket contract requires --websocket")
    if a.websocket_contract is not None:
        from websocket_contract import read_contract

        read_contract(a.websocket_contract)
    need(not (a.http2 or a.client_ca) or bool(a.tls_cert), "HTTP/2 and mutual TLS require TLS")
    need(
        a.http_host in ("127.0.0.1", "::1", "localhost")
        or bool(a.tls_cert)
        and bool(a.allowed_host),
        "nonloopback listener requires TLS and explicit allowed hosts",
    )
    need(0 < len(a.subject) <= 128, "invalid subject")
    local = (a.db, a.audit, a.authority_db)
    need(
        (a.pg_state and not any(local)) or (not a.pg_state and all(local)),
        "choose shared PostgreSQL or all local SQLite state paths",
    )
    paths = [x.resolve() for x in (*local, a.watermark) if x is not None]
    need(len(set(paths)) == len(paths), "state paths must be distinct")
    asyncio.run(run(a))


if __name__ == "__main__":
    main()

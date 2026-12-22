"""One endpoint, one admission engine, hot signed routing snapshots.

The gateway has no business-specific actions. The operator inventory is read
for every new request; a binding only becomes active after signed publication.
"""

import argparse
import asyncio
import uuid
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from mcp.types import Tool
from action_registry import sha
from generic_policy import need
from generic_mcp_gateway import (
    UPSTREAM_CALL_SECONDS,
    MAX_SUBJECT_CHARS,
    Audit,
    error,
    build_server,
    serve_http,
)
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

MCP_EXCHANGE_SECONDS = 35


def _rejection(http, code, reason, decision, **details):
    """A refusal in the caller's own protocol."""
    if http:
        return SimpleNamespace(
            status=code, payload={"status": code, "denied": reason, **details}, decision=decision
        )
    return error(code, reason, **details)


@dataclass
class _Attempt:
    """How far one request got; decides what a failure may claim and record."""

    subject: str
    http: bool
    event: str
    version: int | None = None
    action: str = "<unknown>"
    admitted: bool = False
    recorded: bool = False

    def reject(self, code, reason, **details):
        # Once admitted, the upstream may have executed: never claim a denial.
        decision = "unknown" if self.admitted else "deny"
        return _rejection(self.http, code, reason, decision, **details)


class DynamicProxy:
    def __init__(self, live, inventory, subject, authority, audit, connector=connect):
        self.live, self.inventory, self.subject = live, inventory, subject
        self.authority, self.audit, self.connector = authority, audit, connector
        self.lock = asyncio.Lock()
        self.require_identity = False

    def target(self, binding):
        target = targets(self.inventory).get(binding["target"])
        need(
            target is not None
            and sha(target) == binding["target_sha256"]
            and target["kind"] == binding["kind"],
            "target removed or changed",
        )
        default_prefix = "/api/" + binding["target"]
        need(
            target.get("ingress_prefix", default_prefix)
            == binding.get("ingress_prefix", default_prefix),
            "ingress binding changed",
        )
        return target

    async def readiness(self):
        async with self.lock:
            with self.live.admission() as (version, _, _, manifest):
                for binding in manifest["bindings"].values():
                    self.target(binding)
                return version, self.authority.status()["paused"]

    async def list_tools(self):
        async with self.lock:
            with self.live.admission() as (_, _, _, manifest):
                return [
                    Tool(
                        name=name,
                        description=spec["description"],
                        inputSchema=spec["inputSchema"],
                    )
                    for name, spec in sorted(manifest["registry"]["tools"].items())
                    if not manifest["bindings"][name].get("http_contract", {}).get("files")
                    and "xml_mapping" not in manifest["bindings"][name].get("http_contract", {})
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

    def _finish_unknown(self, event):
        try:
            self.audit.finish(event, "unknown")
        except Exception:
            pass

    async def process(self, request, respond=None, transport=None):
        http = isinstance(request, HTTPRequest)
        identity = CURRENT.get()
        if self.require_identity and identity is None:
            return _rejection(http, 401, "authenticated identity unavailable", "deny")
        attempt = _Attempt(identity.subject if identity else self.subject, http, uuid.uuid4().hex)
        try:
            return await self._attempt(attempt, request, respond, transport)
        except asyncio.CancelledError:
            if attempt.admitted:
                self._finish_unknown(attempt.event)
            raise
        except ClientError:
            # Malformed or unmappable caller input is a 4xx, never a service
            # outage. Nothing has been admitted at this point.
            self._record_failure(attempt, "invalid_request")
            return attempt.reject(400, "invalid_request")
        except Exception:
            if attempt.admitted:
                self._finish_unknown(attempt.event)
                return attempt.reject(503, "upstream_outcome_unknown")
            self._record_failure(attempt, "catalog_or_policy_unavailable")
            return attempt.reject(503, "catalog_or_policy_unavailable")

    def _record_failure(self, attempt, reason):
        """Record a denial unless the admission step already wrote its own."""
        if not attempt.recorded:
            self.denied_event(
                attempt.event,
                attempt.action or "<unknown>",
                attempt.version,
                reason,
                attempt.subject,
            )

    async def _attempt(self, attempt, request, respond, transport):
        # Pin the selected catalog before opening an upstream session.
        # Recheck revision and binding under a fresh read transaction
        # immediately before admission. Never route using mixed versions.
        req, target, expected, context_fields = self._select(attempt, request)
        measured = await self._measure(attempt.subject, req, context_fields)
        async with asyncio.timeout(None if attempt.http else MCP_EXCHANGE_SECONDS):
            async with self.connector(target) as (upstream, catalog, paths):
                self._check_upstream(req.binding, catalog, paths, expected)
                denial = self._admit(attempt, req, target, measured, transport)
                if denial is not None:
                    return denial
                # Admission is linearized before dispatch, not after it.
                # Do not retry once a request may have executed.
                return await self._forward(attempt, upstream, req, respond)

    def _select(self, attempt, request):
        with self.live.admission() as (version, registry, _, manifest):
            attempt.version = version
            req = normalized(request, registry, manifest)
            attempt.action = req.action
            target = self.target(req.binding)
            expected = manifest["registry"]["tools"][req.action]
        return req, target, expected, registry["context"]

    async def _measure(self, subject, req, context_fields):
        """Facts gathered outside the admission transaction because they await I/O."""
        from content_inspection import facts

        measured = await facts(req.payload, context_fields)
        from external_context import lookup

        measured.update(await lookup(subject, req.action, req.arguments, context_fields))
        return measured

    def _check_upstream(self, binding, catalog, paths, expected):
        need(catalog.get(binding["operation"]) == expected, "upstream action schema changed")
        if binding["kind"] == "rest":
            need(
                "http_contract" in binding
                and paths.get(binding["operation"]) == binding["http_contract"],
                "upstream HTTP contract changed; rediscover and publish",
            )

    def _admit(self, attempt, req, target, measured, transport):
        """Authorize against the pinned revision. Return the denial, or None."""
        with self.live.admission() as (current, registry, rules, active):
            need(
                current == attempt.version
                and active["bindings"].get(attempt.action) == req.binding,
                "deployment changed; retry request",
            )
            need(self.target(req.binding) == target, "target changed during admission")
            allowed, reason, pending = authorize(
                registry,
                rules,
                current,
                attempt.subject,
                attempt.action,
                req.arguments,
                self.authority,
                self.audit,
                attempt.event,
                context=lambda: resolve(
                    registry["context"],
                    attempt.subject,
                    attempt.action,
                    req.arguments,
                    self.audit,
                    transport or ("http" if attempt.http else "mcp"),
                    measured=measured,
                ),
            )
            attempt.recorded = True
            if not allowed:
                return attempt.reject(403, reason, **({"request_id": pending} if pending else {}))
            attempt.admitted = True
        return None

    async def _forward(self, attempt, upstream, req, respond):
        operation = req.binding["operation"]
        if req.binding["kind"] == "rest":
            response = await upstream.dispatch(
                operation,
                req.arguments,
                parts=req.payload,
                respond=respond if attempt.http else None,
            )
            self.audit.finish(
                attempt.event, "backend_error" if response.status >= 400 else "backend_returned"
            )
            return response if attempt.http else response.as_mcp()
        result = await asyncio.wait_for(
            upstream.call_tool(operation, req.arguments), timeout=UPSTREAM_CALL_SECONDS
        )
        self.audit.finish(attempt.event, "backend_error" if result.isError else "backend_returned")
        if not attempt.http:
            return result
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
    need(0 < len(a.subject) <= MAX_SUBJECT_CHARS, "invalid subject")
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

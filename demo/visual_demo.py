"""Interactive judge dashboard over the real AEGIS Studio, gateway and bank backend.

    python demo/visual_demo.py [--port 8899]

Every decision shown in the browser comes from the running product: the signed
Studio compiler, Z3 verification, the MCP gateway, the approval authority and the
audit chain. The dashboard only renders their responses.
"""

import argparse
import asyncio
import hashlib
import json
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import uuid
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests_sandbox.bank_harness import BankHarness  # noqa: E402
from tests_sandbox.product_cases import require  # noqa: E402
from audit_chain import read_key, verify  # noqa: E402
from control_catalog import verify_bundle  # noqa: E402
from demo.showcase_harness import bearer, error_text  # noqa: E402
from generic_policy import decide, read_registry, strict_json  # noqa: E402
from policy_custody import public_key, read_revision  # noqa: E402

STATIC = Path(__file__).resolve().parent / "visual"
MAX_BODY = 1024 * 1024
DEFAULT_PORT = 8899
# Upper bound for one dashboard action, which may start or restart real services.
ACTION_TIMEOUT_SECONDS = 180
REQUEST_ID_LENGTH = 32
AUTH_BODY_EXCERPT = 300


def zero_counters():
    return {"allowed": 0, "denied": 0, "pending": 0, "receipts": 0, "unauthorized": 0}


def compiled_pairs(rules):
    """(rule id, typed IR params) for every clause the compiler understood."""
    return [(r["id"], r["result"]["ir"]["params"]) for r in rules if r["result"]["status"] == "ok"]


def first_text_payload(content):
    for item in content:
        if getattr(item, "type", None) == "text":
            try:
                return strict_json(item.text)
            except Exception:
                return {"text": item.text}
    return {}


def audit_copy_status(path, key):
    with closing(sqlite3.connect(path)) as db:
        verify(db, key)


class Manager:
    """Owns the harness and the persistent MCP session on one event loop."""

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self.lock = asyncio.Lock()
        self.harness = None
        self.session = None
        self.session_cm = None
        self.workspace = None
        self.counters = zero_counters()
        self.last = {}
        self.sequence = 0
        self.reviews = {}
        self.probe_cache = {}

    def submit(self, coroutine):
        future = asyncio.run_coroutine_threadsafe(coroutine, self.loop)
        return future.result(timeout=ACTION_TIMEOUT_SECONDS)

    async def start(self):
        async with self.lock:
            self.workspace = ROOT / "policy-state" / ("visual-" + time.strftime("%Y%m%d-%H%M%S"))
            if self.workspace.exists():
                self.workspace = self.workspace.with_name(
                    self.workspace.name + "-" + uuid.uuid4().hex[:6]
                )
            self.workspace.mkdir(mode=0o700, parents=True)
            self.harness = BankHarness(self.workspace)
            await self.harness.setup()
            self.counters = zero_counters()
            self.sequence = 0
            self.probe_cache = {}
            return self.state_sync()

    async def stop(self):
        async with self.lock:
            try:
                if self.session_cm is not None:
                    await self.session_cm.__aexit__(None, None, None)
            except Exception:
                pass
            self.session_cm = self.session = None
            if self.harness is not None:
                try:
                    await self.harness.close()
                except Exception:
                    pass
            self.harness = None

    async def reset(self):
        await self.stop()
        return await self.start()

    # --- real operations -----------------------------------------------------

    def _registry(self):
        return read_registry(self.harness.base / "registry.json")

    async def _compile_for_review(self, body):
        """Compile in Studio and remember reviewable results for a later publish."""
        result = await self.harness.api("/api/compile", body)
        if result.get("review_token"):
            self.reviews[result["review_token"]] = result
        return result

    async def compile(self, document, answers=None, choices=None):
        async with self.lock:
            body = {"document": document}
            if answers:
                body["answers"] = answers
            if choices:
                body["choices"] = choices
            result = await self._compile_for_review(body)
            return {"compile": result, "state": self.state_sync()}

    async def verify(self, document, probes=None):
        """Real Studio compile plus direct Z3 artefacts (model, core, ranges)."""
        async with self.lock:
            compiled = await self._compile_for_review({"document": document})
            rules = compiled["result"]["rules"]
            typed = [
                (
                    r["id"],
                    r["result"]["ir"]["params"],
                    r.get("source", ""),
                    r["result"].get("summary", ""),
                )
                for r in rules
                if r["result"]["status"] == "ok"
            ]
            analysis = (
                self.deep_analyze(self._registry(), typed, probes)
                if typed and len(typed) == len(rules)
                else None
            )
            return {"compile": compiled, "analysis": analysis, "state": self.state_sync()}

    @staticmethod
    def deep_analyze(registry, rules, probes=None):
        from demo.z3_report import deep_analyze  # z3 is only needed for this view

        return deep_analyze(registry, rules, probes)

    async def pause(self, paused, reason):
        async with self.lock:
            current = await self.harness.api("/api/operations")
            revision = current["control"]["revision"]
            result = await self.harness.api(
                "/api/operations/pause",
                {"paused": bool(paused), "revision": revision, "reason": reason or "dashboard"},
            )
            return {"control": result, "state": self.state_sync()}

    async def reject(self, request_id):
        async with self.lock:
            data = await self.harness.api("/api/operations")
            pending = next((item for item in data["pending"] if item["id"] == request_id), None)
            require(pending is not None, "unknown pending request")
            result = await self.harness.api(
                "/api/operations/review",
                {"id": request_id, "version": pending["version"], "approve": False},
            )
            return {"review": result, "state": self.state_sync()}

    async def verify_catalog(self, tamper=False):
        async with self.lock:
            bundle = await self.harness.api("/api/control-catalog")
            verifier = public_key(self.harness.base / "public.pem")
            registry = self._registry()

            def check(candidate):
                try:
                    verify_bundle(candidate, registry, verifier, recheck=True)
                    return {"verified": True}
                except Exception as exc:
                    return {"verified": False, "error": error_text(exc)}

            result = {"original": check(bundle)}
            if tamper:
                broken = json.loads(json.dumps(bundle))
                first = broken["payload"]["rules"][0]
                first[1]["condition"] = True
                result["tampered"] = check(broken)
            return result

    async def audit_tamper(self):
        """Prove tamper detection on a disposable copy of the audit database."""
        async with self.lock:
            source = self.harness.base / "audit.sqlite"
            key = read_key(self.harness.base / "audit.key")
            with tempfile.TemporaryDirectory() as temp:
                copy = Path(temp) / "audit-copy.sqlite"
                shutil.copy2(source, copy)
                try:
                    audit_copy_status(copy, key)
                    untouched = {"verified": True}
                except Exception as exc:
                    untouched = {"verified": False, "error": type(exc).__name__}
                with closing(sqlite3.connect(copy)) as db, db:
                    seq = db.execute("SELECT seq FROM audit_events ORDER BY seq LIMIT 1").fetchone()
                    require(seq is not None, "audit chain is empty")
                    db.execute("UPDATE audit_events SET payload='{}' WHERE seq=?", (seq[0],))
                try:
                    audit_copy_status(copy, key)
                    tampered = {"detected": False}
                except Exception as exc:
                    tampered = {"detected": True, "error": error_text(exc)}
            return {
                "untouched_copy": untouched,
                "tampered_copy": tampered,
                "active_workspace_untouched": True,
            }

    def _oracle_expectations(self, token):
        """Classify the review scenarios automatically, for unattended demos."""
        review = self.reviews.get(token, {})
        compiled_scenarios = review.get("scenarios", [])
        if not compiled_scenarios:
            raise ValueError("review expired; compile again")
        rules = compiled_pairs(review.get("result", {}).get("rules", []))
        registry = self._registry()
        expectations = []
        for scenario in compiled_scenarios:
            fixture = scenario["fixture"]
            allowed, _ = decide(
                registry, rules, fixture["action"], fixture["args"], fixture["context"]
            )
            expectations.append({"id": scenario["id"], "outcome": "ALLOW" if allowed else "DENY"})
        return expectations

    async def publish(self, token, expectations, auto):
        async with self.lock:
            require(isinstance(token, str) and token, "nothing reviewed to publish")
            if auto:
                expectations = self._oracle_expectations(token)
            receipt = await self.harness.api(
                "/api/confirm",
                {"review_token": token, "expectations": expectations, "acknowledged_catalog": True},
            )
            self.harness.version = receipt["policy_version"]
            return {"receipt": receipt, "state": self.state_sync()}

    async def ensure_gateway(self):
        """The gateway needs an active signed policy, so start it on first use."""
        if self.session is None:
            await self.harness.start_gateway()
            self.session_cm = self.harness.client()
            self.session = await self.session_cm.__aenter__()

    async def call(self, action, args):
        async with self.lock:
            require(isinstance(action, str) and isinstance(args, dict), "invalid operation")
            await self.ensure_gateway()
            before = len(self.harness.receipts())
            result = await self.session.call_tool(action, args)
            after = self.harness.receipts()
            payload = first_text_payload(result.content)
            allowed = not result.isError
            pending = (
                isinstance(payload, dict) and payload.get("denied") == "human_approval_required"
            )
            new_receipts = after[before:]
            if not allowed and new_receipts:
                self.counters["unauthorized"] += len(new_receipts)
            self.counters["allowed" if allowed else "denied"] += 1
            self.counters["pending"] += int(bool(pending))
            self.counters["receipts"] = len(after)
            self.sequence += 1
            self.last = {
                "sequence": self.sequence,
                "action": action,
                "args": args,
                "allowed": allowed,
                "pending": pending,
                "payload": payload,
                "new_receipts": new_receipts,
                "receipts_before": before,
                "receipts_after": len(after),
                "at": time.time(),
            }
            return {"call": self.last, "state": self.state_sync()}

    async def approve(self, request_id):
        async with self.lock:
            require(
                isinstance(request_id, str) and len(request_id) == REQUEST_ID_LENGTH,
                "invalid request id",
            )
            result = await self.harness.approve(request_id)
            return {"approval": result, "state": self.state_sync()}

    async def audit(self):
        async with self.lock:
            return {"audit": self.harness.audit(), "state": self.state_sync()}

    async def pending(self):
        async with self.lock:
            data = await self.harness.api("/api/operations")
            return {
                "control": data["control"],
                "pending": data["pending"],
                "policy_version": data["policy_version"],
            }

    async def catalog(self):
        async with self.lock:
            try:
                bundle = await self.harness.api("/api/control-catalog")
            except Exception as exc:
                return {"available": False, "reason": type(exc).__name__}
            return {
                "available": True,
                "revision": bundle.get("revision"),
                "controls": bundle.get("catalog", {}).get("controls", []),
            }

    async def compiled_rules(self, document):
        """Compile once per document text and cache the typed rules."""
        require(isinstance(document, str) and document, "document required")
        key = hashlib.sha256(document.encode("utf-8")).hexdigest()
        if key not in self.probe_cache:
            compiled = await self.harness.api("/api/compile", {"document": document})
            result = compiled["result"]
            pairs = compiled_pairs(result["rules"])
            if not pairs or len(pairs) != len(result["rules"]):
                raise ValueError("policy has uncompiled rules")
            self.probe_cache[key] = pairs
        return self.probe_cache[key]

    async def probe(self, document, action, args, context):
        """Evaluate one concrete request through the real typed-IR evaluator."""
        async with self.lock:
            require(isinstance(action, str) and action, "action required")
            require(isinstance(args, dict) and isinstance(context, dict), "invalid probe")
            rules = await self.compiled_rules(document)
            allowed, reason = decide(self._registry(), rules, action, args, context)
            return {
                "allowed": bool(allowed),
                "reason": reason,
                "action": action,
                "args": args,
                "context": context,
            }

    async def authorization(self):
        """Missing and invalid bearer credentials at the real gateway."""
        async with self.lock:
            await self.ensure_gateway()
            import httpx

            url = self.harness.gateway_url + "/mcp"
            results = {}
            async with httpx.AsyncClient(timeout=15) as client:
                for label, headers in (
                    ("missing", {}),
                    ("invalid", bearer("not-a-real-token")),
                ):
                    response = await client.post(url, json={}, headers=headers)
                    results[label] = {
                        "status": response.status_code,
                        "body": response.text[:AUTH_BODY_EXCERPT],
                    }
            return results

    def state_sync(self):
        """Snapshot for the dashboard, readable without the event loop."""
        if self.harness is None:
            return {"ready": False}
        base = self.harness.base
        return {
            "ready": True,
            "workspace": str(base),
            "studio": self.harness.studio_url,
            "gateway": self.harness.gateway_url,
            "gateway_started": self.session is not None,
            "version": read_revision(base / "policy.sqlite"),
            "receipts": self.harness.receipts(),
            "counters": dict(self.counters),
            "last": self.last,
        }


MANAGER = Manager()


# --- HTTP routing --------------------------------------------------------------

STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/authoring.js": ("authoring.js", "text/javascript; charset=utf-8"),
    "/playground.js": ("playground.js", "text/javascript; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
}

GET_ROUTES = {
    # state_sync bypasses the action lock so the page can poll during long actions.
    "/api/state": lambda: MANAGER.state_sync(),
    "/api/catalog": lambda: MANAGER.submit(MANAGER.catalog()),
    "/api/pending": lambda: MANAGER.submit(MANAGER.pending()),
}

# Each route turns the JSON body into the Manager coroutine that serves it.
POST_ROUTES = {
    "/api/compile": lambda body: MANAGER.compile(
        body.get("document", ""), body.get("answers") or [], body.get("choices") or []
    ),
    "/api/verify": lambda body: MANAGER.verify(body.get("document", ""), body.get("probes")),
    "/api/pause": lambda body: MANAGER.pause(body.get("paused"), body.get("reason")),
    "/api/reject": lambda body: MANAGER.reject(body.get("request_id")),
    "/api/verify-catalog": lambda body: MANAGER.verify_catalog(bool(body.get("tamper"))),
    "/api/audit-tamper": lambda body: MANAGER.audit_tamper(),
    "/api/publish": lambda body: MANAGER.publish(
        body.get("review_token"), body.get("expectations") or [], bool(body.get("auto"))
    ),
    "/api/call": lambda body: MANAGER.call(body.get("action"), body.get("args") or {}),
    "/api/approve": lambda body: MANAGER.approve(body.get("request_id")),
    "/api/audit": lambda body: MANAGER.audit(),
    "/api/probe": lambda body: MANAGER.probe(
        body.get("document", ""),
        body.get("action"),
        body.get("args") or {},
        body.get("context") or {},
    ),
    "/api/authorization": lambda body: MANAGER.authorization(),
    "/api/reset": lambda body: MANAGER.reset(),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "AEGISVisualDemo"

    def log_message(self, *args):
        pass

    def _send(self, status, payload, content_type="application/json"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length < 0 or length > MAX_BODY:
            raise ValueError("request too large")
        raw = self.rfile.read(length)
        if not raw:
            return {}
        value = strict_json(raw.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("object body required")
        return value

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in STATIC_FILES:
            name, kind = STATIC_FILES[path]
            return self._send(200, (STATIC / name).read_bytes(), kind)
        route = GET_ROUTES.get(path)
        if route is None:
            return self._send(404, {"error": "not found"})
        return self._send(200, route())

    def do_POST(self):
        path = urlsplit(self.path).path
        try:
            # The body is validated first: a malformed one is 400 even on unknown paths.
            body = self._body()
            route = POST_ROUTES.get(path)
            if route is None:
                return self._send(404, {"error": "not found"})
            return self._send(200, MANAGER.submit(route(body)))
        except Exception as exc:
            return self._send(400, {"error": error_text(exc)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    print("Starting the real Studio, gateway and bank backend ...", flush=True)
    state = MANAGER.submit(MANAGER.start())
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print("AEGIS visual demo:", "http://127.0.0.1:" + str(server.server_address[1]), flush=True)
    print(
        "workspace:",
        state.get("workspace"),
        "studio:",
        state.get("studio"),
        "gateway:",
        state.get("gateway"),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        try:
            MANAGER.submit(MANAGER.stop())
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Interactive judge dashboard over the real AEGIS Studio, gateway and bank backend.

    python demo/visual_demo.py [--port 8899]

Every decision shown in the browser comes from the running product: the signed
Studio compiler, Z3 verification, the MCP gateway, the approval authority and the
audit chain. The dashboard only renders their responses.
"""

import argparse
import asyncio
import json
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests_sandbox.bank_harness import BankHarness  # noqa: E402
from tests_sandbox.product_cases import require  # noqa: E402
from generic_policy import strict_json  # noqa: E402

STATIC = Path(__file__).resolve().parent / "visual"
MAX_BODY = 1024 * 1024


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
        self.counters = {"allowed": 0, "denied": 0, "pending": 0, "receipts": 0, "unauthorized": 0}
        self.last = {}
        self.sequence = 0
        self.reviews = {}
        self.probe_cache = {}

    def submit(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result(timeout=180)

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
            self.counters = {
                "allowed": 0,
                "denied": 0,
                "pending": 0,
                "receipts": 0,
                "unauthorized": 0,
            }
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

    async def compile(self, document, answers=None, choices=None):
        async with self.lock:
            body = {"document": document}
            if answers:
                body["answers"] = answers
            if choices:
                body["choices"] = choices
            result = await self.harness.api("/api/compile", body)
            if result.get("review_token"):
                self.reviews[result["review_token"]] = result
            return {"compile": result, "state": self.state_sync()}

    async def verify(self, document, probes=None):
        """Real Studio compile plus direct Z3 artefacts (model, core, ranges)."""
        async with self.lock:
            from generic_policy import read_registry

            compiled = await self.harness.api("/api/compile", {"document": document})
            if compiled.get("review_token"):
                self.reviews[compiled["review_token"]] = compiled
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
            registry = read_registry(self.harness.base / "registry.json")
            analysis = (
                self.deep_analyze(registry, typed, probes)
                if typed and len(typed) == len(rules)
                else None
            )
            return {"compile": compiled, "analysis": analysis, "state": self.state_sync()}

    @staticmethod
    def deep_analyze(registry, rules, probes=None):
        """Every value here comes from a real z3 query over the compiled rules.

        ``rules`` is a list of (rule id, typed IR params, source, summary).
        """
        import re
        import z3
        from generic_smt import model_for, model_string
        from generic_policy import decide
        from schema_tree import layout

        pairs = [(rid, params) for rid, params, _, _ in rules]
        meta = {rid: (source, summary) for rid, _, source, summary in rules}
        report = {
            "rules": [rid for rid, *_ in rules],
            "probes": probes or [],
            "solver": z3.get_version_string(),
            "actions": {},
        }

        def read(model, symbol):
            value = model.eval(symbol, model_completion=True)
            if z3.is_bool(symbol):
                return z3.is_true(value)
            if z3.is_int(symbol):
                return value.as_long()
            if z3.is_real(symbol):
                return value.numerator_as_long() / value.denominator_as_long()
            return model_string(model, value)

        def readable(value):
            # z3.And() with no arguments prints the malformed token ``and``.
            # An empty conjunction is true, so normalise that bare token only.
            text = value.sexpr() if hasattr(value, "sexpr") else str(value)
            return re.sub(r"(?<![\w(])and(?![\w])", "true", text)

        def timed(check):
            started = time.perf_counter()
            outcome = check()
            return outcome, round((time.perf_counter() - started) * 1000, 2)

        for action in sorted({params["action"] for _, params in pairs}):
            solver, symbols, permit, grants, restrictions, denials, local = model_for(
                registry, action, pairs
            )
            entry = {
                "rules": [rid for rid, _, _ in local],
                "grants": [rid for rid, _ in grants],
                "restrictions": [rid for rid, _ in restrictions],
                "denials": [rid for rid, _ in denials],
                "effects": {rid: rule["effect"] for rid, rule, _ in local},
                "sources": {rid: meta.get(rid, ("", ""))[0] for rid, _, _ in local},
                "summaries": {rid: meta.get(rid, ("", ""))[1] for rid, _, _ in local},
                "conditions": {rid: readable(predicate) for rid, _, predicate in local},
                "symbols": {str(symbol): name for name, symbol in sorted(symbols.items())},
            }
            base = solver.assertions()
            domain, entry["domain_time_ms"] = timed(solver.check)
            entry["domain"] = str(domain)
            if domain == z3.sat:
                domain_model = solver.model()
                entry["domain_model"] = {
                    name: read(domain_model, symbol) for name, symbol in sorted(symbols.items())
                }

            permit_solver = z3.Solver()
            permit_solver.set(timeout=3000)
            for constraint in base:
                permit_solver.add(constraint)
            status, entry["permit_time_ms"] = timed(lambda: permit_solver.check(permit))
            entry["permit"] = str(status)
            if status == z3.sat:
                model = permit_solver.model()
                entry["model"] = {
                    name: read(model, symbol) for name, symbol in sorted(symbols.items())
                }

            # A named unsat core. Selectors keep the grant disjunction exact
            # while letting Z3 name the individual grant that is blocked.
            core = z3.Solver()
            core.set(timeout=3000)
            for constraint in base:
                core.add(constraint)
            for rid, predicate in restrictions:
                core.assert_and_track(predicate, "restrict:" + rid)
            for rid, predicate in denials:
                core.assert_and_track(z3.Not(predicate), "deny:" + rid)
            selectors = []
            for rid, predicate in grants:
                selector = z3.Bool("select:" + rid)
                selectors.append(selector)
                core.assert_and_track(z3.Implies(selector, predicate), "grant:" + rid)
            core.add(z3.Or(*selectors) if selectors else z3.BoolVal(False))
            core_status, entry["core_time_ms"] = timed(core.check)
            entry["core_status"] = str(core_status)
            if core_status == z3.unsat:
                labels = sorted(str(item) for item in core.unsat_core())
                entry["core_labels"] = labels
                entry["core"] = labels

            display = z3.Solver()
            for constraint in base:
                display.add(constraint)
            for rid, predicate in restrictions:
                display.assert_and_track(predicate, "restrict:" + rid)
            for rid, predicate in denials:
                display.assert_and_track(z3.Not(predicate), "deny:" + rid)
            display.assert_and_track(
                z3.Or(*[p for _, p in grants]) if grants else z3.BoolVal(False), "grants"
            )
            entry["smt2"] = readable(display.sexpr())[:12000]

            entry["ranges"] = {}
            for name, symbol in sorted(symbols.items()):
                if not (z3.is_int(symbol) and name.startswith("arg.") and "." not in name[4:]):
                    continue
                bounds = {}
                for label, method in (("min", "minimize"), ("max", "maximize")):
                    optimizer = z3.Optimize()
                    optimizer.set(timeout=3000)
                    for constraint in base:
                        optimizer.add(constraint)
                    optimizer.add(permit)
                    handle = getattr(optimizer, method)(symbol)
                    outcome = optimizer.check()
                    if outcome == z3.sat:
                        bound = (
                            optimizer.lower(handle) if label == "min" else optimizer.upper(handle)
                        )
                        try:
                            bounds[label] = bound.as_long()
                        except Exception:
                            bounds[label] = None
                    else:
                        bounds[label] = None
                    bounds[label + "_status"] = str(outcome)
                entry["ranges"][name] = bounds

            # Per-rule numeric envelopes make an empty intersection visible.
            entry["rule_ranges"] = {}
            for rid, predicate in grants:
                fields = {}
                for name, symbol in sorted(symbols.items()):
                    if not (z3.is_int(symbol) and name.startswith("arg.") and "." not in name[4:]):
                        continue
                    field = {}
                    for label, method in (("min", "minimize"), ("max", "maximize")):
                        optimizer = z3.Optimize()
                        optimizer.set(timeout=3000)
                        for constraint in base:
                            optimizer.add(constraint)
                        optimizer.add(predicate)
                        handle = getattr(optimizer, method)(symbol)
                        outcome = optimizer.check()
                        if outcome == z3.sat:
                            bound = (
                                optimizer.lower(handle)
                                if label == "min"
                                else optimizer.upper(handle)
                            )
                            try:
                                field[label] = bound.as_long()
                            except Exception:
                                field[label] = None
                        else:
                            field[label] = None
                        field[label + "_status"] = str(outcome)
                    fields[name] = field
                entry["rule_ranges"][rid] = fields

            entry["reachable"] = {}
            for rid, predicate in grants:
                check = z3.Solver()
                check.set(timeout=3000)
                for constraint in base:
                    check.add(constraint)
                check.add(predicate, permit)
                entry["reachable"][rid] = str(check.check())

            entry["redundant"] = []
            for rid, _, _ in local:
                remaining = [(other, rule) for other, rule in pairs if other != rid]
                if not any(rule["action"] == action for _, rule in remaining):
                    continue
                _, _, other_permit, *_ = model_for(registry, action, remaining)
                check = z3.Solver()
                check.set(timeout=3000)
                for constraint in base:
                    check.add(constraint)
                check.add(z3.Xor(permit, other_permit))
                if check.check() == z3.unsat:
                    entry["redundant"].append(rid)

            entry["boundaries"] = []
            if status == z3.sat and entry.get("model"):
                plan = layout(registry, action)
                try:
                    args, context = plan.rebuild(entry["model"])
                except Exception:
                    args = context = None
                if args is not None:
                    for field_name, bounds in entry["ranges"].items():
                        values = probes or sorted(
                            {
                                v
                                for v in (
                                    bounds.get("max"),
                                    (bounds.get("max") + 1)
                                    if bounds.get("max") is not None
                                    else None,
                                )
                                if v is not None
                            }
                        )
                        for boundary in values:
                            probe = dict(args)
                            probe[field_name[4:]] = boundary
                            try:
                                allowed, reason = decide(registry, pairs, action, probe, context)
                            except Exception as exc:
                                allowed, reason = None, type(exc).__name__ + ": " + str(exc)
                            entry["boundaries"].append(
                                {
                                    "field": field_name,
                                    "value": boundary,
                                    "allowed": allowed,
                                    "reason": reason,
                                }
                            )
            entry["solver_time_ms"] = round(
                entry["domain_time_ms"] + entry["permit_time_ms"] + entry["core_time_ms"], 2
            )
            report["actions"][action] = entry
        return report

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
            from control_catalog import verify_bundle
            from policy_custody import public_key
            from generic_policy import read_registry

            bundle = await self.harness.api("/api/control-catalog")
            verifier = public_key(self.harness.base / "public.pem")
            registry = read_registry(self.harness.base / "registry.json")

            def check(candidate):
                try:
                    verify_bundle(candidate, registry, verifier, recheck=True)
                    return {"verified": True}
                except Exception as exc:
                    return {"verified": False, "error": type(exc).__name__ + ": " + str(exc)}

            result = {"original": check(bundle)}
            if tamper:
                broken = json.loads(json.dumps(bundle))
                first = broken["payload"]["rules"][0]
                first[1]["condition"] = True
                result["tampered"] = check(broken)
            return result

    async def audit_tamper(self):
        async with self.lock:
            import shutil
            import sqlite3
            import tempfile
            from contextlib import closing
            from audit_chain import read_key, verify

            source = self.harness.base / "audit.sqlite"
            key = read_key(self.harness.base / "audit.key")
            with tempfile.TemporaryDirectory() as temp:
                copy = Path(temp) / "audit-copy.sqlite"
                shutil.copy2(source, copy)
                with closing(sqlite3.connect(copy)) as db:
                    try:
                        verify(db, key)
                        untouched = {"verified": True}
                    except Exception as exc:
                        untouched = {"verified": False, "error": type(exc).__name__}
                with closing(sqlite3.connect(copy)) as db, db:
                    seq = db.execute("SELECT seq FROM audit_events ORDER BY seq LIMIT 1").fetchone()
                    require(seq is not None, "audit chain is empty")
                    db.execute("UPDATE audit_events SET payload='{}' WHERE seq=?", (seq[0],))
                with closing(sqlite3.connect(copy)) as db:
                    try:
                        verify(db, key)
                        tampered = {"detected": False}
                    except Exception as exc:
                        tampered = {"detected": True, "error": type(exc).__name__ + ": " + str(exc)}
            return {
                "untouched_copy": untouched,
                "tampered_copy": tampered,
                "active_workspace_untouched": True,
            }

    async def publish(self, token, expectations, auto):
        async with self.lock:
            require(isinstance(token, str) and token, "nothing reviewed to publish")
            if auto:
                from generic_policy import decide, read_registry

                review = self.reviews.get(token, {})
                compiled_scenarios = review.get("scenarios", [])
                if not compiled_scenarios:
                    raise ValueError("review expired; compile again")
                rules = [
                    (r["id"], r["result"]["ir"]["params"])
                    for r in review.get("result", {}).get("rules", [])
                    if r["result"]["status"] == "ok"
                ]
                registry = read_registry(self.harness.base / "registry.json")
                expectations = []
                for scenario in compiled_scenarios:
                    fixture = scenario["fixture"]
                    allowed, _ = decide(
                        registry, rules, fixture["action"], fixture["args"], fixture["context"]
                    )
                    expectations.append(
                        {"id": scenario["id"], "outcome": "ALLOW" if allowed else "DENY"}
                    )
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
            payload = {}
            for item in result.content:
                if getattr(item, "type", None) == "text":
                    try:
                        payload = strict_json(item.text)
                    except Exception:
                        payload = {"text": item.text}
                    break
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
            require(isinstance(request_id, str) and len(request_id) == 32, "invalid request id")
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
        import hashlib

        require(isinstance(document, str) and document, "document required")
        key = hashlib.sha256(document.encode("utf-8")).hexdigest()
        if key not in self.probe_cache:
            compiled = await self.harness.api("/api/compile", {"document": document})
            result = compiled["result"]
            pairs = [
                (r["id"], r["result"]["ir"]["params"])
                for r in result["rules"]
                if r["result"]["status"] == "ok"
            ]
            if not pairs or len(pairs) != len(result["rules"]):
                raise ValueError("policy has uncompiled rules")
            self.probe_cache[key] = pairs
        return self.probe_cache[key]

    async def probe(self, document, action, args, context):
        """Evaluate one concrete request through the real typed-IR evaluator."""
        async with self.lock:
            from generic_policy import decide, read_registry

            require(isinstance(action, str) and action, "action required")
            require(isinstance(args, dict) and isinstance(context, dict), "invalid probe")
            rules = await self.compiled_rules(document)
            registry = read_registry(self.harness.base / "registry.json")
            allowed, reason = decide(registry, rules, action, args, context)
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
                    ("invalid", {"Authorization": "Bearer not-a-real-token"}),
                ):
                    response = await client.post(url, json={}, headers=headers)
                    results[label] = {"status": response.status_code, "body": response.text[:300]}
            return results

    def state_sync(self):
        if self.harness is None:
            return {"ready": False}
        from policy_custody import read_revision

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
        files = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/app.js": ("app.js", "text/javascript; charset=utf-8"),
            "/authoring.js": ("authoring.js", "text/javascript; charset=utf-8"),
            "/playground.js": ("playground.js", "text/javascript; charset=utf-8"),
            "/styles.css": ("styles.css", "text/css; charset=utf-8"),
        }
        if path in files:
            name, kind = files[path]
            return self._send(200, (STATIC / name).read_bytes(), kind)
        if path == "/api/state":
            return self._send(200, MANAGER.state_sync())
        if path == "/api/catalog":
            return self._send(200, MANAGER.submit(MANAGER.catalog()))
        if path == "/api/pending":
            return self._send(200, MANAGER.submit(MANAGER.pending()))
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        path = urlsplit(self.path).path
        try:
            body = self._body()
            if path == "/api/compile":
                result = MANAGER.submit(
                    MANAGER.compile(
                        body.get("document", ""),
                        body.get("answers") or [],
                        body.get("choices") or [],
                    )
                )
                return self._send(200, result)
            if path == "/api/verify":
                return self._send(
                    200,
                    MANAGER.submit(MANAGER.verify(body.get("document", ""), body.get("probes"))),
                )
            if path == "/api/pause":
                return self._send(
                    200, MANAGER.submit(MANAGER.pause(body.get("paused"), body.get("reason")))
                )
            if path == "/api/reject":
                return self._send(200, MANAGER.submit(MANAGER.reject(body.get("request_id"))))
            if path == "/api/verify-catalog":
                return self._send(
                    200, MANAGER.submit(MANAGER.verify_catalog(bool(body.get("tamper"))))
                )
            if path == "/api/audit-tamper":
                return self._send(200, MANAGER.submit(MANAGER.audit_tamper()))
            if path == "/api/publish":
                return self._send(
                    200,
                    MANAGER.submit(
                        MANAGER.publish(
                            body.get("review_token"),
                            body.get("expectations") or [],
                            bool(body.get("auto")),
                        )
                    ),
                )
            if path == "/api/call":
                return self._send(
                    200, MANAGER.submit(MANAGER.call(body.get("action"), body.get("args") or {}))
                )
            if path == "/api/approve":
                return self._send(200, MANAGER.submit(MANAGER.approve(body.get("request_id"))))
            if path == "/api/audit":
                return self._send(200, MANAGER.submit(MANAGER.audit()))
            if path == "/api/probe":
                return self._send(
                    200,
                    MANAGER.submit(
                        MANAGER.probe(
                            body.get("document", ""),
                            body.get("action"),
                            body.get("args") or {},
                            body.get("context") or {},
                        )
                    ),
                )
            if path == "/api/authorization":
                return self._send(200, MANAGER.submit(MANAGER.authorization()))
            if path == "/api/reset":
                return self._send(200, MANAGER.submit(MANAGER.reset()))
            return self._send(404, {"error": "not found"})
        except Exception as exc:
            return self._send(400, {"error": type(exc).__name__ + ": " + str(exc)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8899)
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

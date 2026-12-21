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
import traceback
import uuid
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests_sandbox.bank_harness import BankHarness, bank_oracle, bank_policy  # noqa: E402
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

    def submit(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result(timeout=180)

    async def start(self):
        async with self.lock:
            self.workspace = (ROOT / "policy-state" / ("visual-" + time.strftime("%Y%m%d-%H%M%S")))
            if self.workspace.exists():
                self.workspace = self.workspace.with_name(self.workspace.name + "-" + uuid.uuid4().hex[:6])
            self.workspace.mkdir(mode=0o700, parents=True)
            self.harness = BankHarness(self.workspace)
            await self.harness.setup()
            self.counters = {"allowed": 0, "denied": 0, "pending": 0, "receipts": 0, "unauthorized": 0}
            self.sequence = 0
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

    async def compile(self, document):
        async with self.lock:
            result = await self.harness.api("/api/compile", {"document": document})
            if result.get("review_token"):
                self.reviews[result["review_token"]] = result
            return {"compile": result, "state": self.state_sync()}

    async def publish(self, token, expectations, auto):
        async with self.lock:
            require(isinstance(token, str) and token, "nothing reviewed to publish")
            if auto:
                compiled_scenarios = self.reviews.get(token, {}).get("scenarios", [])
                if not compiled_scenarios:
                    raise ValueError("review expired; compile again")
                expectations = [{"id": e["id"],
                                 "outcome": "ALLOW" if bank_oracle(5000, e["fixture"]["action"],
                                     e["fixture"]["args"], e["fixture"]["context"], "internal") else "DENY"}
                                for e in compiled_scenarios]
            receipt = await self.harness.api("/api/confirm", {"review_token": token,
                "expectations": expectations, "acknowledged_catalog": True})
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
            pending = isinstance(payload, dict) and payload.get("denied") == "human_approval_required"
            new_receipts = after[before:]
            if not allowed and new_receipts:
                self.counters["unauthorized"] += len(new_receipts)
            self.counters["allowed" if allowed else "denied"] += 1
            self.counters["pending"] += int(bool(pending))
            self.counters["receipts"] = len(after)
            self.sequence += 1
            self.last = {"sequence": self.sequence, "action": action, "args": args,
                         "allowed": allowed, "pending": pending, "payload": payload,
                         "new_receipts": new_receipts, "receipts_before": before,
                         "receipts_after": len(after), "at": time.time()}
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
            return {"control": data["control"], "pending": data["pending"],
                    "policy_version": data["policy_version"]}

    async def catalog(self):
        async with self.lock:
            try:
                bundle = await self.harness.api("/api/control-catalog")
            except Exception as exc:
                return {"available": False, "reason": type(exc).__name__}
            return {"available": True, "revision": bundle.get("revision"),
                    "controls": bundle.get("catalog", {}).get("controls", [])}

    def state_sync(self):
        if self.harness is None:
            return {"ready": False}
        from policy_custody import read_revision
        base = self.harness.base
        return {"ready": True, "workspace": str(base),
                "studio": self.harness.studio_url, "gateway": self.harness.gateway_url,
                "gateway_started": self.session is not None,
                "version": read_revision(base / "policy.sqlite"),
                "receipts": self.harness.receipts(),
                "counters": dict(self.counters),
                "last": self.last}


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
        files = {"/": ("index.html", "text/html; charset=utf-8"),
                 "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                 "/styles.css": ("styles.css", "text/css; charset=utf-8")}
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
                result = MANAGER.submit(MANAGER.compile(body.get("document", "")))
                return self._send(200, result)
            if path == "/api/publish":
                return self._send(200, MANAGER.submit(MANAGER.publish(
                    body.get("review_token"), body.get("expectations") or [], bool(body.get("auto")))))
            if path == "/api/call":
                return self._send(200, MANAGER.submit(MANAGER.call(body.get("action"), body.get("args") or {})))
            if path == "/api/approve":
                return self._send(200, MANAGER.submit(MANAGER.approve(body.get("request_id"))))
            if path == "/api/audit":
                return self._send(200, MANAGER.submit(MANAGER.audit()))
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
    print("workspace:", state.get("workspace"), "studio:", state.get("studio"),
          "gateway:", state.get("gateway"), flush=True)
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

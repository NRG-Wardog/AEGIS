"""Native HTTP method acceptance against a real local origin and gateway."""

import base64
import json
import secrets
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import httpx
from tests_sandbox.product_harness import Harness, ROOT
from tests_sandbox.test_http_contract import document
from dynamic_connectors import discover_manifest
from policy_custody import generate
from audit_chain import create_key
from deployment_state import provision_runtime


class LiveHTTP(unittest.IsolatedAsyncioTestCase):
    async def test_methods_and_effects(self):
        calls = []
        origin_token = secrets.token_urlsafe(32)

        class Origin(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def serve(self):
                if self.headers.get("Authorization") != "Bearer " + origin_token:
                    self.send_error(401)
                    return
                size = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(size)
                calls.append((self.command, self.path, body, self.headers.get("x-tenant")))
                status = 201 if self.command == "POST" else 204 if self.command == "DELETE" else 200
                data = b'{"executed":true}' if status != 204 and self.command != "HEAD" else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-AEGIS-Decision", "forged")
                self.end_headers()
                if data:
                    self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = serve

        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
            thread = threading.Thread(target=origin.serve_forever, daemon=True)
            thread.start()
            h = Harness(base)
            try:
                spec = base / "openapi.json"
                spec.write_text(json.dumps(document()), encoding="utf-8")
                token = base / "origin.token"
                token.write_text(origin_token, encoding="utf-8")
                descriptor = base / "adapters.json"
                descriptor.write_text(
                    json.dumps(
                        {
                            "format": "aegis-adapters-v1",
                            "targets": {
                                "assets": {
                                    "kind": "rest",
                                    "origin": "http://127.0.0.1:" + str(origin.server_address[1]),
                                    "spec": str(spec),
                                    "token_file": str(token),
                                    "ingress_prefix": "/",
                                }
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                candidate = base / "candidate.json"
                candidate.write_text(
                    json.dumps(await discover_manifest(descriptor, "demo-agent")), encoding="utf-8"
                )
                generate(base / "private.pem", base / "public.pem")
                create_key(base / "audit.key")
                provision_runtime(
                    base / "operations.sqlite",
                    base / "mark.sqlite",
                    base / "audit.sqlite",
                    base / "audit.key",
                )
                studio = h.spawn(
                    "studio",
                    [sys.executable, str(ROOT / "chatbot/server.py"), "--port", str(h.author_port)],
                    {
                        "AEGIS_DEPLOYMENT_MANIFEST": str(candidate),
                        "POLICY_DB": str(base / "policy.sqlite"),
                        "AEGIS_SIGNING_KEY": str(base / "private.pem"),
                        "AEGIS_AUTHOR_NAME": "operator",
                        "AEGIS_AUTHOR_TOKEN": h.author_token,
                        "AEGIS_AUTHORITY_DB": str(base / "operations.sqlite"),
                        "AEGIS_AUDIT_DB": str(base / "audit.sqlite"),
                        "COMPILER_MODE": "real",
                        "LLM_MODE": "offline",
                    },
                )
                h.http = httpx.AsyncClient(
                    base_url=h.studio_url, auth=h.auth, timeout=90, trust_env=False
                )
                await h.wait(
                    studio,
                    h.studio_url + "/api/status",
                    {
                        "Authorization": "Basic "
                        + base64.b64encode(("operator:" + h.author_token).encode()).decode()
                    },
                )
                doc = "\n".join(
                    [
                        "ALLOW assets__read only if limit < 10",
                        "ALLOW assets__create only if amount < 10",
                        "ALLOW assets__replace only if amount < 10",
                        'ALLOW assets__patch only if amount < 10 and x_tenant == "corp"',
                        'ALLOW assets__delete only if item == "disposable"',
                        "ALLOW assets__head",
                        "ALLOW assets__options",
                    ]
                )
                c = await h.api("/api/compile", {"document": doc})
                self.assertEqual(c["result"]["document_status"], "ready", c)

                def oracle(f):
                    op = f["action"].split("__", 1)[1]
                    a = f["args"]
                    if op == "read":
                        return a["limit"] < 10
                    if op in ("create", "replace"):
                        return a["amount"] < 10
                    if op == "patch":
                        return a["amount"] < 10 and a["x_tenant"] == "corp"
                    if op == "delete":
                        return a["item"] == "disposable"
                    return op in ("head", "options")

                answers = []
                for e in c["scenarios"]:
                    outcome = "ALLOW" if oracle(e["fixture"]) else "DENY"
                    self.assertEqual(e["outcome"], outcome)
                    answers.append({"id": e["id"], "outcome": outcome})
                await h.api(
                    "/api/confirm",
                    {
                        "review_token": c["review_token"],
                        "expectations": answers,
                        "acknowledged_catalog": True,
                    },
                )
                gw = h.spawn(
                    "gateway",
                    [
                        sys.executable,
                        str(ROOT / "dynamic_gateway.py"),
                        "--targets",
                        str(descriptor),
                        "--db",
                        str(base / "policy.sqlite"),
                        "--verify-key",
                        str(base / "public.pem"),
                        "--watermark",
                        str(base / "mark.sqlite"),
                        "--audit",
                        str(base / "audit.sqlite"),
                        "--audit-key",
                        str(base / "audit.key"),
                        "--authority-db",
                        str(base / "operations.sqlite"),
                        "--subject",
                        "demo-agent",
                        "--http-port",
                        str(h.gateway_port),
                    ],
                    {"AEGIS_AGENT_TOKEN": h.agent_token},
                )
                auth = {"Authorization": "Bearer " + h.agent_token}
                await h.wait(gw, h.gateway_url + "/readyz", auth)
                async with httpx.AsyncClient(
                    base_url=h.gateway_url, headers=auth, timeout=30, trust_env=False
                ) as client:
                    for method, path, kw, status in [
                        ("GET", "/v1/items/a?limit=9", {}, 200),
                        ("POST", "/v1/items", {"json": {"amount": 1}}, 201),
                        ("PUT", "/v1/items/a", {"json": {"amount": 2}}, 200),
                        (
                            "PATCH",
                            "/v1/items/a",
                            {"json": {"amount": 3}, "headers": {"x-tenant": "corp"}},
                            200,
                        ),
                        ("DELETE", "/v1/items/disposable", {}, 204),
                        ("HEAD", "/v1/items/a", {}, 200),
                        ("OPTIONS", "/v1/items/a", {}, 200),
                    ]:
                        before = len(calls)
                        r = await client.request(method, path, **kw)
                        self.assertEqual(r.status_code, status, (method, r.text))
                        self.assertEqual(r.headers["X-AEGIS-Decision"], "allow")
                        self.assertEqual(len(calls), before + 1)
                    self.assertEqual(
                        [c[0] for c in calls],
                        ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
                    )
                    for method, path, kw, status in [
                        ("GET", "/v1/items/a?limit=10", {}, 403),
                        ("GET", "/v1/items/a?limit=1&limit=2", {}, 400),
                        ("PUT", "/v1/items/a", {"json": {"amount": 100}}, 403),
                        (
                            "PATCH",
                            "/v1/items/a",
                            {"json": {"amount": 1}, "headers": {"x-tenant": "wrong"}},
                            403,
                        ),
                        ("DELETE", "/v1/items/permanent", {}, 403),
                        ("TRACE", "/v1/items/a", {}, 405),
                    ]:
                        before = len(calls)
                        r = await client.request(method, path, **kw)
                        self.assertEqual(r.status_code, status, (method, r.text))
                        self.assertEqual(len(calls), before)
                    denied = await client.get(
                        "/v1/items/a?limit=1", headers={"Authorization": "Bearer invalid"}
                    )
                    self.assertEqual(denied.status_code, 401)
                    self.assertEqual(len(calls), 7)
                self.assertGreater(h.audit()["events"], 0)
            finally:
                await h.close()
                origin.shutdown()
                origin.server_close()
                thread.join(timeout=5)

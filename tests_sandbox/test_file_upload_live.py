"""Live multipart upload: measured file facts govern delivery, not caller metadata."""

import base64
import json
import secrets
import sys
import tempfile
import threading
import unittest
import zipfile
import io
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import httpx
from tests_sandbox.product_harness import Harness, ROOT
from dynamic_connectors import discover_manifest
from policy_custody import generate
from audit_chain import create_key
from deployment_state import provision_runtime


def openapi():
    return {
        "openapi": "3.1.0",
        "info": {"title": "Files", "version": "1"},
        "paths": {
            "/upload": {
                "post": {
                    "operationId": "upload",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "multipart/form-data": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "document": {"type": "string", "format": "binary"},
                                        "note": {"type": "string", "maxLength": 32},
                                    },
                                    "required": ["document"],
                                    "additionalProperties": False,
                                }
                            }
                        },
                    },
                    "responses": {},
                }
            }
        },
    }


def zip_bytes(size):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("payload.txt", b"x" * max(1, size - 100))
    return buffer.getvalue()


class LiveUpload(unittest.IsolatedAsyncioTestCase):
    async def test_measured_file_facts_govern_delivery(self):
        received = []

        class Origin(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                size = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(size)
                received.append((self.path, self.headers.get("Content-Type", ""), body))
                data = b'{"stored":true}'
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
            thread = threading.Thread(target=origin.serve_forever, daemon=True)
            thread.start()
            h = Harness(base)
            try:
                spec = base / "openapi.json"
                spec.write_text(json.dumps(openapi()), encoding="utf-8")
                token = base / "origin.token"
                token.write_text(secrets.token_urlsafe(32), encoding="utf-8")
                descriptor = base / "adapters.json"
                descriptor.write_text(
                    json.dumps(
                        {
                            "format": "aegis-adapters-v1",
                            "targets": {
                                "files": {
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
                context = {
                    "type": "object",
                    "properties": {
                        "subject": {"type": "string", "enum": ["demo-agent"]},
                        "request_approved": {"type": "boolean"},
                        "file_bytes": {"type": "integer"},
                    },
                    "required": ["subject", "request_approved", "file_bytes"],
                    "additionalProperties": False,
                }
                candidate.write_text(
                    json.dumps(await discover_manifest(descriptor, "demo-agent", context)),
                    encoding="utf-8",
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
                document = (
                    'ALLOW files__upload only if document.detected_format != "zip" or document.size_bytes <= 200\n'
                    "ALLOW files__upload only if file_bytes <= 400"
                )
                compiled = await h.api("/api/compile", {"document": document})
                self.assertEqual(compiled["result"]["document_status"], "ready", compiled)

                def oracle(fixture):
                    facts = fixture["args"]["document"]
                    return (
                        facts["detected_format"] != "zip" or facts["size_bytes"] <= 200
                    ) and fixture["context"]["file_bytes"] <= 400

                answers = []
                for example in compiled["scenarios"]:
                    outcome = "ALLOW" if oracle(example["fixture"]) else "DENY"
                    self.assertEqual(example["outcome"], outcome, example)
                    answers.append({"id": example["id"], "outcome": outcome})
                await h.api(
                    "/api/confirm",
                    {
                        "review_token": compiled["review_token"],
                        "expectations": answers,
                        "acknowledged_catalog": True,
                    },
                )
                gateway = h.spawn(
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
                await h.wait(gateway, h.gateway_url + "/readyz", auth)
                pdf = b"%PDF-1.4\n" + b"p" * 100
                small_zip, large_zip = zip_bytes(150), zip_bytes(300)
                cases = [
                    ("report.pdf", pdf, "application/pdf", 201),
                    ("archive.zip", small_zip, "application/zip", 201),
                    ("archive.zip", large_zip, "application/zip", 403),
                    # Declared PDF but actually a ZIP: measured format wins.
                    ("report.pdf", large_zip, "application/pdf", 403),
                    # Any format over the measured total-byte ceiling.
                    ("report.pdf", pdf + b"y" * 500, "application/pdf", 403),
                ]
                async with httpx.AsyncClient(
                    base_url=h.gateway_url, headers=auth, timeout=30, trust_env=False
                ) as client:
                    for index, (name, content, content_type, expected) in enumerate(cases):
                        before = len(received)
                        response = await client.post(
                            "/upload",
                            files={"document": (name, content, content_type)},
                            data={"note": "case" + str(index)},
                        )
                        self.assertEqual(response.status_code, expected, (index, response.text))
                        self.assertEqual(
                            len(received), before + (1 if expected == 201 else 0), index
                        )
                self.assertEqual([path for path, _, _ in received], ["/upload", "/upload"])
                self.assertIn(pdf, received[0][2])
                self.assertIn(small_zip, received[1][2])
                self.assertEqual(h.audit()["events"] > 0, True)
            finally:
                await h.close()
                origin.shutdown()
                origin.server_close()
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main(verbosity=2)

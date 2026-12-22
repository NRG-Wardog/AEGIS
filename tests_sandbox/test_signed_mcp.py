"""Production path: authenticated author, signed DB, real MCP, one-use approval."""

import base64
import contextlib
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.request
import urllib.error
from pathlib import Path
from unittest.mock import patch
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp_discover import discover
from policy_custody import generate
from request_authority import Authority
from deployment_state import provision_runtime
from audit_chain import create_key, read_key, verify

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "chatbot"))
import server
from config import Settings


class SignedMCP(unittest.IsolatedAsyncioTestCase):
    async def test_signed_approval_and_stale_review(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            backend = [str(ROOT / "tests_sandbox/generic_backend.py"), str(p / "receipts.sqlite")]
            raw = await discover(StdioServerParameters(command=sys.executable, args=backend))
            (p / "registry.json").write_text(
                json.dumps(
                    {
                        "tools": raw,
                        "contextSchema": {
                            "type": "object",
                            "properties": {
                                "subject": {"type": "string", "enum": ["agent-a"]},
                                "request_approved": {"type": "boolean"},
                            },
                            "required": ["subject", "request_approved"],
                            "additionalProperties": False,
                        },
                    }
                ),
                encoding="utf-8",
            )
            generate(p / "private.pem", p / "public.pem")
            create_key(p / "audit.key")
            provision_runtime(
                p / "authority.sqlite", p / "mark.sqlite", p / "audit.sqlite", p / "audit.key"
            )
            token = "synthetic-author-secret-" + ("a" * 24)
            config = {
                "ACTION_REGISTRY": str(p / "registry.json"),
                "POLICY_DB": str(p / "policy.sqlite"),
                "AEGIS_SIGNING_KEY": str(p / "private.pem"),
                "AEGIS_AUTHOR_TOKEN": token,
                "AEGIS_AUTHOR_NAME": "test-admin",
                "AEGIS_AUTHORITY_DB": str(p / "authority.sqlite"),
            }
            with patch.dict(os.environ, config):
                httpd = server.make_server(
                    Settings(compiler_mode="real", llm_mode="offline"), port=0, quiet=True
                )
                worker = threading.Thread(target=httpd.serve_forever, daemon=True)
                worker.start()
                try:

                    def post(route, body, auth=True):
                        headers = {"Content-Type": "application/json"}
                        if auth:
                            headers["Authorization"] = (
                                "Basic "
                                + base64.b64encode(("test-admin:" + token).encode()).decode()
                            )
                        req = urllib.request.Request(
                            "http://127.0.0.1:%d" % httpd.server_address[1] + route,
                            data=json.dumps(body).encode(),
                            headers=headers,
                        )
                        with urllib.request.urlopen(req, timeout=70) as response:
                            return json.load(response)

                    policy = "ALLOW update_salary only if salary < 30000 and ctx.request_approved == true"

                    def compile_policy(text):
                        r = post("/api/compile", {"document": text})
                        self.assertEqual(r["result"]["document_status"], "ready", r)
                        return r

                    def confirm(r):
                        # Test-only independent oracle (no copying solver outcomes).
                        answers = []
                        for e in r["scenarios"]:
                            f = e["fixture"]
                            allowed = (
                                f["action"] == "update_salary"
                                and f["args"]["salary"] < 30000
                                and f["context"]["request_approved"]
                            )
                            answers.append(
                                {"id": e["id"], "outcome": "ALLOW" if allowed else "DENY"}
                            )
                        return post(
                            "/api/confirm",
                            {"review_token": r["review_token"], "expectations": answers},
                        )

                    with self.assertRaises(urllib.error.HTTPError) as unauth:
                        post("/api/compile", {"document": policy}, auth=False)
                    self.assertEqual(unauth.exception.code, 401)
                    first, stale = compile_policy(policy), compile_policy(policy)
                    self.assertEqual(confirm(first)["policy_version"], 1)
                    with self.assertRaises(urllib.error.HTTPError) as conflict:
                        confirm(stale)
                    self.assertEqual(conflict.exception.code, 409)
                    params = StdioServerParameters(
                        command=sys.executable,
                        args=[
                            str(ROOT / "generic_mcp_gateway.py"),
                            "--registry",
                            str(p / "registry.json"),
                            "--db",
                            str(p / "policy.sqlite"),
                            "--production",
                            "--subject",
                            "agent-a",
                            "--verify-key",
                            str(p / "public.pem"),
                            "--watermark",
                            str(p / "mark.sqlite"),
                            "--audit",
                            str(p / "audit.sqlite"),
                            "--audit-key",
                            str(p / "audit.key"),
                            "--authority-db",
                            str(p / "authority.sqlite"),
                            "--",
                            sys.executable,
                            *backend,
                        ],
                    )
                    a = Authority(p / "authority.sqlite")
                    approved = {"employee_id": "e1", "salary": 100}
                    async with stdio_client(params) as (read, write):
                        async with ClientSession(read, write) as client:
                            await client.initialize()

                            async def call(args, allowed):
                                result = await client.call_tool("update_salary", args)
                                self.assertEqual(result.isError, not allowed, result)

                            await call(approved, False)
                            req = urllib.request.Request(
                                "http://127.0.0.1:%d/api/operations" % httpd.server_address[1],
                                headers={
                                    "Authorization": "Basic "
                                    + base64.b64encode(("test-admin:" + token).encode()).decode()
                                },
                            )
                            with urllib.request.urlopen(req, timeout=10) as response:
                                pending = json.load(response)["pending"]
                            self.assertEqual(len(pending), 1)
                            self.assertEqual(pending[0]["args"], approved)
                            self.assertTrue(
                                post(
                                    "/api/operations/review",
                                    {"id": pending[0]["id"], "version": 1, "approve": True},
                                )["approved"]
                            )
                            await call({"employee_id": "e1", "salary": 101}, False)
                            await call(approved, True)
                            await call(approved, False)
                            a.issue("agent-a", 1, "update_salary", approved, 60)
                            self.assertEqual(confirm(compile_policy(policy))["policy_version"], 2)
                            await call(approved, False)
                            a.issue("agent-a", 2, "update_salary", approved, 60)
                            await call(approved, True)
                            a.issue("agent-a", 2, "update_salary", approved, 60)
                            self.assertTrue(
                                post(
                                    "/api/operations/pause",
                                    {"paused": True, "revision": 0, "reason": "test incident"},
                                )["paused"]
                            )
                            await call(approved, False)
                            self.assertFalse(
                                post(
                                    "/api/operations/pause",
                                    {"paused": False, "revision": 1, "reason": "test resume"},
                                )["paused"]
                            )
                            await call(approved, False)
                            with contextlib.closing(sqlite3.connect(p / "policy.sqlite")) as db, db:
                                db.execute(
                                    "UPDATE policy_signatures SET signature=zeroblob(64) WHERE version_id=2"
                                )
                            await call(approved, False)
                    with contextlib.closing(sqlite3.connect(p / "receipts.sqlite")) as db:
                        self.assertEqual(
                            db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 2
                        )
                    with contextlib.closing(sqlite3.connect(p / "audit.sqlite")) as db:
                        self.assertGreaterEqual(verify(db, read_key(p / "audit.key"))[0], 7)
                finally:
                    httpd.shutdown()
                    httpd.server_close()
                    worker.join(5)


if __name__ == "__main__":
    unittest.main()

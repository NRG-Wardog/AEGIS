"""Offline authoring HTTP API -> approved DB -> real MCP proxy -> receipts."""

import contextlib
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import patch
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp_discover import discover

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "chatbot"))
import server
from config import Settings


class GenericMCP(unittest.IsolatedAsyncioTestCase):
    async def test_two_policies_and_live_reload(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            receipts = base / "receipts.sqlite"
            backend = [str(ROOT / "tests_sandbox/generic_backend.py"), str(receipts)]
            raw = await discover(StdioServerParameters(command=sys.executable, args=backend))
            self.assertEqual(set(raw), {"update_salary", "export_data"})
            registry = base / "registry.json"
            registry.write_text(
                json.dumps(
                    {
                        "tools": raw,
                        "contextSchema": {
                            "type": "object",
                            "properties": {"manager_approved": {"type": "boolean"}},
                            "required": ["manager_approved"],
                            "additionalProperties": False,
                        },
                    }
                ),
                encoding="utf-8",
            )
            context = base / "context.json"
            context.write_text('{"manager_approved":true}', encoding="utf-8")
            db = base / "policy.sqlite"
            with patch.dict(os.environ, {"ACTION_REGISTRY": str(registry), "POLICY_DB": str(db)}):
                httpd = server.make_server(
                    Settings(compiler_mode="real", llm_mode="offline"), port=0, quiet=True
                )
                thread = threading.Thread(target=httpd.serve_forever, daemon=True)
                thread.start()
                try:

                    def post(path, body):
                        req = urllib.request.Request(
                            "http://127.0.0.1:%d" % httpd.server_address[1] + path,
                            data=json.dumps(body).encode(),
                            headers={"Content-Type": "application/json"},
                        )
                        with urllib.request.urlopen(req, timeout=30) as resp:
                            return json.load(resp)

                    def publish(text):
                        compiled = post("/api/compile", {"document": text})
                        self.assertEqual(compiled["result"]["document_status"], "ready", compiled)
                        self.assertEqual(compiled["llm_status"], "offline")
                        expectations = [
                            {"id": e["id"], "outcome": e["outcome"]} for e in compiled["scenarios"]
                        ]
                        self.assertTrue(expectations)
                        return post(
                            "/api/confirm",
                            {
                                "review_token": compiled["review_token"],
                                "expectations": expectations,
                            },
                        )["policy_version"]

                    policy = 'ALLOW update_salary only if salary < 30000 and ctx.manager_approved == true\nALLOW export_data only if destination == "internal"'
                    with patch(
                        "llm.LLM.chat", side_effect=AssertionError("offline must not use LLM")
                    ):
                        self.assertEqual(publish(policy), 1)
                        params = StdioServerParameters(
                            command=sys.executable,
                            args=[
                                str(ROOT / "generic_mcp_gateway.py"),
                                "--registry",
                                str(registry),
                                "--db",
                                str(db),
                                "--context",
                                str(context),
                                "--audit",
                                str(base / "audit.sqlite"),
                                "--",
                                sys.executable,
                                *backend,
                            ],
                        )
                        async with stdio_client(params) as (read, write):
                            async with ClientSession(read, write) as session:
                                await session.initialize()
                                listed = await session.list_tools()
                                self.assertEqual({t.name for t in listed.tools}, set(raw))

                                async def call(name, args, allowed):
                                    result = await session.call_tool(name, args)
                                    self.assertEqual(result.isError, not allowed, result)

                                await call(
                                    "update_salary", {"employee_id": "e1", "salary": 29999}, True
                                )
                                await call(
                                    "update_salary", {"employee_id": "e1", "salary": 30000}, False
                                )
                                await call("export_data", {"destination": "external"}, False)
                                await call("export_data", {"destination": "internal"}, True)
                                context.write_text('{"manager_approved":false}', encoding="utf-8")
                                await call(
                                    "update_salary", {"employee_id": "e1", "salary": 100}, False
                                )
                                self.assertEqual(
                                    publish(
                                        'DENY update_salary\nALLOW export_data only if destination == "external"'
                                    ),
                                    2,
                                )
                                await call("export_data", {"destination": "internal"}, False)
                                await call("export_data", {"destination": "external"}, True)
                    with contextlib.closing(sqlite3.connect(receipts)) as conn:
                        rows = conn.execute(
                            "SELECT tool,args FROM receipts ORDER BY rowid"
                        ).fetchall()
                    with contextlib.closing(sqlite3.connect(base / "audit.sqlite")) as conn:
                        audit = conn.execute(
                            "SELECT policy_version,outcome,dispatch FROM decisions ORDER BY time_ns"
                        ).fetchall()
                    self.assertEqual(
                        audit,
                        [
                            (1, "ALLOW", "backend_returned"),
                            (1, "DENY", "not_dispatched"),
                            (1, "DENY", "not_dispatched"),
                            (1, "ALLOW", "backend_returned"),
                            (1, "DENY", "not_dispatched"),
                            (2, "DENY", "not_dispatched"),
                            (2, "ALLOW", "backend_returned"),
                        ],
                    )
                    self.assertEqual(
                        [(name, json.loads(args)) for name, args in rows],
                        [
                            ("update_salary", {"employee_id": "e1", "salary": 29999}),
                            ("export_data", {"destination": "internal"}),
                            ("export_data", {"destination": "external"}),
                        ],
                    )
                finally:
                    httpd.shutdown()
                    httpd.server_close()
                    thread.join(5)


if __name__ == "__main__":
    unittest.main()

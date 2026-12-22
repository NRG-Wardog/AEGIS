"""Real MCP client + gateway + private HTTP tool receiver + SQLite."""

import contextlib
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp_discover import discover
from action_registry import TOOLS, ARGUMENTS
from policy_store import publish

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "chatbot"))
from adapter import real


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_health(port, process):
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError("sandbox process exited")
        try:
            with urllib.request.urlopen(
                "http://127.0.0.1:%d/health" % port, timeout=0.25
            ) as response:
                if response.status == 200:
                    return json.load(response)
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("sandbox process did not become healthy")


class MCPIntegration(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.policy = self.base / "approved.sqlite"
        self.agent_token, self.operator_token, self.tool_token = [
            secrets.token_hex(24) for _ in range(3)
        ]
        self.real_publish("Agents may call lookup.")
        self.tool_port, self.gateway_port = free_port(), free_port()
        while self.gateway_port == self.tool_port:
            self.gateway_port = free_port()
        self.tools_dir, self.gateway_dir = self.base / "tools", self.base / "gateway"
        self.tools_dir.mkdir()
        self.gateway_dir.mkdir()
        self.tools = self.start("tools", self.tool_port, self.tools_dir, TOOL_TOKEN=self.tool_token)
        wait_health(self.tool_port, self.tools)
        self.gateway = self.start(
            "gateway",
            self.gateway_port,
            self.gateway_dir,
            TOOL_TOKEN=self.tool_token,
            AGENT_TOKEN=self.agent_token,
            OPERATOR_TOKEN=self.operator_token,
            POLICY_DB=str(self.policy),
            TOOL_BACKEND_URL="http://127.0.0.1:%d/tool" % self.tool_port,
        )
        wait_health(self.gateway_port, self.gateway)
        self.params = StdioServerParameters(
            command=sys.executable,
            args=[str(ROOT / "mcp_gateway.py")],
            env={
                "AGENT_TOKEN": self.agent_token,
                "MCP_GATEWAY_URL": "http://127.0.0.1:%d/tool" % self.gateway_port,
            },
        )

    def start(self, role, port, directory, **values):
        env = {
            k: os.environ[k]
            for k in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP")
            if k in os.environ
        }
        env.update(BIND_HOST="127.0.0.1", PORT=str(port), STATE_DIR=str(directory), **values)
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / "policy_runtime.py"), role],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        def stop():
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

        self.addCleanup(stop)
        return proc

    def real_publish(self, source):
        result = real.compile_document(source)
        self.assertEqual(result["document_status"], "ready", result)
        return publish(self.policy, source, result)

    def receipts(self):
        with contextlib.closing(sqlite3.connect(self.tools_dir / "receipts.sqlite")) as db:
            return db.execute("SELECT id,tool FROM receipts ORDER BY id").fetchall()

    async def test_mcp_discovery_and_live_policy(self):
        catalog = await discover(self.params)
        self.assertEqual(set(catalog), set(TOOLS))
        for name, entry in catalog.items():
            self.assertEqual(
                set(entry["inputSchema"]["required"]), {"request_id", *ARGUMENTS[name]}
            )
        async with stdio_client(self.params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()

                async def invoke(name, id):
                    result = await session.call_tool(name, {"request_id": id})
                    return result.isError, json.loads(result.content[0].text)

                error, payload = await invoke("lookup", "a")
                self.assertFalse(error)
                self.assertEqual(payload["receipt"], "a")
                error, payload = await invoke("send_mail", "b")
                self.assertTrue(error)
                self.assertEqual(payload["status"], 403)
                self.assertEqual(self.receipts(), [("a", "lookup")])
                self.assertEqual(self.real_publish("Agents may call send_mail."), 2)
                error, payload = await invoke("lookup", "c")
                self.assertTrue(error)
                self.assertEqual(payload["status"], 403)
                error, payload = await invoke("send_mail", "d")
                self.assertFalse(error)
                self.assertEqual(payload["receipt"], "d")
                self.assertEqual(wait_health(self.gateway_port, self.gateway)["policy_version"], 2)
                self.assertEqual(self.receipts(), [("a", "lookup"), ("d", "send_mail")])
                self.assertIsNone(self.gateway.poll())
                with contextlib.closing(sqlite3.connect(self.policy)) as db, db:
                    db.execute("UPDATE policy_versions SET digest='bad' WHERE id=2")
                error, payload = await invoke("send_mail", "e")
                self.assertTrue(error)
                self.assertEqual(payload["status"], 503)
                self.assertEqual(self.receipts(), [("a", "lookup"), ("d", "send_mail")])


if __name__ == "__main__":
    unittest.main()

"""Live synthetic integration fixture: HTTP authoring + signed MCP HTTP + receipts."""

import asyncio
import base64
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
from pathlib import Path
import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from mcp_discover import discover
from policy_custody import generate
from audit_chain import create_key, read_key, verify
from deployment_state import provision_runtime
from tests_sandbox.product_cases import require

ROOT = Path(__file__).resolve().parents[1]


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def oracle(limit, action, args, ctx, export="internal"):
    if action == "export_data":
        return args["destination"] == export
    if action == "update_salary":
        return args["salary"] < limit and ctx["request_approved"]
    return False


def policy(limit, export="internal"):
    grant = (
        "DENY export_data"
        if export is None
        else "ALLOW export_data only if destination == " + json.dumps(export)
    )
    return (
        grant
        + "\nALLOW update_salary only if salary < "
        + str(limit)
        + " and ctx.request_approved == true"
    )


class Harness:
    backend_file = "generic_backend.py"
    expected_tools = {"update_salary", "export_data"}
    build_policy = staticmethod(policy)
    expected_decision = staticmethod(oracle)

    def __init__(self, base):
        self.base = Path(base).resolve()
        self.author_token = secrets.token_urlsafe(32)
        self.agent_token = secrets.token_urlsafe(32)
        self.author_port = port()
        self.gateway_port = port()
        while self.gateway_port == self.author_port:
            self.gateway_port = port()
        self.processes = []
        self.logs = []
        self.backend = [
            sys.executable,
            str(ROOT / "tests_sandbox" / self.backend_file),
            str(self.base / "receipts.sqlite"),
        ]
        self.auth = httpx.BasicAuth("operator", self.author_token)
        self.version = 0
        self.http = None

    def spawn(self, name, command, extra):
        env = {
            k: os.environ[k]
            for k in (
                "PATH",
                "HOME",
                "USERPROFILE",
                "SYSTEMROOT",
                "WINDIR",
                "TMP",
                "TEMP",
                "LANG",
                "LC_ALL",
            )
            if k in os.environ
        }
        env.update(extra)
        log = open(self.base / (name + ".log"), "wb")
        self.logs.append(log)
        proc = subprocess.Popen(
            command, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log
        )
        self.processes.append(proc)
        return proc

    async def wait(self, proc, url, headers=None):
        deadline = time.monotonic() + 30
        async with httpx.AsyncClient(timeout=1, trust_env=False) as client:
            while time.monotonic() < deadline:
                require(proc.poll() is None, "service exited; inspect local fixture logs")
                try:
                    r = await client.get(url, headers=headers)
                    if r.status_code == 200:
                        return
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(0.1)
        raise RuntimeError("service readiness timeout")

    @property
    def studio_url(self):
        return "http://127.0.0.1:" + str(self.author_port)

    @property
    def gateway_url(self):
        return "http://127.0.0.1:" + str(self.gateway_port)

    async def discover_actions(self):
        return await discover(StdioServerParameters(command=self.backend[0], args=self.backend[1:]))

    async def setup(self):
        raw = await self.discover_actions()
        require(set(raw) == self.expected_tools, "unexpected MCP catalog")
        self.registry = {
            "tools": raw,
            "contextSchema": {
                "type": "object",
                "properties": {
                    "subject": {"type": "string", "enum": ["demo-agent"]},
                    "request_approved": {"type": "boolean"},
                },
                "required": ["subject", "request_approved"],
                "additionalProperties": False,
            },
        }
        (self.base / "registry.json").write_text(
            json.dumps(self.registry, indent=2), encoding="utf-8"
        )
        generate(self.base / "private.pem", self.base / "public.pem")
        create_key(self.base / "audit.key")
        provision_runtime(
            self.base / "operations.sqlite",
            self.base / "mark.sqlite",
            self.base / "audit.sqlite",
            self.base / "audit.key",
        )
        p = self.spawn(
            "studio",
            [sys.executable, str(ROOT / "chatbot/server.py"), "--port", str(self.author_port)],
            {
                "ACTION_REGISTRY": str(self.base / "registry.json"),
                "POLICY_DB": str(self.base / "policy.sqlite"),
                "AEGIS_SIGNING_KEY": str(self.base / "private.pem"),
                "AEGIS_AUTHOR_NAME": "operator",
                "AEGIS_AUTHOR_TOKEN": self.author_token,
                "AEGIS_AUTHORITY_DB": str(self.base / "operations.sqlite"),
                "AEGIS_AUDIT_DB": str(self.base / "audit.sqlite"),
                "COMPILER_MODE": "real",
                "LLM_MODE": "offline",
            },
        )
        self.http = httpx.AsyncClient(
            base_url=self.studio_url, auth=self.auth, timeout=90, trust_env=False
        )
        header = {
            "Authorization": "Basic "
            + base64.b64encode(("operator:" + self.author_token).encode()).decode()
        }
        await self.wait(p, self.studio_url + "/api/status", header)

    async def api(self, path, body=None, expected=200):
        response = await (self.http.get(path) if body is None else self.http.post(path, json=body))
        require(
            response.status_code == expected,
            f"{path}: HTTP {response.status_code}, expected {expected}",
        )
        return response.json()

    async def publish(self, limit, export="internal"):
        compiled = await self.api("/api/compile", {"document": self.build_policy(limit, export)})
        require(compiled["result"]["document_status"] == "ready", "compilation incomplete")
        require(compiled["llm_status"] == "offline", "offline status missing")
        require(compiled["baseline_version"] == self.version, "wrong baseline")
        examples = compiled["scenarios"]
        require(bool(examples))
        answers = []
        for e in examples:
            f = e["fixture"]
            expected = (
                "ALLOW"
                if self.expected_decision(limit, f["action"], f["args"], f["context"], export)
                else "DENY"
            )
            require(e["outcome"] == expected, "SMT disagrees with independent policy oracle")
            answers.append({"id": e["id"], "outcome": expected})
        receipt = await self.api(
            "/api/confirm", {"review_token": compiled["review_token"], "expectations": answers}
        )
        require(receipt["policy_version"] == self.version + 1, "wrong revision")
        self.version = receipt["policy_version"]
        return compiled

    async def start_gateway(self):
        p = self.spawn(
            "gateway",
            [
                sys.executable,
                str(ROOT / "generic_mcp_gateway.py"),
                "--production",
                "--subject",
                "demo-agent",
                "--registry",
                str(self.base / "registry.json"),
                "--db",
                str(self.base / "policy.sqlite"),
                "--verify-key",
                str(self.base / "public.pem"),
                "--watermark",
                str(self.base / "mark.sqlite"),
                "--audit",
                str(self.base / "audit.sqlite"),
                "--audit-key",
                str(self.base / "audit.key"),
                "--authority-db",
                str(self.base / "operations.sqlite"),
                "--http",
                "--http-port",
                str(self.gateway_port),
                "--",
                *self.backend,
            ],
            {"AEGIS_AGENT_TOKEN": self.agent_token},
        )
        await self.wait(
            p, self.gateway_url + "/readyz", {"Authorization": "Bearer " + self.agent_token}
        )

    @contextlib.asynccontextmanager
    async def client(self):
        async with httpx.AsyncClient(
            headers={"Authorization": "Bearer " + self.agent_token}, timeout=30, trust_env=False
        ) as http:
            async with streamable_http_client(
                self.gateway_url + "/mcp", http_client=http, terminate_on_close=False
            ) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    require(
                        {t.name for t in (await session.list_tools()).tools} == self.expected_tools
                    )
                    yield session

    async def call(self, session, name, args, allowed):
        result = await session.call_tool(name, args)
        require(
            result.isError is (not allowed),
            f"unexpected MCP decision for {name}: expected {allowed}",
        )
        return json.loads(result.content[0].text)

    async def approve(self, request_id):
        data = await self.api("/api/operations")
        found = next((x for x in data["pending"] if x["id"] == request_id), None)
        require(found is not None, "missing pending request")
        await self.api(
            "/api/operations/review",
            {"id": request_id, "version": found["version"], "approve": True},
        )

    def receipts(self):
        with contextlib.closing(sqlite3.connect(self.base / "receipts.sqlite")) as db:
            return [
                (t, json.loads(a))
                for t, a in db.execute("SELECT tool,args FROM receipts ORDER BY rowid")
            ]

    def audit(self):
        with contextlib.closing(sqlite3.connect(self.base / "audit.sqlite")) as db:
            count, head = verify(db, read_key(self.base / "audit.key"))
        return {"events": count, "head": head}

    async def close(self):
        if self.http:
            await self.http.aclose()
        for proc in reversed(self.processes):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        for log in self.logs:
            log.close()


async def run_e2e(indices, record):
    """Each case compiles and activates a new policy and exercises real MCP."""
    if not indices:
        return
    with tempfile.TemporaryDirectory(prefix="aegis-e2e-") as temp:
        h = Harness(temp)
        try:
            await h.setup()
            await h.publish(1)
            await h.start_gateway()
            async with h.client() as session:
                for j, i in enumerate(indices):
                    start = time.monotonic()
                    try:
                        limit = 1000 + i
                        dest = "internal" if i % 2 == 0 else "external"
                        previous = h.receipts()
                        await h.publish(limit, dest)
                        ok = {"destination": dest}
                        bad = {"destination": "external" if dest == "internal" else "internal"}
                        await h.call(session, "export_data", bad, False)
                        await h.call(session, "export_data", ok, True)
                        exact = {"employee_id": "test-" + str(i), "salary": limit - 1}
                        pending = await h.call(session, "update_salary", exact, False)
                        require(pending.get("denied") == "human_approval_required")
                        await h.approve(pending["request_id"])
                        await h.call(session, "update_salary", dict(exact, salary=limit), False)
                        await h.call(session, "update_salary", exact, True)
                        await h.call(session, "update_salary", exact, False)
                        require(
                            h.receipts()
                            == previous + [("export_data", ok), ("update_salary", exact)],
                            "backend receipt mismatch",
                        )
                        # Check chain throughout the run (every case; no copied decision answers).
                        require(h.audit()["events"] > 0)
                        record(i, "PASS", time.monotonic() - start)
                    except Exception as exc:
                        record(
                            i,
                            "FAIL",
                            time.monotonic() - start,
                            type(exc).__name__ + ": " + str(exc),
                        )
                        for remaining in indices[j + 1 :]:
                            record(remaining, "NOT_RUN", 0, "prior E2E failure")
                        break
        finally:
            await h.close()

"""Two independent gateways, one shared PostgreSQL authority.

Demonstrates shared active policy revision, shared single-use approvals and
shared pause across two gateway processes, with real HTTP backend receipts.
Requires a DISPOSABLE empty PostgreSQL database:

    AEGIS_DEMO_PG_DSN="host=... sslmode=verify-full sslrootcert=..." \
      python demo/distributed_showcase.py --workspace ./policy-state/distributed-demo

Never point this at a real deployment: it creates and uses schema `aegis`.
"""

import argparse
import asyncio
import hashlib
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import httpx  # noqa: E402
from action_registry import canonical, sha  # noqa: E402
from audit_chain import create_key, read_key  # noqa: E402
from control_catalog import export_active  # noqa: E402
from dynamic_catalog import validate_manifest  # noqa: E402
from generic_policy import validate_rule  # noqa: E402
from generic_smt import scenarios, verify  # noqa: E402
from pg_state import PGState  # noqa: E402
from policy_custody import create_signature_table, generate, private_key, sign_revision  # noqa: E402

CONTEXT = {
    "type": "object",
    "properties": {"subject": {"type": "string"}, "request_approved": {"type": "boolean"}},
    "required": ["subject", "request_approved"],
    "additionalProperties": False,
}


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def origin_spec():
    return {
        "openapi": "3.1.0",
        "info": {"title": "Distributed", "version": "1"},
        "paths": {
            "/api/assets/read": {
                "get": {
                    "operationId": "read",
                    "parameters": [
                        {
                            "name": "amount",
                            "in": "query",
                            "required": True,
                            "schema": {"type": "integer", "minimum": 0},
                        }
                    ],
                    "responses": {},
                }
            },
            "/api/assets/write": {
                "post": {
                    "operationId": "write",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"note": {"type": "string", "maxLength": 16}},
                                    "required": ["note"],
                                    "additionalProperties": False,
                                }
                            }
                        },
                    },
                    "responses": {},
                }
            },
        },
    }


class Origin(BaseHTTPRequestHandler):
    token = ""
    calls = []

    def log_message(self, *args):
        pass

    def handle_one(self):
        if self.headers.get("Authorization") != "Bearer " + self.token:
            self.send_error(401)
            return
        size = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(size) if size else b""
        self.calls.append((self.command, self.path, body))
        data = b'{"executed":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = handle_one


class Fixture:
    def __init__(self, workspace, dsn):
        self.base = Path(workspace).resolve()
        if self.base.exists():
            raise ValueError("choose a new demo workspace")
        self.base.mkdir(mode=0o700, parents=True)
        self.dsn = dsn
        self.events = []

    def emit(self, name, detail):
        row = {"step": name, "detail": detail}
        self.events.append(row)
        print(json.dumps(row, ensure_ascii=False, default=str), flush=True)

    def build_policy_db(self, version, document):
        rules = []
        clauses = document.splitlines()
        for index, clause in enumerate(clauses, 1):
            if "__read" in clause:
                limit = int(clause.rsplit(" ", 1)[1])
                condition = {"op": "lt", "left": {"field": "arg.amount"}, "right": {"value": limit}}
                action = "assets__read"
            else:
                condition = {
                    "op": "eq",
                    "left": {"field": "ctx.request_approved"},
                    "right": {"value": True},
                }
                action = "assets__write"
            rules.append(
                (
                    "r" + str(index),
                    validate_rule(
                        {"effect": "allow_only", "action": action, "condition": condition},
                        self.registry,
                    ),
                )
            )
        findings = verify(self.registry, rules)
        examples = scenarios(self.registry, rules)
        assert examples and not [f for f in findings if f["severity"] == "error"], findings
        payload = {
            "schema": 2,
            "author": "demo",
            "registry_sha256": sha(self.registry),
            "source_sha256": hashlib.sha256(document.encode()).hexdigest(),
            "document": document,
            "rules": rules,
            "findings": findings,
            "ignored": [],
            "scenario_review": {
                "examples": examples,
                "expectations": [{"id": e["id"], "outcome": e["outcome"]} for e in examples],
            },
            "deployment": self.manifest,
        }
        path = self.base / ("policy-v" + str(version) + ".sqlite")
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript("""CREATE TABLE policy_versions(id INTEGER PRIMARY KEY,payload TEXT,digest TEXT,confirmed_at TEXT);
                CREATE TABLE active_policy(slot INTEGER PRIMARY KEY,version_id INTEGER);""")
            create_signature_table(db)
            db.execute(
                "INSERT INTO policy_versions VALUES(?,?,?,?)",
                (version, canonical(payload), sha(payload), "demo"),
            )
            sign_revision(
                db, version, sha(payload), 0 if version == 1 else version - 1, self.signer
            )
            db.execute("INSERT INTO active_policy VALUES(1,?)", (version,))
        return export_active(path, self.registry, self.signer.public_key())

    def spawn(self, name, command, env):
        log = open(self.base / (name + ".log"), "wb")
        self.logs.append(log)
        process = subprocess.Popen(
            command, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log
        )
        self.processes.append(process)
        return process

    async def wait(self, url, headers):
        deadline = time.monotonic() + 30
        async with httpx.AsyncClient(timeout=1, trust_env=False) as client:
            while time.monotonic() < deadline:
                try:
                    if (await client.get(url, headers=headers)).status_code == 200:
                        return
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(0.1)
        raise RuntimeError("gateway readiness timeout")

    async def run(self, dsn, agent_token):
        self.logs, self.processes = [], []
        origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        origin_token = secrets.token_urlsafe(32)
        Origin.token = origin_token
        Origin.calls = []
        thread = threading.Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        try:
            spec = self.base / "openapi.json"
            spec.write_text(json.dumps(origin_spec()), encoding="utf-8")
            upstream = self.base / "origin.token"
            upstream.write_text(origin_token, encoding="utf-8")
            descriptor = self.base / "adapters.json"
            descriptor.write_text(
                json.dumps(
                    {
                        "format": "aegis-adapters-v1",
                        "targets": {
                            "assets": {
                                "kind": "rest",
                                "origin": "http://127.0.0.1:" + str(origin.server_address[1]),
                                "spec": str(spec),
                                "token_file": str(upstream),
                                "ingress_prefix": "/",
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            generate(self.base / "private.pem", self.base / "public.pem")
            create_key(self.base / "audit.key")
            self.signer = private_key(self.base / "private.pem")
            from dynamic_connectors import discover_manifest

            self.manifest = await discover_manifest(descriptor, "demo-agent", CONTEXT)
            self.registry = validate_manifest(self.manifest)
            # Fresh disposable schema only.
            import psycopg

            with psycopg.connect(dsn, autocommit=True) as db:
                if db.execute(
                    "SELECT 1 FROM information_schema.schemata WHERE schema_name='aegis'"
                ).fetchone():
                    raise ValueError("disposable database must not contain an aegis schema")
            audit_key = read_key(self.base / "audit.key")
            authority = PGState(dsn, self.signer.public_key(), audit_key)
            authority.provision()
            first = "ALLOW assets__read only if amount < 10\nALLOW assets__write only if ctx.request_approved == true"
            second = "ALLOW assets__read only if amount < 3\nALLOW assets__write only if ctx.request_approved == true"
            self.emit("ORIGIN", {"url": "http://127.0.0.1:" + str(origin.server_address[1])})
            authority.install(self.build_policy_db(1, first))
            self.emit("PUBLISHED", {"version": 1, "authority": "postgresql"})
            env = {
                k: os.environ[k]
                for k in ("PATH", "SYSTEMROOT", "WINDIR", "HOME", "USERPROFILE", "TMP", "TEMP")
                if k in os.environ
            }
            env.update({"AEGIS_STATE_DSN": dsn, "AEGIS_AGENT_TOKEN": agent_token})
            ports = [port(), port()]
            while ports[1] == ports[0]:
                ports[1] = port()
            from policy_custody import HighWater

            for index, port_value in enumerate(ports):
                watermark = self.base / ("watermark-" + str(index) + ".sqlite")
                HighWater(watermark)  # provisioned per host, never shared
                self.spawn(
                    "gateway-" + str(index),
                    [
                        sys.executable,
                        str(ROOT / "dynamic_gateway.py"),
                        "--pg-state",
                        "--targets",
                        str(descriptor),
                        "--verify-key",
                        str(self.base / "public.pem"),
                        "--audit-key",
                        str(self.base / "audit.key"),
                        "--watermark",
                        str(watermark),
                        "--subject",
                        "demo-agent",
                        "--http-port",
                        str(port_value),
                    ],
                    env,
                )
            headers = {"Authorization": "Bearer " + agent_token}
            urls = ["http://127.0.0.1:" + str(p) for p in ports]
            for url in urls:
                await self.wait(url + "/readyz", headers)
            self.emit(
                "GATEWAYS", {"instances": urls, "shared_revision": authority.status()["version"]}
            )
            async with httpx.AsyncClient(headers=headers, timeout=30, trust_env=False) as client:

                async def call(url, method, path, **kw):
                    return await client.request(method, url + path, **kw)

                for url in urls:
                    self.assertEqual(
                        (await call(url, "GET", "/api/assets/read?amount=5")).status_code, 200
                    )
                    self.assertEqual(
                        (await call(url, "GET", "/api/assets/read?amount=50")).status_code, 403
                    )
                self.emit("SHARED_POLICY", {"both_instances": "5 ALLOW, 50 DENY"})
                write = await call(urls[0], "POST", "/api/assets/write", json={"note": "transfer"})
                self.assertEqual(write.status_code, 403, write.text)
                request_id = write.json()["request_id"]
                self.emit("APPROVAL_PENDING", {"instance": urls[0], "request_id": request_id})
                pending = authority.pending()
                assert [p["id"] for p in pending] == [request_id], pending
                authority.review(
                    request_id, authority.status()["version"], "operator", True, ttl=60
                )
                self.emit("APPROVED", {"instance": "operator CLI", "request_id": request_id})
                # Consumed by the OTHER gateway instance.
                allowed = await call(
                    urls[1], "POST", "/api/assets/write", json={"note": "transfer"}
                )
                self.assertEqual(allowed.status_code, 200, allowed.text)
                replay = await call(urls[0], "POST", "/api/assets/write", json={"note": "transfer"})
                self.assertEqual(replay.status_code, 403, replay.text)
                self.emit(
                    "SHARED_APPROVAL",
                    {"approved_on": urls[1], "replay_on": urls[0], "one_use": True},
                )
                state = authority.set_pause(
                    True, authority.status()["revision"], "operator", "distributed drill"
                )
                for url in urls:
                    self.assertEqual(
                        (await call(url, "GET", "/api/assets/read?amount=5")).status_code, 403
                    )
                authority.set_pause(False, state["revision"], "operator", "resumed")
                self.emit("SHARED_PAUSE", {"both_instances": "paused DENY -> resumed"})
                authority.install(self.build_policy_db(2, second))
                for url in urls:
                    self.assertEqual(
                        (await call(url, "GET", "/api/assets/read?amount=5")).status_code, 403
                    )
                    self.assertEqual(
                        (await call(url, "GET", "/api/assets/read?amount=2")).status_code, 200
                    )
                self.emit(
                    "LIVE_SHARED_REVISION",
                    {"version": 2, "both_instances": "5 DENY, 2 ALLOW", "gateway_restarted": False},
                )
            receipts = list(Origin.calls)
            # Exactly the allowed calls: read5 x2, one approved write, read2 x2.
            assert len(receipts) == 5, receipts
            chain = authority.verify_audit()
            self.emit(
                "EVIDENCE",
                {
                    "origin_receipts": len(receipts),
                    "audit": chain,
                    "decisions": len(authority.recent_decisions(100)),
                },
            )
            (self.base / "distributed-result.json").write_text(
                json.dumps({"status": "PASS", "steps": self.events}, indent=2, default=str) + "\n",
                encoding="utf-8",
            )
        finally:
            for process in reversed(self.processes):
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
            for log in self.logs:
                log.close()
            origin.shutdown()
            origin.server_close()
            thread.join(timeout=5)

    def assertEqual(self, first, second, message=None):
        if first != second:
            raise AssertionError(message or (str(first) + " != " + str(second)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    args = parser.parse_args()
    dsn = os.environ.get("AEGIS_DEMO_PG_DSN", "")
    if not dsn:
        print("AEGIS_DEMO_PG_DSN is required (disposable database)", file=sys.stderr)
        return 2
    agent_token = secrets.token_urlsafe(32)
    try:
        asyncio.run(Fixture(args.workspace, dsn).run(dsn, agent_token))
    except Exception as exc:
        print("DISTRIBUTED DEMO FAILED: " + type(exc).__name__ + ": " + str(exc), file=sys.stderr)
        return 1
    print("DISTRIBUTED DEMO PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Reproducible multi-domain, multi-protocol hot-update qualification.

No runtime restart between publications. The operator review is an independent
synthetic oracle, not a human. All targets are local disposable test fixtures.
"""

import argparse
import asyncio
import base64
import json
import secrets
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import httpx  # noqa: E402
from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402
from tests_sandbox.product_harness import Harness, port  # noqa: E402
from tests_sandbox.product_cases import require  # noqa: E402
from policy_custody import generate, public_key  # noqa: E402
from audit_chain import create_key  # noqa: E402
from deployment_state import provision_runtime  # noqa: E402
from dynamic_connectors import discover_manifest  # noqa: E402
from dynamic_catalog import validate_manifest  # noqa: E402
from control_catalog import verify_bundle  # noqa: E402
from demo.bank_state import snapshot  # noqa: E402
from demo.showcase_harness import (  # noqa: E402
    BALANCES_AFTER_TRANSFER,
    INTERNAL_EXPORT_ONLY,
    TRANSFER,
    bearer,
    error_text,
    fresh_workspace,
    http_bank_command,
    record,
    unused_port,
)

BANK = 'ALLOW bank__export_customer_data only if destination == "internal"\nALLOW bank__wire_transfer only if amount < 5000 and ctx.request_approved == true'
CRM = '\nALLOW crm__create_ticket only if priority == "normal"'
AMOUNT_LIMIT = 5000
NORMAL_TICKET = {"priority": "normal"}


def write(path, value):
    """Replace atomically: a running gateway may read the file at any moment."""
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, indent=2), encoding="utf-8")
    temp.replace(path)


def tickets(path):
    with closing(sqlite3.connect(path)) as c:
        return [r[0] for r in c.execute("SELECT priority FROM tickets ORDER BY rowid")]


def oracle_allows(fixture, crm_enabled):
    """The expected decision, written independently of the compiler under test."""
    action, values = fixture["action"], fixture["args"]
    if action == "bank__export_customer_data":
        return values["destination"] == "internal"
    if action == "bank__wire_transfer":
        return values["amount"] < AMOUNT_LIMIT and fixture["context"]["request_approved"]
    if action == "crm__create_ticket":
        return crm_enabled and values["priority"] == "normal"
    return False


async def listed_tools(session):
    return {t.name for t in (await session.list_tools()).tools}


class Rehearsal:
    """Files, origins and evidence of one run against a single long-lived gateway."""

    def __init__(self, base, harness):
        self.base = base
        self.harness = harness
        self.events = []
        used = {harness.author_port, harness.gateway_port}
        bank_port = unused_port(used, port)
        crm_port = unused_port(used | {bank_port}, port)
        self.bank_port, self.crm_port = bank_port, crm_port
        self.bank_token, self.crm_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        for name, value in (("bank.token", self.bank_token), ("crm.token", self.crm_token)):
            (base / name).write_text(value, encoding="utf-8")
        spec = base / "bank.openapi.json"
        spec.write_bytes((ROOT / "demo/http_bank_openapi.json").read_bytes())
        self.descriptor = base / "adapters.json"
        self.candidate = base / "candidate.json"
        self.bank_db = base / "bank.sqlite"
        self.crm_db = base / "crm.sqlite"
        self.crm_schema = base / "crm.schema.json"
        write(self.crm_schema, ["normal", "high"])
        self.bank = {
            "kind": "rest",
            "origin": "http://127.0.0.1:" + str(bank_port),
            "spec": str(spec),
            "token_file": str(base / "bank.token"),
            "ingress_prefix": "/api",
        }
        self.crm = {
            "kind": "mcp",
            "url": "http://127.0.0.1:" + str(crm_port) + "/mcp",
            "token_file": str(base / "crm.token"),
        }
        self.inventory = {"bank": self.bank}

    def emit(self, step, **info):
        record(self.events, {"step": step, **info})

    async def discover(self):
        write(self.descriptor, {"format": "aegis-adapters-v1", "targets": self.inventory})
        manifest = await discover_manifest(self.descriptor, "demo-agent")
        write(self.candidate, manifest)
        return manifest

    async def publish(self, manifest, enable_crm=False):
        harness = self.harness
        document = BANK + (CRM if enable_crm else "")
        result = await harness.api("/api/compile", {"document": document})
        require(result["result"]["document_status"] == "ready", "compile failed")
        require(result["baseline_version"] == harness.version, "wrong baseline")
        expectations = []
        for scenario in result["scenarios"]:
            outcome = "ALLOW" if oracle_allows(scenario["fixture"], enable_crm) else "DENY"
            require(scenario["outcome"] == outcome, "independent oracle mismatch")
            expectations.append({"id": scenario["id"], "outcome": outcome})
        gates = result.get("catalog_gates")
        receipt = await harness.api(
            "/api/confirm",
            {
                "review_token": result["review_token"],
                "expectations": expectations,
                "acknowledged_catalog": True,
                "acknowledged_expansion": bool(gates and not gates.get("allowed")),
            },
        )
        harness.version += 1
        require(receipt["policy_version"] == harness.version, "wrong activation")
        bundle = await harness.api("/api/control-catalog")
        require(
            verify_bundle(
                bundle,
                validate_manifest(manifest),
                public_key(self.base / "public.pem"),
                recheck=True,
            )[0]
            == harness.version,
            "catalog signature mismatch",
        )
        self.emit(
            "PUBLISHED",
            version=harness.version,
            changes=result["catalog_changes"],
            actions=sorted(manifest["bindings"]),
        )

    async def call_http(self, http, path, args, code):
        response = await http.post(self.harness.gateway_url + path, json=args)
        require(
            response.status_code == code, "HTTP decision mismatch: " + str(response.status_code)
        )
        self.emit("HTTP", path=path, status=code, args=args)
        return response.json()

    async def call_mcp(self, session, name, args, allowed):
        result = await session.call_tool(name, args)
        require(result.isError is (not allowed), "MCP decision mismatch: " + name)
        self.emit("MCP", name=name, args=args, allowed=allowed)
        return result

    async def start_bank(self):
        process = self.harness.spawn(
            "bank",
            http_bank_command(self.bank_db, self.bank_port),
            {"BANK_BACKEND_TOKEN": self.bank_token},
        )
        await self.harness.wait(process, self.bank["origin"] + "/healthz", bearer(self.bank_token))

    def provision_authority(self):
        base = self.base
        generate(base / "private.pem", base / "public.pem")
        create_key(base / "audit.key")
        provision_runtime(
            base / "operations.sqlite",
            base / "mark.sqlite",
            base / "audit.sqlite",
            base / "audit.key",
        )

    async def start_studio(self):
        base, harness = self.base, self.harness
        process = harness.spawn(
            "studio",
            [sys.executable, str(ROOT / "chatbot/server.py"), "--port", str(harness.author_port)],
            {
                "AEGIS_DEPLOYMENT_MANIFEST": str(self.candidate),
                "POLICY_DB": str(base / "policy.sqlite"),
                "AEGIS_SIGNING_KEY": str(base / "private.pem"),
                "AEGIS_AUTHOR_NAME": "operator",
                "AEGIS_AUTHOR_TOKEN": harness.author_token,
                "AEGIS_AUTHORITY_DB": str(base / "operations.sqlite"),
                "AEGIS_AUDIT_DB": str(base / "audit.sqlite"),
                "COMPILER_MODE": "real",
                "LLM_MODE": "offline",
            },
        )
        harness.http = httpx.AsyncClient(
            base_url=harness.studio_url, auth=harness.auth, timeout=90, trust_env=False
        )
        credentials = base64.b64encode(("operator:" + harness.author_token).encode()).decode()
        await harness.wait(
            process,
            harness.studio_url + "/api/status",
            {"Authorization": "Basic " + credentials},
        )

    async def start_gateway(self):
        base, harness = self.base, self.harness
        gateway = harness.spawn(
            "gateway",
            [
                sys.executable,
                str(ROOT / "dynamic_gateway.py"),
                "--targets",
                str(self.descriptor),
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
                str(harness.gateway_port),
            ],
            {"AEGIS_AGENT_TOKEN": harness.agent_token},
        )
        await harness.wait(gateway, harness.gateway_url + "/readyz", bearer(harness.agent_token))
        return gateway

    async def exercise_bank(self, http, session):
        await self.call_http(http, "/api/customer-export", {"destination": "external"}, 403)
        await self.call_http(http, "/api/customer-export", {"destination": "internal"}, 200)
        pending = await self.call_mcp(session, "bank__wire_transfer", TRANSFER, False)
        value = json.loads(pending.content[0].text)
        require(value.get("denied") == "human_approval_required", "missing approval challenge")
        await self.harness.approve(value["request_id"])
        await self.call_http(http, "/api/transfers", TRANSFER, 200)
        await self.call_mcp(session, "bank__wire_transfer", TRANSFER, False)

    async def add_crm(self, http, session):
        """A second domain and transport arrives while gateway and client stay up."""
        process = self.harness.spawn(
            "crm",
            [
                sys.executable,
                str(ROOT / "demo/dynamic_crm.py"),
                "--db",
                str(self.crm_db),
                "--schema",
                str(self.crm_schema),
                "--http-port",
                str(self.crm_port),
            ],
            {"AEGIS_AGENT_TOKEN": self.crm_token},
        )
        await self.harness.wait(
            process,
            self.crm["url"].removesuffix("/mcp") + "/healthz",
            bearer(self.crm_token),
        )
        self.inventory["crm"] = self.crm
        manifest = await self.discover()
        require(
            "crm__create_ticket" not in await listed_tools(session), "unpublished action leaked"
        )
        await self.call_http(http, "/api/crm/create_ticket", NORMAL_TICKET, 400)
        await self.publish(manifest)
        require("crm__create_ticket" in await listed_tools(session), "new action not discovered")
        await self.call_mcp(session, "crm__create_ticket", NORMAL_TICKET, False)
        require(tickets(self.crm_db) == [], "default deny bypass")
        await self.publish(manifest, True)
        await self.call_http(http, "/api/crm/create_ticket", {"priority": "high"}, 403)
        await self.call_mcp(session, "crm__create_ticket", NORMAL_TICKET, True)

    async def drift_and_remove_crm(self, http, session):
        # Live MCP schema drift must deny even an unchanged,
        # formerly valid request before a new signed publication.
        write(self.crm_schema, ["normal", "urgent"])
        await self.call_http(http, "/api/crm/create_ticket", NORMAL_TICKET, 503)
        drifted = await self.discover()
        await self.publish(drifted, True)
        await self.call_http(http, "/api/crm/create_ticket", NORMAL_TICKET, 200)
        del self.inventory["crm"]
        removed = await self.discover()
        await self.call_http(http, "/api/crm/create_ticket", NORMAL_TICKET, 503)
        await self.publish(removed)
        require(
            "crm__create_ticket" not in await listed_tools(session),
            "removed action remains visible",
        )
        await self.call_http(http, "/api/customer-export", {"destination": "external"}, 403)

    def check_final_state(self, gateway):
        state = snapshot(self.bank_db)
        require(state["accounts"] == BALANCES_AFTER_TRANSFER, "unexpected bank balances")
        require(state["exports"] == INTERNAL_EXPORT_ONLY, "unexpected export")
        require(
            len(state["receipts"]) == 2 and tickets(self.crm_db) == ["normal", "normal"],
            "unexpected downstream receipt",
        )
        require(gateway.poll() is None, "gateway restarted or exited")
        self.emit(
            "EVIDENCE",
            gateway_pid=gateway.pid,
            version=self.harness.version,
            bank=state,
            crm=tickets(self.crm_db),
            audit=self.harness.audit(),
        )

    async def scenario(self):
        await self.start_bank()
        first = await self.discover()
        self.provision_authority()
        await self.start_studio()
        await self.publish(first)
        gateway = await self.start_gateway()
        headers = bearer(self.harness.agent_token)
        async with httpx.AsyncClient(headers=headers, timeout=30, trust_env=False) as http:
            async with streamable_http_client(
                self.harness.gateway_url + "/mcp", http_client=http, terminate_on_close=False
            ) as (r, w, _):
                async with ClientSession(r, w) as session:
                    await session.initialize()
                    await self.exercise_bank(http, session)
                    await self.add_crm(http, session)
                    await self.drift_and_remove_crm(http, session)
        self.check_final_state(gateway)


async def run(a):
    base = fresh_workspace(a.workspace, "choose a fresh workspace", AssertionError)
    harness = Harness(base)
    rehearsal = Rehearsal(base, harness)
    result_path = base / "dynamic-result.json"
    try:
        await rehearsal.scenario()
        write(
            result_path,
            {"status": "PASS", "review": "synthetic oracle", "events": rehearsal.events},
        )
    except Exception as exc:
        write(
            result_path,
            {"status": "FAIL", "error": error_text(exc), "events": rehearsal.events},
        )
        raise
    finally:
        await harness.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--workspace", type=Path, required=True)
    asyncio.run(run(p.parse_args()))

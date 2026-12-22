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
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from tests_sandbox.product_harness import Harness, port
from tests_sandbox.product_cases import require
from policy_custody import generate, public_key
from audit_chain import create_key
from deployment_state import provision_runtime
from dynamic_connectors import discover_manifest
from dynamic_catalog import validate_manifest
from control_catalog import verify_bundle
from demo.bank_state import snapshot

BANK = 'ALLOW bank__export_customer_data only if destination == "internal"\nALLOW bank__wire_transfer only if amount < 5000 and ctx.request_approved == true'
CRM = '\nALLOW crm__create_ticket only if priority == "normal"'


def write(path, value):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, indent=2), encoding="utf-8")
    temp.replace(path)


def tickets(path):
    with closing(sqlite3.connect(path)) as c:
        return [r[0] for r in c.execute("SELECT priority FROM tickets ORDER BY rowid")]


async def run(a):
    base = a.workspace.resolve()
    require(not base.exists(), "choose a fresh workspace")
    base.mkdir(mode=0o700, parents=True)
    h = Harness(base)
    events = []

    def emit(step, **info):
        row = {"step": step, **info}
        events.append(row)
        print(json.dumps(row), flush=True)

    def new_port(used):
        p = port()
        while p in used:
            p = port()
        used.add(p)
        return p

    used = {h.author_port, h.gateway_port}
    bank_port, crm_port = new_port(used), new_port(used)
    bank_token, crm_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    for name, value in (("bank.token", bank_token), ("crm.token", crm_token)):
        (base / name).write_text(value, encoding="utf-8")
    spec = base / "bank.openapi.json"
    spec.write_bytes((ROOT / "demo/http_bank_openapi.json").read_bytes())
    descriptor = base / "adapters.json"
    candidate = base / "candidate.json"
    bank_db = base / "bank.sqlite"
    crm_db = base / "crm.sqlite"
    crm_schema = base / "crm.schema.json"
    write(crm_schema, ["normal", "high"])
    bank = {
        "kind": "rest",
        "origin": "http://127.0.0.1:" + str(bank_port),
        "spec": str(spec),
        "token_file": str(base / "bank.token"),
        "ingress_prefix": "/api",
    }
    crm = {
        "kind": "mcp",
        "url": "http://127.0.0.1:" + str(crm_port) + "/mcp",
        "token_file": str(base / "crm.token"),
    }
    inventory = {"bank": bank}

    async def discover():
        write(descriptor, {"format": "aegis-adapters-v1", "targets": inventory})
        m = await discover_manifest(descriptor, "demo-agent")
        write(candidate, m)
        return m

    async def publish(m, enable_crm=False):
        result = await h.api("/api/compile", {"document": BANK + (CRM if enable_crm else "")})
        require(result["result"]["document_status"] == "ready", "compile failed")
        require(result["baseline_version"] == h.version, "wrong baseline")
        expectations = []
        for e in result["scenarios"]:
            f = e["fixture"]
            n = f["action"]
            values = f["args"]
            allowed = (
                values["destination"] == "internal"
                if n == "bank__export_customer_data"
                else values["amount"] < 5000 and f["context"]["request_approved"]
                if n == "bank__wire_transfer"
                else enable_crm and values["priority"] == "normal"
                if n == "crm__create_ticket"
                else False
            )
            outcome = "ALLOW" if allowed else "DENY"
            require(e["outcome"] == outcome, "independent oracle mismatch")
            expectations.append({"id": e["id"], "outcome": outcome})
        gates = result.get("catalog_gates")
        receipt = await h.api(
            "/api/confirm",
            {
                "review_token": result["review_token"],
                "expectations": expectations,
                "acknowledged_catalog": True,
                "acknowledged_expansion": bool(gates and not gates.get("allowed")),
            },
        )
        h.version += 1
        require(receipt["policy_version"] == h.version, "wrong activation")
        bundle = await h.api("/api/control-catalog")
        require(
            verify_bundle(
                bundle, validate_manifest(m), public_key(base / "public.pem"), recheck=True
            )[0]
            == h.version,
            "catalog signature mismatch",
        )
        emit(
            "PUBLISHED",
            version=h.version,
            changes=result["catalog_changes"],
            actions=sorted(m["bindings"]),
        )

    async def call_http(http, path, args, code):
        r = await http.post(h.gateway_url + path, json=args)
        require(r.status_code == code, "HTTP decision mismatch: " + str(r.status_code))
        emit("HTTP", path=path, status=code, args=args)
        return r.json()

    async def call_mcp(session, name, args, allowed):
        r = await session.call_tool(name, args)
        require(r.isError is (not allowed), "MCP decision mismatch: " + name)
        emit("MCP", name=name, args=args, allowed=allowed)
        return r

    try:
        p = h.spawn(
            "bank",
            [
                sys.executable,
                str(ROOT / "demo/http_bank.py"),
                "--db",
                str(bank_db),
                "--port",
                str(bank_port),
            ],
            {"BANK_BACKEND_TOKEN": bank_token},
        )
        await h.wait(p, bank["origin"] + "/healthz", {"Authorization": "Bearer " + bank_token})
        first = await discover()
        generate(base / "private.pem", base / "public.pem")
        create_key(base / "audit.key")
        provision_runtime(
            base / "operations.sqlite",
            base / "mark.sqlite",
            base / "audit.sqlite",
            base / "audit.key",
        )
        p = h.spawn(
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
        h.http = httpx.AsyncClient(base_url=h.studio_url, auth=h.auth, timeout=90, trust_env=False)
        await h.wait(
            p,
            h.studio_url + "/api/status",
            {
                "Authorization": "Basic "
                + base64.b64encode(("operator:" + h.author_token).encode()).decode()
            },
        )
        await publish(first)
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
        bearer = {"Authorization": "Bearer " + h.agent_token}
        await h.wait(gateway, h.gateway_url + "/readyz", bearer)
        async with httpx.AsyncClient(headers=bearer, timeout=30, trust_env=False) as http:
            async with streamable_http_client(
                h.gateway_url + "/mcp", http_client=http, terminate_on_close=False
            ) as (r, w, _):
                async with ClientSession(r, w) as session:
                    await session.initialize()
                    await call_http(http, "/api/customer-export", {"destination": "external"}, 403)
                    await call_http(http, "/api/customer-export", {"destination": "internal"}, 200)
                    transfer = {"recipient_id": "demo-recipient", "amount": 4000}
                    pending = await call_mcp(session, "bank__wire_transfer", transfer, False)
                    value = json.loads(pending.content[0].text)
                    require(
                        value.get("denied") == "human_approval_required",
                        "missing approval challenge",
                    )
                    await h.approve(value["request_id"])
                    await call_http(http, "/api/transfers", transfer, 200)
                    await call_mcp(session, "bank__wire_transfer", transfer, False)
                    # A second domain and transport is added while the original
                    # gateway and client session remain running.
                    p = h.spawn(
                        "crm",
                        [
                            sys.executable,
                            str(ROOT / "demo/dynamic_crm.py"),
                            "--db",
                            str(crm_db),
                            "--schema",
                            str(crm_schema),
                            "--http-port",
                            str(crm_port),
                        ],
                        {"AEGIS_AGENT_TOKEN": crm_token},
                    )
                    await h.wait(
                        p,
                        crm["url"].removesuffix("/mcp") + "/healthz",
                        {"Authorization": "Bearer " + crm_token},
                    )
                    inventory["crm"] = crm
                    second = await discover()
                    require(
                        "crm__create_ticket"
                        not in {t.name for t in (await session.list_tools()).tools},
                        "unpublished action leaked",
                    )
                    await call_http(http, "/api/crm/create_ticket", {"priority": "normal"}, 400)
                    await publish(second)
                    require(
                        "crm__create_ticket"
                        in {t.name for t in (await session.list_tools()).tools},
                        "new action not discovered",
                    )
                    await call_mcp(session, "crm__create_ticket", {"priority": "normal"}, False)
                    require(tickets(crm_db) == [], "default deny bypass")
                    await publish(second, True)
                    await call_http(http, "/api/crm/create_ticket", {"priority": "high"}, 403)
                    await call_mcp(session, "crm__create_ticket", {"priority": "normal"}, True)
                    # Live MCP schema drift must deny even an unchanged,
                    # formerly valid request before a new signed publication.
                    write(crm_schema, ["normal", "urgent"])
                    await call_http(http, "/api/crm/create_ticket", {"priority": "normal"}, 503)
                    third = await discover()
                    await publish(third, True)
                    await call_http(http, "/api/crm/create_ticket", {"priority": "normal"}, 200)
                    del inventory["crm"]
                    fourth = await discover()
                    await call_http(http, "/api/crm/create_ticket", {"priority": "normal"}, 503)
                    await publish(fourth)
                    require(
                        "crm__create_ticket"
                        not in {t.name for t in (await session.list_tools()).tools},
                        "removed action remains visible",
                    )
                    await call_http(http, "/api/customer-export", {"destination": "external"}, 403)
        state = snapshot(bank_db)
        require(
            state["accounts"] == {"bank-demo": 16000, "demo-recipient": 4000},
            "unexpected bank balances",
        )
        require(
            state["exports"] == [{"destination": "internal", "record_count": 3}],
            "unexpected export",
        )
        require(
            len(state["receipts"]) == 2 and tickets(crm_db) == ["normal", "normal"],
            "unexpected downstream receipt",
        )
        require(gateway.poll() is None, "gateway restarted or exited")
        emit(
            "EVIDENCE",
            gateway_pid=gateway.pid,
            version=h.version,
            bank=state,
            crm=tickets(crm_db),
            audit=h.audit(),
        )
        write(
            base / "dynamic-result.json",
            {"status": "PASS", "review": "synthetic oracle", "events": events},
        )
    except Exception as exc:
        write(
            base / "dynamic-result.json",
            {"status": "FAIL", "error": type(exc).__name__ + ": " + str(exc), "events": events},
        )
        raise
    finally:
        await h.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--workspace", type=Path, required=True)
    asyncio.run(run(p.parse_args()))

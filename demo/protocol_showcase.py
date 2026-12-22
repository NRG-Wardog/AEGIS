"""Full acceptance demonstration for portable catalog + single MCP/REST gate.

All state is synthetic. Automated scenario review is explicitly an oracle,
not a real human. No model provider required. The UI can be used in guided mode.
"""

import argparse
import asyncio
import json
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import httpx  # noqa: E402
from tests_sandbox.bank_harness import BankHarness, bank_policy  # noqa: E402
from tests_sandbox.product_harness import port  # noqa: E402
from tests_sandbox.product_cases import require  # noqa: E402
from rest_registry import read_spec  # noqa: E402
from generic_policy import read_registry  # noqa: E402
from policy_custody import public_key  # noqa: E402
from control_catalog import install, verify_bundle  # noqa: E402
from demo.bank_state import snapshot  # noqa: E402
from demo.showcase_harness import (  # noqa: E402
    BALANCES_AFTER_TRANSFER,
    INTERNAL_EXPORT_ONLY,
    TRANSFER,
    adopt_studio_publication,
    bearer,
    error_text,
    fresh_workspace,
    http_bank_command,
    record,
    unused_port,
    write_json,
)


class ProtocolHarness(BankHarness):
    def __init__(self, base):
        super().__init__(base)
        self.backend_port = unused_port((self.author_port, self.gateway_port), port)
        self.origin = "http://127.0.0.1:" + str(self.backend_port)
        self.backend_token = secrets.token_urlsafe(32)
        self.spec = ROOT / "demo/http_bank_openapi.json"
        self.deployment = self.base / "deployed.sqlite"

    async def discover_actions(self):
        p = self.spawn(
            "bank-http",
            http_bank_command(self.base / "receipts.sqlite", self.backend_port),
            {"BANK_BACKEND_TOKEN": self.backend_token},
        )
        await self.wait(p, self.origin + "/healthz", bearer(self.backend_token))
        return read_spec(self.spec, self.origin)[0]["tools"]

    async def start_gateway(self):
        p = self.spawn(
            "gateway",
            [
                sys.executable,
                str(ROOT / "generic_rest_gateway.py"),
                "--spec",
                str(self.spec),
                "--backend",
                self.origin,
                "--subject",
                "demo-agent",
                "--registry",
                str(self.base / "registry.json"),
                "--db",
                str(self.deployment),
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
                "--http-port",
                str(self.gateway_port),
            ],
            {"AEGIS_AGENT_TOKEN": self.agent_token, "AEGIS_HTTP_BACKEND_TOKEN": self.backend_token},
        )
        await self.wait(p, self.gateway_url + "/readyz", bearer(self.agent_token))

    async def deploy(self):
        bundle = await self.api("/api/control-catalog")
        key = public_key(self.base / "public.pem")
        reg = read_registry(self.base / "registry.json")
        require(
            verify_bundle(bundle, reg, key, recheck=True)[0] == self.version,
            "unexpected exported catalog",
        )
        target = self.base / ("controls-v" + str(self.version) + ".json")
        with target.open("x", encoding="utf-8") as f:
            json.dump(bundle, f, indent=2)
        require(
            install(bundle, self.deployment, reg, key) == self.version,
            "deployment version mismatch",
        )
        return bundle


async def run(a):
    base = fresh_workspace(a.workspace, "choose a fresh workspace")
    h = ProtocolHarness(base)
    receipts_db = base / "receipts.sqlite"
    result_path = base / "protocol-result.json"
    events = []

    def emit(step, **data):
        record(events, {"step": step, **data}, ensure_ascii=False)

    async def publish(limit, destination):
        if a.guided:
            doc = bank_policy(limit, destination)
            print("Paste into Studio, compile, review and publish:\n" + doc, flush=True)
            await asyncio.to_thread(input, "Press Enter after publish: ")
            adopt_studio_publication(
                h, base, doc, "unexpected approved policy", "unexpected approved policy"
            )
        else:
            await h.publish(limit, destination)
        bundle = await h.deploy()
        emit("CATALOG_DEPLOYED", version=h.version, controls=bundle["catalog"]["controls"])

    async def http_call(client, path, args, status):
        before = snapshot(receipts_db)
        response = await client.post(h.gateway_url + path, json=args)
        after = snapshot(receipts_db)
        emit(
            "HTTP",
            path=path,
            args=args,
            status=response.status_code,
            response=response.json(),
            before=before,
            after=after,
        )
        require(response.status_code == status, "unexpected HTTP authorization result")
        if status != 200:
            require(before == after, "denied HTTP call changed bank state")
        return response.json()

    async def blocked_mcp_transfer(session, failure):
        """An MCP transfer that must ask for approval and leave the bank untouched."""
        before = snapshot(receipts_db)
        result = await h.call(session, "wire_transfer", TRANSFER, False)
        require(
            result.get("denied") == "human_approval_required" and snapshot(receipts_db) == before,
            failure,
        )
        return result

    async def exercise_both_protocols(http):
        await http_call(http, "/api/customer-export", {"destination": "external"}, 403)
        await http_call(http, "/api/customer-export", {"destination": "internal"}, 200)
        # Client must not be able to assert the approval context.
        await http_call(http, "/api/transfers", {**TRANSFER, "request_approved": True}, 400)
        async with h.client() as mcp:
            pending = await blocked_mcp_transfer(mcp, "MCP pending changed bank state")
            emit("MCP_PENDING", args=TRANSFER, result=pending)
            if a.guided:
                print("Approve exact 4000 transfer in Studio Operations", flush=True)
                await asyncio.to_thread(input, "Press Enter immediately after approval: ")
            else:
                await h.approve(pending["request_id"])
            await http_call(http, "/api/transfers", {**TRANSFER, "amount": 4100}, 403)
            await http_call(http, "/api/transfers", TRANSFER, 200)
            replay = await blocked_mcp_transfer(mcp, "cross-protocol replay reached bank")
            emit("MCP_REPLAY_BLOCKED", result=replay)
            await publish(3000, None)
            await http_call(http, "/api/customer-export", {"destination": "internal"}, 403)
            await h.call(mcp, "wire_transfer", TRANSFER, False)

    try:
        await h.setup()
        print("Studio:", h.studio_url, "operator", h.author_token, flush=True)
        await publish(5000, "internal")
        await h.start_gateway()
        async with httpx.AsyncClient(
            headers=bearer(h.agent_token), timeout=20, trust_env=False
        ) as http:
            await exercise_both_protocols(http)
        final = snapshot(receipts_db)
        require(final["accounts"] == BALANCES_AFTER_TRANSFER, "wrong final balances")
        require(final["exports"] == INTERNAL_EXPORT_ONLY, "unexpected exports")
        require(len(final["receipts"]) == 2, "unexpected receipts")
        emit("EVIDENCE", state=final, audit=h.audit())
        write_json(
            result_path,
            {
                "status": "PASS",
                "review": "human" if a.guided else "synthetic oracle",
                "events": events,
            },
        )
    except Exception as exc:
        write_json(result_path, {"status": "FAIL", "error": error_text(exc), "events": events})
        raise
    finally:
        await h.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--workspace", required=True, type=Path)
    p.add_argument("--guided", action="store_true")
    asyncio.run(run(p.parse_args()))

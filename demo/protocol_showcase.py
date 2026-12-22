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
import httpx
from tests_sandbox.bank_harness import BankHarness, bank_policy
from tests_sandbox.product_harness import port
from tests_sandbox.product_cases import require
from rest_registry import read_spec
from generic_policy import read_registry
from policy_custody import public_key, read_revision
from generic_store import revision_document
from control_catalog import install, verify_bundle
from demo.bank_state import snapshot


class ProtocolHarness(BankHarness):
    def __init__(self, base):
        super().__init__(base)
        self.backend_port = port()
        while self.backend_port in (self.author_port, self.gateway_port):
            self.backend_port = port()
        self.origin = "http://127.0.0.1:" + str(self.backend_port)
        self.backend_token = secrets.token_urlsafe(32)
        self.spec = ROOT / "demo/http_bank_openapi.json"
        self.deployment = self.base / "deployed.sqlite"

    async def discover_actions(self):
        p = self.spawn(
            "bank-http",
            [
                sys.executable,
                str(ROOT / "demo/http_bank.py"),
                "--db",
                str(self.base / "receipts.sqlite"),
                "--port",
                str(self.backend_port),
            ],
            {"BANK_BACKEND_TOKEN": self.backend_token},
        )
        await self.wait(
            p, self.origin + "/healthz", {"Authorization": "Bearer " + self.backend_token}
        )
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
        await self.wait(
            p, self.gateway_url + "/readyz", {"Authorization": "Bearer " + self.agent_token}
        )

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
    base = a.workspace.resolve()
    if base.exists():
        raise ValueError("choose a fresh workspace")
    base.mkdir(mode=0o700, parents=True)
    h = ProtocolHarness(base)
    events = []

    def emit(step, **data):
        events.append({"step": step, **data})
        print(json.dumps(events[-1], ensure_ascii=False), flush=True)

    async def publish(limit, destination):
        if a.guided:
            doc = bank_policy(limit, destination)
            print("Paste into Studio, compile, review and publish:\n" + doc, flush=True)
            await asyncio.to_thread(input, "Press Enter after publish: ")
            v = read_revision(base / "policy.sqlite")
            require(
                v == h.version + 1
                and revision_document(
                    base / "policy.sqlite", v, public_key(base / "public.pem")
                ).strip()
                == doc.strip(),
                "unexpected approved policy",
            )
            h.version = v
        else:
            await h.publish(limit, destination)
        bundle = await h.deploy()
        emit("CATALOG_DEPLOYED", version=h.version, controls=bundle["catalog"]["controls"])

    async def http_call(client, path, args, status):
        before = snapshot(base / "receipts.sqlite")
        response = await client.post(h.gateway_url + path, json=args)
        after = snapshot(base / "receipts.sqlite")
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

    try:
        await h.setup()
        print("Studio:", h.studio_url, "operator", h.author_token, flush=True)
        await publish(5000, "internal")
        await h.start_gateway()
        transfer = {"recipient_id": "demo-recipient", "amount": 4000}
        async with httpx.AsyncClient(
            headers={"Authorization": "Bearer " + h.agent_token}, timeout=20, trust_env=False
        ) as http:
            await http_call(http, "/api/customer-export", {"destination": "external"}, 403)
            await http_call(http, "/api/customer-export", {"destination": "internal"}, 200)
            # Client must not be able to assert the approval context.
            await http_call(http, "/api/transfers", {**transfer, "request_approved": True}, 400)
            async with h.client() as mcp:
                before = snapshot(base / "receipts.sqlite")
                pending = await h.call(mcp, "wire_transfer", transfer, False)
                require(
                    pending.get("denied") == "human_approval_required"
                    and snapshot(base / "receipts.sqlite") == before,
                    "MCP pending changed bank state",
                )
                emit("MCP_PENDING", args=transfer, result=pending)
                if a.guided:
                    print("Approve exact 4000 transfer in Studio Operations", flush=True)
                    await asyncio.to_thread(input, "Press Enter immediately after approval: ")
                else:
                    await h.approve(pending["request_id"])
                await http_call(http, "/api/transfers", {**transfer, "amount": 4100}, 403)
                await http_call(http, "/api/transfers", transfer, 200)
                before = snapshot(base / "receipts.sqlite")
                replay = await h.call(mcp, "wire_transfer", transfer, False)
                require(
                    replay.get("denied") == "human_approval_required"
                    and snapshot(base / "receipts.sqlite") == before,
                    "cross-protocol replay reached bank",
                )
                emit("MCP_REPLAY_BLOCKED", result=replay)
                await publish(3000, None)
                await http_call(http, "/api/customer-export", {"destination": "internal"}, 403)
                await h.call(mcp, "wire_transfer", transfer, False)
        final = snapshot(base / "receipts.sqlite")
        require(
            final["accounts"] == {"bank-demo": 16000, "demo-recipient": 4000},
            "wrong final balances",
        )
        require(
            final["exports"] == [{"destination": "internal", "record_count": 3}],
            "unexpected exports",
        )
        require(len(final["receipts"]) == 2, "unexpected receipts")
        emit("EVIDENCE", state=final, audit=h.audit())
        (base / "protocol-result.json").write_text(
            json.dumps(
                {
                    "status": "PASS",
                    "review": "human" if a.guided else "synthetic oracle",
                    "events": events,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    except Exception as exc:
        (base / "protocol-result.json").write_text(
            json.dumps(
                {"status": "FAIL", "error": type(exc).__name__ + ": " + str(exc), "events": events},
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        raise
    finally:
        await h.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--workspace", required=True, type=Path)
    p.add_argument("--guided", action="store_true")
    asyncio.run(run(p.parse_args()))

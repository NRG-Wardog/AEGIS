"""Live AEGIS demo. Synthetic retail bank. No actual transfers or customer information. Guided mode uses real human review."""

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests_sandbox.bank_harness import BankHarness as Harness, bank_policy as policy
from tests_sandbox.product_cases import require
from policy_custody import read_revision
from generic_store import revision_document
from policy_custody import public_key


async def run(args):
    base = args.workspace.resolve()
    if base.exists():
        raise ValueError("choose a new demo workspace")
    base.mkdir(mode=0o700, parents=True)
    h = Harness(base)
    events = []

    def event(name, detail):
        row = {"step": name, "detail": detail}
        events.append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)

    async def guided_publish(limit, export):
        expected = policy(limit, export)
        print("\nPaste into Policy Studio:\n" + expected + "\n", flush=True)
        await asyncio.to_thread(
            input, "Review scenarios and publish in Studio, then press Enter here: "
        )
        version = read_revision(base / "policy.sqlite")
        require(version == h.version + 1, "expected exactly one newly approved policy")
        doc = revision_document(base / "policy.sqlite", version, public_key(base / "public.pem"))
        require(doc.strip() == expected.strip(), "unexpected approved policy")
        h.version = version

    try:
        await h.setup()
        print(
            "Studio:",
            h.studio_url,
            "\nUser: operator\nTemporary demo password:",
            h.author_token,
            flush=True,
        )
        event("DISCOVERY", {"tools": list(h.registry["tools"]), "mode": "offline"})
        conflict = await h.api(
            "/api/compile", {"document": "ALLOW export_customer_data\nDENY export_customer_data"}
        )
        require(
            conflict["result"]["document_status"] == "incomplete" and not conflict["review_token"]
        )
        event("CONFLICT_BLOCKED", {"findings": conflict["result"]["policy_findings"]})
        if args.guided:
            print(
                "\nShow the blocked publication in Studio using:\nALLOW export_customer_data\nDENY export_customer_data\n",
                flush=True,
            )
            await asyncio.to_thread(
                input, "Click Check in Studio and show the conflict, then press Enter here: "
            )
        if args.guided:
            await guided_publish(5000, "internal")
        else:
            await h.publish(5000, "internal")
        event(
            "PUBLISHED",
            {
                "version": h.version,
                "review": "human" if args.guided else "synthetic independent oracle",
            },
        )
        await h.start_gateway()
        async with h.client() as session:
            allowed = {"destination": "internal"}
            denied = {"destination": "external"}
            await h.call(session, "export_customer_data", allowed, True)
            await h.call(session, "export_customer_data", denied, False)
            event("DATA_ROUTE", {"internal": "ALLOW", "external": "DENY"})
            amount = {"recipient_id": "demo-recipient", "amount": 4000}
            pending = await h.call(session, "wire_transfer", amount, False)
            require(pending.get("denied") == "human_approval_required")
            event("APPROVAL_PENDING", {"request_id": pending["request_id"], "args": amount})
            if args.guided:
                await asyncio.to_thread(
                    input,
                    "In Operations console, refresh and approve the exact request. Press Enter immediately: ",
                )
            else:
                await h.approve(pending["request_id"])
            changed = await h.call(session, "wire_transfer", dict(amount, amount=4100), False)
            require(
                changed.get("denied") == "human_approval_required",
                "changed in-limit amount must require a separate approval",
            )
            await h.call(session, "wire_transfer", dict(amount, amount=5000), False)
            await h.call(session, "wire_transfer", amount, True)
            await h.call(session, "wire_transfer", amount, False)
            event(
                "ONE_USE",
                {
                    "modified_in_limit_4100": "DENY",
                    "at_limit_5000": "DENY",
                    "approved_4000": "ALLOW",
                    "replay": "DENY",
                },
            )
            if args.guided:
                await guided_publish(3000, None)
            else:
                await h.publish(3000, None)
            await h.call(session, "export_customer_data", allowed, False)
            await h.call(session, "wire_transfer", amount, False)
            event(
                "LIVE_RELOAD",
                {
                    "version": h.version,
                    "previously_allowed_export": "DENY",
                    "gateway_restarted": False,
                },
            )
            # Publish a third policy so the emergency-stop demonstration proves
            # a request would otherwise be allowed.
            if args.guided:
                await guided_publish(3000, "internal")
            else:
                await h.publish(3000, "internal")
            control = (await h.api("/api/operations"))["control"]
            await h.api(
                "/api/operations/pause",
                {"paused": True, "revision": control["revision"], "reason": "Synthetic incident"},
            )
            await h.call(session, "export_customer_data", allowed, False)
            control = (await h.api("/api/operations"))["control"]
            await h.api(
                "/api/operations/pause",
                {"paused": False, "revision": control["revision"], "reason": "Incident resolved"},
            )
            await h.call(session, "export_customer_data", allowed, True)
            event("EMERGENCY_CONTROL", {"paused": "DENY", "resumed": "ALLOW"})
        receipts = h.receipts()
        require(
            receipts
            == [
                ("export_customer_data", allowed),
                ("wire_transfer", amount),
                ("export_customer_data", allowed),
            ],
            "unexpected backend receipts",
        )
        event("EVIDENCE", {"receipts": receipts, "audit": h.audit()})
        (base / "demo-result.json").write_text(
            json.dumps({"status": "PASS", "synthetic": True, "steps": events}, indent=2) + "\n",
            encoding="utf-8",
        )
        if args.guided:
            await asyncio.to_thread(
                input,
                "Demo complete. Inspect the audit/history in Studio; press Enter to stop services: ",
            )
    except Exception as exc:
        (base / "demo-result.json").write_text(
            json.dumps(
                {"status": "FAIL", "error": type(exc).__name__ + ": " + str(exc), "steps": events},
                indent=2,
            ),
            encoding="utf-8",
        )
        raise
    finally:
        await h.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument(
        "--guided", action="store_true", help="human reviews policies and requests in live Studio"
    )
    asyncio.run(run(p.parse_args()))

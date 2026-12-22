"""One-command offline judge demonstration (no API key required).

    python judge_demo.py [--workspace PATH] [--evidence DIR]

Runs the real Policy Studio and MCP gateway against the synthetic bank:
compiles SCENARIO.md's plain-English policies, shows typed IR, shows Z3
rejecting a contradictory policy, publishes a signed revision, executes
allowed and denied requests, prints actual backend receipts and verifies the
HMAC audit chain. Never calls a model.
"""

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from tests_sandbox.bank_harness import BankHarness, bank_oracle, bank_policy  # noqa: E402
from tests_sandbox.product_cases import require  # noqa: E402

TRANSFER_LIMIT = 5000
EXPORT_DESTINATION = "internal"
INTERNAL_EXPORT = {"destination": "internal"}
EXTERNAL_EXPORT = {"destination": "external"}
TRANSFER = {"recipient_id": "demo-recipient", "amount": 4000}


def emit(steps, name, detail):
    row = {"step": name, "detail": detail}
    steps.append(row)
    print(json.dumps(row, ensure_ascii=False, default=str), flush=True)


def show_ir(compiled):
    for rule in compiled["result"]["rules"]:
        result = rule["result"]
        print(
            json.dumps(
                {
                    "id": rule["id"],
                    "source": rule["source"],
                    "status": result["status"],
                    "ir": result.get("ir"),
                    "summary": result.get("summary"),
                },
                ensure_ascii=False,
            ),
            flush=True,
        )


async def _compile_policy(harness, steps):
    """Plain-English policies from SCENARIO.md become typed IR."""
    document = bank_policy(TRANSFER_LIMIT, EXPORT_DESTINATION)
    compiled = await harness.api("/api/compile", {"document": document})
    require(compiled["result"]["document_status"] == "ready", "valid policy did not compile")
    emit(
        steps,
        "COMPILED",
        {"document": document, "status": "ready", "rules": len(compiled["result"]["rules"])},
    )
    show_ir(compiled)
    controls = {
        "document": document,
        "rules": [
            {
                "id": r["id"],
                "source": r["source"],
                "ir": r["result"].get("ir"),
                "summary": r["result"].get("summary"),
            }
            for r in compiled["result"]["rules"]
        ],
    }
    return compiled, controls


async def _check_conflict_blocked(harness, steps):
    """Z3 rejects a contradictory policy before publication."""
    conflict_document = (
        "Customer data may only be exported to internal destinations.\n"
        "Agents must never export customer data."
    )
    conflict = await harness.api("/api/compile", {"document": conflict_document})
    kinds = sorted({finding["kind"] for finding in conflict["result"]["policy_findings"]})
    require(
        conflict["result"]["document_status"] == "incomplete" and not conflict["review_token"],
        "contradictory policy was not blocked",
    )
    require({"contradiction"} <= set(kinds), "Z3 contradiction not reported: " + repr(kinds))
    emit(
        steps,
        "CONFLICT_BLOCKED",
        {"document": conflict_document, "findings": kinds, "published": False},
    )


def _oracle_expectations(compiled):
    """Stand in for the human scenario review with an independently written oracle."""
    expectations = []
    for example in compiled["scenarios"]:
        fixture = example["fixture"]
        permitted = bank_oracle(
            TRANSFER_LIMIT,
            fixture["action"],
            fixture["args"],
            fixture["context"],
            EXPORT_DESTINATION,
        )
        expected = "ALLOW" if permitted else "DENY"
        require(example["outcome"] == expected, "SMT scenario disagrees with independent oracle")
        expectations.append({"id": example["id"], "outcome": expected})
    return expectations


async def _review_and_publish(harness, steps, compiled):
    expectations = _oracle_expectations(compiled)
    receipt = await harness.api(
        "/api/confirm",
        {
            "review_token": compiled["review_token"],
            "expectations": expectations,
            "acknowledged_catalog": True,
        },
    )
    harness.version = receipt["policy_version"]
    emit(
        steps,
        "PUBLISHED",
        {
            "version": harness.version,
            "signed": True,
            "review": "synthetic independent oracle (not a human)",
        },
    )


async def _exercise_gateway(harness, steps):
    """Real requests through the MCP gateway against the bank backend."""
    await harness.start_gateway()
    async with harness.client() as session:
        await harness.call(session, "export_customer_data", INTERNAL_EXPORT, True)
        denied_export = await harness.call(session, "export_customer_data", EXTERNAL_EXPORT, False)
        require(denied_export.get("status") == 403, "external export was not 403")
        pending = await harness.call(session, "wire_transfer", TRANSFER, False)
        require(pending.get("denied") == "human_approval_required", "missing approval challenge")
        await harness.approve(pending["request_id"])
        await harness.call(session, "wire_transfer", TRANSFER, True)
        replay = await harness.call(session, "wire_transfer", TRANSFER, False)
        require(replay.get("status") == 403, "replay was not denied")
    emit(
        steps,
        "REQUESTS",
        {
            "internal_export": "ALLOW",
            "external_export": "DENY 403",
            "unapproved_transfer": "DENY pending",
            "approved_transfer": "ALLOW",
            "replay": "DENY 403",
        },
    )


def _check_receipts(harness, steps):
    """Actual backend receipts: exactly the two authorized effects."""
    receipts = harness.receipts()
    expected = [("export_customer_data", INTERNAL_EXPORT), ("wire_transfer", TRANSFER)]
    require(receipts == expected, "unexpected backend receipts: " + repr(receipts))
    unauthorized = [
        row
        for row in receipts
        if row[1] == EXTERNAL_EXPORT or row[0] not in {name for name, _ in expected}
    ]
    require(not unauthorized, "unauthorized receipt")
    emit(steps, "BACKEND_RECEIPTS", {"receipts": receipts, "unauthorized": 0})
    return receipts


def _check_audit(harness, steps):
    """HMAC audit chain."""
    audit = harness.audit()
    require(audit["events"] > 0, "audit chain empty")
    emit(steps, "AUDIT", {"events": audit["events"], "head": audit["head"], "verified": True})
    return audit


def _write_evidence(evidence, controls, steps, receipts, audit):
    artifacts = {
        "compiled_controls": controls,
        "banking_trace": {"steps": steps},
        "backend_receipts": {"receipts": receipts, "unauthorized": 0},
        "audit_verification": {
            "verified": True,
            **audit,
            "note": "HMAC-authenticated tamper-evident records under key-custody assumptions; "
            "historical completeness requires external checkpoints",
        },
    }
    for name, payload in artifacts.items():
        (evidence / (name.replace("_", "-") + ".json")).write_text(
            json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8"
        )


def _print_limitations():
    print("\nRESIDUAL LIMITATIONS")
    print("- The review above is an automated independent oracle, not a human reviewer.")
    print("- Approval and audit databases are trusted local state; protect their custody.")
    print("- A compromised backend or direct backend credentials bypass the gateway.")
    print("- The supported schema subset is bounded; unsupported input is refused, not guessed.")
    print("- Policy H (filesystem/process broker) needs a POSIX host; its Windows lane is skipped.")


async def run(args):
    base = (
        args.workspace or ROOT / "policy-state" / ("judge-" + time.strftime("%Y%m%d-%H%M%S"))
    ).resolve()
    if base.exists():
        raise ValueError("choose a fresh workspace: " + str(base))
    base.mkdir(mode=0o700, parents=True)
    evidence = args.evidence.resolve() if args.evidence else None
    if evidence is not None:
        evidence.mkdir(mode=0o700, parents=True, exist_ok=True)
    harness = BankHarness(base)
    steps = []
    try:
        await harness.setup()
        emit(
            steps,
            "WORKSPACE",
            {"path": str(base), "studio": harness.studio_url, "api_key_required": False},
        )
        compiled, controls = await _compile_policy(harness, steps)
        await _check_conflict_blocked(harness, steps)
        await _review_and_publish(harness, steps, compiled)
        await _exercise_gateway(harness, steps)
        receipts = _check_receipts(harness, steps)
        audit = _check_audit(harness, steps)
        if evidence is not None:
            _write_evidence(evidence, controls, steps, receipts, audit)
        _print_limitations()
        print("\nJUDGE DEMO PASS")
        return 0
    finally:
        await harness.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    try:
        return asyncio.run(run(args))
    except Exception as exc:
        print("JUDGE DEMO FAILED: " + type(exc).__name__ + ": " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

"""Live AEGIS demo. Synthetic retail bank. No actual transfers or customer information. Guided mode uses real human review."""

import argparse
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from demo.showcase_harness import TRANSFER, Walkthrough, run_walkthrough  # noqa: E402
from tests_sandbox.bank_harness import BankHarness, bank_policy  # noqa: E402
from tests_sandbox.product_cases import require  # noqa: E402

# The policy allows only amounts strictly below the limit.
INITIAL_AMOUNT_LIMIT = 5000
TIGHTENED_AMOUNT_LIMIT = 3000
MODIFIED_AMOUNT = 4100


async def one_use_probes(harness, session):
    changed = await harness.call(
        session, "wire_transfer", dict(TRANSFER, amount=MODIFIED_AMOUNT), False
    )
    require(
        changed.get("denied") == "human_approval_required",
        "changed in-limit amount must require a separate approval",
    )
    at_limit = dict(TRANSFER, amount=INITIAL_AMOUNT_LIMIT)
    await harness.call(session, "wire_transfer", at_limit, False)
    await harness.call(session, "wire_transfer", TRANSFER, True)
    await harness.call(session, "wire_transfer", TRANSFER, False)
    return {
        "modified_in_limit_4100": "DENY",
        "at_limit_5000": "DENY",
        "approved_4000": "ALLOW",
        "replay": "DENY",
    }


WALKTHROUGH = Walkthrough(
    harness_class=BankHarness,
    policy=bank_policy,
    export_tool="export_customer_data",
    guarded_tool="wire_transfer",
    guarded_args=TRANSFER,
    initial_limit=INITIAL_AMOUNT_LIMIT,
    tightened_limit=TIGHTENED_AMOUNT_LIMIT,
    one_use_probes=one_use_probes,
    shows_conflict_in_studio=True,
)


async def run(args):
    await run_walkthrough(args, WALKTHROUGH)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--workspace", type=Path, required=True)
    p.add_argument(
        "--guided", action="store_true", help="human reviews policies and requests in live Studio"
    )
    asyncio.run(run(p.parse_args()))

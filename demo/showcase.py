"""Live AEGIS demo. Synthetic tools only. Guided mode uses real human review."""

import argparse
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from demo.showcase_harness import Walkthrough, run_walkthrough  # noqa: E402
from tests_sandbox.product_harness import Harness, policy  # noqa: E402

# The policy allows only salaries strictly below the limit.
INITIAL_SALARY_LIMIT = 30000
TIGHTENED_SALARY_LIMIT = 20000
SALARY_CHANGE = {"employee_id": "demo-employee", "salary": 25000}


async def one_use_probes(harness, session):
    modified = dict(SALARY_CHANGE, salary=INITIAL_SALARY_LIMIT)
    await harness.call(session, "update_salary", modified, False)
    await harness.call(session, "update_salary", SALARY_CHANGE, True)
    await harness.call(session, "update_salary", SALARY_CHANGE, False)
    return {"modified": "DENY", "approved": "ALLOW", "replay": "DENY"}


WALKTHROUGH = Walkthrough(
    harness_class=Harness,
    policy=policy,
    export_tool="export_data",
    guarded_tool="update_salary",
    guarded_args=SALARY_CHANGE,
    initial_limit=INITIAL_SALARY_LIMIT,
    tightened_limit=TIGHTENED_SALARY_LIMIT,
    one_use_probes=one_use_probes,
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

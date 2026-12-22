"""Run or enumerate 10 x 1,000 reproducible acceptance cases.

Use --shards and --shard-index to divide stable IDs without overlap.
A failure is never converted into a pass. E2E stops after an unexpected
failure and marks remaining cases NOT_RUN because the fixture may be dirty.
"""

import argparse
import asyncio
import datetime as dt
import json
import platform
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests_sandbox.product_cases import N, LANES, FUNCTIONS


def revision():
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=5
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return None


def clean_tree():
    try:
        return not subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=ROOT, text=True, timeout=5
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--lane", choices=LANES, action="append")
    p.add_argument(
        "--count", type=int, default=N, help="prefix of each 1000-case lane; less is partial"
    )
    p.add_argument("--shards", type=int, default=1)
    p.add_argument("--shard-index", type=int, default=0)
    p.add_argument("--manifest", action="store_true", help="enumerate cases without running them")
    p.add_argument("--report", type=Path, required=True)
    a = p.parse_args()
    if not 1 <= a.count <= N or not 1 <= a.shards <= N or not 0 <= a.shard_index < a.shards:
        p.error("invalid case selection")
    lanes = tuple(dict.fromkeys(a.lane or LANES))
    ids = list(range(a.shard_index, a.count, a.shards))
    report = {
        "schema": 1,
        "revision": revision(),
        "platform": platform.platform(),
        "python": sys.version,
        "started": dt.datetime.now(dt.timezone.utc).isoformat(),
        "count_per_lane": a.count,
        "shards": a.shards,
        "shard_index": a.shard_index,
        "manifest_only": a.manifest,
        "clean_at_start": clean_tree(),
        "cases": [],
    }
    a.report.parent.mkdir(parents=True, exist_ok=True)

    def save():
        temp = a.report.with_suffix(a.report.suffix + ".tmp")
        temp.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        temp.replace(a.report)

    def record(lane, i, status, seconds=0, error=None):
        row = {
            "id": f"{lane}-{i:04d}",
            "lane": lane,
            "index": i,
            "status": status,
            "seconds": round(seconds, 5),
        }
        if error:
            row["error"] = error[:1000]
        report["cases"].append(row)
        if len(report["cases"]) % 100 == 0:
            save()

    for lane in lanes:
        print("LANE", lane, "cases", len(ids), flush=True)
        if a.manifest:
            for i in ids:
                record(lane, i, "PLANNED")
            continue
        if lane == "e2e":
            try:
                from tests_sandbox.product_harness import run_e2e

                asyncio.run(
                    run_e2e(
                        ids,
                        lambda i, status, seconds, error=None: record(
                            lane, i, status, seconds, error
                        ),
                    )
                )
            except Exception as exc:
                done = {r["index"] for r in report["cases"] if r["lane"] == lane}
                for i in ids:
                    if i not in done:
                        record(lane, i, "BLOCKED", error=type(exc).__name__ + ": " + str(exc))
            continue
        for i in ids:
            start = time.monotonic()
            try:
                FUNCTIONS[lane](i)
            except (ImportError, ModuleNotFoundError) as exc:
                record(lane, i, "BLOCKED", time.monotonic() - start, str(exc))
            except Exception as exc:
                record(
                    lane, i, "FAIL", time.monotonic() - start, type(exc).__name__ + ": " + str(exc)
                )
            else:
                record(lane, i, "PASS", time.monotonic() - start)
    counts = {
        s: sum(r["status"] == s for r in report["cases"])
        for s in ("PASS", "FAIL", "BLOCKED", "NOT_RUN", "PLANNED")
    }
    report.update(
        summary=counts,
        finished=dt.datetime.now(dt.timezone.utc).isoformat(),
        revision_after=revision(),
        clean_at_end=clean_tree(),
    )
    report["full_matrix_passed"] = (
        not a.manifest
        and lanes == LANES
        and a.count == N
        and a.shards == 1
        and counts["PASS"] == N * len(LANES)
        and report["revision"] is not None
        and report["revision"] == report["revision_after"]
        and report["clean_at_start"] is True
        and report["clean_at_end"] is True
    )
    save()
    print(json.dumps(counts), flush=True)
    return int(not a.manifest and any(counts[s] for s in ("FAIL", "BLOCKED", "NOT_RUN")))


if __name__ == "__main__":
    sys.exit(main())

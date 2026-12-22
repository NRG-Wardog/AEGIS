"""Merge independently run shards; never count duplicate/omitted cases as pass."""

import argparse
import json
from pathlib import Path

LANES = (
    "catalog",
    "offline",
    "hybrid",
    "smt",
    "review",
    "custody",
    "operations",
    "runtime",
    "audit",
    "schema_advanced",
    "temporal",
    "nlp_semantics",
    "ws_contract",
    "file_facts",
    "e2e",
)
EXPECTED = {f"{lane}-{i:04d}" for lane in LANES for i in range(1000)}


def merge(paths):
    cases = {}
    revisions = set()
    problems = []
    for path in paths:
        report = json.loads(path.read_text(encoding="utf-8"))
        revision = report.get("revision")
        revisions.add(revision)
        if report.get("manifest_only") or not revision or report.get("revision_after") != revision:
            problems.append(str(path) + ": not an executed revision-bound report")
        if report.get("clean_at_start") is not True or report.get("clean_at_end") is not True:
            problems.append(str(path) + ": clean source not established")
        for row in report["cases"]:
            cid = row["id"]
            if cid not in EXPECTED:
                problems.append("unknown case " + cid)
            elif cid in cases:
                problems.append("duplicate case " + cid)
            else:
                cases[cid] = row
    missing = sorted(EXPECTED - set(cases))
    counts = {
        s: sum(r["status"] == s for r in cases.values())
        for s in ("PASS", "FAIL", "BLOCKED", "NOT_RUN", "PLANNED")
    }
    passed = (
        not problems
        and not missing
        and len(revisions) == 1
        and None not in revisions
        and counts["PASS"] == len(EXPECTED)
    )
    return {
        "schema": 1,
        "source_revisions": sorted(str(x) for x in revisions),
        "expected_cases": len(EXPECTED),
        "unique_cases": len(cases),
        "counts": counts,
        "missing": missing,
        "problems": problems,
        "full_matrix_passed": passed,
        "cases": [cases[k] for k in sorted(cases)],
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("reports", nargs="+", type=Path)
    p.add_argument("--output", required=True, type=Path)
    a = p.parse_args()
    result = merge(a.reports)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k not in ("cases", "missing")}, indent=2))
    return 0 if result["full_matrix_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

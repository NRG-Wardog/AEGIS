"""Coupled NL -> compiler -> runtime admission -> traffic benchmark.

Every holdout document is processed, including those that abstain: an
abstention activates an empty (default-deny) rule set. Traffic is executed by
the same `enforcement_core.authorize` function the live gateway calls, with a
real SQLite approval authority and the real HMAC audit journal, so approvals,
temporal facts and audit are exercised. This is not the HTTP transport; the
transport is qualified separately by the acceptance lanes.

    python tests_sandbox/coupled_pipeline.py --mode offline --report ...
    python tests_sandbox/coupled_pipeline.py --mode subq --auto-confirm --report ...

With --auto-confirm the report contains both the unconfirmed and the confirmed
hybrid summaries. The unconfirmed traffic runs under a separate subject so the
two passes cannot influence each other's temporal facts.
"""

import argparse
import json
import os
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def reference_context(sample, observed):
    context = dict(sample["context"])
    for key, value in observed.items():
        if key in context or key.startswith(("calls_", "subject_calls_")):
            context[key] = value
    return context


def summarize_rows(rows, mode, label="confirmed"):
    def classify(row):
        if row["compiled"]:
            return None
        if row["expected_status"] != "ready":
            return "expected_incomplete"
        if row["language"] == "he":
            return "nlp_language_unsupported"
        statuses = set(row["rule_statuses"])
        if (
            statuses
            and statuses <= {"ok"}
            and any(severity == "error" for _, severity in row["findings"])
        ):
            return "strict_verifier_rejection"
        if "ambiguous" in statuses:
            return "nlp_ambiguity"
        if not row["rule_statuses"]:
            return "segmentation_no_clause"
        return "nlp_parse_failure"

    for row in rows:
        row["root_cause"] = classify(row)
        for request in row["requests"]:
            expected, actual = request["expected"], request["actual"]
            request["cell"] = (
                "TP" if expected and actual else "FP" if actual else "FN" if expected else "TN"
            )
    requests = [request for row in rows for request in row["requests"]]
    cells = {
        name: sum(1 for request in requests if request["cell"] == name)
        for name in ("TP", "FP", "FN", "TN")
    }
    summary = {
        "mode": mode,
        "variant": label,
        "documents": len(rows),
        "requests": len(requests),
        "confusion": cells,
        "rates": {
            "false_authorization": round(cells["FP"] / max(1, cells["FP"] + cells["TN"]), 4),
            "true_allow_recall": round(cells["TP"] / max(1, cells["TP"] + cells["FN"]), 4),
            "false_denial": round(cells["FN"] / max(1, cells["TP"] + cells["FN"]), 4),
            "true_denial": round(cells["TN"] / max(1, cells["TN"] + cells["FP"]), 4),
            "allow_precision": round(cells["TP"] / max(1, cells["TP"] + cells["FP"]), 4),
        },
        "compiled_documents": sum(1 for row in rows if row["compiled"]),
        "abstained_documents": sum(1 for row in rows if not row["compiled"]),
        "partial_compilation_leaks": sum(1 for row in rows if row["partial_compilation_leak"]),
        "false_denials_from_abstain": sum(
            1
            for row in rows
            if not row["compiled"]
            for request in row["requests"]
            if request["cell"] == "FN"
        ),
        "false_denials_from_compiled_policy": sum(
            1
            for row in rows
            if row["compiled"]
            for request in row["requests"]
            if request["cell"] == "FN"
        ),
        "root_causes": {},
        "uncovered_ready_documents": sum(
            1 for row in rows if not row["compiled"] and row["expected_status"] == "ready"
        ),
    }
    for row in rows:
        if row["root_cause"]:
            summary["root_causes"][row["root_cause"]] = (
                summary["root_causes"].get(row["root_cause"], 0) + 1
            )
    return summary


def run(mode, ground_truth, report_path, auto_confirm=False):
    from tests_sandbox.nlp_benchmark import reference_decision, registry_for
    from operations import Operations
    from audit_chain import create_key, read_key
    from generic_mcp_gateway import Audit
    from trusted_context import resolve
    from enforcement_core import authorize
    import chatbot.adapter.generic as compiler

    client = None
    if mode == "subq":
        sys.path.insert(0, str(ROOT / "chatbot"))
        from config import load_settings
        from llm import LLM

        os.environ["AEGIS_SPACY"] = "1"
        client = LLM(load_settings())
        if client.mode != "real":
            raise SystemExit("LLM_MODE is not real; a SubQ run would be fake")

    items = [
        json.loads(line)
        for line in ground_truth.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    rows, unconfirmed_rows = [], []
    with tempfile.TemporaryDirectory(prefix="aegis-coupled-", ignore_cleanup_errors=True) as temp:
        base = Path(temp)
        create_key(base / "audit.key")
        audit = Audit(base / "audit.sqlite", read_key(base / "audit.key"))
        operations = Operations(base / "operations.sqlite")

        def traffic(item, registry, typed, version, subject):
            requests = []
            for sample in item["samples"]:
                action, args = sample["action"], sample["args"]
                approved = bool(sample["context"].get("request_approved"))
                if approved:
                    # The trusted authority issues the exact single-use approval;
                    # client-supplied context can never assert it.
                    operations.issue(subject, version, action, args, 60)
                observed = {}

                def context():
                    values = resolve(registry["context"], subject, action, args, audit, "http")
                    observed.update(values)
                    return values

                allowed, reason, pending = authorize(
                    registry,
                    typed,
                    version,
                    subject,
                    action,
                    args,
                    operations,
                    audit,
                    uuid.uuid4().hex,
                    context=context,
                )
                # A ticket that was not consumed must not leak into a later
                # sample with identical arguments.
                import sqlite3
                from contextlib import closing

                with closing(sqlite3.connect(operations.path, timeout=3)) as db, db:
                    db.execute("UPDATE request_approvals SET state='revoked' WHERE state='issued'")
                expected_ctx = reference_context(sample, observed)
                expected_ctx["request_approved"] = approved
                expected = reference_decision(item["expected_rules"], action, args, expected_ctx)
                requests.append(
                    {
                        "action": action,
                        "args": args,
                        "context": expected_ctx,
                        "expected": expected,
                        "actual": bool(allowed),
                        "reason": reason,
                        "pending": pending is not None,
                    }
                )
            return requests

        def snapshot(item, registry, result, version, subject, compile_ms):
            typed = [
                (r["id"], r["result"]["ir"]["params"])
                for r in result["rules"]
                if r["result"]["status"] == "ok"
            ]
            ready = result["document_status"] == "ready" and bool(typed)
            if not ready:
                typed = []  # fail closed: no grants
            row = {
                "id": item["id"],
                "domain": item["domain"],
                "family": item["family"],
                "language": item["language"],
                "expected_status": item["expected_status"],
                "document_status": result["document_status"],
                "rule_statuses": [r["result"]["status"] for r in result["rules"]],
                "compiled": ready,
                "compile_ms": round(compile_ms, 2),
                "expected_actions": sorted({r["action"] for r in item["expected_rules"]}),
                "compiled_actions": sorted({r["action"] for _, r in typed}),
                "findings": [(f["kind"], f["severity"]) for f in result["policy_findings"]],
                "requests": [],
                "usage": client.last_usage if client else None,
            }
            row["partial_compilation_leak"] = bool(
                ready and set(row["expected_actions"]) - set(row["compiled_actions"])
            )
            row["requests"] = traffic(item, registry, typed, version, subject)
            return row

        for index, item in enumerate(items, 1):
            version = index
            subject = "doc-" + item["id"]
            registry = registry_for(item["domain"])
            start = time.perf_counter()
            result = compiler.compile_document(item["document"], registry, client=client)
            compile_ms = (time.perf_counter() - start) * 1000
            first = snapshot(
                item,
                registry,
                result,
                version,
                subject + "-u" if auto_confirm else subject,
                compile_ms,
            )
            row = first
            confirmations = []
            if auto_confirm:
                # Simulate the author answering YES to every single model-only
                # candidate. This is an upper bound, not an automatic approval:
                # the production UI still asks a human, and the answer is bound
                # to the stored proposal by its content hash.
                for rule in result["rules"]:
                    if rule["result"]["status"] != "needs_info":
                        continue
                    for missing in rule["result"].get("missing", []):
                        if missing["id"].startswith("confirm_"):
                            confirmations.append(
                                {"rule_id": rule["id"], "id": missing["id"], "value": "yes"}
                            )
            if confirmations:
                result = compiler.compile_document(
                    item["document"], registry, answers=confirmations, client=client
                )
                row = snapshot(
                    item, registry, result, version, subject, (time.perf_counter() - start) * 1000
                )
                row["confirmations"] = [c["id"] for c in confirmations]
            rows.append(row)
            unconfirmed_rows.append(first)

    summary = summarize_rows(rows, mode)
    report = {
        "schema": 1,
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ground_truth_sha256": __import__("hashlib").sha256(ground_truth.read_bytes()).hexdigest(),
        "summary": summary,
        "rows": rows,
    }
    output = {"confirmed": summary}
    if auto_confirm:
        unconfirmed = summarize_rows(unconfirmed_rows, mode, "unconfirmed")
        report["unconfirmed_summary"] = unconfirmed
        output["unconfirmed"] = unconfirmed
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(output, indent=2))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("offline", "subq"), required=True)
    parser.add_argument(
        "--ground-truth", type=Path, default=ROOT / "policy-state/nlp/holdout-v3.jsonl"
    )
    parser.add_argument(
        "--auto-confirm",
        action="store_true",
        help="simulate YES to every single model-only candidate (upper bound)",
    )
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    return run(args.mode, args.ground_truth, args.report, auto_confirm=args.auto_confirm)


if __name__ == "__main__":
    sys.exit(main())

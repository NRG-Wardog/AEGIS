"""Capture the exact SubQ prompt, raw response and outcome for selected documents.

python tests_sandbox/subq_trace.py --family hebrew --limit 3 --report policy-state/nlp/subq-hebrew-trace.json
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "chatbot"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--ground-truth", type=Path, default=ROOT / "policy-state/nlp/holdout-v3.jsonl"
    )
    parser.add_argument("--family", action="append")
    parser.add_argument("--limit", type=int, default=3)
    parser.add_argument("--delay", type=float, default=0.0, help="seconds between documents")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    from config import load_settings
    from llm import LLM
    from tests_sandbox.nlp_benchmark import registry_for
    import chatbot.adapter.generic as compiler

    client = LLM(load_settings())
    if client.mode != "real":
        raise SystemExit("LLM_MODE is not real")
    items = [
        json.loads(line)
        for line in args.ground_truth.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if args.family:
        items = [item for item in items if item["family"] in set(args.family)]
    items = items[: args.limit]
    rows = []
    for position, item in enumerate(items):
        if position and args.delay:
            __import__("time").sleep(args.delay)
        registry = registry_for(item["domain"])
        calls = []
        original = client.chat

        def recording(messages, **options):
            entry = {"messages": messages}
            calls.append(entry)
            try:
                raw = original(messages, **options)
            except Exception as exc:  # noqa: BLE001 - diagnostic only
                entry["call_error"] = type(exc).__name__ + ": " + str(exc)
                raise
            entry.update(raw_response=raw, usage=client.last_usage)
            return raw

        client.chat = recording
        try:
            result = compiler.compile_document(item["document"], registry, client=client)
        finally:
            client.chat = original
        row = {
            "id": item["id"],
            "family": item["family"],
            "language": item["language"],
            "domain": item["domain"],
            "document": item["document"],
            "expected_rules": item["expected_rules"],
            "model_invocations": len(calls),
            "calls": calls,
            "compile": {
                "document_status": result["document_status"],
                "rule_statuses": [r["result"]["status"] for r in result["rules"]],
                "findings": [(f["kind"], f["message"]) for f in result["policy_findings"]],
            },
        }
        # Why each raw candidate was accepted or rejected.
        candidate_report = []
        for call in calls:
            if "raw_response" not in call:
                candidate_report.append({"call_error": call.get("call_error")})
                continue
            try:
                parsed = json.loads(call["raw_response"])
            except (ValueError, TypeError) as exc:
                candidate_report.append({"parse_error": type(exc).__name__ + ": " + str(exc)})
                continue
            for candidate in (parsed.get("candidates") or []) if isinstance(parsed, dict) else []:
                try:
                    compiler.validate_rule(candidate, registry)
                    candidate_report.append({"candidate": candidate, "accepted": True})
                except Exception as exc:  # noqa: BLE001 - diagnostic only
                    candidate_report.append(
                        {
                            "candidate": candidate,
                            "accepted": False,
                            "error": type(exc).__name__ + ": " + str(exc),
                        }
                    )
        row["candidate_validation"] = candidate_report
        rows.append(row)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(rows, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    for row in rows:
        print(
            json.dumps(
                {
                    "id": row["id"],
                    "document": row["document"],
                    "model_invocations": row["model_invocations"],
                    "compile": row["compile"],
                    "candidate_validation": row["candidate_validation"],
                },
                ensure_ascii=False,
                indent=1,
            )
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

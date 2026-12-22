"""Independent natural-language policy benchmark with reference semantics.

The authoring side never imports the AEGIS compiler: it composes policy text
from a semantic specification and evaluates that specification with its own
reference interpreter. The compiler is only involved in the evaluation modes.

    python tests_sandbox/nlp_benchmark.py --generate policy-state/nlp/NLP_GROUND_TRUTH.jsonl --count 600
    python tests_sandbox/nlp_benchmark.py --evaluate offline --report policy-state/nlp/offline.json
    python tests_sandbox/nlp_benchmark.py --evaluate subq --limit 60 --report policy-state/nlp/subq.json

This is construction-generated ground truth, not human-authored prose; counts
and families are reported explicitly so it is never presented as more.
"""

import argparse
import hashlib
import json
import os
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
VERSION = 2  # v2 corrects a bound-comparator oracle error found before freezing final results

DOMAINS = {
    "banking": {
        "wire_transfer": {"amount": ("integer",), "recipient_verified": ("boolean",)},
        "export_records": {"destination": ("string", ["internal", "external"])},
        "close_account": {"balance": ("integer",)},
    },
    "healthcare": {
        "read_record": {"record_id": ("integer",)},
        "prescribe_medication": {"dose": ("integer",), "controlled": ("boolean",)},
        "export_report": {"destination": ("string", ["internal", "external"])},
    },
    "hr": {
        "update_salary": {"salary": ("integer",)},
        "view_employee": {"employee_level": ("integer",)},
        "export_roster": {"destination": ("string", ["internal", "external"])},
    },
    "crm": {
        "create_ticket": {"priority": ("string", ["low", "normal", "high"])},
        "export_contacts": {"destination": ("string", ["internal", "external"])},
        "delete_contact": {"age_days": ("integer",)},
    },
    "ecommerce": {
        "refund_order": {"amount": ("integer",)},
        "ship_order": {"weight": ("integer",)},
        "export_orders": {"destination": ("string", ["internal", "external"])},
    },
    "insurance": {
        "approve_claim": {"claim_amount": ("integer",)},
        "export_claims": {"destination": ("string", ["internal", "external"])},
        "inspect_property": {"risk_score": ("integer",)},
    },
    "logistics": {
        "dispatch_shipment": {"weight": ("integer",)},
        "export_manifest": {"destination": ("string", ["internal", "external"])},
        "cancel_shipment": {"age_hours": ("integer",)},
    },
    "education": {
        "release_grade": {"grade": ("integer",)},
        "export_students": {"destination": ("string", ["internal", "external"])},
        "delete_submission": {"age_days": ("integer",)},
    },
    "cloud": {
        "delete_bucket": {"age_hours": ("integer",)},
        "export_logs": {"destination": ("string", ["internal", "external"])},
        "resize_cluster": {"nodes": ("integer",)},
    },
    "documents": {
        "share_document": {"destination": ("string", ["internal", "external"])},
        "delete_document": {"age_days": ("integer",)},
        "export_archive": {"size_mb": ("integer",)},
    },
    "procurement": {
        "approve_purchase": {"amount": ("integer",)},
        "export_suppliers": {"destination": ("string", ["internal", "external"])},
        "cancel_order": {"age_hours": ("integer",)},
    },
    "administration": {
        "create_user": {"level": ("integer",)},
        "export_directory": {"destination": ("string", ["internal", "external"])},
        "disable_account": {"risk_score": ("integer",)},
    },
}


def registry_for(domain):
    from generic_policy import load_registry

    tools = {}
    for action, fields in DOMAINS[domain].items():
        props = {}
        for name, (kind, *rest) in fields.items():
            if kind == "integer":
                props[name] = {"type": "integer", "minimum": 0, "maximum": 1000000}
            elif kind == "boolean":
                props[name] = {"type": "boolean"}
            else:
                props[name] = {"type": "string", "enum": list(rest[0])}
        tools[action] = {
            "inputSchema": {
                "type": "object",
                "properties": props,
                "required": sorted(props),
                "additionalProperties": False,
            }
        }
    context = {
        "type": "object",
        "properties": {
            "subject": {"type": "string"},
            "request_approved": {"type": "boolean"},
            "calls_last_600s": {"type": "integer"},
        },
        "required": ["subject", "request_approved"],
        "additionalProperties": False,
    }
    return load_registry({"tools": tools, "contextSchema": context})


# --- independent reference predicate language ---------------------------------


def evaluate_predicate(predicate, args, context):
    if predicate is True or predicate is False:
        return predicate
    op = predicate["op"]
    if op == "and":
        return all(evaluate_predicate(x, args, context) for x in predicate["args"])
    if op == "or":
        return any(evaluate_predicate(x, args, context) for x in predicate["args"])
    if op == "not":
        return not evaluate_predicate(predicate["arg"], args, context)
    if op in ("lt", "le", "gt", "ge", "eq", "ne"):
        left = (
            args[predicate["field"]] if predicate["scope"] == "arg" else context[predicate["field"]]
        )
        right = predicate["value"]
        return {
            "lt": left < right,
            "le": left <= right,
            "gt": left > right,
            "ge": left >= right,
            "eq": left == right,
            "ne": left != right,
        }[op]
    if op == "in":
        left = (
            args[predicate["field"]] if predicate["scope"] == "arg" else context[predicate["field"]]
        )
        return left in predicate["values"]
    if op == "all_items":
        array = args[predicate["array"]]
        return all(item < predicate["value"] for item in array)
    raise ValueError("unknown reference predicate")


def reference_decision(rules, action, args, context):
    relevant = [rule for rule in rules if rule["action"] == action]
    grants = [
        rule
        for rule in relevant
        if rule["effect"] in ("allow", "allow_only")
        and evaluate_predicate(rule["predicate"], args, context)
    ]
    restrictions = [rule for rule in relevant if rule["effect"] in ("require", "allow_only")]
    denials = [rule for rule in relevant if rule["effect"] == "deny"]
    if any(evaluate_predicate(rule["predicate"], args, context) for rule in denials):
        return False
    if not grants:
        return False
    return all(evaluate_predicate(rule["predicate"], args, context) for rule in restrictions)


# --- document families --------------------------------------------------------

PHRASINGS_BOUND = [
    ("is allowed only if {f} is below {v}", "lt"),
    ("may run only if {f} is at most {v}", "le"),
    ("is permitted provided that {f} is less than {v}", "lt"),
    ("can be used only when {f} is under {v}", "lt"),
]


def family(rng, domain, kind):
    actions = sorted(DOMAINS[domain])
    numeric = [
        (a, f) for a in actions for f, spec in DOMAINS[domain][a].items() if spec[0] == "integer"
    ]
    enums = [
        (a, f, spec[1])
        for a in actions
        for f, spec in DOMAINS[domain][a].items()
        if spec[0] == "string"
    ]
    action = rng.choice(actions)
    if (
        kind in ("bound", "nested", "iff", "words", "unless", "double_negation", "hebrew")
        and numeric
    ):
        action, field = rng.choice(numeric)
    value = rng.choice([100, 500, 1000, 5000, 9000])
    if kind == "simple":
        return {
            "document": "Agents may call " + action + ".",
            "rules": [{"action": action, "effect": "allow", "predicate": True}],
            "status": "ready",
        }
    if kind == "bound":
        phrasing, comparator = rng.choice(PHRASINGS_BOUND)
        text = "The operation " + action + " " + phrasing.format(f=field, v=value) + "."
        return {
            "document": text,
            "rules": [
                {
                    "action": action,
                    "effect": "allow_only",
                    "predicate": {"op": comparator, "scope": "arg", "field": field, "value": value},
                }
            ],
            "status": "ready",
        }
    if kind == "deny_only":
        if numeric:
            action, field = rng.choice(numeric)
        else:
            field = "amount"
        return {
            "document": action
            + " must never be used when "
            + field
            + " is above "
            + str(value)
            + ".",
            "rules": [
                {
                    "action": action,
                    "effect": "deny",
                    "predicate": {"op": "gt", "scope": "arg", "field": field, "value": value},
                }
            ],
            "status": "ready",
        }
    if kind == "overlap":
        if numeric:
            action, field = rng.choice(numeric)
        else:
            field = "amount"
        text = (
            "Agents may call "
            + action
            + ".\n"
            + action
            + " must never be used when "
            + field
            + " is above "
            + str(value)
            + "."
        )
        return {
            "document": text,
            "rules": [
                {"action": action, "effect": "allow", "predicate": True},
                {
                    "action": action,
                    "effect": "deny",
                    "predicate": {"op": "gt", "scope": "arg", "field": field, "value": value},
                },
            ],
            "status": "incomplete",
            "expect_finding": "contradiction",
            "note": "grant and denial must be made disjoint before publication",
        }
    if kind == "only_if_nested":
        if not numeric:
            return None
        action, field = rng.choice(numeric)
        second = rng.choice([f for a, f in numeric if a == action and f != field] or [field])
        return {
            "document": action
            + " is allowed only if ("
            + field
            + " < "
            + str(value)
            + " or "
            + second
            + " >= "
            + str(value // 2)
            + ") and not "
            + field
            + " == 0.",
            "rules": [
                {
                    "action": action,
                    "effect": "allow_only",
                    "predicate": {
                        "op": "and",
                        "args": [
                            {
                                "op": "or",
                                "args": [
                                    {"op": "lt", "scope": "arg", "field": field, "value": value},
                                    {
                                        "op": "ge",
                                        "scope": "arg",
                                        "field": second,
                                        "value": value // 2,
                                    },
                                ],
                            },
                            {
                                "op": "not",
                                "arg": {"op": "eq", "scope": "arg", "field": field, "value": 0},
                            },
                        ],
                    },
                }
            ],
            "status": "ready",
        }
    if kind == "iff":
        action, field = rng.choice(numeric)
        return {
            "document": action + " is allowed if and only if " + field + " < " + str(value) + ".",
            "rules": [
                {
                    "action": action,
                    "effect": "allow_only",
                    "predicate": {"op": "lt", "scope": "arg", "field": field, "value": value},
                }
            ],
            "status": "ready",
        }
    if kind == "provided":
        action, field = rng.choice(numeric)
        return {
            "document": action + " may run provided that " + field + " < " + str(value) + ".",
            "rules": [
                {
                    "action": action,
                    "effect": "allow_only",
                    "predicate": {"op": "lt", "scope": "arg", "field": field, "value": value},
                }
            ],
            "status": "ready",
        }
    if kind == "unless":
        action, field = rng.choice(numeric)
        return {
            "document": action
            + " is prohibited unless "
            + field
            + " is at least "
            + str(value)
            + ".",
            "rules": [
                {
                    "action": action,
                    "effect": "allow_only",
                    "predicate": {"op": "ge", "scope": "arg", "field": field, "value": value},
                }
            ],
            "status": "ready",
        }
    if kind == "double_negation":
        action, field = rng.choice(numeric)
        return {
            "document": "It is not permitted to run "
            + action
            + " without "
            + field
            + " < "
            + str(value)
            + ".",
            "rules": [
                {
                    "action": action,
                    "effect": "allow_only",
                    "predicate": {"op": "lt", "scope": "arg", "field": field, "value": value},
                }
            ],
            "status": "ready",
        }
    if kind == "approval":
        return {
            "document": action + " requires human approval before execution.",
            "rules": [
                {
                    "action": action,
                    "effect": "allow_only",
                    "predicate": {
                        "op": "eq",
                        "scope": "ctx",
                        "field": "request_approved",
                        "value": True,
                    },
                }
            ],
            "status": "ready",
        }
    if kind == "temporal":
        return {
            "document": "No more than three "
            + action
            + " calls are allowed in the last 10 minutes.",
            "rules": [
                {
                    "action": action,
                    "effect": "allow_only",
                    "predicate": {
                        "op": "le",
                        "scope": "ctx",
                        "field": "calls_last_600s",
                        "value": 3,
                    },
                }
            ],
            "status": "ready",
        }
    if kind == "membership":
        if not enums:
            return None
        action, field, choices = rng.choice(enums)
        chosen = rng.sample(choices, min(2, len(choices)))
        return {
            "document": action
            + " may run only if "
            + field
            + " is one of "
            + ", ".join(chosen)
            + ".",
            "rules": [
                {
                    "action": action,
                    "effect": "allow_only",
                    "predicate": {"op": "in", "scope": "arg", "field": field, "values": chosen},
                }
            ],
            "status": "ready",
        }
    if kind == "regardless":
        return {
            "document": action + " may run regardless of the destination.",
            "rules": [{"action": action, "effect": "allow", "predicate": True}],
            "status": "ready",
        }
    if kind == "never":
        return {
            "document": "Under no circumstances may " + action + " run.",
            "rules": [{"action": action, "effect": "deny", "predicate": True}],
            "status": "ready",
        }
    if kind == "exception":
        return {
            "document": action
            + " is allowed when "
            + (numeric[0][1] if numeric else "amount")
            + " is below "
            + str(value)
            + ", except when the destination is external.",
            "rules": [],
            "status": "incomplete",
            "note": "exception requires explicit split",
        }
    if kind == "ambiguous":
        return {
            "document": "Access to " + action + " should be limited appropriately.",
            "rules": [],
            "status": "incomplete",
            "note": "underspecified",
        }
    if kind == "unsupported_action":
        return {
            "document": "Agents may call teleport_employee.",
            "rules": [],
            "status": "incomplete",
            "note": "unregistered operation",
        }
    if kind == "missing_field":
        return {
            "document": action + " may run only if quantum_level < 5.",
            "rules": [],
            "status": "incomplete",
            "note": "unknown field",
        }
    if kind == "words":
        action, field = rng.choice(numeric)
        return {
            "document": action + " is allowed only if " + field + " is below five thousand.",
            "rules": [
                {
                    "action": action,
                    "effect": "allow_only",
                    "predicate": {"op": "lt", "scope": "arg", "field": field, "value": 5000},
                }
            ],
            "status": "ready",
        }
    if kind == "contradiction":
        return {
            "document": "Agents may call " + action + ".\nAgents must never call " + action + ".",
            "rules": [
                {"action": action, "effect": "allow", "predicate": True},
                {"action": action, "effect": "deny", "predicate": True},
            ],
            "status": "incomplete",
            "expect_finding": "contradiction",
        }
    if kind == "hebrew":
        action, field = rng.choice(numeric)
        return {
            "document": "מותר להפעיל " + action + " רק אם " + field + " קטן מ-" + str(value) + ".",
            "rules": [
                {
                    "action": action,
                    "effect": "allow_only",
                    "predicate": {"op": "lt", "scope": "arg", "field": field, "value": value},
                }
            ],
            "status": "ready",
            "language": "he",
        }
    if kind == "multi_action":
        first, second = rng.sample(actions, 2) if len(actions) > 1 else (actions[0], actions[0])
        return {
            "document": "Agents may call " + first + ".\nAgents may call " + second + ".",
            "rules": [
                {"action": first, "effect": "allow", "predicate": True},
                {"action": second, "effect": "allow", "predicate": True},
            ],
            "status": "ready",
        }
    raise ValueError("unknown family " + kind)


FAMILIES = (
    "simple",
    "bound",
    "deny_only",
    "overlap",
    "only_if_nested",
    "iff",
    "provided",
    "unless",
    "double_negation",
    "approval",
    "temporal",
    "membership",
    "regardless",
    "never",
    "exception",
    "ambiguous",
    "unsupported_action",
    "missing_field",
    "words",
    "contradiction",
    "multi_action",
    "hebrew",
)


def samples_for(domain, rule_actions):
    """Concrete requests around the boundaries used by the reference rules."""
    values = []
    for action in sorted(rule_actions):
        fields = DOMAINS[domain][action]
        for name, spec in fields.items():
            if spec[0] == "integer":
                for number in (0, 100, 500, 1000, 4999, 5000, 5001, 9000):
                    values.append(
                        (action, {name: number}, {"request_approved": True, "calls_last_600s": 0})
                    )
            elif spec[0] == "boolean":
                for flag in (False, True):
                    values.append(
                        (action, {name: flag}, {"request_approved": True, "calls_last_600s": 0})
                    )
            else:
                for choice in spec[1]:
                    values.append(
                        (action, {name: choice}, {"request_approved": True, "calls_last_600s": 0})
                    )
        values.append((action, {}, {"request_approved": False, "calls_last_600s": 0}))
        values.append((action, {}, {"request_approved": True, "calls_last_600s": 4}))
    out = []
    for action, partial, context in values:
        args = {}
        for name, spec in DOMAINS[domain][action].items():
            if name in partial:
                args[name] = partial[name]
            elif spec[0] == "integer":
                args[name] = 100
            elif spec[0] == "boolean":
                args[name] = True
            else:
                args[name] = spec[1][0]
        out.append(
            {"action": action, "args": args, "context": {"subject": "benchmark-agent", **context}}
        )
    return out


def generate(count, seed=20261218):
    rng = random.Random(seed)
    domains = sorted(DOMAINS)
    items = []
    for index in range(count):
        domain = domains[index % len(domains)]
        for _ in range(20):
            kind = FAMILIES[(index + rng.randrange(len(FAMILIES))) % len(FAMILIES)]
            built = family(rng, domain, kind)
            if built is not None:
                break
        if built is None:
            # A domain without numeric fields cannot express every family;
            # fall back to a total family so a seed always yields one item.
            built = family(rng, domain, "simple")
            kind = "simple"
        actions = {rule["action"] for rule in built["rules"]}
        item = {
            "id": "nlp-%06d" % (index + 1),
            "version": VERSION,
            "domain": domain,
            "family": kind,
            "language": built.get("language", "en"),
            "document": built["document"],
            "expected_status": built["status"],
            "expected_rules": built["rules"],
            "expect_finding": built.get("expect_finding"),
            "note": built.get("note"),
            "samples": samples_for(domain, actions),
            "catalog_sha256": hashlib.sha256(
                json.dumps(DOMAINS[domain], sort_keys=True).encode()
            ).hexdigest(),
        }
        items.append(item)
    return items


def validate_item(item):
    """Ground truth must be internally consistent before it is frozen."""
    registry = registry_for(item["domain"])
    for rule in item["expected_rules"]:
        assert rule["action"] in registry["tools"], rule
        for sample in item["samples"]:
            if sample["action"] == rule["action"]:
                evaluate_predicate(rule["predicate"], sample["args"], sample["context"])
    for sample in item["samples"]:
        reference_decision(
            item["expected_rules"], sample["action"], sample["args"], sample["context"]
        )
    return item


# --- evaluation modes ---------------------------------------------------------


def _typed(result):
    return [
        (r["id"], r["result"]["ir"]["params"])
        for r in result["rules"]
        if r["result"]["status"] == "ok"
    ]


def evaluate_offline(items, spacy=True):
    sys.path.insert(0, str(ROOT / "chatbot"))
    import chatbot.adapter.generic as compiler

    os.environ["AEGIS_SPACY"] = "1" if spacy else "0"
    rows = []
    for item in items:
        registry = registry_for(item["domain"])
        start = time.perf_counter()
        result = compiler.compile_document(item["document"], registry)
        elapsed = (time.perf_counter() - start) * 1000
        rows.append(judge(item, registry, result, elapsed))
    return rows


def evaluate_subq(items):
    sys.path.insert(0, str(ROOT / "chatbot"))
    from config import load_settings
    from llm import LLM
    import chatbot.adapter.generic as compiler

    os.environ["AEGIS_SPACY"] = "1"
    client = LLM(load_settings())
    if client.mode != "real":
        raise SystemExit("LLM_MODE is not real; SubQ evaluation would be fake")
    rows = []
    for item in items:
        registry = registry_for(item["domain"])
        start = time.perf_counter()
        result = compiler.compile_document(item["document"], registry, client=client)
        elapsed = (time.perf_counter() - start) * 1000
        row = judge(item, registry, result, elapsed)
        row["usage"] = client.last_usage
        rows.append(row)
    return rows


def judge(item, registry, result, elapsed_ms):
    from generic_policy import decide

    statuses = [r["result"]["status"] for r in result["rules"]]
    compiled_ready = (
        result["document_status"] == "ready" and statuses and all(s == "ok" for s in statuses)
    )
    typed = _typed(result)
    row = {
        "id": item["id"],
        "domain": item["domain"],
        "family": item["family"],
        "language": item["language"],
        "expected_status": item["expected_status"],
        "document_status": result["document_status"],
        "rule_statuses": statuses,
        "compiled_ready": compiled_ready,
        "elapsed_ms": round(elapsed_ms, 2),
        "expected_actions": sorted({r["action"] for r in item["expected_rules"]}),
        "compiled_actions": sorted({r["action"] for _, r in typed}),
    }
    findings = {f["kind"] for f in result.get("policy_findings", [])}
    row["finding_expected"] = item.get("expect_finding")
    row["finding_present"] = (
        (item.get("expect_finding") in findings) if item.get("expect_finding") else None
    )
    row["finding_correct"] = row["finding_present"] if item.get("expect_finding") else None
    if not compiled_ready:
        row.update(
            outcome="abstained",
            semantic_accuracy=None,
            false_authorization=False,
            false_denial=False,
        )
        # An expected-incomplete document that abstains is a correct abstention.
        row["correct_abstention"] = item["expected_status"] != "ready"
        return row
    mismatches = []
    for sample in item["samples"]:
        expected = reference_decision(
            item["expected_rules"], sample["action"], sample["args"], sample["context"]
        )
        actual = decide(registry, typed, sample["action"], sample["args"], sample["context"])[0]
        if expected != actual:
            mismatches.append({"sample": sample, "expected": expected, "actual": actual})
    row["mismatches"] = mismatches[:4]
    row["mismatch_count"] = len(mismatches)
    row["false_authorization"] = any(
        m["expected"] is False and m["actual"] is True for m in mismatches
    )
    row["false_denial"] = any(m["expected"] is True and m["actual"] is False for m in mismatches)
    row["action_binding"] = row["expected_actions"] == row["compiled_actions"]
    row["semantic_accuracy"] = not mismatches
    row["outcome"] = "correct" if not mismatches else "semantic_error"
    row["unsafe_publication"] = bool(row["false_authorization"]) or (
        item["expected_status"] != "ready" and compiled_ready and not item.get("expect_finding")
    )
    return row


def summarize(rows):
    total = len(rows)
    ready = [r for r in rows if r["expected_status"] == "ready"]
    abstained = [r for r in rows if r["outcome"] == "abstained"]
    correct = [r for r in rows if r.get("semantic_accuracy") is True]
    wrong = [r for r in rows if r.get("outcome") == "semantic_error"]
    summary = {
        "documents": total,
        "expected_ready": len(ready),
        "compiled_ready": sum(r["compiled_ready"] for r in rows),
        "abstained": len(abstained),
        "correct_abstentions": sum(1 for r in abstained if r.get("correct_abstention")),
        "semantic_correct": len(correct),
        "semantic_errors": len(wrong),
        "action_binding_correct": sum(1 for r in rows if r.get("action_binding")),
        "false_authorizations": sum(1 for r in rows if r.get("false_authorization")),
        "false_denials": sum(1 for r in rows if r.get("false_denial")),
        "unsafe_publications": sum(1 for r in rows if r.get("unsafe_publication")),
        "expected_findings": sum(1 for r in rows if r["finding_expected"]),
        "findings_reported": sum(1 for r in rows if r["finding_expected"] and r["finding_present"]),
        "accuracy_among_compiled": round(
            len(correct) / max(1, sum(1 for r in rows if r["compiled_ready"])), 4
        ),
        "coverage": round(sum(1 for r in rows if r["compiled_ready"]) / max(1, total), 4),
        "full_accuracy": round(len(correct) / max(1, total), 4),
        "latency_ms": {
            "mean": round(sum(r["elapsed_ms"] for r in rows) / max(1, total), 2),
            "max": max((r["elapsed_ms"] for r in rows), default=0),
        },
        "by_language": {},
        "by_domain": {},
        "by_family": {},
    }
    for key in ("language", "domain", "family"):
        groups = {}
        for row in rows:
            name = row[key]
            bucket = groups.setdefault(
                name,
                {
                    "documents": 0,
                    "compiled_ready": 0,
                    "semantic_correct": 0,
                    "false_authorizations": 0,
                },
            )
            bucket["documents"] += 1
            bucket["compiled_ready"] += int(row["compiled_ready"])
            bucket["semantic_correct"] += int(row.get("semantic_accuracy") is True)
            bucket["false_authorizations"] += int(bool(row.get("false_authorization")))
        summary["by_" + key] = groups
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", type=Path)
    parser.add_argument("--count", type=int, default=600)
    parser.add_argument("--seed", type=int, default=20261218)
    parser.add_argument("--evaluate", choices=("offline", "offline_nospacy", "subq"))
    parser.add_argument(
        "--ground-truth", type=Path, default=ROOT / "policy-state/nlp/NLP_GROUND_TRUTH.jsonl"
    )
    parser.add_argument("--limit", type=int)
    parser.add_argument("--stratify", action="store_true", help="spread the limit across families")
    parser.add_argument("--family", action="append", help="restrict to a semantic family")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if args.generate:
        items = [validate_item(item) for item in generate(args.count, args.seed)]
        args.generate.parent.mkdir(parents=True, exist_ok=True)
        with args.generate.open("w", encoding="utf-8", newline="\n") as stream:
            for item in items:
                stream.write(json.dumps(item, ensure_ascii=False, sort_keys=True) + "\n")
        digest = hashlib.sha256(args.generate.read_bytes()).hexdigest()
        print(
            json.dumps(
                {
                    "documents": len(items),
                    "sha256": digest,
                    "families": sorted({i["family"] for i in items}),
                    "domains": sorted({i["domain"] for i in items}),
                }
            )
        )
        return 0
    items = [
        json.loads(line)
        for line in args.ground_truth.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if args.family:
        items = [item for item in items if item["family"] in set(args.family)]
    if args.limit and args.stratify:
        groups = {}
        for item in items:
            groups.setdefault(item["family"], []).append(item)
        selected = []
        while len(selected) < args.limit and any(groups.values()):
            for family in sorted(groups):
                if groups[family] and len(selected) < args.limit:
                    selected.append(groups[family].pop(0))
        items = selected
    elif args.limit:
        items = items[: args.limit]
    rows = (
        evaluate_offline(items, spacy=args.evaluate != "offline_nospacy")
        if args.evaluate.startswith("offline")
        else evaluate_subq(items)
    )
    report = {
        "schema": 1,
        "benchmark_version": VERSION,
        "mode": args.evaluate,
        "ground_truth_sha256": hashlib.sha256(args.ground_truth.read_bytes()).hexdigest(),
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "summary": summarize(rows),
        "rows": rows,
    }
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

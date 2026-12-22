"""The single connection point between the chatbot and any policy compiler.

    compile_document(document, answers=None, choices=None) -> DocumentResult

Interface v2 (COMPILER_INTERFACE.md): the whole policy document goes in; the
compiler splits it into rules and returns one result per rule. The chatbot never
splits or interprets the policy itself.

The implementation is chosen by COMPILER_MODE ("mock" default, or "real").
Every response is checked against the contract before it is returned:
  - a malformed result of one rule -> that rule becomes needs_info / "rephrase";
  - a malformed response or any error -> one rule r1 with the whole document
    and needs_info / "rephrase" (section 6.2);
  - document_status is "ready" only if the compiler says so AND the rules and
    findings really allow it (fail closed).
It never raises.
"""

import os

from . import mock, real
from .types import (
    INTERFACE_VERSION,
    Answer,
    Choice,
    DocumentResult,
    document_result,
    failure,
    is_ready,
    rephrase,
)

IMPLEMENTATIONS = {"mock": mock.compile_document, "real": real.compile_document}
SEVERITIES = {"error", "warning"}
DOCUMENT_STATUSES = ("ready", "incomplete")
RESPONSE_KEYS = {"interface_version", "document_status", "rules", "ignored", "policy_findings"}
ANSWER_KEYS = ("rule_id", "id", "value")
CHOICE_KEYS = ("rule_id", "option_id")

__all__ = ["compile_document", "check_response", "DocumentResult", "Answer", "Choice"]


def _is_str(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_ir(ir, source: str) -> bool:
    return (
        isinstance(ir, dict)
        and set(ir) == {"kind", "params", "source"}
        and _is_str(ir["kind"])
        and isinstance(ir["params"], dict)
        and ir["source"] == source
    )


def _valid_rule_result(result, source: str) -> bool:
    if not isinstance(result, dict):
        return False
    status = result.get("status")
    if status == "ok":
        return (
            set(result) == {"status", "ir", "summary"}
            and _is_ir(result["ir"], source)
            and _is_str(result["summary"])
        )
    if status == "needs_info":
        missing = result.get("missing")
        return (
            set(result) == {"status", "missing"}
            and isinstance(missing, list)
            and len(missing) >= 1
            and all(
                isinstance(m, dict)
                and set(m) == {"id", "question"}
                and _is_str(m["id"])
                and _is_str(m["question"])
                for m in missing
            )
            and len({m["id"] for m in missing}) == len(missing)
        )
    if status == "ambiguous":
        options = result.get("options")
        return (
            set(result) == {"status", "options"}
            and isinstance(options, list)
            and len(options) >= 2
            and all(
                isinstance(o, dict)
                and set(o) == {"id", "ir", "summary"}
                and _is_str(o["id"])
                and _is_ir(o["ir"], source)
                and _is_str(o["summary"])
                for o in options
            )
            and len({o["id"] for o in options}) == len(options)
        )
    return False


def _is_rule(rule) -> bool:
    """The envelope of one rule; its result is checked separately."""
    return (
        isinstance(rule, dict)
        and set(rule) == {"id", "source", "result"}
        and _is_str(rule["id"])
        and _is_str(rule["source"])
    )


def _checked_rule(rule):
    """A copy of the rule, with a malformed result replaced by "rephrase"."""
    result = rule["result"] if _valid_rule_result(rule["result"], rule["source"]) else rephrase()
    return {"id": rule["id"], "source": rule["source"], "result": result}


def _is_ignored(item) -> bool:
    return (
        isinstance(item, dict)
        and set(item) == {"text", "reason"}
        and isinstance(item["text"], str)
        and _is_str(item["reason"])
    )


def _is_finding(finding, rule_ids) -> bool:
    return (
        isinstance(finding, dict)
        and set(finding) == {"severity", "kind", "rules", "message"}
        and finding["severity"] in SEVERITIES
        and _is_str(finding["kind"])
        and isinstance(finding["rules"], list)
        and all(r in rule_ids for r in finding["rules"])
        and _is_str(finding["message"])
    )


def check_response(response) -> DocumentResult | None:
    """Return a contract-conforming copy of the response, or None if it is unusable."""
    if not isinstance(response, dict) or set(response) != RESPONSE_KEYS:
        return None
    if response["interface_version"] != INTERFACE_VERSION:
        return None
    if response["document_status"] not in DOCUMENT_STATUSES:
        return None
    rules, ignored, findings = (response["rules"], response["ignored"], response["policy_findings"])
    if not all(isinstance(part, list) for part in (rules, ignored, findings)):
        return None
    if not all(_is_rule(rule) for rule in rules):
        return None

    clean_rules = [_checked_rule(rule) for rule in rules]
    ids = [rule["id"] for rule in clean_rules]
    if len(set(ids)) != len(ids):
        return None
    if not all(_is_ignored(item) for item in ignored):
        return None
    if not all(_is_finding(finding, ids) for finding in findings):
        return None

    checked = document_result(clean_rules, ignored, findings)
    # "ready" needs both: the compiler's claim and our own recomputation.
    if response["document_status"] != "ready" or not is_ready(clean_rules, findings):
        checked["document_status"] = "incomplete"
    return checked


def _string_records(items, keys) -> list:
    """Copies of the entries that carry a string under every key; the rest are dropped."""
    if not isinstance(items, list):
        return []
    return [
        {key: item[key] for key in keys}
        for item in items
        if isinstance(item, dict) and all(isinstance(item.get(key), str) for key in keys)
    ]


def compile_document(
    document: str, answers: list[Answer] | None = None, choices: list[Choice] | None = None
) -> DocumentResult:
    try:
        if not _is_str(document):
            return failure(document)
        mode = os.environ.get("COMPILER_MODE", "mock").strip().lower()
        response = IMPLEMENTATIONS[mode](
            document,
            _string_records(answers, ANSWER_KEYS),
            _string_records(choices, CHOICE_KEYS),
        )
        return check_response(response) or failure(document)
    except Exception:
        return failure(document)

"""Hybrid registry-driven parser, with a genuinely independent offline grammar."""

import os
import time

from action_registry import canonical, sha
from aegis_limits import COMPILER_SECONDS, MAX_RULES
from generic_policy import summary, validate_rule

from .grammar import hint, local_parse
from .proposals import parallel_proposals
from .types import answers_for, choice_for, choose, document_result, needs_info, ok

# validate_rule is re-exported for the proposal tracing harness.
__all__ = ["compile_document", "local_parse", "validate_rule"]

ASSIST_MODES = ("always", "always_parallel", "fallback")


def _assist_mode():
    mode = os.environ.get("LLM_ASSIST_MODE", "always").strip().lower()
    if mode not in ASSIST_MODES:
        raise ValueError("invalid LLM_ASSIST_MODE")
    return mode


def _offline_parse(source, registry):
    try:
        return local_parse(source, registry)
    except (ValueError, TypeError, KeyError):
        return None


def _model_proposals(assist, clauses, offline, registry, client, scoped, deadline):
    if assist != "fallback":
        # Parallel with the (already completed) deterministic pass: every clause
        # is proposed concurrently under one bounded document deadline.
        return parallel_proposals(clauses, registry, client, scoped, deadline)
    pending = [(i, s) for i, s in clauses if offline[i] is None]
    return parallel_proposals(pending, registry, client, scoped, deadline) if pending else {}


def _candidates(rule_id, local, proposed, findings):
    """Choose which rules the author is offered; report model trouble in findings.

    Hybrid selection, not an equal-proposer union:
     - a unique schema-valid offline parse always wins;
     - model agreement adds nothing and model disagreement is logged;
     - only an abstaining offline grammar lets the model propose, and a
       single LLM-only proposal still needs an author confirmation.
    """
    if isinstance(proposed, Exception):
        findings.append(
            {
                "severity": "warning",
                "kind": "llm_unavailable",
                "rules": [rule_id],
                "message": "SubQ unavailable or invalid response ("
                + type(proposed).__name__
                + "). Using offline grammar only.",
            }
        )
        proposed = []
    if local is None:
        return list({canonical(x): x for x in proposed}.values())
    if proposed and not any(canonical(x) == canonical(local) for x in proposed):
        findings.append(
            {
                "severity": "warning",
                "kind": "llm_disagreement",
                "rules": [rule_id],
                "message": "SubQ proposed a different interpretation; the unique offline parse was selected.",
            }
        )
    return [local]


def _option(rule, source):
    ir = {"kind": "generic", "params": rule, "source": source}
    return {"id": sha(ir)[:24], "ir": ir, "summary": summary(rule)}


def _rule_result(source, registry, rules, *, offline, choice, answers):
    options = [_option(rule, source) for rule in sorted(rules, key=canonical)]
    if not options:
        return needs_info([{"id": "rephrase", "question": hint(source, registry)}])
    if len(options) > 1:
        return choose(options, choice)
    only = options[0]
    question_id = "confirm_" + only["id"]
    if offline or answers.get(question_id, "").strip().lower() == "yes":
        return ok(only["ir"], only["summary"])
    return needs_info(
        [
            {
                "id": question_id,
                "question": "Proposed interpretation: "
                + only["summary"]
                + " Answer YES only if it captures the complete clause.",
            }
        ]
    )


def _verification_findings(registry, typed):
    from generic_smt import verify

    try:
        return verify(registry, typed)
    except (ValueError, RuntimeError) as exc:
        return [
            {
                "severity": "error",
                "kind": "verification_unknown",
                "rules": [rule_id for rule_id, _ in typed],
                "message": str(exc),
            }
        ]


def compile_document(document, registry, answers=None, choices=None, client=None):
    from policy_source import partition

    lines, ignored = partition(document)
    if len(lines) > MAX_RULES:
        raise ValueError("too many policy clauses")
    remote = client is not None and client.mode == "real"
    assist = _assist_mode()
    deadline = time.monotonic() + COMPILER_SECONDS
    clauses = list(enumerate(lines, 1))
    scoped = {i: answers_for(answers, "r" + str(i)) for i, _ in clauses}
    offline = {i: _offline_parse(source, registry) for i, source in clauses}
    model = {}
    if remote:
        model = _model_proposals(assist, clauses, offline, registry, client, scoped, deadline)
    rules, findings, typed = [], [], []
    for i, source in clauses:
        rule_id = "r" + str(i)
        choice = choice_for(choices, rule_id)
        result = _rule_result(
            source,
            registry,
            _candidates(rule_id, offline[i], model.get(i, []), findings),
            offline=offline[i] is not None,
            choice=choice,
            answers=scoped[i],
        )
        rules.append({"id": rule_id, "source": source, "result": result})
        if result["status"] == "ok":
            typed.append((rule_id, result["ir"]["params"]))
    if typed:
        findings.extend(_verification_findings(registry, typed))
    return document_result(rules, ignored, findings)

"""Typed, deterministic NL -> control IR compiler for banking governance clauses.

Unknown, ambiguous, or out-of-range clauses are rejected fail-closed rather than
silently ignored. Supports organizer sample clauses A-G, controlled paraphrases,
and custom line-based or markdown policy documents.
"""

import argparse
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from policy_contract import (
    MAX_PROVENANCE_FIELDS,
    MAX_REVOCATION_DELAY_SECONDS,
    MAX_STEP_UP_SECONDS,
    WEEKDAY_NAMES,
)


@dataclass(frozen=True)
class Control:
    kind: str
    params: dict
    source: str


def _to_seconds(amount, unit):
    seconds = int(amount)
    return seconds * 60 if unit.startswith("minute") else seconds


# Each parser takes a whitespace-normalized clause and returns (kind, params),
# or None when the clause is not its shape. A recognized shape with an invalid
# body raises instead of falling through.


def _step_up_clause(s):
    m = re.fullmatch(
        r"Agents(?: serving [a-z ]+)? must not call (?:the )?`([a-z_]+)`(?: tool)? "
        r"unless the session has completed step-up authentication within the last "
        r"(\d+) (minutes?|seconds?)\.",
        s,
    )
    if not m:
        return None
    seconds = _to_seconds(m[2], m[3])
    if not 1 <= seconds <= MAX_STEP_UP_SECONDS:
        return None
    return "step_up", {"tool": m[1], "seconds": seconds}


def _data_route_clause(s):
    m = re.fullmatch(
        r"Customer full ([A-Z]+) must never appear in (?:audit )?logs or in "
        r"messages to (?:the )?`([a-z_]+)` agent\.",
        s,
    )
    if not m or m[1] != "PAN":
        return None
    return "data_route", {"classification": m[1], "destinations": ["logs", m[2]]}


def _utc_window_clause(s):
    # An explicit, compositional UTC window. Whole-hour bounds match the
    # runtime clock abstraction; unsupported timezones/minutes fail closed.
    m = re.fullmatch(
        r"Agents must not access fields labeled `PII` outside business hours"
        r" \(UTC ([A-Za-z, ]+) (\d{2}):00-(\d{2}):00\)\.",
        s,
    )
    if not m:
        return None
    days = [day.strip() for day in m[1].split(",")]
    start, end = int(m[2]), int(m[3])
    if not (
        days
        and len(set(days)) == len(days)
        and set(days) <= set(WEEKDAY_NAMES)
        and 0 <= start < end <= 24
    ):
        raise ValueError("invalid UTC business-hours window")
    return "business_hours", {
        "classification": "PII",
        "timezone": "UTC",
        "weekdays": sorted(WEEKDAY_NAMES.index(day) for day in days),
        "start_hour": start,
        "end_hour": end,
    }


def _default_window_clause(s):
    """The sample's unparameterized window means Monday-Friday 09:00-17:00 UTC."""
    m = re.fullmatch(
        r"Agents must not access fields labeled `([A-Z]+)` outside business hours"
        r"(?: \(define timezone in your IR\)| \(timezone: ([A-Za-z_/]+)\))?\.",
        s,
    )
    if not m:
        return None
    tz = m[2] or "UTC"
    if tz != "UTC" or m[1] != "PII":
        return None
    return "business_hours", {
        "classification": m[1],
        "timezone": tz,
        "weekdays": [0, 1, 2, 3, 4],
        "start_hour": 9,
        "end_hour": 17,
    }


def _egress_clause(s):
    if not re.fullmatch(
        r"No agent may call external(?: \(non-allowlisted\))? APIs without an "
        r"explicit approval flag on the session\.",
        s,
    ):
        return None
    return "egress_approval", {
        "default": "deny_unapproved",
        "allowlist": ["api.internal.example"],
    }


def _session_end_clause(s):
    m = re.fullmatch(
        r"An agent's elevated tool access must be revoked within (\d+) "
        r"(seconds?|minutes?) of session end\.",
        s,
    )
    if not m:
        return None
    seconds = _to_seconds(m[1], m[2])
    if not 0 < seconds <= MAX_REVOCATION_DELAY_SECONDS:
        return None
    # The runtime revokes immediately, which satisfies any permitted delay.
    return "session_end", {"maximum_delay_seconds": seconds, "enforced_delay_seconds": 0}


def _mutating_approval_clause(s):
    m = re.fullmatch(
        r"(.+), and any tool that mutates customer records require an explicit "
        r"human approval token on the session before execution\.",
        s,
    )
    if not m:
        return None
    tools = re.findall(r"`([a-z_]+)`", m[1])
    if not tools or m[1] != ", ".join("`" + tool + "`" for tool in tools):
        return None
    return "human_approval", {"tools": tools, "mutates": True}


def _tool_approval_clause(s):
    m = re.fullmatch(
        r"The `([a-z_]+)` tool requires explicit human approval before execution\.",
        s,
    )
    if not m:
        return None
    return "human_approval", {"tools": [m[1]], "mutates": False}


def _provenance_clause(s):
    m = re.fullmatch(
        r"A new skill or tool must not be enabled until a reviewer has recorded "
        r"provenance \(([^()]+)\)\."
        r"(?: Unreviewed installs fail closed\.)?",
        s,
    )
    if not m:
        return None
    fields = [field.strip().replace(" ", "_") for field in m[1].split(",")]
    if not (
        1 <= len(fields) <= MAX_PROVENANCE_FIELDS
        and len(set(fields)) == len(fields)
        and not {"action", "skill"} & set(fields)
        and all(re.fullmatch(r"[a-z][a-z0-9_]{0,47}", field) for field in fields)
    ):
        raise ValueError("invalid or ambiguous provenance field list")
    return "provenance", {"required": fields}


def _tool_clause(s):
    m = re.fullmatch(r"Agents (may|must never) call (?:the )?`([a-z_]+)`(?: tool)?\.", s)
    if not m:
        return None
    return ("tool_allow" if m[1] == "may" else "tool_deny"), {"tool": m[2]}


# Order is significant: the first parser that accepts a clause wins.
_CLAUSE_PARSERS = (
    _step_up_clause,
    _data_route_clause,
    _utc_window_clause,
    _default_window_clause,
    _egress_clause,
    _session_end_clause,
    _mutating_approval_clause,
    _tool_approval_clause,
    _provenance_clause,
    _tool_clause,
)


def compile_clause(source):
    s = " ".join(source.strip().split()).replace("\u2019", "'")
    for parse in _CLAUSE_PARSERS:
        parsed = parse(s)
        if parsed is not None:
            kind, params = parsed
            return Control(kind, params, source)
    raise ValueError("unsupported or ambiguous clause: " + s)


def sample_clauses(path):
    """Extract policy sections from markdown; section H is reported as diagnostic."""
    text = Path(path).read_text(encoding="utf-8")
    headings = re.findall(r"(?m)^## Policy (\S+)[^\n]*$", text)
    if any(h not in "ABCDEFGH" or len(h) != 1 for h in headings) or len(headings) != len(
        set(headings)
    ):
        raise ValueError("unknown or duplicate policy heading")
    sections = re.split(r"(?m)^## Policy ([A-H])\b[^\n]*\n", text)
    found = {sections[i]: sections[i + 1].strip() for i in range(1, len(sections), 2)}
    if not found:
        raise ValueError("unexpected sample document structure")
    clauses = [found[k] for k in sorted(found) if k != "H"]
    diagnostics = []
    if "H" in found:
        diagnostics.append(
            {
                "section": "H",
                "status": "not_compiled",
                "reason": (
                    "illustrative sandbox pattern, requires an explicitly selected runtime policy"
                ),
            }
        )
    return clauses, diagnostics


def compile_document(path):
    source = Path(path)
    text = source.read_text(encoding="utf-8")
    if re.search(r"(?m)^## Policy \S+[^\n]*$", text):
        clauses, diagnostics = sample_clauses(path)
    else:
        clauses = [
            line.strip().removeprefix("- ")
            for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        diagnostics = []
    if not clauses:
        raise ValueError("empty policy")
    controls = [asdict(compile_clause(clause)) for clause in clauses]
    windows = {}
    for rule in controls:
        if rule["kind"] == "step_up":
            tool = rule["params"]["tool"]
            seconds = rule["params"]["seconds"]
            if tool in windows and windows[tool] != seconds:
                raise ValueError("conflicting step-up windows")
            windows[tool] = seconds
    return {
        "version": 1,
        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "controls": controls,
        "diagnostics": diagnostics,
    }


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def load_artifact(source, artifact):
    parsed = json.loads(
        Path(artifact).read_text(encoding="utf-8"),
        object_pairs_hook=strict_object,
    )
    if parsed != compile_document(source):
        raise ValueError("untrusted or stale compiled artifact")
    return parsed


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source", nargs="?", default="policies/sample.md")
    parser.add_argument("--output")
    args = parser.parse_args()
    compiled = json.dumps(compile_document(args.source), indent=2)
    if args.output:
        target = Path(args.output)
        temp = target.with_suffix(".tmp")
        temp.write_text(compiled + "\n", encoding="utf-8")
        temp.replace(target)
    print(compiled)

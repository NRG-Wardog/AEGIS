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


@dataclass(frozen=True)
class Control:
    kind: str
    params: dict
    source: str


def compile_clause(source):
    s = " ".join(source.strip().split()).replace("\u2019", "'")

    def control(kind, **params):
        return Control(kind, params, source)

    m = re.fullmatch(
        r"Agents(?: serving [a-z ]+)? must not call (?:the )?`([a-z_]+)`(?: tool)? "
        r"unless the session has completed step-up authentication within the last "
        r"(\d+) (minutes?|seconds?)\.",
        s,
    )
    if m:
        amount = int(m[2])
        seconds = amount * 60 if m[3].startswith("minute") else amount
        if 1 <= seconds <= 86400:
            return control("step_up", tool=m[1], seconds=seconds)

    m = re.fullmatch(
        r"Customer full ([A-Z]+) must never appear in (?:audit )?logs or in "
        r"messages to (?:the )?`([a-z_]+)` agent\.",
        s,
    )
    if m and m[1] == "PAN":
        return control("data_route", classification=m[1], destinations=["logs", m[2]])

    # An explicit, compositional UTC window. Whole-hour bounds match the
    # runtime clock abstraction; unsupported timezones/minutes fail closed.
    m = re.fullmatch(
        r"Agents must not access fields labeled `PII` outside business hours"
        r" \(UTC ([A-Za-z, ]+) (\d{2}):00-(\d{2}):00\)\.",
        s,
    )
    if m:
        day_names = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
        days = [day.strip() for day in m[1].split(",")]
        start, end = int(m[2]), int(m[3])
        if (
            days
            and len(set(days)) == len(days)
            and set(days) <= set(day_names)
            and 0 <= start < end <= 24
        ):
            return control(
                "business_hours",
                classification="PII",
                timezone="UTC",
                weekdays=sorted(day_names.index(day) for day in days),
                start_hour=start,
                end_hour=end,
            )
        raise ValueError("invalid UTC business-hours window")

    m = re.fullmatch(
        r"Agents must not access fields labeled `([A-Z]+)` outside business hours"
        r"(?: \(define timezone in your IR\)| \(timezone: ([A-Za-z_/]+)\))?\.",
        s,
    )
    if m:
        tz = m[2] or "UTC"
        if tz == "UTC" and m[1] == "PII":
            return control(
                "business_hours",
                classification=m[1],
                timezone=tz,
                weekdays=[0, 1, 2, 3, 4],
                start_hour=9,
                end_hour=17,
            )

    if re.fullmatch(
        r"No agent may call external(?: \(non-allowlisted\))? APIs without an "
        r"explicit approval flag on the session\.",
        s,
    ):
        return control(
            "egress_approval",
            default="deny_unapproved",
            allowlist=["api.internal.example"],
        )

    m = re.fullmatch(
        r"An agent's elevated tool access must be revoked within (\d+) "
        r"(seconds?|minutes?) of session end\.",
        s,
    )
    if m:
        amount = int(m[1])
        seconds = amount * 60 if m[2].startswith("minute") else amount
        if 0 < seconds <= 3600:
            return control(
                "session_end",
                maximum_delay_seconds=seconds,
                enforced_delay_seconds=0,
            )

    m = re.fullmatch(
        r"(.+), and any tool that mutates customer records require an explicit "
        r"human approval token on the session before execution\.",
        s,
    )
    if m:
        tools = re.findall(r"`([a-z_]+)`", m[1])
        if tools and m[1] == ", ".join("`" + tool + "`" for tool in tools):
            return control("human_approval", tools=tools, mutates=True)

    m = re.fullmatch(
        r"The `([a-z_]+)` tool requires explicit human approval before execution\.",
        s,
    )
    if m:
        return control("human_approval", tools=[m[1]], mutates=False)

    m = re.fullmatch(
        r"A new skill or tool must not be enabled until a reviewer has recorded "
        r"provenance \(([^()]+)\)\."
        r"(?: Unreviewed installs fail closed\.)?",
        s,
    )
    if m:
        fields = [field.strip().replace(" ", "_") for field in m[1].split(",")]
        if (
            1 <= len(fields) <= 16
            and len(set(fields)) == len(fields)
            and not {"action", "skill"} & set(fields)
            and all(re.fullmatch(r"[a-z][a-z0-9_]{0,47}", field) for field in fields)
        ):
            return control("provenance", required=fields)
        raise ValueError("invalid or ambiguous provenance field list")

    m = re.fullmatch(r"Agents (may|must never) call (?:the )?`([a-z_]+)`(?: tool)?\.", s)
    if m:
        return control("tool_allow" if m[1] == "may" else "tool_deny", tool=m[2])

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

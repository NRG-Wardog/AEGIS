"""Mock compiler (interface v2): whole document in, one result per rule out.

For UI testing only. It stands in for the future compiler, so it does the
compiler's job: split the document, recognise rules by simple keywords, and run
two toy whole-policy checks. It never guesses a missing value: it asks for it.

Splitting: one sentence per rule. Lines starting with "#" are ignored as
headings; sentences without a policy word (must, may, never, require...) are
ignored as descriptions. Leading "- ", "* " or "1. " list markers are removed.

Recognised rules (first match wins):
  business hours          -> needs label / timezone / hours, then ok
  card numbers + logs     -> ok (data_route)
  session end             -> needs delay, then ok (session_end)
  step-up / authenticate  -> needs tool / window, then ok (step_up)
  approval                -> needs tool, then ambiguous; a choice makes it ok
  never / must not + tool -> ok (tool_deny)
  may / can + tool        -> ok (tool_allow)
  anything else           -> needs_info / rephrase
Findings: the same tool both allowed and denied -> error "contradiction";
two rules with the same meaning -> warning "duplicate".
"""

import json
import re

from .summaries import summarize
from .types import (
    Answer,
    Choice,
    DocumentResult,
    Finding,
    Ignored,
    MissingItem,
    Rule,
    RuleResult,
    ambiguous,
    document_result,
    needs_info,
    ok,
    rephrase,
)

RETRY = "That answer was not understood. "

QUESTIONS = {
    "tool": "Which tool does this rule apply to (for example: wire transfer, or `wire_transfer`)?",
    "label": "Which field label does this rule apply to (for example: PII)?",
    "timezone": "Which timezone defines business hours (for example: UTC)?",
    "hours": "What are the business hours, Monday to Friday (for example: 09:00-17:00)?",
    "window": "Within how much time must step-up authentication have happened (for example: 5 minutes)?",
    "delay": "Within how much time after session end must access be revoked (for example: 1 minute)?",
}

# Plain-English names the mock understands for the synthetic tool registry.
TOOL_PHRASES = [
    (r"\bwire[ _-]?transfers?\b", "wire_transfer"),
    (r"\brefunds?\b", "issue_refund"),
    (r"\baccount deletion\b|\bdelet(?:e|ing) (?:customer )?accounts?\b", "delete_account"),
    (r"\b(?:account )?balances?\b", "get_balance"),
    (r"\bexport(?:ing)? customer data\b|\bdata exports?\b", "export_customer_data"),
]

POLICY_WORDS = re.compile(
    r"\b(must|may|can|never|requires?|required|cannot|can't|not allowed|prohibited|only|should|"
    r"forbidden|allowed)\b",
    re.I,
)
NOT_LABELS = {"UTC", "GMT", "AM", "PM", "API", "AI", "PAN"}


# --- splitting (the compiler's job, never the chatbot's) -----------------------------


def split_document(document: str) -> tuple[list[str], list[Ignored]]:
    rules: list[str] = []
    ignored: list[Ignored] = []
    for raw in document.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            ignored.append({"text": line, "reason": "heading"})
            continue
        line = re.sub(r"^(?:[-*•]|\d+[.)])\s+", "", line)
        for sentence in re.split(r"(?<=[.!?])\s+(?=[A-Z`])", line):
            sentence = sentence.strip()
            if not sentence:
                continue
            if POLICY_WORDS.search(sentence):
                rules.append(sentence)
            else:
                ignored.append({"text": sentence, "reason": "description, not a rule"})
    return rules, ignored


# --- value extraction ----------------------------------------------------------------


def _tool(text: str) -> str | None:
    m = re.search(r"`([a-z_][a-z0-9_]*)`", text)
    if m:
        return m[1]
    for pattern, tool in TOOL_PHRASES:
        if re.search(pattern, text, re.I):
            return tool
    m = re.fullmatch(r"\s*([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\s*", text)  # bare snake_case answer
    return m[1] if m else None


def _label(text: str) -> str | None:
    m = re.search(r"`([A-Z][A-Z0-9_]*)`", text)
    if m:
        return m[1]
    for token in re.findall(r"\b[A-Z]{2,}\b", text):
        if token not in NOT_LABELS:
            return token
    return None


def _seconds(text: str, limit: int) -> int | None:
    m = re.search(r"(\d+)\s*(hours?|hrs?|minutes?|mins?|seconds?|secs?)\b", text, re.I)
    if not m:
        return None
    unit = m[2].lower()
    seconds = int(m[1]) * (3600 if unit.startswith("h") else 60 if unit.startswith("m") else 1)
    return seconds if 1 <= seconds <= limit else None


def _hours(text: str) -> tuple[int, int] | None:
    m = re.search(r"\b(\d{1,2}):00\s*(?:-|–|to)\s*(\d{1,2}):00\b", text)
    if not m:
        return None
    start, end = int(m[1]), int(m[2])
    return (start, end) if 0 <= start < end <= 24 else None


def _timezone(text: str) -> str | None:
    m = re.search(r"\b(UTC|GMT)\b", text)
    if m:
        return "UTC"
    m = re.fullmatch(r"\s*([A-Za-z][A-Za-z0-9_/+\-]{0,39})\s*", text)
    return m[1] if m else None


# --- rule recognition ------------------------------------------------------------------


class _Fields:
    """Collects values for one rule from its text, or else from the author's answers."""

    def __init__(self, text: str, answers: dict[str, str]):
        self.text = text
        self.answers = answers
        self.missing: list[MissingItem] = []

    def get(self, field: str, extract, *args):
        value = extract(self.text, *args)
        if value is None and field in self.answers:
            value = extract(self.answers[field], *args)
            if value is None:
                self.missing.append({"id": field, "question": RETRY + QUESTIONS[field]})
                return None
        if value is None:
            self.missing.append({"id": field, "question": QUESTIONS[field]})
        return value

    def result(self, kind: str, params: dict) -> RuleResult:
        if self.missing:
            return needs_info(self.missing)
        ir = {"kind": kind, "params": params, "source": self.text}
        return ok(ir, summarize(ir))


def _recognise(text: str, answers: dict[str, str], choice: str | None) -> RuleResult:
    lower = text.lower()
    rule = _Fields(text, answers)

    if "business hours" in lower:
        label = rule.get("label", _label)
        timezone = rule.get("timezone", _timezone)
        window = rule.get("hours", _hours)
        return rule.result(
            "business_hours",
            {
                "classification": label,
                "timezone": timezone,
                "weekdays": [0, 1, 2, 3, 4],
                "start_hour": window[0] if window else None,
                "end_hour": window[1] if window else None,
            },
        )

    if re.search(r"\b(card numbers?|pan)\b", lower) and "log" in lower:
        destinations = ["logs"] + re.findall(r"`([a-z_][a-z0-9_]*)`", text)
        return rule.result("data_route", {"classification": "PAN", "destinations": destinations})

    if "session end" in lower or "session ends" in lower:
        delay = rule.get("delay", _seconds, 3600)
        return rule.result(
            "session_end", {"maximum_delay_seconds": delay, "enforced_delay_seconds": 0}
        )

    if "step-up" in lower or "authenticat" in lower:
        tool = rule.get("tool", _tool)
        seconds = rule.get("window", _seconds, 86400)
        return rule.result("step_up", {"tool": tool, "seconds": seconds})

    if "approv" in lower:
        tool = rule.get("tool", _tool)
        if rule.missing:
            return needs_info(rule.missing)
        options = []
        for option_id, mutates in (("a", False), ("b", True)):
            ir = {
                "kind": "human_approval",
                "params": {"tools": [tool], "mutates": mutates},
                "source": text,
            }
            options.append({"id": option_id, "ir": ir, "summary": summarize(ir)})
        picked = next((o for o in options if o["id"] == choice), None)
        return ok(picked["ir"], picked["summary"]) if picked else ambiguous(options)

    tool = _tool(text)
    if tool and re.search(
        r"\b(must never|must not|never|may not|cannot|can't|not allowed|"
        r"prohibited|forbidden)\b",
        lower,
    ):
        return rule.result("tool_deny", {"tool": tool})
    if tool and re.search(r"\b(may|can|allowed to)\b", lower):
        return rule.result("tool_allow", {"tool": tool})
    return rephrase()


# --- whole-policy checks ----------------------------------------------------------------


def _findings(rules: list[Rule]) -> list[Finding]:
    findings: list[Finding] = []
    ok_rules = [(r["id"], r["result"]["ir"]) for r in rules if r["result"]["status"] == "ok"]

    allowed = {ir["params"]["tool"]: rid for rid, ir in ok_rules if ir["kind"] == "tool_allow"}
    for rid, ir in ok_rules:
        if ir["kind"] == "tool_deny" and ir["params"]["tool"] in allowed:
            tool = ir["params"]["tool"]
            findings.append(
                {
                    "severity": "error",
                    "kind": "contradiction",
                    "rules": [allowed[tool], rid],
                    "message": f"`{tool}` is both allowed and blocked. Keep only one of these rules.",
                }
            )

    seen: dict[str, str] = {}
    for rid, ir in ok_rules:
        key = json.dumps([ir["kind"], ir["params"]], sort_keys=True)
        if key in seen:
            findings.append(
                {
                    "severity": "warning",
                    "kind": "duplicate",
                    "rules": [seen[key], rid],
                    "message": "These two rules mean the same thing. You can remove one.",
                }
            )
        else:
            seen[key] = rid
    return findings


def compile_document(
    document: str, answers: list[Answer] | None = None, choices: list[Choice] | None = None
) -> DocumentResult:
    texts, ignored = split_document(document)
    rules: list[Rule] = []
    for index, text in enumerate(texts, start=1):
        rule_id = f"r{index}"
        rule_answers = {
            a["id"]: a["value"].strip()
            for a in answers or []
            if a["rule_id"] == rule_id and a["value"].strip()
        }
        choice = next((c["option_id"] for c in choices or [] if c["rule_id"] == rule_id), None)
        try:
            result = _recognise(text, rule_answers, choice)
        except Exception:
            result = rephrase()  # section 6.2: an error on one rule affects only that rule
        rules.append({"id": rule_id, "source": text, "result": result})
    return document_result(rules, ignored, _findings(rules))

"""Types for the compiler adapter (see chatbot/COMPILER_INTERFACE.md, v2)."""

from typing import Literal, TypedDict

INTERFACE_VERSION = 2


# --- input ---------------------------------------------------------------------


class Answer(TypedDict):
    rule_id: str
    id: str
    value: str


class Choice(TypedDict):
    rule_id: str
    option_id: str


# --- per-rule result (section 4) -------------------------------------------------


class IR(TypedDict):
    kind: str
    params: dict
    source: str


class MissingItem(TypedDict):
    id: str
    question: str


class Option(TypedDict):
    id: str
    ir: IR
    summary: str


class OkResult(TypedDict):
    status: Literal["ok"]
    ir: IR
    summary: str


class NeedsInfoResult(TypedDict):
    status: Literal["needs_info"]
    missing: list[MissingItem]


class AmbiguousResult(TypedDict):
    status: Literal["ambiguous"]
    options: list[Option]  # at least 2


RuleResult = OkResult | NeedsInfoResult | AmbiguousResult


# --- whole-document output (section 3) -------------------------------------------


class Rule(TypedDict):
    id: str
    source: str
    result: RuleResult


class Ignored(TypedDict):
    text: str
    reason: str


class Finding(TypedDict):
    severity: Literal["error", "warning"]
    kind: str
    rules: list[str]
    message: str


class DocumentResult(TypedDict):
    interface_version: int
    document_status: Literal["ready", "incomplete"]
    rules: list[Rule]
    ignored: list[Ignored]
    policy_findings: list[Finding]


# --- constructors ----------------------------------------------------------------

REPHRASE_QUESTION = (
    "I could not map this rule to a supported rule type. "
    "Please rephrase it more explicitly (for example: name the tool and give "
    "exact times or durations)."
)


def ok(ir: IR, summary: str) -> OkResult:
    return {"status": "ok", "ir": ir, "summary": summary}


def needs_info(missing: list[MissingItem]) -> NeedsInfoResult:
    return {"status": "needs_info", "missing": missing}


def ambiguous(options: list[Option]) -> AmbiguousResult:
    return {"status": "ambiguous", "options": options}


def rephrase() -> NeedsInfoResult:
    return needs_info([{"id": "rephrase", "question": REPHRASE_QUESTION}])


def choose(options: list[Option], choice: str | None) -> OkResult | AmbiguousResult:
    """The option the author picked, or all of them when none was picked."""
    selected = next((o for o in options if o["id"] == choice), None)
    return ok(selected["ir"], selected["summary"]) if selected else ambiguous(options)


# --- reading the author's input --------------------------------------------------


def answers_for(answers: list[Answer] | None, rule_id: str) -> dict[str, str]:
    return {a["id"]: a["value"] for a in answers or [] if a["rule_id"] == rule_id}


def choice_for(choices: list[Choice] | None, rule_id: str) -> str | None:
    return next((c["option_id"] for c in choices or [] if c["rule_id"] == rule_id), None)


def is_ready(rules: list[Rule], findings: list[Finding]) -> bool:
    """Section 3: every rule ok and no error finding (an empty policy is never ready)."""
    return (
        bool(rules)
        and all(r["result"]["status"] == "ok" for r in rules)
        and not any(f["severity"] == "error" for f in findings)
    )


def document_result(
    rules: list[Rule], ignored: list[Ignored], findings: list[Finding]
) -> DocumentResult:
    return {
        "interface_version": INTERFACE_VERSION,
        "document_status": "ready" if is_ready(rules, findings) else "incomplete",
        "rules": rules,
        "ignored": ignored,
        "policy_findings": findings,
    }


def failure(document) -> DocumentResult:
    """Section 6.2: a failed call returns one rule r1 holding the whole document."""
    source = document if isinstance(document, str) else ""
    return document_result([{"id": "r1", "source": source, "result": rephrase()}], [], [])

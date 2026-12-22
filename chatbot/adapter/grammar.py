"""The offline grammar: one clause in, one validated rule (or None) out. No model involved."""

import os
import re
from functools import lru_cache
from typing import NamedTuple

from generic_policy import field_types, validate_rule

from .conditions import ConditionParser, symbolic_condition
from .english import matching_actions
from .prose import prose_condition


@lru_cache(maxsize=8)
def language(names):
    if os.environ.get("AEGIS_SPACY") == "0":
        return None, None  # measured ablation: action matching falls back to tokens
    import spacy
    from spacy.matcher import PhraseMatcher

    nlp = spacy.blank("en")
    matcher = PhraseMatcher(nlp.vocab, attr="LOWER")
    for name in names:
        matcher.add(name, [nlp.make_doc(x) for x in sorted({name, name.replace("_", " ")})])
    return nlp, matcher


QUALIFIER = (
    r"(only if|only when|unless|provided that|as long as|so long as|if and only if|without|when|if)"
)
# "<verb phrase> <target> [<qualifier> <condition>]"
COMMAND_CLAUSE = re.compile(
    r"(?:Agents? (?:may|can) (?:call|use)|ALLOW|DENY|REQUIRE|ALLOW_ONLY|Agents? (?:must not|must never|cannot) (?:call|use))\s+(.+?)(?:\s+"
    + QUALIFIER
    + r"\s+(.+))?",
    re.I,
)
# Anything else is read as controlled prose: "<sentence> [<qualifier> <condition>]".
PROSE_CLAUSE = re.compile(r"(.+?)(?:\s+" + QUALIFIER + r"\s+(.+))?", re.I)
RESTRICTIVE_WORDS = re.compile(
    r"\b(?:only|except|without|no more than|at most|at least|in the last|within the last|"
    r"provided|as long as|so long as)\b",
    re.I,
)
# Prose modals, applied to the lower-cased sentence. The first match wins.
PROSE_EFFECTS = (
    (
        "deny",
        re.compile(
            r"\b(?:must not|must never|cannot|can not|may not|never|prohibited|forbidden|"
            r"not permitted|not allowed|denied|under no circumstances)\b"
        ),
    ),
    ("require", re.compile(r"\b(?:must|required|requires)\b")),
    ("allow_only", re.compile(r"\bonly\b")),
    ("allow", re.compile(r"\b(?:may|can|is allowed|are allowed|is permitted|are permitted)\b")),
)


class Clause(NamedTuple):
    target: str
    qualifier: str  # lower-cased; "" when the clause has none
    condition: str | None
    prose: bool
    verb: str  # lower-cased text before the target


def _split_clause(sentence):
    match = COMMAND_CLAUSE.fullmatch(sentence)
    prose = not match
    if prose:
        match = PROSE_CLAUSE.fullmatch(sentence)
        if not match:
            return None
    target, qualifier, condition = match.groups()
    return Clause(
        target.strip().strip(chr(96)),
        (qualifier or "").lower(),
        condition,
        prose,
        sentence[: match.start(1)].strip().lower(),
    )


def _resolve_action(target, registry):
    """The single registered action the target names, or None."""
    nlp, matcher = language(tuple(registry["tools"]))
    names = set()
    if nlp is not None and matcher is not None:
        doc = nlp(target)
        names = {
            nlp.vocab.strings[mid]
            for mid, start, end in matcher(doc)
            if start == 0 and end == len(doc)
        }
    if len(names) == 1:
        return next(iter(names))
    matches = matching_actions(target, registry["tools"])
    return matches[0] if len(matches) == 1 else None


def _mentions(node, field):
    if isinstance(node, list):
        return any(_mentions(x, field) for x in node)
    if not isinstance(node, dict):
        return False
    if node.get("field") == field:
        return True
    return any(_mentions(v, field) for v in node.values())


def _prose_effect(sentence, qualifier, condition):
    lower = sentence.lower()
    effect = next((name for name, modal in PROSE_EFFECTS if modal.search(lower)), None)
    if effect is None:
        # A vague directive ("should be limited appropriately") must never
        # become an unconditional grant.
        return None
    # "prohibited unless P" and "not permitted without P" both mean only P.
    if qualifier in ("unless", "without") and effect == "deny":
        return "allow_only"
    if qualifier in ("provided that", "as long as", "so long as") and effect == "allow":
        return "allow_only"
    # Approval gates execution; require alone would never proceed.
    if effect == "require" and _mentions(condition, "ctx.request_approved"):
        return "allow_only"
    return effect


def _command_effect(verb, qualifier):
    if verb == "deny" or any(x in verb for x in ("must not", "must never", "cannot")):
        effect = "deny"
    elif verb in ("require", "allow_only"):
        effect = verb
    else:
        effect = "allow"
    if qualifier in ("only if", "only when"):
        return "allow_only" if effect == "allow" else None
    if qualifier == "unless" and effect != "deny":
        return None
    return effect


def _predicate(condition, qualifier, effect, action, registry):
    if condition is None:
        return True
    if not isinstance(condition, str):
        return condition  # already a typed predicate from controlled prose
    predicate = ConditionParser(
        symbolic_condition(condition), field_types(registry, action)
    ).parse()
    # "prohibited unless P" was already turned into allow-only P;
    # only a genuine deny-unless keeps the negated trigger.
    if qualifier in ("unless", "without") and effect == "deny":
        return {"op": "not", "arg": predicate}
    return predicate


def local_parse(source, registry):
    sentence = source.strip().removesuffix(".")
    clause = _split_clause(sentence)
    if clause is None:
        return None
    action = _resolve_action(clause.target, registry)
    if action is None:
        return None
    condition = clause.condition
    if clause.prose and condition is None:
        condition = prose_condition(sentence, action, registry)
    # A restrictive modal without a mapped condition would silently become an
    # unconditional grant; exceptions cannot be represented in one rule.
    if (not condition and RESTRICTIVE_WORDS.search(clause.target)) or re.search(
        r"\bexcept\b", sentence, re.I
    ):
        return None
    if clause.prose:
        effect = _prose_effect(sentence, clause.qualifier, condition)
    else:
        effect = _command_effect(clause.verb, clause.qualifier)
    if effect is None or (effect in ("require", "allow_only") and not condition):
        return None
    predicate = _predicate(condition, clause.qualifier, effect, action, registry)
    return validate_rule({"effect": effect, "action": action, "condition": predicate}, registry)


def hint(source, registry):
    """Focused, bounded question for a clause the offline grammar cannot map."""
    tools = registry["tools"]
    matches = matching_actions(source, tools)
    if re.search(r"\bexcept\b", source, re.I):
        return (
            "Exceptions cannot be represented inside one rule. Split the exception into its own "
            "clause (for example a separate ALLOW with an explicit condition) and name the field it changes."
        )
    if len(matches) == 1:
        action = matches[0]
        fields = ", ".join(sorted(field_types(registry, action))[:8])
        return (
            "Matched operation '" + action + "' but could not map the whole clause to an explicit "
            "condition. Registered fields: "
            + fields
            + ". Rewrite as, for example, ALLOW "
            + action
            + " only if arg.field >= 0, and split exceptions into their own clause."
        )
    if matches:
        return (
            "This clause could refer to several operations (" + ", ".join(matches[:8]) + "). "
            "Name exactly one operation and its explicit fields."
        )
    return (
        "No registered operation was recognized. Available operations include: "
        + ", ".join(sorted(tools)[:8])
        + ". Name one operation and an explicit condition over its fields."
    )

"""Conservative controlled-prose extraction: only explicit, registered facts."""

import re

from generic_policy import field_types

from .english import NUMBER_PHRASE, NUMBER_UNITS, number_words_value, stem

SMALL_NUMBER = r"one|two|three|four|five|six|seven|eight|nine|ten"
UNIT_SECONDS = {"second": 1, "minute": 60, "hour": 3600}
CALL_LIMIT = re.compile(
    r"\bno more than\s+(\d+|" + SMALL_NUMBER + r")\s+"
    r"[A-Za-z_][A-Za-z0-9_]*\s+calls?\b[^.]*?\b(?:in|within)\s+the\s+last\s+(\d+)\s+"
    r"(second|minute|hour)s?",
    re.I,
)
ONE_OF = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s+is\s+one\s+of\s+([^.]*)", re.I)
NUMERIC_BOUND = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s+(?:is\s+)?(below|under|less than|at most|no more than|up to|above|over|greater than|more than|at least|no less than)\s+\$?([0-9][0-9,]*(?:\.[0-9]+)?|"
    + NUMBER_PHRASE
    + r")",
    re.I,
)
# Every other matched phrase means "ge".
BOUND_OPS = {
    "below": "lt",
    "under": "lt",
    "less than": "lt",
    "at most": "le",
    "no more than": "le",
    "up to": "le",
    "above": "gt",
    "over": "gt",
    "greater than": "gt",
    "more than": "gt",
}
APPROVAL_CLAUSE = re.compile(
    r"\b(?:after|once|when|if|provided)\b[^.]*\b(?:human|operator|manager|reviewer)\b[^.]*\b(?:approv|authoriz|review)",
    re.I,
)
APPROVAL_PHRASE = re.compile(r"\bhuman approval\b|\bapproved by a human\b", re.I)


class _Unmappable(Exception):
    """A stated fact cannot be mapped to exactly one registered field."""


def prose_condition(text, action, registry):
    """Return a typed predicate or None. Never guesses a field: an ambiguous
    noun or enum literal returns None and the clause asks for clarification.
    """
    from schema_tree import layout

    plan = layout(registry, action)
    types = field_types(registry, action)
    try:
        parts = [
            *_call_limit(text, types),
            *_listed_values(text, plan.slots),
            *_numeric_bounds(text, types),
            *_human_approval(text, types),
        ]
        _add_enum_literals(text, plan.slots, parts)
    except _Unmappable:
        return None
    if not parts:
        return None
    return parts[0] if len(parts) == 1 else {"op": "and", "args": parts}


def _lowered_enum(spec):
    enum = spec.get("enum")
    return [str(v).lower() for v in enum] if isinstance(enum, list) else []


def _call_limit(text, types):
    """ "no more than N x calls in the last M minutes" against a registered counter."""
    match = CALL_LIMIT.search(text)
    if not match:
        return []
    seconds = int(match.group(2)) * UNIT_SECONDS[match.group(3).lower()]
    field = "ctx.calls_last_" + str(seconds) + "s"
    if field not in types:
        raise _Unmappable
    raw = match.group(1)
    limit = int(raw) if raw.isdigit() else NUMBER_UNITS[raw.lower()]
    return [{"op": "le", "left": {"field": field}, "right": {"value": limit}}]


def _listed_values(text, slots):
    """ "<noun> is one of a, b" against the only enum that holds every value."""
    parts = []
    for match in ONE_OF.finditer(text):
        tokens = [
            x.strip().strip("\"'")
            for x in re.split(r",|\bor\b|\band\b", match.group(2))
            if x.strip()
        ]
        if not tokens:
            raise _Unmappable
        candidates = [
            k
            for k, (spec, _) in slots.items()
            if isinstance(spec.get("enum"), list)
            and all(tok.lower() in _lowered_enum(spec) for tok in tokens)
        ]
        if len(candidates) != 1:
            raise _Unmappable
        spec = slots[candidates[0]][0]
        values = [spec["enum"][_lowered_enum(spec).index(tok.lower())] for tok in tokens]
        parts.append({"op": "in", "left": {"field": candidates[0]}, "values": values})
    return parts


def _numeric_bounds(text, types):
    parts = []
    for match in NUMERIC_BOUND.finditer(text):
        noun, word, raw = match.group(1), match.group(2).lower(), match.group(3).replace(",", "")
        wanted = stem(noun)
        fields = [
            k
            for k, t in types.items()
            if t in ("integer", "number") and stem(k.rsplit(".", 1)[-1]) == wanted
        ]
        if not fields:
            continue  # unrelated prose ("no more than three ...")
        if len(fields) != 1:
            raise _Unmappable
        if raw[0].isdigit():
            value = float(raw) if "." in raw else int(raw)
        else:
            value = number_words_value(raw)
            if value is None:
                raise _Unmappable
        parts.append(
            {
                "op": BOUND_OPS.get(word, "ge"),
                "left": {"field": fields[0]},
                "right": {"value": value},
            }
        )
    return parts


def _human_approval(text, types):
    if not (APPROVAL_CLAUSE.search(text) or APPROVAL_PHRASE.search(text)):
        return []
    if "ctx.request_approved" not in types:
        raise _Unmappable
    return [{"op": "eq", "left": {"field": "ctx.request_approved"}, "right": {"value": True}}]


def _add_enum_literals(text, slots, parts):
    """A bare enum value ("internal destinations") constrains the one field that has it."""
    for literal in {x.lower() for x in re.findall(r"[A-Za-z][A-Za-z0-9_-]{1,31}", text)}:
        fields = [k for k, (spec, _) in slots.items() if literal in _lowered_enum(spec)]
        if len(fields) > 1:
            raise _Unmappable
        if fields and not any(p.get("left", {}).get("field") == fields[0] for p in parts):
            spec = slots[fields[0]][0]
            value = spec["enum"][_lowered_enum(spec).index(literal)]
            parts.append({"op": "eq", "left": {"field": fields[0]}, "right": {"value": value}})

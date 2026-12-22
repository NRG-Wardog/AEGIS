"""Conservative controlled-prose extraction: only explicit, registered facts."""

import re

from generic_policy import field_types

from .english import NUMBER_PHRASE, NUMBER_UNITS, number_words_value, stem

SMALL_NUMBER = r"one|two|three|four|five|six|seven|eight|nine|ten"
UNIT_SECONDS = {"second": 1, "minute": 60, "hour": 3600}
CALL_LIMIT = re.compile(
    r"\b(?P<limit>no more than\s+(\d+|" + SMALL_NUMBER + r"))\s+"
    r"[A-Za-z_][A-Za-z0-9_]*\s+calls?\b[^.]*?"
    r"\b(?P<window>(?:in|within)\s+the\s+last\s+(\d+)\s+(second|minute|hour)s?)\b",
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
    r"\b(after|once|when|if|provided)\b[^.]*\b(human|operator|manager|reviewer)\b"
    r"[^.]*\b((?:approv|authoriz|review)\w*)",
    re.I,
)
BEFORE_EXECUTION = re.compile(r"\bbefore\s+execution\b", re.I)
WORD = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,31}")
APPROVAL_PHRASE = re.compile(r"\bhuman approval\b|\bapproved by a human\b", re.I)


class _Unmappable(Exception):
    """A stated fact cannot be mapped to exactly one registered field."""


def prose_condition(text, action, registry, spans=None):
    """Return a typed predicate or None. Never guesses a field: an ambiguous
    noun or enum literal returns None and the clause asks for clarification.

    On success the character ranges that produced a condition are appended to
    ``spans`` so that the caller can refuse a clause with unmapped remainder.
    """
    from schema_tree import layout

    plan = layout(registry, action)
    types = field_types(registry, action)
    used = []
    try:
        parts = [
            *_call_limit(text, types, used),
            *_listed_values(text, plan.slots, used),
            *_numeric_bounds(text, types, used),
            *_human_approval(text, types, used),
        ]
        _add_enum_literals(text, plan.slots, parts, used)
    except _Unmappable:
        return None
    if not parts:
        return None
    if spans is not None:
        spans.extend(used)
    return parts[0] if len(parts) == 1 else {"op": "and", "args": parts}


def _lowered_enum(spec):
    enum = spec.get("enum")
    return [str(v).lower() for v in enum] if isinstance(enum, list) else []


def _call_limit(text, types, used):
    """ "no more than N x calls in the last M minutes" against a registered counter."""
    match = CALL_LIMIT.search(text)
    if not match:
        return []
    seconds = int(match.group(4)) * UNIT_SECONDS[match.group(5).lower()]
    field = "ctx.calls_last_" + str(seconds) + "s"
    if field not in types:
        raise _Unmappable
    raw = match.group(2)
    used += [match.span("limit"), match.span("window")]
    limit = int(raw) if raw.isdigit() else NUMBER_UNITS[raw.lower()]
    return [{"op": "le", "left": {"field": field}, "right": {"value": limit}}]


def _listed_values(text, slots, used):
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
        used.append((match.end(1), match.end()))
    return parts


def _numeric_bounds(text, types, used):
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
        used.append(match.span())
    return parts


def _human_approval(text, types, used):
    clause = APPROVAL_CLAUSE.search(text)
    stated = list(APPROVAL_PHRASE.finditer(text))
    if not (clause or stated):
        return []
    if "ctx.request_approved" not in types:
        raise _Unmappable
    # Only the words that state the approval are accounted for; whatever stands
    # between them ("not", "senior", "or") stays unmapped.
    if clause:
        used += [clause.span(1), clause.span(2), clause.span(3)]
    used += [m.span() for m in stated]
    used += [m.span() for m in BEFORE_EXECUTION.finditer(text)]
    return [{"op": "eq", "left": {"field": "ctx.request_approved"}, "right": {"value": True}}]


def _add_enum_literals(text, slots, parts, used):
    """A bare enum value ("internal destinations") constrains the one field that has it."""
    words = list(WORD.finditer(text))
    for literal in dict.fromkeys(m.group().lower() for m in words):
        fields = [k for k, (spec, _) in slots.items() if literal in _lowered_enum(spec)]
        if len(fields) > 1:
            raise _Unmappable
        if fields and not any(p.get("left", {}).get("field") == fields[0] for p in parts):
            spec = slots[fields[0]][0]
            value = spec["enum"][_lowered_enum(spec).index(literal)]
            parts.append({"op": "eq", "left": {"field": fields[0]}, "right": {"value": value}})
            used += [m.span() for m in words if m.group().lower() == literal]

"""Domain-neutral temporal facts derived from durable admitted events.

The same function computes a provider's value from an ordered event list for
both SQLite and PostgreSQL stores, so policy semantics cannot drift between
them. Events are {time_ns, subject, action, outcome, facts}. All windows are
rolling, bounded to one day, and evaluated against a trusted clock supplied by
the caller. A fact that cannot be established is None (unknown), never zero.
"""

import re
from fractions import Fraction

WINDOW_MAX = 86400
NS_PER_SECOND = 1_000_000_000
NS_PER_DAY = 86_400 * NS_PER_SECOND
COUNT = re.compile(
    r"(?:(subject)_)?(calls|denials|violations|distinct_actions)_last_([1-9][0-9]{0,5})s"
)
AGGREGATE = re.compile(
    r"(?:(subject)_)?(sum|min|max|avg)_([A-Za-z_][A-Za-z0-9_]{0,63})_last_([1-9][0-9]{0,5})s"
)
RESOURCE = re.compile(r"resource_([A-Za-z_][A-Za-z0-9_]{0,40})_calls_last_([1-9][0-9]{0,5})s")
FIXED = re.compile(r"(?:(subject)_)?(calls|denials)_utc_day")
SIMPLE = {
    "seconds_since_previous_action": "integer",
    "previous_action": "string",
    "previous_outcome": "string",
}


def _window(value):
    return int(value) if int(value) <= WINDOW_MAX else None


def describe(name):
    """Declared context type for a provider name, or None if unknown."""
    if not isinstance(name, str) or not name:
        return None
    if name in SIMPLE:
        return SIMPLE[name]
    match = COUNT.fullmatch(name)
    if match and _window(match.group(3)):
        return "integer"
    match = AGGREGATE.fullmatch(name)
    if match and _window(match.group(4)):
        return "number" if match.group(2) == "avg" else "integer"
    match = RESOURCE.fullmatch(name)
    if match and _window(match.group(2)):
        return "integer"
    if FIXED.fullmatch(name):
        return "integer"
    return None


def is_temporal(name):
    return describe(name) is not None


def aggregate_fields(names):
    """Map recorded numeric fact keys to the aggregate providers that consume them."""
    out = {}
    for name in names:
        match = AGGREGATE.fullmatch(name)
        if match and _window(match.group(4)):
            out.setdefault(match.group(3), []).append(name)
    return out


def resource_fields(names):
    """Map recorded resource fact keys to the quota providers that consume them."""
    out = {}
    for name in names:
        match = RESOURCE.fullmatch(name)
        if match and _window(match.group(2)):
            out.setdefault(match.group(1), []).append(name)
    return out


def window_seconds(name):
    match = COUNT.fullmatch(name) or AGGREGATE.fullmatch(name) or RESOURCE.fullmatch(name)
    if match:
        return _window(match.group(match.lastindex))
    return None


def _selected(events, now_ns, seconds):
    if seconds is None:
        return None
    cutoff = now_ns - seconds * NS_PER_SECOND
    return [event for event in events if event["time_ns"] >= cutoff]


def _subject_history(events, subject):
    mine = [event for event in events if event.get("subject") == subject]
    mine.sort(key=lambda event: (event["time_ns"], event.get("id", "")))
    return mine


def _admitted(events):
    return [event for event in events if event["outcome"] == "ALLOW"]


def _previous_action(mine, now_ns):
    admitted = _admitted(mine)
    return admitted[-1]["action"] if admitted else None


def _previous_outcome(mine, now_ns):
    return mine[-1]["outcome"] if mine else None


def _seconds_since_previous_action(mine, now_ns):
    admitted = _admitted(mine)
    if not admitted:
        return None
    return max(0, (now_ns - admitted[-1]["time_ns"]) // NS_PER_SECOND)


_SIMPLE_FACTS = {
    "previous_action": _previous_action,
    "previous_outcome": _previous_outcome,
    "seconds_since_previous_action": _seconds_since_previous_action,
}


def _utc_day_count(match, mine, now_ns, action):
    day_start = (now_ns // NS_PER_DAY) * NS_PER_DAY
    today = [event for event in mine if event["time_ns"] >= day_start]
    wanted = "ALLOW" if match.group(2) == "calls" else "DENY"
    subject_wide = bool(match.group(1))
    return sum(
        event["outcome"] == wanted and (subject_wide or event.get("action") == action)
        for event in today
    )


def _resource_count(match, mine, now_ns, current):
    field = match.group(1)
    if not current or field not in current:
        return None  # the grouping key is not established
    selected = _selected(mine, now_ns, _window(match.group(2)))
    return sum(
        event["outcome"] == "ALLOW" and (event.get("facts") or {}).get(field) == current[field]
        for event in selected
    )


def _distinct_admitted_actions(events):
    return len({event.get("action") for event in _admitted(events)})


def _window_count(match, mine, now_ns, action):
    selected = _selected(mine, now_ns, _window(match.group(3)))
    counted = match.group(2)
    if counted == "distinct_actions":
        return _distinct_admitted_actions(selected)
    subject_wide = bool(match.group(1))
    selected = [event for event in selected if subject_wide or event.get("action") == action]
    if counted == "calls":
        return sum(event["outcome"] == "ALLOW" for event in selected)
    if counted == "denials":
        return sum(event["outcome"] == "DENY" for event in selected)
    # violations: denials of this action, even for the subject-wide spelling
    return sum(event["outcome"] == "DENY" and event.get("action") == action for event in selected)


def _recorded_values(events, field):
    """The fact of every event, or None if any event did not record it."""
    values = []
    for event in events:
        if field not in (event.get("facts") or {}):
            return None  # a missing recorded fact makes the aggregate unknown
        values.append(event["facts"][field])
    return values


def _window_aggregate(match, mine, now_ns, action):
    selected = [
        event
        for event in _selected(mine, now_ns, _window(match.group(4)))
        if event["outcome"] == "ALLOW" and (match.group(1) or event.get("action") == action)
    ]
    field, aggregate = match.group(3), match.group(2)
    if not selected:
        return None  # min/max/avg/sum of no events is not evidence of zero
    values = _recorded_values(selected, field)
    if values is None:
        return None
    if aggregate == "sum":
        return sum(values)
    if aggregate == "min":
        return min(values)
    if aggregate == "max":
        return max(values)
    return float(sum((Fraction(item) for item in values), Fraction(0)) / len(values))


def value(name, events, now_ns, subject, action, current=None):
    """Evaluate one provider. Returns None when the fact is not established.

    ``current`` carries the current request's recorded fact values; resource
    quotas group prior admissions by the same key and are unknown without it.
    """
    if describe(name) is None:
        raise ValueError("unknown temporal provider")
    mine = _subject_history(events, subject)
    simple = _SIMPLE_FACTS.get(name)
    if simple:
        return simple(mine, now_ns)
    match = FIXED.fullmatch(name)
    if match:
        return _utc_day_count(match, mine, now_ns, action)
    match = RESOURCE.fullmatch(name)
    if match:
        return _resource_count(match, mine, now_ns, current)
    match = COUNT.fullmatch(name)
    if match:
        return _window_count(match, mine, now_ns, action)
    return _window_aggregate(AGGREGATE.fullmatch(name), mine, now_ns, action)

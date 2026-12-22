"""Strict executable IR validation for hybrid policy bundles."""

import re
from action_registry import TOOLS

# Clause limits, shared with the deterministic compiler (policy_ir).
MAX_STEP_UP_SECONDS = 86400
MAX_REVOCATION_DELAY_SECONDS = 3600
MAX_PROVENANCE_FIELDS = 16
MAX_LIST_ITEMS = 64
MAX_SOURCE_CHARS = 50000
# The IR numbers weekdays by position in this tuple.
WEEKDAY_NAMES = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def require(condition, message="unsupported or invalid control"):
    if not condition:
        raise ValueError(message)


def integer(value, lo, hi):
    return type(value) is int and lo <= value <= hi


def strings(value, pattern, *, empty=False):
    return (
        isinstance(value, list)
        and (empty or bool(value))
        and len(value) <= MAX_LIST_ITEMS
        and all(isinstance(x, str) and re.fullmatch(pattern, x) for x in value)
        and len(set(value)) == len(value)
    )


def validate_control(rule):
    require(isinstance(rule, dict) and set(rule) == {"kind", "params", "source"})
    k, p, source = rule["kind"], rule["params"], rule["source"]
    require(
        isinstance(k, str)
        and isinstance(p, dict)
        and isinstance(source, str)
        and bool(source.strip())
        and len(source) <= MAX_SOURCE_CHARS
    )

    def keys(*names):
        require(set(p) == set(names))

    if k in ("tool_allow", "tool_deny"):
        keys("tool")
        require(isinstance(p["tool"], str) and p["tool"] in TOOLS, "unknown tool")
    elif k == "step_up":
        keys("tool", "seconds")
        require(isinstance(p["tool"], str) and p["tool"] in TOOLS, "unknown tool")
        require(integer(p["seconds"], 1, MAX_STEP_UP_SECONDS))
    elif k == "human_approval":
        keys("tools", "mutates")
        require(
            strings(p["tools"], r"[a-z_][a-z0-9_]*", empty=True)
            and all(t in TOOLS for t in p["tools"]),
            "unknown tool",
        )
        require(type(p["mutates"]) is bool and (p["tools"] or p["mutates"]))
    elif k == "business_hours":
        keys("classification", "timezone", "weekdays", "start_hour", "end_hour")
        require(p["classification"] == "PII" and p["timezone"] == "UTC")
        days = p["weekdays"]
        require(
            isinstance(days, list)
            and bool(days)
            and all(integer(d, 0, 6) for d in days)
            and len(set(days)) == len(days)
        )
        require(
            integer(p["start_hour"], 0, 23)
            and integer(p["end_hour"], 1, 24)
            and p["start_hour"] < p["end_hour"]
        )
    elif k == "data_route":
        keys("classification", "destinations")
        require(p["classification"] == "PAN")
        require(strings(p["destinations"], r"[a-z][a-z0-9_.-]{0,199}"))
    elif k == "egress_approval":
        keys("default", "allowlist")
        require(p["default"] == "deny_unapproved")
        require(strings(p["allowlist"], r"[a-z0-9][a-z0-9.-]{0,199}", empty=True))
    elif k == "session_end":
        keys("maximum_delay_seconds", "enforced_delay_seconds")
        require(
            integer(p["maximum_delay_seconds"], 1, MAX_REVOCATION_DELAY_SECONDS)
            and type(p["enforced_delay_seconds"]) is int
            and p["enforced_delay_seconds"] == 0
        )
    elif k == "provenance":
        keys("required")
        require(
            strings(p["required"], r"[a-z][a-z0-9_]{0,47}")
            and len(p["required"]) <= MAX_PROVENANCE_FIELDS
            and not {"action", "skill"} & set(p["required"])
        )
    else:
        raise ValueError("unsupported control kind")
    return rule

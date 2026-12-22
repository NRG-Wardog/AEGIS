"""Deterministic plain-English summaries generated from the IR itself.

Contract rule 3: the summary is built from the IR by fixed templates, never
written freely by an LLM, so what the author confirms matches the IR exactly.
Unknown kinds (or unexpected params) fall back to a generic, complete listing.
"""

import json

from .types import IR

DAY_NAMES = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def _tools(names) -> str:
    return ", ".join(f"`{name}`" for name in names)


def _step_up(p):
    return (
        f"Block calls to `{p['tool']}` unless the session completed step-up "
        f"authentication in the last {int(p['seconds'])} seconds."
    )


def _data_route(p):
    return f"Never send {p['classification']} data to: " f"{', '.join(p['destinations'])}."


def _business_hours(p):
    days = ", ".join(DAY_NAMES[d] for d in p["weekdays"])
    return (
        f"Allow access to fields labeled {p['classification']} only on {days}, "
        f"{int(p['start_hour']):02d}:00-{int(p['end_hour']):02d}:00 "
        f"({p['timezone']})."
    )


def _egress_approval(p):
    return (
        "Block calls to external APIs that are not on the allowlist "
        f"({', '.join(p['allowlist'])}) unless the session has an explicit "
        f"approval flag (default: {p['default']})."
    )


def _session_end(p):
    return (
        "Revoke elevated tool access at session end: required within "
        f"{int(p['maximum_delay_seconds'])} seconds, enforced after "
        f"{int(p['enforced_delay_seconds'])} seconds."
    )


def _human_approval(p):
    text = "Require an explicit human approval token before calling " f"{_tools(p['tools'])}"
    if p["mutates"]:
        text += " and any tool that mutates customer records"
    return text + "."


def _provenance(p):
    return (
        "Block enabling a new skill or tool until a reviewer has recorded: "
        f"{', '.join(p['required'])}."
    )


def _tool_allow(p):
    return f"Allow calls to `{p['tool']}`."


def _tool_deny(p):
    return f"Block all calls to `{p['tool']}`."


TEMPLATES = {
    "step_up": (_step_up, {"tool", "seconds"}),
    "data_route": (_data_route, {"classification", "destinations"}),
    "business_hours": (
        _business_hours,
        {"classification", "timezone", "weekdays", "start_hour", "end_hour"},
    ),
    "egress_approval": (_egress_approval, {"default", "allowlist"}),
    "session_end": (_session_end, {"maximum_delay_seconds", "enforced_delay_seconds"}),
    "human_approval": (_human_approval, {"tools", "mutates"}),
    "provenance": (_provenance, {"required"}),
    "tool_allow": (_tool_allow, {"tool"}),
    "tool_deny": (_tool_deny, {"tool"}),
}


def generic_summary(ir: IR) -> str:
    params = json.dumps(ir.get("params", {}), sort_keys=True)
    return f"Rule of type '{ir.get('kind')}' with parameters {params}."


def summarize(ir: IR) -> str:
    """Return a summary that covers every param, or the generic listing."""
    entry = TEMPLATES.get(ir.get("kind"))
    params = ir.get("params")
    # A template is used only when the params match it exactly, so no param
    # can be silently left out of what the author confirms.
    if entry and isinstance(params, dict) and set(params) == entry[1]:
        try:
            return entry[0](params)
        except (KeyError, TypeError, ValueError, IndexError):
            pass
    return generic_summary(ir)

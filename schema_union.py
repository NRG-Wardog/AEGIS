"""Disjoint heterogeneous JSON Schema alternatives.

The actual JSON value selects a unique typed branch. A policy sees only
that active branch through as_<type> paths. No invented caller tag.
Integer and number overlap in JSON Schema, so that pair is rejected.
"""

from generic_policy import need
from schema_tree import OPTIONAL

KINDS = {"null", "boolean", "integer", "number", "string", "array", "object"}


def is_union(s):
    return isinstance(s.get("type"), list)


def normalize(raw, depth):
    from schema_tree import normalize
    from aegis_limits import MAX_SCHEMA_DEPTH

    need(depth <= MAX_SCHEMA_DEPTH, "union depth budget")
    need(
        set(raw) <= {"type", "oneOf", "anyOf", "description", "title"},
        "unsupported heterogeneous union constraints",
    )
    keys = [k for k in ("oneOf", "anyOf") if k in raw]
    need(len(keys) <= 1, "multiple union forms")
    declared = raw.get("type")
    if keys:
        branches = raw[keys[0]]
        need(
            isinstance(branches, list) and 2 <= len(branches) <= len(KINDS),
            "invalid union branches",
        )
    else:
        need(
            isinstance(declared, list)
            and 2 <= len(declared) <= len(KINDS)
            and all(isinstance(k, str) and k in KINDS for k in declared),
            "invalid union types",
        )
        need(
            not any(k in ("array", "object") for k in declared),
            "structured union requires explicit branch schemas",
        )
        branches = [{"type": k} for k in declared]
    normalized = []
    for b in branches:
        need(
            isinstance(b, dict) and isinstance(b.get("type"), str) and b["type"] in KINDS,
            "union branch requires a unique type",
        )
        s = normalize(b, depth + 1)
        need(
            not s.get("nullable") and not s.get(OPTIONAL),
            "nullable/optional union branch requires explicit null alternative",
        )
        normalized.append(s)
    types = [x["type"] for x in normalized]
    need(
        len(set(types)) == len(types) and not {"integer", "number"} <= set(types),
        "overlapping heterogeneous branch types",
    )
    if declared is not None:
        need(
            isinstance(declared, list)
            and len(declared) == len(types)
            and set(declared) == set(types),
            "union type mismatch",
        )
    normalized.sort(key=lambda s: s["type"])
    return {"type": [x["type"] for x in normalized], "oneOf": normalized}


def selected(s, value):
    from schema_tree import validate_node

    choices = []
    for i, b in enumerate(s["oneOf"]):
        try:
            validate_node(b, value)
        except ValueError:
            continue
        choices.append(i)
    need(len(choices) == 1, "value does not match one disjoint branch")
    return choices[0]

"""Registry-driven typed authorization language; no action-specific code."""

import json
import math
import operator
import re
from decimal import Decimal
from action_registry import sha
from aegis_limits import MAX_ACTIONS, MAX_REGISTRY_BYTES

NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}")
FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
KINDS = {"boolean", "integer", "number", "string"}
COMPARISONS = {
    "eq": operator.eq,
    "ne": operator.ne,
    "lt": operator.lt,
    "le": operator.le,
    "gt": operator.gt,
    "ge": operator.ge,
}
COMPARE = set(COMPARISONS)
# (schema keyword, comparison a value must satisfy against the declared limit)
NUMERIC_BOUNDS = (
    ("minimum", operator.ge),
    ("maximum", operator.le),
    ("exclusiveMinimum", operator.gt),
    ("exclusiveMaximum", operator.lt),
)
MAX_DEPTH = 16
MAX_NODES = 256
MAX_NUMBER = 10**18
MAX_STRING_LENGTH = 4096
MAX_ENUM_VALUES = 128
MAX_DESCRIPTION_CHARS = 4000


def need(test, message):
    if not test:
        raise ValueError(message)


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def constant(value):
        raise ValueError("nonfinite JSON number")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def numeric(value):
    return (
        type(value) in (int, float)
        and (type(value) is int or math.isfinite(value))
        and abs(value) <= MAX_NUMBER
    )


def primitive(value, kind):
    if kind == "boolean":
        return type(value) is bool
    if kind == "integer":
        return type(value) is int and numeric(value)
    if kind == "number":
        return numeric(value)
    # Lone surrogates cannot be encoded, so they are never a valid string.
    return (
        isinstance(value, str)
        and len(value) <= MAX_STRING_LENGTH
        and all(not 0xD800 <= ord(c) <= 0xDFFF for c in value)
    )


def number(value):
    return Decimal(str(value))


def scalar_schema(raw):
    need(isinstance(raw, dict), "invalid field schema")
    allowed = {
        "type",
        "description",
        "title",
        "default",
        "examples",
        "enum",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "minLength",
        "maxLength",
    }
    need(set(raw) <= allowed and raw.get("type") in KINDS, "unsupported field schema")
    kind = raw["type"]
    out = {"type": kind}
    for key, _ in NUMERIC_BOUNDS:
        if key in raw:
            need(kind in ("integer", "number") and numeric(raw[key]), "invalid numeric constraint")
            out[key] = raw[key]
    for key in ("minLength", "maxLength"):
        if key in raw:
            need(
                kind == "string" and type(raw[key]) is int and 0 <= raw[key] <= MAX_STRING_LENGTH,
                "invalid length constraint",
            )
            out[key] = raw[key]
    if "enum" in raw:
        values = raw["enum"]
        need(
            isinstance(values, list)
            and 0 < len(values) <= MAX_ENUM_VALUES
            and all(primitive(v, kind) for v in values),
            "invalid enum",
        )
        out["enum"] = values
    return out


def schema_field(raw):
    from schema_tree import normalize

    return normalize(raw)


def object_schema(raw):
    from schema_tree import fields

    return fields(raw)


def load_registry(raw):
    need(isinstance(raw, dict), "registry must be an object")
    if "tools" in raw and "contextSchema" in raw:
        need(set(raw) == {"tools", "contextSchema"}, "invalid registry wrapper")
        tools, context = raw["tools"], object_schema(raw["contextSchema"])
    else:
        tools, context = raw, {}
    need(isinstance(tools, dict) and 0 < len(tools) <= MAX_ACTIONS, "registry tool limit")
    result = {}
    for name, spec in sorted(tools.items()):
        need(
            NAME.fullmatch(name)
            and isinstance(spec, dict)
            and set(spec) <= {"description", "inputSchema"},
            "invalid tool specification",
        )
        description = spec.get("description", "")
        need(
            isinstance(description, str) and len(description) <= MAX_DESCRIPTION_CHARS,
            "invalid tool description",
        )
        result[name] = {
            "description": description,
            "args": object_schema(spec["inputSchema"]),
            "schema_sha256": sha(spec["inputSchema"]),
        }
    registry = {"tools": result, "context": context}
    from schema_tree import layout

    for action in result:
        layout(registry, action)
    return registry


def read_registry(path):
    with open(path, encoding="utf-8") as file:
        raw = file.read(MAX_REGISTRY_BYTES + 1)
        need(len(raw) <= MAX_REGISTRY_BYTES, "registry size limit")
        return load_registry(strict_json(raw))


def validate_scalar(field, value):
    kind = field["type"]
    need(primitive(value, kind), "invalid field type")
    if "enum" in field:
        need(value in field["enum"], "enum mismatch")
    if kind in ("integer", "number"):
        n = number(value)
        for key, within in NUMERIC_BOUNDS:
            if key in field:
                need(within(n, number(field[key])), "numeric bound")
    elif kind == "string":
        need(
            field.get("minLength", 0) <= len(value) <= field.get("maxLength", MAX_STRING_LENGTH),
            "string bound",
        )
        if "pattern" in field:
            # Only propertyNames/key schemas carry a pattern; JSON Schema
            # pattern is unanchored search. A regex budget exhaustion is a
            # ValueError and therefore never a grant.
            from schema_tree import regex_matches

            need(regex_matches(value, field["pattern"]), "pattern mismatch")
    from schema_composition import KEYS, concrete

    if any(k in field for k in KEYS):
        need(concrete(field, value), "composition mismatch")


def validate_values(spec, values):
    from schema_tree import validate

    return validate(spec, values)


def field_types(registry, action):
    from schema_tree import layout

    need(action in registry["tools"], "unknown action")
    plan = layout(registry, action)
    types = plan.types()
    # Collection fields are terms for membership/in tests even though they
    # own no scalar slot of their own.
    for path, (spec, _, _) in plan.nodes.items():
        if spec["type"] == "array":
            types.setdefault(path, "array")
    return types


def compatible(a, b):
    return a == b or {a, b} <= {"integer", "number"}


def validate_rule(rule, registry):
    need(
        isinstance(rule, dict) and set(rule) == {"effect", "action", "condition"},
        "invalid generic rule",
    )
    effect, action = rule["effect"], rule["action"]
    need(
        effect in ("allow", "deny", "require", "allow_only") and isinstance(action, str),
        "invalid rule effect/action",
    )
    from schema_tree import layout
    from policy_operators import validate

    validate(rule["condition"], layout(registry, action))
    return rule


def evaluate(expr, values):
    if type(expr) is bool:
        return expr
    op = expr["op"]
    if op == "and":
        return all(evaluate(x, values) for x in expr["args"])
    if op == "or":
        return any(evaluate(x, values) for x in expr["args"])
    if op == "not":
        return not evaluate(expr["arg"], values)

    def term(t):
        v = values[t["field"]] if "field" in t else t["value"]
        return number(v) if numeric(v) else v

    a = term(expr["left"])
    if op == "in":
        return any(a == term({"value": v}) for v in expr["values"])
    b = term(expr["right"])
    return COMPARISONS[op](a, b)


def decide(registry, rules, action, args, context):
    need(action in registry["tools"], "unknown action")
    from schema_tree import layout
    from policy_operators import validate, concrete

    plan = layout(registry, action)
    values = plan.project(args, context)
    granted = False
    for rid, rule in rules:
        if rule["action"] != action:
            continue
        effect = rule["effect"]
        match = concrete(validate(rule["condition"], plan), plan, values)
        if effect == "deny" and match is not False:
            return False, "Denied by " + rid + (" (unknown condition)" if match is None else "")
        if effect in ("require", "allow_only") and match is not True:
            return False, "Required condition not met: " + rid
        if effect in ("allow", "allow_only") and match is True:
            granted = True
    return (
        (True, "Explicit grant and all restrictions satisfied")
        if granted
        else (False, "No applicable grant")
    )


def render_condition(e):
    from policy_operators import render

    return render(e)


def summary(rule):
    effect = {
        "allow": "Grant",
        "deny": "Deny",
        "require": "Require (does not grant)",
        "allow_only": "Grant only when; also restrict every other grant",
    }[rule["effect"]]
    return (
        effect
        + " for "
        + rule["action"]
        + ": "
        + render_condition(rule["condition"])
        + ". Default deny; restrictions override grants."
    )

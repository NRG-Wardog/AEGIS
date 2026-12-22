"""Exact same-type scalar JSON Schema composition.

Use Draft202012Validator for concrete composition; translate the same
normalized constraints to SMT. Object/array composition is rejected rather
than silently flattening constraints or proving a different domain.
"""

import operator
from functools import lru_cache
from action_registry import canonical
from schema_tree import strip_nullable

KEYS = ("allOf", "anyOf", "oneOf")
MAX_COMPOSITION_BRANCHES = 32
_NUMERIC_BOUNDS = (
    ("minimum", operator.ge),
    ("maximum", operator.le),
    ("exclusiveMinimum", operator.gt),
    ("exclusiveMaximum", operator.lt),
)


def composition_children(raw, key):
    """The declared branch list under an allOf/anyOf/oneOf keyword, within budget."""
    from generic_policy import need

    children = raw[key]
    need(
        isinstance(children, list) and 0 < len(children) <= MAX_COMPOSITION_BRANCHES,
        "composition branch budget",
    )
    return children


def normalize(raw, depth=0):
    from generic_policy import scalar_schema, need
    from aegis_limits import MAX_SCHEMA_DEPTH

    need(depth <= MAX_SCHEMA_DEPTH and isinstance(raw, dict), "composition depth/type limit")
    result = scalar_schema({k: v for k, v in raw.items() if k not in KEYS})
    kind = result["type"]
    for key in KEYS:
        if key not in raw:
            continue
        out = []
        for child in composition_children(raw, key):
            need(
                isinstance(child, dict) and child.get("type", kind) == kind,
                "heterogeneous composition unsupported",
            )
            out.append(normalize({"type": kind, **child}, depth + 1))
        result[key] = out
    return result


@lru_cache(maxsize=512)
def validator(encoded):
    import json
    from jsonschema import Draft202012Validator

    schema = json.loads(encoded)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def concrete(spec, value):
    # Runtime already checks the base schema and resource constraints.
    # A normalized schema contains no remote reference or arbitrary format.
    return validator(canonical(strip_nullable(spec))).is_valid(value)


def combine(key, terms):
    """SMT form of allOf/anyOf/oneOf over the already-built branch formulas."""
    import z3

    if key == "allOf":
        return z3.And(*terms)
    if key == "anyOf":
        return z3.Or(*terms)
    return z3.Sum(*[z3.If(t, 1, 0) for t in terms]) == 1


def symbolic(spec, s, literal):
    """SMT formula saying the scalar term s satisfies the normalized schema."""
    import z3

    kind = spec["type"]
    bounds = []
    if "enum" in spec:
        bounds.append(z3.Or(*[s == literal(v) for v in spec["enum"]]))
    if kind in ("integer", "number"):
        bounds.extend(compare(s, literal(spec[k])) for k, compare in _NUMERIC_BOUNDS if k in spec)
    if kind == "string":
        if "minLength" in spec:
            bounds.append(z3.Length(s) >= spec["minLength"])
        if "maxLength" in spec:
            bounds.append(z3.Length(s) <= spec["maxLength"])
    for key in KEYS:
        if key in spec:
            bounds.append(combine(key, [symbolic(child, s, literal) for child in spec[key]]))
    return z3.And(*bounds)

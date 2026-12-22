"""Exact same-type scalar JSON Schema composition.

Use Draft202012Validator for concrete composition; translate the same
normalized constraints to SMT. Object/array composition is rejected rather
than silently flattening constraints or proving a different domain.
"""

from functools import lru_cache
from action_registry import canonical

KEYS = ("allOf", "anyOf", "oneOf")


def normalize(raw, depth=0):
    from generic_policy import scalar_schema, need
    from aegis_limits import MAX_SCHEMA_DEPTH

    need(depth <= MAX_SCHEMA_DEPTH and isinstance(raw, dict), "composition depth/type limit")
    result = scalar_schema({k: v for k, v in raw.items() if k not in KEYS})
    kind = result["type"]
    for key in KEYS:
        if key not in raw:
            continue
        children = raw[key]
        need(isinstance(children, list) and 0 < len(children) <= 32, "composition branch budget")
        out = []
        for child in children:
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
    raw = {k: v for k, v in spec.items() if k not in ("nullable", "x-aegis-optional")}
    return validator(canonical(raw)).is_valid(value)


def symbolic(spec, s, literal):
    import z3

    kind = spec["type"]
    bounds = []
    if "enum" in spec:
        bounds.append(z3.Or(*[s == literal(v) for v in spec["enum"]]))
    if kind in ("integer", "number"):
        for k, p in (
            ("minimum", lambda a, b: a >= b),
            ("maximum", lambda a, b: a <= b),
            ("exclusiveMinimum", lambda a, b: a > b),
            ("exclusiveMaximum", lambda a, b: a < b),
        ):
            if k in spec:
                bounds.append(p(s, literal(spec[k])))
    if kind == "string":
        if "minLength" in spec:
            bounds.append(z3.Length(s) >= spec["minLength"])
        if "maxLength" in spec:
            bounds.append(z3.Length(s) <= spec["maxLength"])
    for key in KEYS:
        if key in spec:
            terms = [symbolic(child, s, literal) for child in spec[key]]
            if key == "allOf":
                bounds.append(z3.And(*terms))
            elif key == "anyOf":
                bounds.append(z3.Or(*terms))
            else:
                bounds.append(z3.Sum(*[z3.If(t, 1, 0) for t in terms]) == 1)
    return z3.And(*bounds)

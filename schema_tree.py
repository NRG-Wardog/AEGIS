"""Recursive schema model and finite symbolic layout shared by compiler and runtime.

Only supported, closed JSON Schema constructs are accepted. Arrays have a
signed effective bound. Missing and null are distinct; optional leaves are
undefined, never silently converted into a meaningful policy value.
"""

from decimal import Decimal
from aegis_limits import MAX_SCHEMA_FIELDS, MAX_SCHEMA_DEPTH, DEFAULT_ARRAY_ITEMS, MAX_SYMBOLS

OPTIONAL = "x-aegis-optional"
ABSENT = "x-aegis-absent"
VIEW = "x-aegis-view"
TAIL = "@tail"
RESERVED = {"__present", "__null", "__count", "__variant"}
SCALARS = {"boolean", "integer", "number", "string"}
# Same names as SCALARS, for tests where "type" may be a union's list: a tuple
# answers False there, a set raises TypeError.
SCALAR_TYPES = ("integer", "number", "boolean", "string")
DEPENDENT = ("dependentRequired", "dependentSchemas")
CONDITIONAL = ("if", "then", "else")
COMPOSITION = ("allOf", "anyOf", "oneOf")
# Marks the array layout of a dictionary whose keys carry SMT-only constraints.
MAP_MARKER = "x-aegis-map"

_FIELDS_KEYWORDS = {
    "type",
    "properties",
    "required",
    "additionalProperties",
    "description",
    "title",
    "$schema",
}
_MAP_KEYWORDS = {
    "type",
    "properties",
    "required",
    "additionalProperties",
    "patternProperties",
    "propertyNames",
    "minProperties",
    "maxProperties",
    "description",
    "title",
}
_OBJECT_KEYWORDS = _MAP_KEYWORDS | {"unevaluatedProperties", "$schema"}
_ARRAY_KEYWORDS = {
    "type",
    "items",
    "prefixItems",
    "additionalItems",
    "minItems",
    "maxItems",
    "uniqueItems",
    "contains",
    "minContains",
    "maxContains",
    "description",
    "title",
}
# Constraints the plain slot layout cannot express on its own (see symbolic_view).
_ADVANCED_KEYWORDS = (
    "prefixItems",
    "uniqueItems",
    "contains",
    "if",
    "dependentRequired",
    "dependentSchemas",
    "patternProperties",
    "unevaluatedProperties",
    "minProperties",
    "maxProperties",
    MAP_MARKER,
)


def is_map(s):
    """A normalized pure bounded dictionary: no fixed fields, typed values."""
    return (
        s.get("type") == "object"
        and isinstance(s.get("additionalProperties"), dict)
        and "properties" not in s
    )


def map_like(s):
    """Raw object shape that normalizes to a bounded dictionary."""
    return (
        s.get("type") == "object"
        and isinstance(s.get("additionalProperties"), dict)
        and not s.get("properties")
        and not s.get("required")
        and not any(k in s for k in ("unevaluatedProperties",))
    )


def map_items(s):
    return {
        "type": "object",
        "properties": {"key": s["propertyNames"], "value": map_value(s)},
        "required": ["key", "value"],
        "additionalProperties": False,
    }


def map_value(s):
    """Value schema for a dictionary entry: patternProperties refine it."""
    if not s.get("patternProperties"):
        return s["additionalProperties"]
    return tail_carrier(s)


def item_at(s, i):
    prefix = s.get("prefixItems") or []
    return prefix[i] if i < len(prefix) else s["items"]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def json_equal(a, b):
    """JSON Schema value equality: booleans are not numbers, numbers compare by value."""
    if type(a) is bool or type(b) is bool:
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return set(a) == set(b) and all(json_equal(a[k], b[k]) for k in a)
    return a == b


def scalar_key(v):
    if type(v) is bool:
        return ("boolean", v)
    if isinstance(v, (int, float)):
        return ("number", Decimal(str(v)).normalize())
    return (type(v).__name__, v)


def normalize_properties(props, required, depth):
    from generic_policy import FIELD

    require(
        isinstance(props, dict)
        and len(props) <= MAX_SCHEMA_FIELDS
        and isinstance(required, list)
        and all(isinstance(k, str) for k in required)
        and len(set(required)) == len(required)
        and set(required) <= set(props),
        "invalid object properties",
    )
    out = {}
    for name, s in sorted(props.items()):
        require(
            isinstance(name, str) and FIELD.fullmatch(name) and name not in RESERVED,
            "unsupported property name",
        )
        require(isinstance(s, dict) and OPTIONAL not in s, "optional marker is internal")
        absent = s.get(ABSENT, False)
        require(type(absent) is bool, "invalid absence marker")
        child = normalize({k: v for k, v in s.items() if k != ABSENT}, depth + 1)
        if absent:
            require(name not in required, "absent field cannot be required")
            child[ABSENT] = True
        out[name] = child
        if name not in required:
            out[name][OPTIONAL] = True
    return out


def fields(raw, depth=0):
    """Legacy closed-object helper used by the registry root and XML mapping."""
    require(isinstance(raw, dict) and raw.get("type") == "object", "expected object schema")
    require(set(raw) <= _FIELDS_KEYWORDS, "unsupported object schema")
    require(
        raw.get("additionalProperties", False) is False,
        "top-level or mixed open object requires an explicit bounded dictionary field",
    )
    return normalize_properties(raw.get("properties", {}), raw.get("required", []), depth)


def to_object(specs):
    return {
        "type": "object",
        "properties": {k: strip_optional(s) for k, s in specs.items()},
        "required": sorted(k for k, s in specs.items() if not s.get(OPTIONAL)),
        "additionalProperties": False,
    }


def strip_optional(s):
    return {k: v for k, v in s.items() if k != OPTIONAL}


def object_fields(s):
    """Declared fixed fields with internal presence markers; tail entries are separate."""
    if isinstance(s, dict) and s.get("type") == "object" and not is_map(s) and "properties" in s:
        required = set(s.get("required", []))
        out = {}
        for k, child in s["properties"].items():
            c = dict(child)
            if k not in required:
                c[OPTIONAL] = True
            out[k] = c
        return out
    from structured_composition import base

    return fields(strip_nullable({k: v for k, v in base(s).items() if k not in DEPENDENT}))


def pattern_anchors(pattern):
    """Root begin/end anchors, which formal_regex drops for full matching."""
    import re
    from re import _parser as parser, _constants as c

    tree = parser.parse(pattern, re.ASCII)
    begin = bool(tree) and tree[0] == (c.AT, c.AT_BEGINNING)
    end = bool(tree) and tree[-1] == (c.AT, c.AT_END)
    return begin, end


def regex_matches(value, pattern):
    """JSON Schema `pattern` semantics: unanchored search in the fragment."""
    import regex
    from formal_regex import parsed, REGEX_TIMEOUT_SECONDS

    parsed(pattern)
    try:
        return (
            regex.search(
                pattern,
                value,
                flags=regex.ASCII | regex.VERSION0,
                timeout=REGEX_TIMEOUT_SECONDS,
            )
            is not None
        )
    except TimeoutError as exc:
        raise ValueError("regex runtime budget exhausted") from exc


def key_schema(raw):
    """propertyNames schema: string constraints plus an optional regex pattern.

    The pattern is carried as a key on the normalized scalar schema.  Ordinary
    scalar fields never carry it; the symbolic encoders for dictionary and
    dynamic-tail keys translate it with formal_regex.symbolic.
    """
    from generic_policy import scalar_schema

    require(isinstance(raw, dict), "invalid propertyNames schema")
    require(
        set(raw) <= {"type", "description", "title", "pattern", "minLength", "maxLength", "enum"},
        "unsupported propertyNames schema",
    )
    require(raw.get("type", "string") == "string", "propertyNames must constrain strings")
    pattern = raw.get("pattern")
    if pattern is not None:
        from formal_regex import parsed

        parsed(pattern)
    core = {k: v for k, v in raw.items() if k != "pattern"}
    core["type"] = "string"
    out = scalar_schema(core)
    if pattern is not None:
        out["pattern"] = pattern
    return out


def _in_place_scopes(s):
    """s, then every subschema applying to the same instance, in declaration order."""
    yield s
    for key in COMPOSITION:
        for child in s.get(key, []):
            yield from _in_place_scopes(child)
    for key in CONDITIONAL:
        if key in s:
            yield from _in_place_scopes(s[key])
    for child in s.get("dependentSchemas", {}).values():
        yield from _in_place_scopes(child)


def pattern_names(s):
    """Every patternProperties pattern reachable through composition/conditionals."""
    return [
        pattern for scope in _in_place_scopes(s) for pattern in scope.get("patternProperties", {})
    ]


def pattern_schemas(s):
    return [
        schema
        for scope in _in_place_scopes(s)
        for schema in scope.get("patternProperties", {}).values()
    ]


def family(s):
    kind = s.get("type")
    require(isinstance(kind, str), "heterogeneous tail value unsupported")
    require(not s.get("nullable"), "nullable tail value unsupported")
    if kind in ("integer", "number"):
        return "number"
    return kind


def tail_carrier(s):
    """One symbolic carrier schema for every value a dynamic tail can hold.

    Pattern and additionalProperties schemas must agree on a scalar JSON kind.
    Structured values are only carried by an explicit additionalProperties
    schema with no pattern refinement.
    """
    schemas = []
    additional = s.get("additionalProperties", True)
    if isinstance(additional, dict):
        schemas.append(additional)
    schemas.extend(pattern_schemas(s))
    require(schemas, "untyped dynamic tail")
    families = {family(x) for x in schemas}
    require(len(families) == 1, "heterogeneous dynamic tail value schemas")
    fam = families.pop()
    if not pattern_schemas(s):
        return schemas[0]
    require(
        fam in ("string", "boolean", "number", "null"),
        "pattern-refined tail requires scalar values",
    )
    kinds = {x["type"] for x in schemas if x.get("type") in ("integer", "number")}
    require(len(kinds) <= 1 or fam != "number", "inconsistent numeric tail schemas")
    if fam != "number":
        return {"type": fam}
    # `family` folds integer into number; stay integer only if every schema is.
    return {"type": "number" if any(x.get("type") == "number" for x in schemas) else "integer"}


def effective_max(s):
    if "maxProperties" in s:
        return s["maxProperties"]
    return min(
        MAX_SYMBOLS,
        max(len(s.get("required", [])), len(s.get("properties", {}))) + DEFAULT_ARRAY_ITEMS,
    )


def tail_spec(s):
    """Dynamic tail layout for a normalized general object, or None.

    Returns {"max", "key", "value"} where value is the symbolic carrier.
    """
    require(
        isinstance(s, dict) and s.get("type") == "object" and not is_map(s),
        "expected general object",
    )
    required = s.get("required", [])
    hi = effective_max(s)
    require(
        hi >= max(len(required), s.get("minProperties", 0)),
        "maxProperties below required/minimum count",
    )
    bound = hi - len(required)
    if bound <= 0:
        return None
    ap_present = "additionalProperties" in s
    ap = s.get("additionalProperties", True)
    ev = s.get("unevaluatedProperties", None)
    all_patterns = pattern_schemas(s)
    if ap is True or not ap_present:
        if ap_present:
            # additionalProperties:true evaluates unmatched keys, but their
            # values have no representable type; require every key to be
            # covered by an unconditional pattern.
            if not pattern_coverage(s):
                raise ValueError("additionalProperties:true tail requires pattern coverage")
        elif ev is not False:
            raise ValueError(
                "open object tail requires typed additionalProperties or unevaluatedProperties:false"
            )
    if ap is False and not all_patterns:
        return None
    if not all_patterns and not isinstance(ap, dict):
        return None
    return {
        "max": bound,
        "key": s.get("propertyNames", {"type": "string"}),
        "value": tail_carrier(s),
    }


def tail_path(path, i):
    return path + TAIL + "." + str(i)


def tail_item(tail):
    return {
        "type": "object",
        "properties": {"key": tail["key"], "value": tail["value"]},
        "required": ["key", "value"],
        "additionalProperties": False,
    }


def pattern_coverage(s):
    """Conservatively prove every admissible key matches a base pattern.

    additionalProperties:true evaluates unmatched keys too, so only patterns
    applied unconditionally (the base object's own patternProperties) can
    type them. Only finite/explicit propertyNames cases are proved; anything
    else is reported as uncovered and therefore rejected by the caller.
    """
    key = s.get("propertyNames")
    patterns = list(s.get("patternProperties", {}))
    if not patterns:
        return False
    if key is None:
        return False
    if "enum" in key:
        return all(any(regex_matches(v, p) for p in patterns) for v in key["enum"])
    if key.get("maxLength") == 0:
        return any(regex_matches("", p) for p in patterns)
    if "pattern" in key and key["pattern"] in patterns:
        return True
    return False


def intersect_schema(a, b, depth):
    """Exact normalized intersection for the schema shapes we can represent."""
    require(not a.get(ABSENT) and not b.get(ABSENT), "absence in pattern intersection")
    fa, fb = a.get("type"), b.get("type")
    require(
        not isinstance(fa, list) and not isinstance(fb, list),
        "union in pattern intersection unsupported",
    )
    require(
        not a.get("nullable") and not b.get("nullable"),
        "nullable in pattern intersection unsupported",
    )
    if fa == "null" or fb == "null":
        require(fa == fb == "null", "incompatible pattern property type")
        return {"type": "null"}
    if fa in SCALARS and fb in SCALARS:
        require(fa == fb or {fa, fb} <= {"integer", "number"}, "incompatible pattern property type")
        kind = fa if fa == fb else "number"
        from schema_composition import normalize as scalar_normalize

        return scalar_normalize({"type": kind, "allOf": [a, b]}, depth + 1)
    if fa != fb:
        raise ValueError("incompatible pattern property type")
    from structured_composition import branch_schema

    return branch_schema(a, b, depth)


def _normalize_patterns(spec, depth):
    require(isinstance(spec, dict) and spec, "empty patternProperties is meaningless")
    from formal_regex import parsed

    patterns = {}
    for pattern, child in sorted(spec.items()):
        require(isinstance(pattern, str) and isinstance(child, dict), "invalid patternProperties")
        parsed(pattern)
        require(OPTIONAL not in child and ABSENT not in child, "internal marker in pattern schema")
        patterns[pattern] = normalize(child, depth + 1)
    return patterns


def _additional_properties(raw, depth):
    """additionalProperties as True, False or a normalized schema."""
    additional = raw.get("additionalProperties", True)
    if additional == {}:
        additional = True
    if additional is True or additional is False:
        return additional
    require(isinstance(additional, dict), "invalid additionalProperties")
    additional = normalize(additional, depth + 1)
    require(
        not additional.get(OPTIONAL) and not additional.get(ABSENT), "invalid additionalProperties"
    )
    return additional


def _property_bounds(raw):
    lo = raw.get("minProperties", 0)
    require(type(lo) is int and 0 <= lo <= MAX_SYMBOLS, "invalid minProperties")
    hi = raw.get("maxProperties")
    require(hi is None or (type(hi) is int and lo <= hi <= MAX_SYMBOLS), "invalid maxProperties")
    return lo, hi


def _constrain_fixed_properties(props, required, key, patterns, depth):
    """Apply propertyNames and patternProperties to the declared fields, in place.

    A field whose name or schema can never satisfy them is marked absent; that
    is only legal when it was optional.
    """
    for name in list(props):
        child = props[name]
        # propertyNames applies to fixed names too.
        if key is not None and not matches(key, name):
            require(
                child.get(OPTIONAL) and name not in required,
                "required property name violates propertyNames",
            )
            props[name] = {**child, ABSENT: True, OPTIONAL: True}
            continue
        _intersect_patterns(props, name, child, required, patterns, depth)


def _intersect_patterns(props, name, child, required, patterns, depth):
    for pattern, schema in patterns.items():
        if not regex_matches(name, pattern):
            continue
        optional = bool(child.get(OPTIONAL))
        plain = strip_optional(child)
        try:
            merged = intersect_schema(plain, schema, depth)
        except ValueError:
            require(
                optional and name not in required,
                "required property violates patternProperties",
            )
            props[name] = {**plain, ABSENT: True, OPTIONAL: True}
            return
        if optional:
            merged[OPTIONAL] = True
        # Each match intersects with the declared field, not with the previous match.
        props[name] = merged


def object_schema(raw, depth=0):
    """Normalize a general object: fixed fields, patterns and a bounded tail."""
    require(
        isinstance(raw, dict) and raw.get("type", "object") == "object", "expected object schema"
    )
    require(set(raw) <= _OBJECT_KEYWORDS, "unsupported object schema")
    props = normalize_properties(raw.get("properties", {}), raw.get("required", []), depth)
    required = set(raw.get("required", []))
    patterns = {}
    if "patternProperties" in raw:
        patterns = _normalize_patterns(raw["patternProperties"], depth)
    key = key_schema(raw["propertyNames"]) if "propertyNames" in raw else None
    additional = _additional_properties(raw, depth)
    lo, hi = _property_bounds(raw)
    _constrain_fixed_properties(props, required, key, patterns, depth)
    result = {
        "type": "object",
        "properties": {name: strip_optional(child) for name, child in props.items()},
        "required": sorted(name for name, child in props.items() if not child.get(OPTIONAL)),
    }
    if patterns:
        result["patternProperties"] = patterns
    if key is not None:
        result["propertyNames"] = key
    if "additionalProperties" in raw:
        result["additionalProperties"] = additional
    if "minProperties" in raw:
        result["minProperties"] = lo
    if hi is not None:
        result["maxProperties"] = hi
    if "unevaluatedProperties" in raw:
        require(
            raw["unevaluatedProperties"] is False, "only unevaluatedProperties:false is supported"
        )
        result["unevaluatedProperties"] = False
    # Fail closed on a tail whose values cannot be represented.
    tail_spec(result)
    return result


def dependents(raw, result, depth):
    from structured_composition import branch_schema

    out = {}
    props = set(result["properties"])
    if "dependentRequired" in raw:
        spec = raw["dependentRequired"]
        require(
            isinstance(spec, dict) and len(spec) <= MAX_SCHEMA_FIELDS, "invalid dependentRequired"
        )
        dep = {}
        for trigger, names in sorted(spec.items()):
            require(trigger in props, "unknown dependent trigger")
            require(
                isinstance(names, list)
                and len(names) <= MAX_SCHEMA_FIELDS
                and all(isinstance(n, str) for n in names)
                and len(set(names)) == len(names),
                "invalid dependentRequired",
            )
            require(set(names) <= props, "unknown dependent field")
            if names:
                dep[trigger] = sorted(names)
        if dep:
            out["dependentRequired"] = dep
    if "dependentSchemas" in raw:
        spec = raw["dependentSchemas"]
        require(
            isinstance(spec, dict) and len(spec) <= MAX_SCHEMA_FIELDS, "invalid dependentSchemas"
        )
        dep = {}
        for trigger, child in sorted(spec.items()):
            require(trigger in props, "unknown dependent trigger")
            require(isinstance(child, dict), "invalid dependent schema")
            dep[trigger] = branch_schema(result, child, depth)
        if dep:
            out["dependentSchemas"] = dep
    return out


def _pop_flag(data, key, message):
    flag = data.pop(key, False)
    require(type(flag) is bool, message)
    return flag


def _is_union_form(kind, data):
    """Whether the schema needs the heterogeneous (discriminated) union model."""
    if kind is None:
        return any(k in data for k in ("oneOf", "anyOf"))
    # A plain [T, "null"] list is just a nullable T.
    return isinstance(kind, list) and (
        len(kind) != 2 or "null" not in kind or "oneOf" in data or "anyOf" in data
    )


def _collapse_null_union(data):
    """Rewrite type [T, "null"] to T in data and return T."""
    kind = data["type"]
    require(
        len(kind) == 2 and kind.count("null") == 1 and all(isinstance(x, str) for x in kind),
        "unsupported type union",
    )
    data["type"] = next(x for x in kind if x != "null")
    return data["type"]


def normalize(raw, depth=0, allow_unevaluated=False):
    require(depth <= MAX_SCHEMA_DEPTH and isinstance(raw, dict), "schema depth/type limit")
    data = dict(raw)
    if isinstance(data.get("additionalProperties"), dict) and not data["additionalProperties"]:
        # The empty schema is the open tail, exactly like true.
        data["additionalProperties"] = True
    optional = _pop_flag(data, OPTIONAL, "invalid optional marker")
    absent = _pop_flag(data, ABSENT, "invalid absence marker")
    # OpenAPI 3.0 nullable and JSON Schema null unions.
    nullable = _pop_flag(data, "nullable", "invalid nullable marker")
    has_const = "const" in data
    const = data.pop("const", None)
    kind = data.get("type")
    if _is_union_form(kind, data):
        from schema_union import normalize as normalize_union

        require(not has_const, "const on heterogeneous union unsupported")
        require(not nullable, "use explicit null union branch")
        result = normalize_union(data, depth)
        if optional:
            result[OPTIONAL] = True
        return result
    if isinstance(kind, list):
        kind = _collapse_null_union(data)
        nullable = True
    result = _normalize_typed(kind, data, depth, nullable, allow_unevaluated)
    if nullable:
        # The canonical marker is understood by the same normalize routine.
        result["nullable"] = True
    if has_const:
        result = apply_const(result, const)
    if absent:
        result[ABSENT] = True
    if optional:
        result[OPTIONAL] = True
    return result


def _normalize_typed(kind, data, depth, nullable, allow_unevaluated):
    """Dispatch on the (single) declared type; markers are already stripped."""
    if kind in ("object", "array") and any(k in data for k in COMPOSITION + CONDITIONAL):
        from structured_composition import normalize as structured_normalize

        require(not nullable, "nullable structured composition unsupported")
        return structured_normalize(data, depth)
    if kind in SCALARS:
        from schema_composition import normalize as scalar_composition

        return scalar_composition(data, depth)
    if map_like(data):
        return _normalize_map(data, depth)
    if kind == "object":
        return _normalize_general_object(data, depth, allow_unevaluated)
    if kind == "array":
        return _normalize_array(data, depth)
    if kind == "null":
        require(
            set(data) <= {"type", "description", "title"} and not nullable, "invalid null schema"
        )
        return {"type": "null"}
    raise ValueError("unsupported schema type")


def _size_bounds(data, lo_key, hi_key, message):
    lo, hi = data.get(lo_key, 0), data.get(hi_key, DEFAULT_ARRAY_ITEMS)
    require(type(lo) is int and type(hi) is int and 0 <= lo <= hi <= MAX_SYMBOLS, message)
    return lo, hi


def _normalize_map(data, depth):
    require(set(data) <= _MAP_KEYWORDS, "unsupported map schema")
    require(
        not data.get("properties") and not data.get("required"),
        "mixed fixed/open properties unsupported",
    )
    lo, hi = _size_bounds(data, "minProperties", "maxProperties", "map bound")
    key = key_schema(data.get("propertyNames", {"type": "string"}))
    result = {
        "type": "object",
        "additionalProperties": normalize(data["additionalProperties"], depth + 1),
        "propertyNames": key,
        "minProperties": lo,
        "maxProperties": hi,
    }
    if "patternProperties" in data:
        result["patternProperties"] = _normalize_patterns(data["patternProperties"], depth)
    require(not result["additionalProperties"].get(OPTIONAL), "map values cannot be absent")
    tail_carrier(result)
    return result


def _normalize_general_object(data, depth, allow_unevaluated):
    deps = {k: data.pop(k) for k in DEPENDENT if k in data}
    require(
        allow_unevaluated or "unevaluatedProperties" not in data,
        "unevaluatedProperties requires composition or conditional",
    )
    result = object_schema(data, depth)
    result.update(dependents(deps, result, depth))
    return result


def _normalize_array(data, depth):
    require(set(data) <= _ARRAY_KEYWORDS, "unsupported array schema")
    lo, hi = _size_bounds(data, "minItems", "maxItems", "invalid array bound")
    result = _normalize_items(data, depth, lo, hi)
    _apply_unique_items(result, data, hi)
    _apply_contains(result, data, depth, hi)
    return result


def _is_public_schema(s):
    """A schema object that does not smuggle in the internal presence markers."""
    return isinstance(s, dict) and OPTIONAL not in s and ABSENT not in s


def _array_item(items, depth):
    require(_is_public_schema(items), "invalid array item")
    return normalize(items, depth + 1)


def _normalize_items(data, depth, lo, hi):
    """Array layout from either a homogeneous item schema or a tuple prefix."""
    missing = object()
    items = data.get("items", missing)
    prefix_raw = data.get("prefixItems")
    if isinstance(items, list):
        require(prefix_raw is None, "conflicting tuple array forms")
        prefix_raw = items
        items = data.get("additionalItems", missing)
    else:
        require("additionalItems" not in data, "additionalItems requires array-form items")
    if prefix_raw is None:
        return {"type": "array", "items": _array_item(items, depth), "minItems": lo, "maxItems": hi}
    require(
        isinstance(prefix_raw, list)
        and len(prefix_raw) <= hi
        and all(_is_public_schema(x) for x in prefix_raw),
        "invalid prefixItems",
    )
    prefix = [normalize(x, depth + 1) for x in prefix_raw]
    if items is missing:
        require(hi <= len(prefix), "tuple tail requires an items schema")
        tail = {"type": "null"}
    else:
        tail = _array_item(items, depth)
    result = {"type": "array", "items": tail, "minItems": lo, "maxItems": hi}
    if prefix:
        result["prefixItems"] = prefix
    return result


def _apply_unique_items(result, data, hi):
    unique = data.get("uniqueItems", False)
    require(type(unique) is bool, "invalid uniqueItems")
    if not unique:
        return
    for i in range(hi):
        item = item_at(result, i)
        require(
            item["type"] in SCALARS and not item.get("nullable"),
            "uniqueItems requires nonnullable scalar items",
        )
    result["uniqueItems"] = True


def _apply_contains(result, data, depth, hi):
    if not any(k in data for k in ("contains", "minContains", "maxContains")):
        return
    require(isinstance(data.get("contains"), dict), "contains requires a schema")
    mn, mx = data.get("minContains", 1), data.get("maxContains", hi)
    require(type(mn) is int and type(mx) is int and 0 <= mn <= mx, "invalid contains bound")
    require(mn <= hi, "contains minimum exceeds array bound")
    if not hi:
        return
    first = item_at(result, 0)
    require(
        not first.get("nullable") and not isinstance(first.get("type"), list) and not is_map(first),
        "contains requires a plain homogeneous item schema",
    )
    require(
        all(item_at(result, i) == first for i in range(1, hi)),
        "contains requires homogeneous tuple items",
    )
    from structured_composition import branch_schema

    contains = branch_schema(first, data["contains"], depth)
    require(
        not isinstance(contains.get("type"), list) and not is_map(contains),
        "contains over union or dictionary unsupported",
    )
    result.update({"contains": contains, "minContains": mn, "maxContains": min(mx, hi)})


def apply_const(s, value):
    """Intersect a normalized schema with a single fixed JSON value."""
    validate_node(s, value)
    if value is None:
        require(s.get("type") == "null", "const null requires a null schema")
        return dict(s)
    if s.get("nullable"):
        # A non-null constant removes the null alternative entirely.
        s = dict(s)
        s.pop("nullable", None)
    kind = s["type"]
    if kind in SCALARS:
        out = dict(s)
        out["enum"] = [value]
        return out
    if kind == "array":
        return const_array(s, value)
    if kind == "object":
        if is_map(s):
            return {**s, "const": value}
        require(
            not s.get("patternProperties")
            and "propertyNames" not in s
            and s.get("additionalProperties", False) is False
            and tail_spec(s) is None,
            "const on open or pattern object unsupported",
        )
        return const_object(s, value)
    raise ValueError("unsupported const target")


def const_object(s, value):
    out = dict(s)
    props = dict(out["properties"])
    required = set(out.get("required", []))
    for k, child in props.items():
        if k in value:
            props[k] = apply_const(child, value[k])
            required.add(k)
        else:
            require(k not in required, "const omits required field")
            props[k] = {**child, ABSENT: True}
    out["properties"] = props
    out["required"] = sorted(required)
    return out


def const_array(s, value):
    out = dict(s)
    n = len(value)
    require(s["minItems"] <= n <= s["maxItems"], "const array bound")
    prefix = [apply_const(item_at(s, i), x) for i, x in enumerate(value)]
    if prefix:
        out["prefixItems"] = prefix
        out["items"] = s.get("items", {"type": "null"})
    else:
        out.pop("prefixItems", None)
        out["items"] = s.get("items") or (
            s["prefixItems"][0] if s.get("prefixItems") else {"type": "null"}
        )
    out["minItems"] = out["maxItems"] = n
    return out


def validate(specs, values):
    require(
        isinstance(values, dict)
        and set(values) <= set(specs)
        and all(k in values for k, s in specs.items() if not s.get(OPTIONAL)),
        "missing or extra argument/context field",
    )
    for k, v in values.items():
        validate_node(specs[k], v)
    return values


def matches(s, v):
    try:
        validate_node(s, v)
        return True
    except ValueError:
        return False


def _declared_keys(s, v):
    """Instance keys evaluated by s's own object keywords."""
    props = s.get("properties", {})
    patterns = s.get("patternProperties", {})
    out = set()
    for k in v:
        if k in props:
            out.add(k)
        if any(regex_matches(k, p) for p in patterns):
            out.add(k)
    if "additionalProperties" in s:
        for k in v:
            if k not in props and not any(regex_matches(k, p) for p in patterns):
                out.add(k)
    return out


def _successful_subschemas(s, v):
    """In-place subschemas of s whose annotations count for this instance."""
    for key in COMPOSITION:
        for x in s.get(key, []):
            if matches(x, v):
                yield x
    if "if" in s:
        cond = matches(s["if"], v)
        if cond:
            yield s["if"]
        chosen = s.get("then") if cond else s.get("else")
        if chosen is not None and matches(chosen, v):
            yield chosen
    for trigger, dep in s.get("dependentSchemas", {}).items():
        if trigger in v and matches(dep, v):
            yield dep


def evaluated_keys(s, v, root=True):
    """Property names evaluated by s and by successful in-place subschemas."""
    require(s.get("type") == "object" and not is_map(s), "expected general object")
    out = _declared_keys(s, v)
    for subschema in _successful_subschemas(s, v):
        out |= evaluated_keys(subschema, v, root=False)
    if "unevaluatedProperties" in s and not root:
        out |= set(v)
    return out


def _require_const(s, v):
    if "const" in s:
        require(json_equal(v, s["const"]), "const mismatch")


def validate_object(s, v):
    require(isinstance(v, dict), "object type mismatch")
    props = s.get("properties", {})
    require(all(k in v for k in s.get("required", [])), "missing required field")
    if "propertyNames" in s:
        for k in v:
            validate_node(s["propertyNames"], k)
    patterns = s.get("patternProperties", {})
    additional = s.get("additionalProperties", True)
    for k, x in v.items():
        _validate_property(k, x, props, patterns, additional)
    lo = s.get("minProperties", 0)
    hi = s.get("maxProperties")
    require(lo <= len(v) and (hi is None or len(v) <= hi), "object property bound")
    if s.get("unevaluatedProperties") is False:
        require(set(v) <= evaluated_keys(s, v), "unevaluated object property")
    _require_const(s, v)


def _validate_property(name, value, props, patterns, additional):
    if name in props:
        validate_node(props[name], value)
    matched = [ps for pat, ps in patterns.items() if regex_matches(name, pat)]
    for ps in matched:
        validate_node(ps, value)
    if name in props or matched:
        return
    require(additional is not False, "unexpected object property")
    if isinstance(additional, dict):
        validate_node(additional, value)


def _validate_map(s, v):
    require(
        isinstance(v, dict) and s["minProperties"] <= len(v) <= s["maxProperties"],
        "dictionary bound/type mismatch",
    )
    patterns = s.get("patternProperties", {})
    for k, x in v.items():
        validate_node(s["propertyNames"], k)
        matched = [ps for pat, ps in patterns.items() if regex_matches(k, pat)]
        # additionalProperties types only the keys no pattern claims.
        for ps in matched or [s["additionalProperties"]]:
            validate_node(ps, x)
    _require_const(s, v)


def _validate_dependencies(s, v):
    for trigger, deps in s.get("dependentRequired", {}).items():
        if trigger in v:
            require(all(x in v for x in deps), "dependentRequired mismatch")
    for trigger, dep in s.get("dependentSchemas", {}).items():
        if trigger in v:
            require(matches(dep, v), "dependent schema mismatch")


def _validate_array(s, v):
    require(
        isinstance(v, list) and s["minItems"] <= len(v) <= s["maxItems"],
        "array bound/type mismatch",
    )
    for i, x in enumerate(v):
        validate_node(item_at(s, i), x)
    if s.get("uniqueItems"):
        seen = set()
        for x in v:
            key = scalar_key(x)
            require(key not in seen, "duplicate array item")
            seen.add(key)
    if "contains" in s:
        n = sum(1 for x in v if matches(s["contains"], x))
        require(s["minContains"] <= n <= s["maxContains"], "contains count mismatch")


def _validate_applicators(s, v):
    from structured_composition import concrete

    if any(k in s for k in COMPOSITION):
        require(concrete(s, v), "structured composition mismatch")
    if "if" in s:
        ok = matches(s["if"], v)
        chosen = s.get("then") if ok else s.get("else")
        if chosen is not None:
            require(matches(chosen, v), "conditional mismatch")


def validate_node(s, v):
    from generic_policy import validate_scalar
    from schema_union import is_union, selected

    require(not s.get(ABSENT), "value supplied for absent field")
    if is_union(s):
        selected(s, v)
        return
    if v is None:
        require(s["type"] == "null" or s.get("nullable"), "unexpected null")
        return
    kind = s["type"]
    if kind in SCALARS:
        validate_scalar(s, v)
    elif is_map(s):
        _validate_map(s, v)
    elif kind == "object":
        validate_object(s, v)
        _validate_dependencies(s, v)
    elif kind == "array":
        _validate_array(s, v)
    else:
        raise ValueError("expected null")
    if kind in ("object", "array"):
        _validate_applicators(s, v)


def strip_nullable(s):
    return {k: v for k, v in s.items() if k not in (OPTIONAL, "nullable")}


def symbolic_view(s):
    """Plan-only schema carrying advanced constraints through a composition key.

    generic_smt invokes structured symbolic evaluation only for nodes that
    declare allOf/anyOf/oneOf. Advanced constraints are conjoined as an
    additional allOf branch without changing the runtime schema.
    """
    needs = any(k in s for k in _ADVANCED_KEYWORDS)
    if s.get("type") == "object":
        needs = needs or ("additionalProperties" in s and s["additionalProperties"] is not False)
        needs = needs or ("propertyNames" in s and "pattern" in s["propertyNames"])
    if s.get("type") in ("object", "array") and needs:
        view = {k: v for k, v in s.items() if k not in COMPOSITION}
        view[VIEW] = True
        return {**s, "allOf": list(s.get("allOf", [])) + [view]}
    return s


def dummy(s):
    return {"boolean": False, "integer": 0, "number": 0, "string": ""}[s["type"]]


def is_scalar_or_scalar_array(s):
    """A non-nullable scalar, or a non-nullable array of non-nullable scalars."""
    return not s.get("nullable") and (
        s["type"] in SCALAR_TYPES
        or s["type"] == "array"
        and s["items"]["type"] in SCALAR_TYPES
        and not s["items"].get("nullable")
    )


def guard_formula(guards, symbols, literal):
    """SMT form of a Layout activation guard chain (Layout.known is the concrete one)."""
    import z3

    return z3.And(
        *[
            symbols[k] == literal(v) if op == "eq" else symbols[k] > literal(v)
            for k, op, v in guards
        ]
    )


class Layout:
    """Scalar slots with activation guards; identical shape for runtime and Z3."""

    def __init__(self, registry, action):
        self.slots = {}
        self.nodes = {}
        self.maps = {}
        self.unions = {}
        self.roots = {"arg": registry["tools"][action]["args"], "ctx": registry["context"]}
        for prefix, specs in self.roots.items():
            for name, s in specs.items():
                self.walk(prefix + "." + name, s, (), 0)

    def slot(self, path, s, guards):
        require(
            path not in self.slots and len(self.slots) < MAX_SYMBOLS,
            "symbolic field budget exceeded",
        )
        self.slots[path] = (s, guards)

    def walk(self, path, s, guards, depth):
        """Allocate the slots and nodes under path; guards say when path is active."""
        # Maps and unions add layout levels beyond the schema depth, hence the factor.
        require(depth <= MAX_SCHEMA_DEPTH * 2, "symbolic nesting limit")
        require(len(self.nodes) < MAX_SYMBOLS, "symbolic node budget exceeded")
        if s.get(ABSENT):
            self._walk_absent(path, s, guards)
            return
        exists, guards = self._presence_guards(path, s, guards)
        from schema_union import is_union

        if is_union(s):
            self._walk_union(path, s, exists, guards, depth)
            return
        original = s
        if is_map(s):
            s = self._map_as_array(path, s)
        self.nodes[path] = (symbolic_view(s), exists, guards)
        if original.get("nullable") and is_map(original) and "const" not in original:
            s["nullable"] = True
        kind = s["type"]
        if kind in SCALARS:
            self.slot(path, strip_nullable(s), guards)
        elif kind == "object":
            self._walk_object(path, s, guards, depth)
        elif kind == "array":
            self._walk_array(path, s, guards, depth)

    def _walk_absent(self, path, s, guards):
        require(s.get(OPTIONAL), "absent field must be optional")
        self.slot(path + ".__present", {"type": "boolean", "enum": [False]}, guards)
        exists = guards + ((path + ".__present", "eq", True),)
        self.nodes[path] = (s, exists, exists)

    def _presence_guards(self, path, s, guards):
        """Guards for "path exists" and for "path holds a non-null value"."""
        if s.get(OPTIONAL):
            self.slot(path + ".__present", {"type": "boolean"}, guards)
            guards = guards + ((path + ".__present", "eq", True),)
        exists = guards
        if s.get("nullable"):
            self.slot(path + ".__null", {"type": "boolean"}, guards)
            guards = guards + ((path + ".__null", "eq", False),)
        return exists, guards

    def _walk_union(self, path, s, exists, guards, depth):
        self.nodes[path] = (s, exists, guards)
        self.unions[path] = s
        self.slot(
            path + ".__variant",
            {"type": "integer", "minimum": 0, "maximum": len(s["oneOf"]) - 1},
            guards,
        )
        for i, branch in enumerate(s["oneOf"]):
            self.walk(
                path + ".as_" + branch["type"],
                branch,
                guards + ((path + ".__variant", "eq", i),),
                depth + 1,
            )

    def _map_as_array(self, path, s):
        """Lay a bounded dictionary out as an array of {key, value} entries."""
        self.maps[path] = s
        advanced = bool(s.get("patternProperties")) or "pattern" in s.get("propertyNames", {})
        array = {
            "type": "array",
            "items": map_items(s),
            "minItems": s["minProperties"],
            "maxItems": s["maxProperties"],
        }
        if advanced:
            array[MAP_MARKER] = True
        if "const" in s:
            entries = [{"key": k, "value": v} for k, v in sorted(s["const"].items())]
            array = apply_const(array, entries)
        return array

    def _walk_object(self, path, s, guards, depth):
        for k, child in object_fields(s).items():
            self.walk(path + "." + k, child, guards, depth + 1)
        tail = tail_spec(s)
        if not tail:
            return
        count = path + TAIL + ".__count"
        self.slot(count, {"type": "integer", "minimum": 0, "maximum": tail["max"]}, guards)
        item = tail_item(tail)
        for i in range(tail["max"]):
            self.walk(tail_path(path, i), item, guards + ((count, "gt", i),), depth + 1)

    def _walk_array(self, path, s, guards, depth):
        self.slot(
            path + ".__count",
            {"type": "integer", "minimum": s["minItems"], "maximum": s["maxItems"]},
            guards,
        )
        for i in range(s["maxItems"]):
            self.walk(
                path + "." + str(i),
                item_at(s, i),
                guards + ((path + ".__count", "gt", i),),
                depth + 1,
            )

    def types(self):
        return {k: s["type"] for k, (s, _) in self.slots.items()}

    def known(self, path, vals):
        return all(
            vals.get(k) == v if op == "eq" else vals.get(k, 0) > v
            for k, op, v in self.slots[path][1]
        )

    def project(self, args, context):
        """Flatten a valid request into slot values; inactive slots hold dummies."""
        validate(self.roots["arg"], args)
        validate(self.roots["ctx"], context)
        out = {k: dummy(s) for k, (s, _) in self.slots.items()}
        for prefix, data in (("arg", args), ("ctx", context)):
            for k, s in self.roots[prefix].items():
                self._project_node(out, prefix + "." + k, s, data.get(k), k in data)
        return out

    def _project_node(self, out, p, s, value, present):
        if not self._project_markers(out, p, s, value, present):
            return
        from schema_union import is_union, selected

        if is_union(s):
            i = selected(s, value)
            out[p + ".__variant"] = i
            branch = s["oneOf"][i]
            self._project_node(out, p + ".as_" + branch["type"], branch, value, True)
            return
        kind = s["type"]
        if kind in SCALARS:
            out[p] = value
        elif is_map(s):
            self._project_map(out, p, s, value)
        elif kind == "object":
            self._project_object(out, p, s, value)
        elif kind == "array":
            self._project_array(out, p, s, value)

    def _project_markers(self, out, p, s, value, present):
        """Set the presence/null slots; return whether there is a value to flatten."""
        if s.get(ABSENT):
            out[p + ".__present"] = False
            return False
        if s.get(OPTIONAL):
            out[p + ".__present"] = present
            if not present:
                return False
        if s.get("nullable"):
            out[p + ".__null"] = value is None
            if value is None:
                return False
        return True

    def _project_array(self, out, p, s, value):
        out[p + ".__count"] = len(value)
        for i, v in enumerate(value):
            self._project_node(out, p + "." + str(i), item_at(s, i), v, True)

    def _project_map(self, out, p, s, value):
        out[p + ".__count"] = len(value)
        item = map_items(s)
        for i, (k, v) in enumerate(sorted(value.items())):
            self._project_node(out, p + "." + str(i), item, {"key": k, "value": v}, True)

    def _project_object(self, out, p, s, value):
        declared = object_fields(s)
        for k, child in declared.items():
            self._project_node(out, p + "." + k, child, value.get(k), k in value)
        tail = tail_spec(s)
        if not tail:
            return
        rest = sorted(k for k in value if k not in declared)
        out[p + TAIL + ".__count"] = len(rest)
        item = tail_item(tail)
        for i, k in enumerate(rest):
            self._project_node(out, tail_path(p, i), item, {"key": k, "value": value[k]}, True)

    def rebuild(self, vals):
        """Inverse of project: slot values (e.g. a solver model) back to a request."""
        args = self._rebuild_fields(vals, "arg", self.roots["arg"])
        ctx = self._rebuild_fields(vals, "ctx", self.roots["ctx"])
        validate(self.roots["arg"], args)
        validate(self.roots["ctx"], ctx)
        return args, ctx

    def _rebuild_fields(self, vals, prefix, specs):
        return {
            k: self._rebuild_node(vals, prefix + "." + k, s)
            for k, s in specs.items()
            if not s.get(OPTIONAL) or vals[prefix + "." + k + ".__present"]
        }

    def _rebuild_node(self, vals, p, s):
        if s.get(ABSENT):
            return None
        if s.get("nullable") and vals[p + ".__null"]:
            return None
        from schema_union import is_union

        if is_union(s):
            branch = s["oneOf"][vals[p + ".__variant"]]
            return self._rebuild_node(vals, p + ".as_" + branch["type"], branch)
        if s["type"] in SCALARS:
            return vals[p]
        if s["type"] == "null":
            return None
        if is_map(s):
            return self._rebuild_map(vals, p, s)
        if s["type"] == "array":
            return [
                self._rebuild_node(vals, p + "." + str(i), item_at(s, i))
                for i in range(vals[p + ".__count"])
            ]
        return self._rebuild_object(vals, p, s)

    def _rebuild_map(self, vals, p, s):
        items = [
            self._rebuild_node(vals, p + "." + str(i), map_items(s))
            for i in range(vals[p + ".__count"])
        ]
        require(len({x["key"] for x in items}) == len(items), "duplicate symbolic dictionary key")
        return {x["key"]: x["value"] for x in items}

    def _rebuild_object(self, vals, p, s):
        result = self._rebuild_fields(vals, p, object_fields(s))
        tail = tail_spec(s)
        if not tail:
            return result
        item = tail_item(tail)
        for i in range(vals[p + TAIL + ".__count"]):
            k = self._rebuild_node(vals, tail_path(p, i) + ".key", item["properties"]["key"])
            v = self._rebuild_node(vals, tail_path(p, i) + ".value", item["properties"]["value"])
            require(k not in result, "duplicate symbolic object key")
            result[k] = v
        return result


def layout(registry, action):
    return Layout(registry, action)

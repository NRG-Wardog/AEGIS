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
DEPENDENT = ("dependentRequired", "dependentSchemas")
CONDITIONAL = ("if", "then", "else")
COMPOSITION = ("allOf", "anyOf", "oneOf")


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
    require(
        set(raw)
        <= {
            "type",
            "properties",
            "required",
            "additionalProperties",
            "description",
            "title",
            "$schema",
        },
        "unsupported object schema",
    )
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
    from formal_regex import parsed

    parsed(pattern)
    try:
        return (
            regex.search(pattern, value, flags=regex.ASCII | regex.VERSION0, timeout=0.05)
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


def pattern_names(s):
    """Every patternProperties pattern reachable through composition/conditionals."""
    out = []
    for pat in s.get("patternProperties", {}):
        out.append(pat)
    for key in COMPOSITION:
        for child in s.get(key, []):
            out.extend(pattern_names(child))
    if "if" in s:
        out.extend(pattern_names(s["if"]))
    for key in ("then", "else"):
        if key in s:
            out.extend(pattern_names(s[key]))
    for child in s.get("dependentSchemas", {}).values():
        out.extend(pattern_names(child))
    return out


def pattern_schemas(s):
    out = []
    for child in s.get("patternProperties", {}).values():
        out.append(child)
    for key in COMPOSITION:
        for child in s.get(key, []):
            out.extend(pattern_schemas(child))
    if "if" in s:
        out.extend(pattern_schemas(s["if"]))
    for key in ("then", "else"):
        if key in s:
            out.extend(pattern_schemas(s[key]))
    for child in s.get("dependentSchemas", {}).values():
        out.extend(pattern_schemas(child))
    return out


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
    ap = s.get("additionalProperties", True)
    if isinstance(ap, dict):
        schemas.append(ap)
    schemas.extend(pattern_schemas(s))
    require(schemas, "untyped dynamic tail")
    families = {family(x) for x in schemas}
    require(len(families) == 1, "heterogeneous dynamic tail value schemas")
    fam = families.pop()
    patterns = bool(pattern_schemas(s))
    if patterns:
        require(
            fam in ("string", "boolean", "number", "null"),
            "pattern-refined tail requires scalar values",
        )
        kinds = {x["type"] for x in schemas if x.get("type") in ("integer", "number")}
        require(len(kinds) <= 1 or fam != "number", "inconsistent numeric tail schemas")
        kind = (
            "number"
            if fam == "number" and any(x.get("type") == "number" for x in schemas)
            else "integer"
            if fam == "number"
            else fam
        )
        return {"type": kind}
    return schemas[0]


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
    props = s.get("properties", {})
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
    patterns = s.get("patternProperties", {})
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


def object_schema(raw, depth=0):
    """Normalize a general object: fixed fields, patterns and a bounded tail."""
    require(
        isinstance(raw, dict) and raw.get("type", "object") == "object", "expected object schema"
    )
    require(
        set(raw)
        <= {
            "type",
            "properties",
            "required",
            "additionalProperties",
            "patternProperties",
            "propertyNames",
            "minProperties",
            "maxProperties",
            "unevaluatedProperties",
            "description",
            "title",
            "$schema",
        },
        "unsupported object schema",
    )
    props = normalize_properties(raw.get("properties", {}), raw.get("required", []), depth)
    required = set(raw.get("required", []))
    patterns = {}
    if "patternProperties" in raw:
        spec = raw["patternProperties"]
        require(isinstance(spec, dict) and spec, "empty patternProperties is meaningless")
        from formal_regex import parsed

        for pat, child in sorted(spec.items()):
            require(isinstance(pat, str) and isinstance(child, dict), "invalid patternProperties")
            parsed(pat)
            require(
                OPTIONAL not in child and ABSENT not in child, "internal marker in pattern schema"
            )
            patterns[pat] = normalize(child, depth + 1)
    key = None
    if "propertyNames" in raw:
        key = key_schema(raw["propertyNames"])
    ap_present = "additionalProperties" in raw
    ap = raw.get("additionalProperties", True)
    if ap == {}:
        ap = True
    if ap is True or ap is False:
        pass
    elif isinstance(ap, dict):
        ap = normalize(ap, depth + 1)
        require(not ap.get(OPTIONAL) and not ap.get(ABSENT), "invalid additionalProperties")
    else:
        raise ValueError("invalid additionalProperties")
    lo = raw.get("minProperties", 0)
    require(type(lo) is int and 0 <= lo <= MAX_SYMBOLS, "invalid minProperties")
    hi = raw.get("maxProperties")
    require(hi is None or (type(hi) is int and lo <= hi <= MAX_SYMBOLS), "invalid maxProperties")
    # propertyNames applies to fixed names too.
    for name in list(props):
        child = props[name]
        if key is not None and not matches(key, name):
            require(
                child.get(OPTIONAL) and name not in required,
                "required property name violates propertyNames",
            )
            props[name] = {**child, ABSENT: True, OPTIONAL: True}
            continue
        for pat, ps in patterns.items():
            if regex_matches(name, pat):
                optional = bool(child.get(OPTIONAL))
                plain = {k: v for k, v in child.items() if k != OPTIONAL}
                try:
                    merged = intersect_schema(plain, ps, depth)
                except ValueError:
                    require(
                        optional and name not in required,
                        "required property violates patternProperties",
                    )
                    props[name] = {**plain, ABSENT: True, OPTIONAL: True}
                    break
                if optional:
                    merged[OPTIONAL] = True
                props[name] = merged
    canonical = {}
    final_required = set()
    for name, child in props.items():
        if not child.get(OPTIONAL):
            final_required.add(name)
        canonical[name] = strip_optional(child)
    result = {"type": "object", "properties": canonical, "required": sorted(final_required)}
    if patterns:
        result["patternProperties"] = patterns
    if key is not None:
        result["propertyNames"] = key
    if ap_present:
        result["additionalProperties"] = ap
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


def normalize(raw, depth=0, allow_unevaluated=False):
    require(depth <= MAX_SCHEMA_DEPTH and isinstance(raw, dict), "schema depth/type limit")
    data = dict(raw)
    if isinstance(data.get("additionalProperties"), dict) and not data["additionalProperties"]:
        # The empty schema is the open tail, exactly like true.
        data["additionalProperties"] = True
    optional = data.pop(OPTIONAL, False)
    require(type(optional) is bool, "invalid optional marker")
    absent = data.pop(ABSENT, False)
    require(type(absent) is bool, "invalid absence marker")
    # OpenAPI 3.0 nullable and JSON Schema null unions.
    nullable = data.pop("nullable", False)
    require(type(nullable) is bool, "invalid nullable marker")
    has_const = "const" in data
    const = data.pop("const", None)
    kind = data.get("type")
    if (kind is None and any(k in data for k in ("oneOf", "anyOf"))) or (
        isinstance(kind, list)
        and (len(kind) != 2 or "null" not in kind or "oneOf" in data or "anyOf" in data)
    ):
        from schema_union import normalize as normalize_union

        require(not has_const, "const on heterogeneous union unsupported")
        require(not nullable, "use explicit null union branch")
        result = normalize_union(data, depth)
        if optional:
            result[OPTIONAL] = True
        return result
    if isinstance(kind, list):
        require(
            len(kind) == 2 and kind.count("null") == 1 and all(isinstance(x, str) for x in kind),
            "unsupported type union",
        )
        kind = next(x for x in kind if x != "null")
        nullable = True
        data["type"] = kind
    if kind in ("object", "array") and any(k in data for k in COMPOSITION + CONDITIONAL):
        from structured_composition import normalize as structured_normalize

        require(not nullable, "nullable structured composition unsupported")
        result = structured_normalize(data, depth)
    elif kind in SCALARS:
        from schema_composition import normalize as scalar_composition

        result = scalar_composition(data, depth)
    elif map_like(data):
        require(
            set(data)
            <= {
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
            },
            "unsupported map schema",
        )
        require(
            not data.get("properties") and not data.get("required"),
            "mixed fixed/open properties unsupported",
        )
        lo, hi = data.get("minProperties", 0), data.get("maxProperties", DEFAULT_ARRAY_ITEMS)
        require(type(lo) is int and type(hi) is int and 0 <= lo <= hi <= MAX_SYMBOLS, "map bound")
        key = key_schema(data.get("propertyNames", {"type": "string"}))
        result = {
            "type": "object",
            "additionalProperties": normalize(data["additionalProperties"], depth + 1),
            "propertyNames": key,
            "minProperties": lo,
            "maxProperties": hi,
        }
        if "patternProperties" in data:
            spec = data["patternProperties"]
            require(isinstance(spec, dict) and spec, "empty patternProperties is meaningless")
            from formal_regex import parsed

            patterns = {}
            for pat, child in sorted(spec.items()):
                require(
                    isinstance(pat, str) and isinstance(child, dict), "invalid patternProperties"
                )
                parsed(pat)
                require(
                    OPTIONAL not in child and ABSENT not in child,
                    "internal marker in pattern schema",
                )
                patterns[pat] = normalize(child, depth + 1)
            result["patternProperties"] = patterns
        require(not result["additionalProperties"].get(OPTIONAL), "map values cannot be absent")
        tail_carrier(result)
    elif kind == "object":
        deps = {k: data.pop(k) for k in DEPENDENT if k in data}
        require(
            allow_unevaluated or "unevaluatedProperties" not in data,
            "unevaluatedProperties requires composition or conditional",
        )
        result = object_schema(data, depth)
        result.update(dependents(deps, result, depth))
    elif kind == "array":
        require(
            set(data)
            <= {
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
            },
            "unsupported array schema",
        )
        lo, hi = data.get("minItems", 0), data.get("maxItems", DEFAULT_ARRAY_ITEMS)
        require(
            type(lo) is int and type(hi) is int and 0 <= lo <= hi <= MAX_SYMBOLS,
            "invalid array bound",
        )
        marker = object()
        items = data.get("items", marker)
        prefix_raw = data.get("prefixItems")
        if isinstance(items, list):
            require(prefix_raw is None, "conflicting tuple array forms")
            prefix_raw = items
            items = data.get("additionalItems", marker)
        else:
            require("additionalItems" not in data, "additionalItems requires array-form items")
        if prefix_raw is not None:
            require(
                isinstance(prefix_raw, list)
                and len(prefix_raw) <= hi
                and all(
                    isinstance(x, dict) and OPTIONAL not in x and ABSENT not in x
                    for x in prefix_raw
                ),
                "invalid prefixItems",
            )
            prefix = [normalize(x, depth + 1) for x in prefix_raw]
            if items is marker:
                require(hi <= len(prefix), "tuple tail requires an items schema")
                tail = {"type": "null"}
            else:
                require(
                    isinstance(items, dict) and OPTIONAL not in items and ABSENT not in items,
                    "invalid array item",
                )
                tail = normalize(items, depth + 1)
            result = {"type": "array", "items": tail, "minItems": lo, "maxItems": hi}
            if prefix:
                result["prefixItems"] = prefix
        else:
            require(
                isinstance(items, dict) and OPTIONAL not in items and ABSENT not in items,
                "invalid array item",
            )
            result = {
                "type": "array",
                "items": normalize(items, depth + 1),
                "minItems": lo,
                "maxItems": hi,
            }
        unique = data.get("uniqueItems", False)
        require(type(unique) is bool, "invalid uniqueItems")
        if unique:
            for i in range(hi):
                x = item_at(result, i)
                require(
                    x["type"] in SCALARS and not x.get("nullable"),
                    "uniqueItems requires nonnullable scalar items",
                )
            result["uniqueItems"] = True
        if any(k in data for k in ("contains", "minContains", "maxContains")):
            require(isinstance(data.get("contains"), dict), "contains requires a schema")
            mn, mx = data.get("minContains", 1), data.get("maxContains", hi)
            require(type(mn) is int and type(mx) is int and 0 <= mn <= mx, "invalid contains bound")
            require(mn <= hi, "contains minimum exceeds array bound")
            if hi:
                first = item_at(result, 0)
                require(
                    not first.get("nullable")
                    and not isinstance(first.get("type"), list)
                    and not is_map(first),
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
        elif "minContains" in data or "maxContains" in data:
            raise ValueError("minContains/maxContains require contains")
    elif kind == "null":
        require(
            set(data) <= {"type", "description", "title"} and not nullable, "invalid null schema"
        )
        result = {"type": "null"}
    else:
        raise ValueError("unsupported schema type")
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


def evaluated_keys(s, v, root=True):
    """Property names evaluated by s and by successful in-place subschemas."""
    require(s.get("type") == "object" and not is_map(s), "expected general object")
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
    for key in COMPOSITION:
        for x in s.get(key, []):
            if matches(x, v):
                out |= evaluated_keys(x, v, root=False)
    if "if" in s:
        cond = matches(s["if"], v)
        if cond:
            out |= evaluated_keys(s["if"], v, root=False)
        chosen = s.get("then") if cond else s.get("else")
        if chosen is not None and matches(chosen, v):
            out |= evaluated_keys(chosen, v, root=False)
    for trigger, dep in s.get("dependentSchemas", {}).items():
        if trigger in v and matches(dep, v):
            out |= evaluated_keys(dep, v, root=False)
    if "unevaluatedProperties" in s and not root:
        out |= set(v)
    return out


def validate_object(s, v):
    require(isinstance(v, dict), "object type mismatch")
    props = s.get("properties", {})
    require(all(k in v for k in s.get("required", [])), "missing required field")
    if "propertyNames" in s:
        for k in v:
            validate_node(s["propertyNames"], k)
    patterns = s.get("patternProperties", {})
    ap = s.get("additionalProperties", True)
    for k, x in v.items():
        if k in props:
            validate_node(props[k], x)
        matched = [ps for pat, ps in patterns.items() if regex_matches(k, pat)]
        for ps in matched:
            validate_node(ps, x)
        if k not in props and not matched:
            if ap is False:
                raise ValueError("unexpected object property")
            if isinstance(ap, dict):
                validate_node(ap, x)
    lo = s.get("minProperties", 0)
    hi = s.get("maxProperties")
    require(lo <= len(v) and (hi is None or len(v) <= hi), "object property bound")
    if s.get("unevaluatedProperties") is False:
        require(set(v) <= evaluated_keys(s, v), "unevaluated object property")
    if "const" in s:
        require(json_equal(v, s["const"]), "const mismatch")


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
        require(
            isinstance(v, dict) and s["minProperties"] <= len(v) <= s["maxProperties"],
            "dictionary bound/type mismatch",
        )
        patterns = s.get("patternProperties", {})
        for k, x in v.items():
            validate_node(s["propertyNames"], k)
            matched = [ps for pat, ps in patterns.items() if regex_matches(k, pat)]
            if matched:
                for ps in matched:
                    validate_node(ps, x)
            else:
                validate_node(s["additionalProperties"], x)
        if "const" in s:
            require(json_equal(v, s["const"]), "const mismatch")
    elif kind == "object":
        validate_object(s, v)
        for trigger, deps in s.get("dependentRequired", {}).items():
            if trigger in v:
                require(all(x in v for x in deps), "dependentRequired mismatch")
        for trigger, dep in s.get("dependentSchemas", {}).items():
            if trigger in v:
                require(matches(dep, v), "dependent schema mismatch")
    elif kind == "array":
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
    else:
        raise ValueError("expected null")
    if kind in ("object", "array"):
        from structured_composition import concrete

        if any(k in s for k in COMPOSITION):
            require(concrete(s, v), "structured composition mismatch")
        if "if" in s:
            ok = matches(s["if"], v)
            chosen = s.get("then") if ok else s.get("else")
            if chosen is not None:
                require(matches(chosen, v), "conditional mismatch")


def strip_nullable(s):
    return {k: v for k, v in s.items() if k not in (OPTIONAL, "nullable")}


def symbolic_view(s):
    """Plan-only schema carrying advanced constraints through a composition key.

    generic_smt invokes structured symbolic evaluation only for nodes that
    declare allOf/anyOf/oneOf. Advanced constraints are conjoined as an
    additional allOf branch without changing the runtime schema.
    """
    advanced = (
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
        "x-aegis-map",
    )
    needs = any(k in s for k in advanced)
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
        require(depth <= MAX_SCHEMA_DEPTH * 2, "symbolic nesting limit")
        require(len(self.nodes) < MAX_SYMBOLS, "symbolic node budget exceeded")
        if s.get(ABSENT):
            require(s.get(OPTIONAL), "absent field must be optional")
            self.slot(path + ".__present", {"type": "boolean", "enum": [False]}, guards)
            exists = guards + ((path + ".__present", "eq", True),)
            self.nodes[path] = (s, exists, exists)
            return
        if s.get(OPTIONAL):
            self.slot(path + ".__present", {"type": "boolean"}, guards)
            guards = guards + ((path + ".__present", "eq", True),)
        exists = guards
        if s.get("nullable"):
            self.slot(path + ".__null", {"type": "boolean"}, guards)
            guards = guards + ((path + ".__null", "eq", False),)
        from schema_union import is_union

        if is_union(s):
            self.nodes[path] = (s, exists, guards)
            self.unions[path] = s
            self.slot(
                path + ".__variant",
                {"type": "integer", "minimum": 0, "maximum": len(s["oneOf"]) - 1},
                guards,
            )
            for i, b in enumerate(s["oneOf"]):
                self.walk(
                    path + ".as_" + b["type"],
                    b,
                    guards + ((path + ".__variant", "eq", i),),
                    depth + 1,
                )
            return
        original = s
        if is_map(s):
            self.maps[path] = s
            advanced = bool(s.get("patternProperties")) or "pattern" in s.get("propertyNames", {})
            s = {
                "type": "array",
                "items": map_items(s),
                "minItems": s["minProperties"],
                "maxItems": s["maxProperties"],
            }
            if advanced:
                s["x-aegis-map"] = True
            if "const" in original:
                s = apply_const(
                    s, [{"key": k, "value": v} for k, v in sorted(original["const"].items())]
                )
        self.nodes[path] = (symbolic_view(s), exists, guards)
        if original.get("nullable") and is_map(original) and "const" not in original:
            s["nullable"] = True
        kind = s["type"]
        if kind in SCALARS:
            self.slot(path, strip_nullable(s), guards)
        elif kind == "object":
            for k, child in object_fields(s).items():
                self.walk(path + "." + k, child, guards, depth + 1)
            tail = tail_spec(s)
            if tail:
                count = path + TAIL + ".__count"
                self.slot(count, {"type": "integer", "minimum": 0, "maximum": tail["max"]}, guards)
                item = tail_item(tail)
                for i in range(tail["max"]):
                    self.walk(tail_path(path, i), item, guards + ((count, "gt", i),), depth + 1)
        elif kind == "array":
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
        validate(self.roots["arg"], args)
        validate(self.roots["ctx"], context)
        out = {k: dummy(s) for k, (s, _) in self.slots.items()}

        def walk(p, s, value, present):
            if s.get(ABSENT):
                out[p + ".__present"] = False
                return
            if s.get(OPTIONAL):
                out[p + ".__present"] = present
                if not present:
                    return
            if s.get("nullable"):
                out[p + ".__null"] = value is None
                if value is None:
                    return
            from schema_union import is_union, selected

            if is_union(s):
                i = selected(s, value)
                out[p + ".__variant"] = i
                b = s["oneOf"][i]
                walk(p + ".as_" + b["type"], b, value, True)
                return
            kind = s["type"]
            if kind in SCALARS:
                out[p] = value
            elif is_map(s):
                out[p + ".__count"] = len(value)
                item = map_items(s)
                for i, (k, v) in enumerate(sorted(value.items())):
                    walk(p + "." + str(i), item, {"key": k, "value": v}, True)
            elif kind == "object":
                for k, child in object_fields(s).items():
                    walk(p + "." + k, child, value.get(k), k in value)
                tail = tail_spec(s)
                if tail:
                    declared = object_fields(s)
                    rest = sorted(k for k in value if k not in declared)
                    out[p + TAIL + ".__count"] = len(rest)
                    item = tail_item(tail)
                    for i, k in enumerate(rest):
                        walk(tail_path(p, i), item, {"key": k, "value": value[k]}, True)
            elif kind == "array":
                out[p + ".__count"] = len(value)
                for i, v in enumerate(value):
                    walk(p + "." + str(i), item_at(s, i), v, True)

        for prefix, data in (("arg", args), ("ctx", context)):
            for k, s in self.roots[prefix].items():
                walk(prefix + "." + k, s, data.get(k), k in data)
        return out

    def rebuild(self, vals):
        def node(p, s):
            if s.get(ABSENT):
                return None
            if s.get("nullable") and vals[p + ".__null"]:
                return None
            from schema_union import is_union

            if is_union(s):
                b = s["oneOf"][vals[p + ".__variant"]]
                return node(p + ".as_" + b["type"], b)
            if s["type"] in SCALARS:
                return vals[p]
            if s["type"] == "null":
                return None
            if is_map(s):
                items = [node(p + "." + str(i), map_items(s)) for i in range(vals[p + ".__count"])]
                require(
                    len({x["key"] for x in items}) == len(items),
                    "duplicate symbolic dictionary key",
                )
                return {x["key"]: x["value"] for x in items}
            if s["type"] == "array":
                return [node(p + "." + str(i), item_at(s, i)) for i in range(vals[p + ".__count"])]
            result = obj(p, object_fields(s))
            tail = tail_spec(s)
            if tail:
                item = tail_item(tail)
                for i in range(vals[p + TAIL + ".__count"]):
                    k = node(tail_path(p, i) + ".key", item["properties"]["key"])
                    v = node(tail_path(p, i) + ".value", item["properties"]["value"])
                    require(k not in result, "duplicate symbolic object key")
                    result[k] = v
            return result

        def obj(prefix, specs):
            return {
                k: node(prefix + "." + k, s)
                for k, s in specs.items()
                if not s.get(OPTIONAL) or vals[prefix + "." + k + ".__present"]
            }

        args, ctx = obj("arg", self.roots["arg"]), obj("ctx", self.roots["ctx"])
        validate(self.roots["arg"], args)
        validate(self.roots["ctx"], ctx)
        return args, ctx


def layout(registry, action):
    return Layout(registry, action)

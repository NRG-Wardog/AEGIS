"""Structured composition over a declared finite base layout.

The base domain defines the policy-visible fields. Branches restrict that
domain, never introduce unmodeled properties. Concrete evaluation and the
SMT formula use identical normalized branches. No lossy merge of allOf.
"""

from schema_composition import KEYS
from schema_tree import OPTIONAL, CONDITIONAL
from generic_policy import need


def base(s):
    return {k: v for k, v in s.items() if k not in KEYS and k not in CONDITIONAL}


def compatible_shape(parent, child):
    from schema_tree import is_map, item_at, ABSENT, object_fields, tail_spec, pattern_schemas

    if parent.get(ABSENT) or child.get(ABSENT):
        need(parent.get(ABSENT) and child.get(ABSENT), "absence mismatch in composition branch")
        return child
    need(parent["type"] == child["type"], "composition branch changes field type")
    need(
        not isinstance(parent["type"], list),
        "nested heterogeneous union in composition branch unsupported",
    )
    need(not child.get("nullable") or parent.get("nullable"), "branch introduces null outside base")
    if parent["type"] == "object":
        need(not is_map(parent) and not is_map(child), "map composition unsupported")
        a, b = object_fields(parent), object_fields(child)
        need(set(b) <= set(a), "composition branch introduces unmodeled field")
        for k in b:
            compatible_shape(a[k], b[k])
        pa, pb = tail_spec(parent), tail_spec(child)
        if pb and pa is not None:
            for ps in pattern_schemas(child):
                compatible_shape(pa["value"], ps)
    elif parent["type"] == "array":
        need(child["maxItems"] <= parent["maxItems"], "branch exceeds array layout")
        for i in range(child["maxItems"]):
            compatible_shape(item_at(parent, i), item_at(child, i))
    return child


def branch_schema(parent, child, depth):
    """Normalize a conditional/contains branch against the parent's finite layout."""
    from schema_tree import (
        normalize,
        strip_nullable,
        strip_optional,
        is_map,
        item_at,
        ABSENT,
        regex_matches,
    )
    from aegis_limits import MAX_SCHEMA_DEPTH

    need(depth <= MAX_SCHEMA_DEPTH, "conditional branch depth limit")
    need(isinstance(child, dict), "invalid conditional branch")
    p = strip_nullable(base(parent))
    if p["type"] == "object":
        need(not is_map(p), "conditional dictionary branch unsupported")
        need(
            isinstance(child.get("properties", {}), dict)
            and isinstance(child.get("required", []), list)
            and all(isinstance(k, str) for k in child.get("required", [])),
            "invalid conditional branch",
        )
        openness = child.get("additionalProperties", None)
        if openness == {}:
            openness = None
        need(openness is None or openness is False, "conditional object openness unsupported")
        patterns = child.get("patternProperties", {})
        need(isinstance(patterns, dict), "invalid conditional patternProperties")
        need(
            not any(
                k in child
                for k in (
                    "propertyNames",
                    "minProperties",
                    "maxProperties",
                    "unevaluatedProperties",
                )
            ),
            "conditional object openness unsupported",
        )
        parent_props = p.get("properties", {})
        if openness is False:
            props = {
                k: strip_optional(v)
                for k, v in parent_props.items()
                if any(regex_matches(k, pat) for pat in patterns)
            }
        else:
            props = {k: strip_optional(v) for k, v in parent_props.items()}
        merged = dict(props)
        for k, v in child.get("properties", {}).items():
            need(k in parent_props, "conditional branch introduces unmodeled field")
            if parent_props[k].get(ABSENT):
                need(k not in child.get("required", []), "conditional requires absent field")
                continue
            merged[k] = branch_schema(parent_props[k], v, depth + 1)
        branch = {
            "type": "object",
            "properties": merged,
            "required": list(child.get("required", [])),
            "additionalProperties": False,
        }
        if patterns:
            branch["patternProperties"] = patterns
        for k, v in child.items():
            if k not in ("properties", "required", "patternProperties"):
                branch[k] = v
        if openness is None:
            # An omitted additionalProperties is open and evaluates nothing.
            # Keep tail keys valid by carrying the parent's tail value type.
            from schema_tree import tail_spec

            tail = tail_spec(p)
            branch["additionalProperties"] = tail["value"] if tail else False
        else:
            branch["additionalProperties"] = False
        need(branch.get("type") == "object", "heterogeneous conditional branch unsupported")
    elif p["type"] == "array":
        branch = {
            k: p[k] for k in ("type", "items", "prefixItems", "minItems", "maxItems") if k in p
        }
        override = dict(child)
        if "prefixItems" in override:
            raw = override.pop("prefixItems")
            need(
                isinstance(raw, list) and len(raw) <= p["maxItems"],
                "conditional tuple exceeds layout",
            )
            branch["prefixItems"] = [
                branch_schema(item_at(p, i), x, depth + 1) for i, x in enumerate(raw)
            ]
        if "items" in override:
            raw = override.pop("items")
            need(isinstance(raw, dict), "invalid conditional item schema")
            branch["items"] = branch_schema(p["items"], raw, depth + 1)
        branch.update(override)
        need(branch.get("type") == "array", "heterogeneous conditional branch unsupported")
    else:
        branch = {**p, **child}
        need(branch.get("type") == p["type"], "heterogeneous conditional branch unsupported")
    c = normalize(branch, depth + 1)
    return compatible_shape(parent, c)


def normalize(raw, depth):
    from schema_tree import normalize, is_map, tail_spec
    from aegis_limits import MAX_SCHEMA_DEPTH

    need(depth <= MAX_SCHEMA_DEPTH, "composition nesting limit")
    raw = dict(raw)
    result = normalize(base(raw), depth, allow_unevaluated=True)
    need(
        result["type"] in ("array", "object") and not result.get("nullable"),
        "structured composition needs nonnullable base",
    )
    need(
        result["type"] == "object" or "unevaluatedProperties" not in result,
        "unevaluatedProperties applies to objects",
    )
    for key in KEYS:
        if key not in raw:
            continue
        children = raw[key]
        need(isinstance(children, list) and 0 < len(children) <= 32, "composition branch budget")
        out = []
        for child in children:
            need(isinstance(child, dict), "invalid composition branch")
            # Restriction-only object branches are expressed against the
            # explicitly declared closed base; omitted properties are allowed
            # by the branch (but still validated by the base).
            if result["type"] == "object":
                need(not is_map(result), "map composition unsupported")
                need(
                    child.get("additionalProperties") is False
                    and not any(
                        k in child
                        for k in (
                            "propertyNames",
                            "minProperties",
                            "maxProperties",
                            "unevaluatedProperties",
                        )
                    ),
                    "branch object openness unsupported",
                )
                branch = {"type": "object", "properties": {}, "required": []}
                branch.update(child)
                need(branch["type"] == "object", "heterogeneous composition unsupported")
                need(
                    set(branch.get("required", [])) <= set(result["properties"]),
                    "unknown required branch field",
                )
                props = dict(branch["properties"])
                for k in branch["required"]:
                    if k not in props:
                        props[k] = result["properties"][k]
                branch["properties"] = props
                branch["additionalProperties"] = False
            else:
                branch = {
                    k: result[k]
                    for k in ("type", "items", "prefixItems", "minItems", "maxItems")
                    if k in result
                }
                branch.update(child)
            # normalize() recursively checks each branch.
            c = normalize(branch, depth + 1)
            out.append(compatible_shape(result, c))
        result[key] = out
    need(not any(k in raw for k in ("then", "else")) or "if" in raw, "then/else require if")

    def object_tail(x):
        return tail_spec(x) if x.get("type") == "object" and not is_map(x) else None

    open_conditional = False
    if "if" in raw:
        need("then" in raw or "else" in raw, "if requires then or else")
        if raw["if"].get("additionalProperties", None) is None and object_tail(result) is None:
            open_conditional = True
        result["if"] = branch_schema(result, raw["if"], depth)
    for key in ("then", "else"):
        if key in raw:
            if raw[key].get("additionalProperties", None) is None and object_tail(result) is None:
                open_conditional = True
            result[key] = branch_schema(result, raw[key], depth)
    if open_conditional and object_tail(result) is not None:
        raise ValueError("open conditional branch over a dynamic object tail is unsupported")
    return result


def concrete(s, v):
    from schema_tree import matches

    for key in KEYS:
        if key not in s:
            continue
        n = sum(matches(x, v) for x in s[key])
        if (
            key == "allOf"
            and n != len(s[key])
            or key == "anyOf"
            and n == 0
            or key == "oneOf"
            and n != 1
        ):
            return False
    return True


def symbolic(plan, path, s, symbols, literal):
    import z3
    from schema_tree import (
        SCALARS,
        item_at,
        object_fields,
        ABSENT,
        VIEW,
        TAIL,
        tail_spec,
        tail_path,
        effective_max,
        is_map,
    )
    from schema_composition import symbolic as scalar_constraints
    from formal_regex import symbolic as regex_symbolic

    def regex(pattern):
        # JSON Schema pattern/patternProperties semantics are unanchored
        # search, unlike the MATCHES operator's full-string fragment. Root
        # anchors survive search, so keep them out of the surrounding stars.
        from schema_tree import pattern_anchors

        body = regex_symbolic(pattern)
        begin, end = pattern_anchors(pattern)
        any_char = z3.Star(z3.AllChar(z3.ReSort(z3.StringSort())))
        # Python '$' also matches immediately before a final newline.
        if begin and end:
            return z3.Union(body, z3.Concat(body, z3.Re("\n")))
        if begin:
            return z3.Concat(body, any_char)
        if end:
            return z3.Union(z3.Concat(any_char, body), z3.Concat(any_char, body, z3.Re("\n")))
        return z3.Concat(any_char, body, any_char)

    def strval(value):
        return z3.StringVal(value)

    def guard(gs):
        return z3.And(
            *[
                symbols[k] == literal(v) if op == "eq" else symbols[k] > literal(v)
                for k, op, v in gs
            ]
        )

    def present(p, k):
        return guard(plan.nodes[p + "." + k][1])

    def in_re(key, pattern):
        return z3.InRe(strval(key) if isinstance(key, str) else key, regex(pattern))

    def key_matches(spec, key):
        patterns = list(spec.get("patternProperties", {}))
        return z3.Or(*[in_re(key, p) for p in patterns]) if patterns else z3.BoolVal(False)

    def extra(p, spec):
        terms = []
        for trigger, deps in spec.get("dependentRequired", {}).items():
            terms.append(z3.Implies(present(p, trigger), z3.And(*[present(p, d) for d in deps])))
        for trigger, dep in spec.get("dependentSchemas", {}).items():
            terms.append(z3.Implies(present(p, trigger), branch(p, dep)))
        if "if" in spec:
            condition = branch(p, spec["if"])
            if "then" in spec:
                terms.append(z3.Implies(condition, branch(p, spec["then"])))
            if "else" in spec:
                terms.append(z3.Implies(z3.Not(condition), branch(p, spec["else"])))
        if spec.get("uniqueItems"):
            for i in range(spec["maxItems"]):
                for j in range(i + 1, spec["maxItems"]):
                    a, b = item_at(spec, i), item_at(spec, j)
                    sa, sb = symbols[p + "." + str(i)], symbols[p + "." + str(j)]
                    if a["type"] == b["type"] or {a["type"], b["type"]} <= {"integer", "number"}:
                        if sa.sort() != sb.sort():
                            if sa.sort() == z3.IntSort():
                                sa = z3.ToReal(sa)
                            elif sb.sort() == z3.IntSort():
                                sb = z3.ToReal(sb)
                        terms.append(z3.Implies(symbols[p + ".__count"] > j, sa != sb))
        if "contains" in spec:
            count = symbols[p + ".__count"]
            found = [
                z3.And(count > i, branch(p + "." + str(i), spec["contains"]))
                for i in range(spec["maxItems"])
            ]
            total = z3.Sum(*[z3.If(x, 1, 0) for x in found]) if found else z3.IntVal(0)
            terms.extend([total >= spec["minContains"], total <= spec["maxContains"]])
        if spec.get("type") == "array" and p in plan.maps:
            m = plan.maps[p]
            patterns = m.get("patternProperties", {})
            key_schema = m["propertyNames"]
            count = symbols[p + ".__count"]
            for i in range(m["maxProperties"]):
                active = count > i
                k = symbols[p + "." + str(i) + ".key"]
                if "pattern" in key_schema:
                    terms.append(z3.Implies(active, in_re(k, key_schema["pattern"])))
                for pat, ps in patterns.items():
                    terms.append(
                        z3.Implies(
                            active,
                            z3.Implies(in_re(k, pat), branch(p + "." + str(i) + ".value", ps)),
                        )
                    )
                if patterns and isinstance(m["additionalProperties"], dict):
                    matched = z3.Or(*[in_re(k, pat) for pat in patterns])
                    terms.append(
                        z3.Implies(
                            active,
                            z3.Implies(
                                z3.Not(matched),
                                branch(p + "." + str(i) + ".value", m["additionalProperties"]),
                            ),
                        )
                    )
        if spec.get("type") == "object" and not is_map(spec):
            terms.extend(object_extra(p, spec))
        return terms

    def object_extra(p, spec):
        terms = []
        full = object_fields(plan.nodes[p][0])
        presence = [guard(plan.nodes[p + "." + k][1]) for k in full]
        total = z3.Sum(*[z3.If(x, 1, 0) for x in presence]) if presence else z3.IntVal(0)
        count_path = p + TAIL + ".__count"
        if count_path in symbols:
            limit = plan.slots[count_path][0]["maximum"]
            count = symbols[count_path]
            total = total + count
            key_schema = spec.get("propertyNames", {})
            for i in range(limit):
                active = count > i
                ip = tail_path(p, i)
                k = symbols[ip + ".key"]
                for name in full:
                    terms.append(z3.Implies(active, k != strval(name)))
                if i:
                    terms.append(z3.Implies(active, symbols[tail_path(p, i - 1) + ".key"] < k))
                if "pattern" in key_schema:
                    terms.append(z3.Implies(active, in_re(k, key_schema["pattern"])))
            tail = tail_spec(spec)
            if tail is None:
                if spec.get("additionalProperties") is False:
                    terms.append(count == 0)
            else:
                for i in range(limit):
                    active = count > i
                    ip = tail_path(p, i)
                    k = symbols[ip + ".key"]
                    if "additionalProperties" in spec and spec["additionalProperties"] is False:
                        terms.append(z3.Implies(active, key_matches(spec, k)))
                    for pat, ps in spec.get("patternProperties", {}).items():
                        terms.append(
                            z3.Implies(active, z3.Implies(in_re(k, pat), branch(ip + ".value", ps)))
                        )
                    if spec.get("patternProperties") and isinstance(
                        spec.get("additionalProperties"), dict
                    ):
                        terms.append(
                            z3.Implies(
                                active,
                                z3.Implies(
                                    z3.Not(key_matches(spec, k)),
                                    branch(ip + ".value", spec["additionalProperties"]),
                                ),
                            )
                        )
            if "minProperties" in spec:
                terms.append(total >= spec["minProperties"])
            if spec.get(VIEW):
                terms.append(total <= effective_max(spec))
        elif "minProperties" in spec or "maxProperties" in spec:
            if "minProperties" in spec:
                terms.append(total >= spec["minProperties"])
            if "maxProperties" in spec:
                terms.append(total <= spec["maxProperties"])
        return terms

    def branch(p, spec):
        parent, exists, known = plan.nodes[p]
        if parent.get(ABSENT):
            return z3.BoolVal(False)
        g = guard(known)
        if spec["type"] in SCALARS:
            q = scalar_constraints(spec, symbols[p], literal)
        elif spec["type"] == "null":
            q = z3.BoolVal(True)
        elif spec["type"] == "object":
            terms = []
            branch_fields = object_fields(spec)
            for k in object_fields(parent):
                if k not in branch_fields:
                    terms.append(z3.Not(guard(plan.nodes[p + "." + k][1])))
            for k, child in branch_fields.items():
                cp = p + "." + k
                _, ce, _ = plan.nodes[cp]
                presence = guard(ce)
                if not child.get(OPTIONAL):
                    terms.append(presence)
                terms.append(z3.Implies(presence, branch(cp, child)))
            terms.extend(extra(p, spec))
            q = z3.And(*terms)
        else:
            count = symbols[p + ".__count"]
            terms = [
                count >= spec["minItems"],
                count <= spec["maxItems"],
                *[
                    z3.Implies(count > i, branch(p + "." + str(i), item_at(spec, i)))
                    for i in range(spec["maxItems"])
                ],
                *extra(p, spec),
            ]
            q = z3.And(*terms)
        if parent.get("nullable"):
            return z3.And(
                guard(exists),
                z3.Or(
                    z3.And(g, q),
                    symbols[p + ".__null"] if spec.get("nullable") else z3.BoolVal(False),
                ),
            )
        return z3.And(g, q)

    def composition(p, spec):
        terms = []
        for key in KEYS:
            if key not in spec:
                continue
            xs = [branch(p, x) for x in spec[key]]
            terms.append(
                z3.And(*xs)
                if key == "allOf"
                else z3.Or(*xs)
                if key == "anyOf"
                else z3.Sum(*[z3.If(x, 1, 0) for x in xs]) == 1
            )
        return z3.And(*terms)

    def evaluated(p, spec, key, root=True):
        """Formula: key is evaluated by spec and its successful subschemas."""
        terms = []
        props = object_fields(spec)
        if isinstance(key, str):
            if key in props:
                terms.append(z3.BoolVal(True))
        matched = key_matches(spec, key)
        terms.append(matched)
        if "additionalProperties" in spec:
            if isinstance(key, str) and key in props:
                terms.append(z3.BoolVal(False))
            else:
                terms.append(z3.Not(matched))
        for comp in KEYS:
            for x in spec.get(comp, []):
                if x.get(VIEW):
                    continue
                bx = branch(p, x)
                ex = evaluated(p, x, key, root=False)
                terms.append(ex if comp == "allOf" else z3.And(bx, ex))
        if "if" in spec:
            cond = branch(p, spec["if"])
            terms.append(z3.And(cond, evaluated(p, spec["if"], key, root=False)))
            if "then" in spec:
                terms.append(z3.And(cond, evaluated(p, spec["then"], key, root=False)))
            if "else" in spec:
                terms.append(z3.And(z3.Not(cond), evaluated(p, spec["else"], key, root=False)))
        for trigger, dep in spec.get("dependentSchemas", {}).items():
            terms.append(z3.And(present(p, trigger), evaluated(p, dep, key, root=False)))
        if "unevaluatedProperties" in spec and not root:
            terms.append(z3.BoolVal(True))
        return z3.Or(*terms)

    def unevaluated(p, spec):
        count_path = p + TAIL + ".__count"
        if count_path not in symbols:
            return z3.BoolVal(True)
        limit = plan.slots[count_path][0]["maximum"]
        terms = []
        for i in range(limit):
            active = symbols[count_path] > i
            key = symbols[tail_path(p, i) + ".key"]
            terms.append(z3.Implies(active, evaluated(p, spec, key)))
        return z3.And(*terms)

    result = composition(path, s)
    if s.get("type") == "object" and not is_map(s) and s.get("unevaluatedProperties") is False:
        result = z3.And(result, unevaluated(path, s))
    return result

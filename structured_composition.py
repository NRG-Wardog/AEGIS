"""Structured composition over a declared finite base layout.

The base domain defines the policy-visible fields. Branches restrict that
domain, never introduce unmodeled properties. Concrete evaluation and the
SMT formula use identical normalized branches. No lossy merge of allOf.
"""

from schema_composition import (
    KEYS,
    combine,
    composition_children,
    symbolic as scalar_constraints,
)
from schema_tree import (
    ABSENT,
    CONDITIONAL,
    OPTIONAL,
    SCALARS,
    TAIL,
    VIEW,
    effective_max,
    guard_formula,
    is_map,
    item_at,
    matches,
    normalize as normalize_schema,
    object_fields,
    pattern_anchors,
    pattern_schemas,
    regex_matches,
    strip_nullable,
    strip_optional,
    tail_path,
    tail_spec,
)
from generic_policy import need

# Branch keywords that would change which properties can exist at all.
_OPENNESS_KEYWORDS = (
    "propertyNames",
    "minProperties",
    "maxProperties",
    "unevaluatedProperties",
)
_ARRAY_LAYOUT_KEYWORDS = ("type", "items", "prefixItems", "minItems", "maxItems")


def base(s):
    return {k: v for k, v in s.items() if k not in KEYS and k not in CONDITIONAL}


def compatible_shape(parent, child):
    """Require that child only restricts parent's layout; return child."""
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
        parent_fields, child_fields = object_fields(parent), object_fields(child)
        need(
            set(child_fields) <= set(parent_fields), "composition branch introduces unmodeled field"
        )
        for k in child_fields:
            compatible_shape(parent_fields[k], child_fields[k])
        parent_tail, child_tail = tail_spec(parent), tail_spec(child)
        if child_tail and parent_tail is not None:
            for schema in pattern_schemas(child):
                compatible_shape(parent_tail["value"], schema)
    elif parent["type"] == "array":
        need(child["maxItems"] <= parent["maxItems"], "branch exceeds array layout")
        for i in range(child["maxItems"]):
            compatible_shape(item_at(parent, i), item_at(child, i))
    return child


def _array_layout(s):
    return {k: s[k] for k in _ARRAY_LAYOUT_KEYWORDS if k in s}


def branch_schema(parent, child, depth):
    """Normalize a conditional/contains branch against the parent's finite layout."""
    from aegis_limits import MAX_SCHEMA_DEPTH

    need(depth <= MAX_SCHEMA_DEPTH, "conditional branch depth limit")
    need(isinstance(child, dict), "invalid conditional branch")
    layout = strip_nullable(base(parent))
    if layout["type"] == "object":
        branch = _conditional_object(layout, child, depth)
    elif layout["type"] == "array":
        branch = _conditional_array(layout, child, depth)
    else:
        branch = {**layout, **child}
        need(branch.get("type") == layout["type"], "heterogeneous conditional branch unsupported")
    return compatible_shape(parent, normalize_schema(branch, depth + 1))


def _conditional_object(parent, child, depth):
    """The full object schema that an (often partial) conditional branch stands for."""
    need(not is_map(parent), "conditional dictionary branch unsupported")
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
    need(not any(k in child for k in _OPENNESS_KEYWORDS), "conditional object openness unsupported")
    branch = {
        "type": "object",
        "properties": _conditional_properties(parent, child, openness, patterns, depth),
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
        tail = tail_spec(parent)
        branch["additionalProperties"] = tail["value"] if tail else False
    else:
        branch["additionalProperties"] = False
    need(branch.get("type") == "object", "heterogeneous conditional branch unsupported")
    return branch


def _conditional_properties(parent, child, openness, patterns, depth):
    declared = parent.get("properties", {})
    # A closed branch keeps only the parent fields its own patterns admit.
    properties = {
        k: strip_optional(v)
        for k, v in declared.items()
        if openness is not False or any(regex_matches(k, pat) for pat in patterns)
    }
    for k, v in child.get("properties", {}).items():
        need(k in declared, "conditional branch introduces unmodeled field")
        if declared[k].get(ABSENT):
            need(k not in child.get("required", []), "conditional requires absent field")
            continue
        properties[k] = branch_schema(declared[k], v, depth + 1)
    return properties


def _conditional_array(parent, child, depth):
    branch = _array_layout(parent)
    override = dict(child)
    if "prefixItems" in override:
        raw = override.pop("prefixItems")
        need(
            isinstance(raw, list) and len(raw) <= parent["maxItems"],
            "conditional tuple exceeds layout",
        )
        branch["prefixItems"] = [
            branch_schema(item_at(parent, i), x, depth + 1) for i, x in enumerate(raw)
        ]
    if "items" in override:
        raw = override.pop("items")
        need(isinstance(raw, dict), "invalid conditional item schema")
        branch["items"] = branch_schema(parent["items"], raw, depth + 1)
    branch.update(override)
    need(branch.get("type") == "array", "heterogeneous conditional branch unsupported")
    return branch


def normalize(raw, depth):
    """Normalize the finite base layout, then every branch against it."""
    from aegis_limits import MAX_SCHEMA_DEPTH

    need(depth <= MAX_SCHEMA_DEPTH, "composition nesting limit")
    raw = dict(raw)
    result = normalize_schema(base(raw), depth, allow_unevaluated=True)
    need(
        result["type"] in ("array", "object") and not result.get("nullable"),
        "structured composition needs nonnullable base",
    )
    need(
        result["type"] == "object" or "unevaluatedProperties" not in result,
        "unevaluatedProperties applies to objects",
    )
    for key in KEYS:
        if key in raw:
            result[key] = [
                _composition_branch(result, child, depth)
                for child in composition_children(raw, key)
            ]
    need(not any(k in raw for k in ("then", "else")) or "if" in raw, "then/else require if")
    _add_conditionals(result, raw, depth)
    return result


def _composition_branch(parent, child, depth):
    need(isinstance(child, dict), "invalid composition branch")
    if parent["type"] == "object":
        branch = _restricting_object(parent, child)
    else:
        branch = _array_layout(parent)
        branch.update(child)
    # normalize() recursively checks each branch.
    return compatible_shape(parent, normalize_schema(branch, depth + 1))


def _restricting_object(parent, child):
    """A restriction-only object branch, expressed against the declared closed base.

    Omitted properties are allowed by the branch (but still validated by the base).
    """
    need(not is_map(parent), "map composition unsupported")
    need(
        child.get("additionalProperties") is False
        and not any(k in child for k in _OPENNESS_KEYWORDS),
        "branch object openness unsupported",
    )
    branch = {"type": "object", "properties": {}, "required": []}
    branch.update(child)
    need(branch["type"] == "object", "heterogeneous composition unsupported")
    need(
        set(branch.get("required", [])) <= set(parent["properties"]),
        "unknown required branch field",
    )
    properties = dict(branch["properties"])
    for k in branch["required"]:
        if k not in properties:
            properties[k] = parent["properties"][k]
    branch["properties"] = properties
    branch["additionalProperties"] = False
    return branch


def _add_conditionals(result, raw, depth):
    def object_tail():
        if result.get("type") == "object" and not is_map(result):
            return tail_spec(result)
        return None

    open_conditional = False
    if "if" in raw:
        need("then" in raw or "else" in raw, "if requires then or else")
    for key in CONDITIONAL:
        if key not in raw:
            continue
        if raw[key].get("additionalProperties", None) is None and object_tail() is None:
            open_conditional = True
        result[key] = branch_schema(result, raw[key], depth)
    # Branch patternProperties can create a tail the base did not have; an open
    # branch was normalized without it, so fail closed.
    need(
        not open_conditional or object_tail() is None,
        "open conditional branch over a dynamic object tail is unsupported",
    )


def _satisfied(key, passed, total):
    if key == "allOf":
        return passed == total
    if key == "anyOf":
        return passed > 0
    return passed == 1


def concrete(s, v):
    for key in KEYS:
        if key in s and not _satisfied(key, sum(matches(x, v) for x in s[key]), len(s[key])):
            return False
    return True


def symbolic(plan, path, s, symbols, literal):
    """SMT formula for the composition keywords of the node at path."""
    return _Encoder(plan, symbols, literal).root(path, s)


def _search_regex(pattern):
    """Z3 language of JSON Schema `pattern`/patternProperties semantics.

    Those are an unanchored search, unlike the MATCHES operator's full-string
    fragment. Root anchors survive search, so keep them out of the surrounding
    stars.
    """
    import z3
    from formal_regex import symbolic as regex_symbolic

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


def _count_true(formulas):
    import z3

    return z3.Sum(*[z3.If(x, 1, 0) for x in formulas]) if formulas else z3.IntVal(0)


class _Encoder:
    """Z3 encoding of normalized branch schemas over one Layout's symbols."""

    def __init__(self, plan, symbols, literal):
        self.plan = plan
        self.symbols = symbols
        self.literal = literal

    def root(self, path, s):
        import z3

        result = self.composition(path, s)
        if s.get("type") == "object" and not is_map(s) and s.get("unevaluatedProperties") is False:
            result = z3.And(result, self.unevaluated(path, s))
        return result

    def guard(self, guards):
        return guard_formula(guards, self.symbols, self.literal)

    def present(self, p, name):
        return self.guard(self.plan.nodes[p + "." + name][1])

    def in_pattern(self, key, pattern):
        import z3

        return z3.InRe(key, _search_regex(pattern))

    def key_matches(self, spec, key):
        """key is claimed by one of spec's patternProperties."""
        import z3

        patterns = list(spec.get("patternProperties", {}))
        if not patterns:
            return z3.BoolVal(False)
        return z3.Or(*[self.in_pattern(key, p) for p in patterns])

    def tail_slots(self, p):
        """(active count, slot limit) of the dynamic tail at p, or None."""
        count_path = p + TAIL + ".__count"
        if count_path not in self.symbols:
            return None
        return self.symbols[count_path], self.plan.slots[count_path][0]["maximum"]

    def composition(self, p, spec):
        import z3

        terms = [
            combine(key, [self.branch(p, x) for x in spec[key]]) for key in KEYS if key in spec
        ]
        return z3.And(*terms)

    def branch(self, p, spec):
        """Formula: node p is active and its value satisfies spec."""
        import z3

        parent, exists, known = self.plan.nodes[p]
        if parent.get(ABSENT):
            return z3.BoolVal(False)
        active = self.guard(known)
        holds = self.value(p, parent, spec)
        if not parent.get("nullable"):
            return z3.And(active, holds)
        return z3.And(
            self.guard(exists),
            z3.Or(
                z3.And(active, holds),
                self.symbols[p + ".__null"] if spec.get("nullable") else z3.BoolVal(False),
            ),
        )

    def value(self, p, parent, spec):
        import z3

        if spec["type"] in SCALARS:
            return scalar_constraints(spec, self.symbols[p], self.literal)
        if spec["type"] == "null":
            return z3.BoolVal(True)
        if spec["type"] == "object":
            return self.object_value(p, parent, spec)
        return self.array_value(p, spec)

    def object_value(self, p, parent, spec):
        import z3

        branch_fields = object_fields(spec)
        # Fields the branch does not declare must be absent.
        terms = [
            z3.Not(self.present(p, k)) for k in object_fields(parent) if k not in branch_fields
        ]
        for k, child in branch_fields.items():
            child_path = p + "." + k
            presence = self.present(p, k)
            if not child.get(OPTIONAL):
                terms.append(presence)
            terms.append(z3.Implies(presence, self.branch(child_path, child)))
        terms.extend(self.extra(p, spec))
        return z3.And(*terms)

    def array_value(self, p, spec):
        import z3

        count = self.symbols[p + ".__count"]
        terms = [
            count >= spec["minItems"],
            count <= spec["maxItems"],
            *[
                z3.Implies(count > i, self.branch(p + "." + str(i), item_at(spec, i)))
                for i in range(spec["maxItems"])
            ],
            *self.extra(p, spec),
        ]
        return z3.And(*terms)

    def extra(self, p, spec):
        """Constraints beyond the field/item shapes."""
        terms = self.dependencies(p, spec)
        terms.extend(self.conditionals(p, spec))
        if spec.get("uniqueItems"):
            terms.extend(self.unique_items(p, spec))
        if "contains" in spec:
            terms.extend(self.contains(p, spec))
        if spec.get("type") == "array" and p in self.plan.maps:
            terms.extend(self.map_entries(p))
        if spec.get("type") == "object" and not is_map(spec):
            terms.extend(self.object_counts(p, spec))
        return terms

    def dependencies(self, p, spec):
        import z3

        terms = []
        for trigger, deps in spec.get("dependentRequired", {}).items():
            terms.append(
                z3.Implies(self.present(p, trigger), z3.And(*[self.present(p, d) for d in deps]))
            )
        for trigger, dep in spec.get("dependentSchemas", {}).items():
            terms.append(z3.Implies(self.present(p, trigger), self.branch(p, dep)))
        return terms

    def conditionals(self, p, spec):
        import z3

        if "if" not in spec:
            return []
        condition = self.branch(p, spec["if"])
        terms = []
        if "then" in spec:
            terms.append(z3.Implies(condition, self.branch(p, spec["then"])))
        if "else" in spec:
            terms.append(z3.Implies(z3.Not(condition), self.branch(p, spec["else"])))
        return terms

    def unique_items(self, p, spec):
        import z3

        terms = []
        for i in range(spec["maxItems"]):
            for j in range(i + 1, spec["maxItems"]):
                first, second = item_at(spec, i), item_at(spec, j)
                left, right = self.symbols[p + "." + str(i)], self.symbols[p + "." + str(j)]
                comparable = first["type"] == second["type"] or {
                    first["type"],
                    second["type"],
                } <= {"integer", "number"}
                if not comparable:
                    continue
                if left.sort() != right.sort():
                    if left.sort() == z3.IntSort():
                        left = z3.ToReal(left)
                    elif right.sort() == z3.IntSort():
                        right = z3.ToReal(right)
                terms.append(z3.Implies(self.symbols[p + ".__count"] > j, left != right))
        return terms

    def contains(self, p, spec):
        import z3

        count = self.symbols[p + ".__count"]
        found = [
            z3.And(count > i, self.branch(p + "." + str(i), spec["contains"]))
            for i in range(spec["maxItems"])
        ]
        total = _count_true(found)
        return [total >= spec["minContains"], total <= spec["maxContains"]]

    def map_entries(self, p):
        """Key and value constraints of a dictionary laid out as an array."""
        import z3

        source = self.plan.maps[p]
        key_schema = source["propertyNames"]
        count = self.symbols[p + ".__count"]
        terms = []
        for i in range(source["maxProperties"]):
            active = count > i
            entry = p + "." + str(i)
            key = self.symbols[entry + ".key"]
            if "pattern" in key_schema:
                terms.append(z3.Implies(active, self.in_pattern(key, key_schema["pattern"])))
            terms.extend(self.entry_value(active, key, entry + ".value", source))
        return terms

    def entry_value(self, active, key, value_path, spec):
        """Which schema types the value stored under a dynamic key."""
        import z3

        patterns = spec.get("patternProperties", {})
        terms = [
            z3.Implies(
                active,
                z3.Implies(self.in_pattern(key, pat), self.branch(value_path, schema)),
            )
            for pat, schema in patterns.items()
        ]
        additional = spec.get("additionalProperties")
        if patterns and isinstance(additional, dict):
            terms.append(
                z3.Implies(
                    active,
                    z3.Implies(
                        z3.Not(self.key_matches(spec, key)),
                        self.branch(value_path, additional),
                    ),
                )
            )
        return terms

    def object_counts(self, p, spec):
        """Dynamic-tail entries and the total property count of a general object."""
        declared = object_fields(self.plan.nodes[p][0])
        total = _count_true([self.present(p, k) for k in declared])
        tail = self.tail_slots(p)
        if tail is None:
            terms = []
            if "minProperties" in spec:
                terms.append(total >= spec["minProperties"])
            if "maxProperties" in spec:
                terms.append(total <= spec["maxProperties"])
            return terms
        count, limit = tail
        total = total + count
        terms = self.tail_keys(p, spec, declared, count, limit)
        terms.extend(self.tail_values(p, spec, count, limit))
        if "minProperties" in spec:
            terms.append(total >= spec["minProperties"])
        if spec.get(VIEW):
            terms.append(total <= effective_max(spec))
        return terms

    def tail_keys(self, p, spec, declared, count, limit):
        import z3

        key_schema = spec.get("propertyNames", {})
        terms = []
        for i in range(limit):
            active = count > i
            key = self.symbols[tail_path(p, i) + ".key"]
            for name in declared:
                terms.append(z3.Implies(active, key != z3.StringVal(name)))
            if i:
                # Strictly increasing keys: no duplicates, one order per key set.
                terms.append(z3.Implies(active, self.symbols[tail_path(p, i - 1) + ".key"] < key))
            if "pattern" in key_schema:
                terms.append(z3.Implies(active, self.in_pattern(key, key_schema["pattern"])))
        return terms

    def tail_values(self, p, spec, count, limit):
        import z3

        if tail_spec(spec) is None:
            return [count == 0] if spec.get("additionalProperties") is False else []
        terms = []
        for i in range(limit):
            active = count > i
            entry = tail_path(p, i)
            key = self.symbols[entry + ".key"]
            if spec.get("additionalProperties") is False:
                terms.append(z3.Implies(active, self.key_matches(spec, key)))
            terms.extend(self.entry_value(active, key, entry + ".value", spec))
        return terms

    def unevaluated(self, p, spec):
        """unevaluatedProperties:false, over the dynamic tail keys."""
        import z3

        tail = self.tail_slots(p)
        if tail is None:
            return z3.BoolVal(True)
        count, limit = tail
        terms = []
        for i in range(limit):
            active = count > i
            key = self.symbols[tail_path(p, i) + ".key"]
            terms.append(z3.Implies(active, self.evaluated(p, spec, key)))
        return z3.And(*terms)

    def evaluated(self, p, spec, key, root=True):
        """Formula: key is evaluated by spec and its successful subschemas."""
        import z3

        matched = self.key_matches(spec, key)
        terms = [matched]
        if "additionalProperties" in spec:
            terms.append(z3.Not(matched))
        terms.extend(self.evaluated_by_composition(p, spec, key))
        terms.extend(self.evaluated_by_conditionals(p, spec, key))
        for trigger, dep in spec.get("dependentSchemas", {}).items():
            terms.append(z3.And(self.present(p, trigger), self.evaluated(p, dep, key, root=False)))
        if "unevaluatedProperties" in spec and not root:
            terms.append(z3.BoolVal(True))
        return z3.Or(*terms)

    def evaluated_by_composition(self, p, spec, key):
        import z3

        terms = []
        for applicator in KEYS:
            for x in spec.get(applicator, []):
                if x.get(VIEW):
                    continue
                holds = self.branch(p, x)
                evaluates = self.evaluated(p, x, key, root=False)
                terms.append(evaluates if applicator == "allOf" else z3.And(holds, evaluates))
        return terms

    def evaluated_by_conditionals(self, p, spec, key):
        import z3

        if "if" not in spec:
            return []
        condition = self.branch(p, spec["if"])
        terms = [z3.And(condition, self.evaluated(p, spec["if"], key, root=False))]
        if "then" in spec:
            terms.append(z3.And(condition, self.evaluated(p, spec["then"], key, root=False)))
        if "else" in spec:
            terms.append(
                z3.And(z3.Not(condition), self.evaluated(p, spec["else"], key, root=False))
            )
        return terms

"""Typed predicate algebra. Concrete and SMT interpretations use the same AST.

Truth is three-valued: unknown never grants and an unknown deny condition
blocks. ALL(empty)=true, ANY(empty)=false. Missing/null is not zero or "".
"""

import operator
from aegis_limits import MAX_SYMBOLS
from decimal import Decimal
from schema_tree import guard_formula, require

COMPARISONS = {"eq", "ne", "lt", "le", "gt", "ge"}
STRING_OPS = {"contains", "starts_with", "ends_with"}
MAX_PREDICATE_DEPTH = 64
# Quantifiers multiply the predicate by the array bound, so the expansion is budgeted.
MAX_EXPANDED_NODES = MAX_SYMBOLS * 16
_ORDERINGS = {
    "eq": operator.eq,
    "ne": operator.ne,
    "lt": operator.lt,
    "le": operator.le,
    "gt": operator.gt,
    "ge": operator.ge,
}
# "contains" is operator.contains(a, b), i.e. b in a.
_CONCRETE_OPS = {
    **_ORDERINGS,
    "contains": operator.contains,
    "starts_with": lambda a, b: a.startswith(b),
    "ends_with": lambda a, b: a.endswith(b),
}
_OPERATOR_TEXT = {"eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}


def substitute(node, prefix):
    if isinstance(node, list):
        return [substitute(x, prefix) for x in node]
    if not isinstance(node, dict):
        return node
    # Nested quantifiers use an inner item binding only in their own predicate.
    result = {}
    for k, v in node.items():
        if (
            k in ("field", "count", "sum", "min", "max", "avg")
            and isinstance(v, str)
            and (v == "item" or v.startswith("item."))
        ):
            result[k] = prefix + v[4:]
        elif node.get("op") in ("all", "any", "none") and k == "condition":
            result[k] = v
        else:
            result[k] = substitute(v, prefix)
    return result


def expand(expr, plan):
    count = [0]

    def rec(e, depth=0):
        count[0] += 1
        require(
            depth <= MAX_PREDICATE_DEPTH and count[0] <= MAX_EXPANDED_NODES,
            "expanded predicate budget exceeded",
        )
        if type(e) is bool:
            return e
        require(isinstance(e, dict), "invalid predicate")
        op = e.get("op")
        if op in ("all", "any", "none"):
            require(
                set(e) == {"op", "field", "condition"} and e["field"] in plan.nodes,
                "invalid quantifier",
            )
            path = e["field"]
            s, _, _ = plan.nodes[path]
            require(s["type"] == "array", "quantifier requires array")
            n = s["maxItems"]
            quant = "any" if op == "none" else op
            # Empty but nullable/missing array still gives unknown.
            if n == 0:
                out = {
                    "op": "eq" if quant == "all" else "ne",
                    "left": {"field": path + ".__count"},
                    "right": {"value": 0},
                }
                return {"op": "not", "arg": out} if op == "none" else out
            result = []
            for i in range(n):
                present = {"op": "gt", "left": {"field": path + ".__count"}, "right": {"value": i}}
                p = rec(substitute(e["condition"], path + "." + str(i)), depth + 1)
                result.append(
                    {"op": "or", "args": [{"op": "not", "arg": present}, p]}
                    if quant == "all"
                    else {"op": "and", "args": [present, p]}
                )
            combined = (
                {"op": "and" if quant == "all" else "or", "args": result}
                if len(result) > 1
                else result[0]
            )
            out = {"op": "when_known", "field": path + ".__count", "condition": combined}
            return {"op": "not", "arg": out} if op == "none" else out
        if op == "exists":
            require(set(e) == {"op", "field"} and e["field"] in plan.nodes, "invalid exists")
            # Existence is total, including a missing parent. This special
            # expression is checked using the structural guards directly.
            return {"op": "present", "field": e["field"]}
        if op in ("and", "or"):
            require(
                set(e) == {"op", "args"}
                and isinstance(e["args"], list)
                and 2 <= len(e["args"]) <= MAX_SYMBOLS,
                "invalid connective",
            )
            return {"op": op, "args": [rec(x, depth + 1) for x in e["args"]]}
        if op == "not":
            require(set(e) == {"op", "arg"}, "invalid negation")
            return {"op": op, "arg": rec(e["arg"], depth + 1)}
        require(op not in ("when_known", "present"), "internal predicate")
        return e

    return rec(expr)


def term_type(t, plan):
    from generic_policy import primitive

    require(isinstance(t, dict) and len(t) == 1, "invalid term")
    if "field" in t:
        require(isinstance(t["field"], str) and t["field"] in plan.slots, "unknown field")
        return plan.slots[t["field"]][0]["type"]
    if "value" in t:
        for kind in ("boolean", "integer", "number", "string"):
            if primitive(t["value"], kind):
                return kind
        raise ValueError("unsupported literal")
    if "length" in t:
        require(term_type(t["length"], plan) == "string", "length requires string")
        return "integer"
    op = next(iter(t))
    if op in ("count", "sum", "min", "max", "avg"):
        path = t[op]
        require(isinstance(path, str) and path in plan.nodes, "unknown collection")
        spec = plan.nodes[path][0]
        require(spec["type"] == "array", "expected array")
        if op == "count":
            return "integer"
        child = spec["items"]
        require(
            child["type"] in ("integer", "number") and not child.get("nullable"),
            "numeric aggregate requires nonnullable numeric elements",
        )
        return "number" if op == "avg" else child["type"]
    raise ValueError("unknown term operator")


def validate(e, plan):
    """Expand quantifiers, type-check every node against the layout, return the result."""
    e = expand(e, plan)
    _check_node(e, plan)
    return e


def _check_node(p, plan):
    if type(p) is bool:
        return
    op = p.get("op")
    if op in ("and", "or"):
        for x in p["args"]:
            _check_node(x, plan)
    elif op == "not":
        _check_node(p["arg"], plan)
    elif op == "when_known":
        require(
            set(p) == {"op", "field", "condition"} and p["field"] in plan.slots, "invalid guard"
        )
        _check_node(p["condition"], plan)
    elif op in _LEAF_CHECKS:
        _LEAF_CHECKS[op](p, plan)
    elif op in COMPARISONS | STRING_OPS:
        _check_comparison(p, plan)
    else:
        raise ValueError("unsupported operator")


def _check_presence(p, plan):
    require(set(p) == {"op", "field"} and p["field"] in plan.nodes, "invalid presence")


def _check_null(p, plan):
    require(set(p) == {"op", "field"} and p["field"] in plan.nodes, "invalid null predicate")


def _check_membership(p, plan):
    from generic_policy import compatible

    require(set(p) in ({"op", "left", "values"}, {"op", "left", "right"}), "invalid membership")
    kind = term_type(p["left"], plan)
    if "values" in p:
        require(
            isinstance(p["values"], list) and 0 < len(p["values"]) <= MAX_SYMBOLS,
            "invalid membership",
        )
        require(
            all(compatible(kind, term_type({"value": v}, plan)) for v in p["values"]),
            "membership type mismatch",
        )
        return
    right = p["right"]
    require(
        isinstance(right, dict)
        and set(right) == {"field"}
        and right["field"] in plan.nodes
        and plan.nodes[right["field"]][0]["type"] == "array",
        "membership requires an array field",
    )
    require(
        compatible(kind, plan.nodes[right["field"]][0]["items"]["type"]),
        "membership type mismatch",
    )


def _check_has_key(p, plan):
    from schema_tree import validate_node

    require(set(p) == {"op", "field", "key"} and p["field"] in plan.maps, "invalid key predicate")
    validate_node(plan.maps[p["field"]]["propertyNames"], p["key"])


def _check_matches(p, plan):
    from formal_regex import parsed

    require(
        set(p) == {"op", "left", "right"}
        and term_type(p["left"], plan) == "string"
        and isinstance(p["right"], dict)
        and set(p["right"]) == {"value"},
        "regex requires a string and constant pattern",
    )
    parsed(p["right"]["value"])


def _check_comparison(p, plan):
    from generic_policy import compatible

    require(set(p) == {"op", "left", "right"}, "invalid comparison")
    a, b = term_type(p["left"], plan), term_type(p["right"], plan)
    require(compatible(a, b), "comparison type mismatch")
    if p["op"] in STRING_OPS:
        require(a == b == "string", "string operator requires strings")
    elif p["op"] not in ("eq", "ne"):
        # Ordered strings are code-point order: exact for ISO-8601
        # timestamps and Z3's str.<, but not locale-aware collation.
        require(
            {a, b} <= {"integer", "number"} or a == b == "string",
            "ordered comparison requires numbers or strings",
        )


_LEAF_CHECKS = {
    "present": _check_presence,
    "is_null": _check_null,
    "in": _check_membership,
    "has_key": _check_has_key,
    "matches": _check_matches,
}


def concrete(e, plan, values):
    """Evaluate a validated predicate over projected values; None means unknown."""
    return _Concrete(plan, values).visit(e)


def _exact(v):
    """Numbers become exact decimals so comparisons never round."""
    from generic_policy import numeric, number

    return number(v) if numeric(v) else v


def _kleene(op, verdicts):
    """Three-valued AND/OR: a decisive operand wins over an unknown one."""
    if op == "and":
        return False if False in verdicts else None if None in verdicts else True
    return True if True in verdicts else None if None in verdicts else False


def _regex_verdict(text, pattern):
    from formal_regex import matches, RegexBudget

    try:
        return matches(text, pattern)
    except RegexBudget:
        return None  # unknown, never a grant


def _fold(op, items, count):
    if op == "sum":
        return sum(items, Decimal(0))
    if op == "min":
        return min(items) if items else None
    if op == "max":
        return max(items) if items else None
    # avg stays rational so that e.g. 1/3 is not rounded.
    from fractions import Fraction

    return sum((Fraction(v) for v in items), Fraction(0)) / int(count) if count else None


class _Concrete:
    def __init__(self, plan, values):
        self.plan = plan
        self.values = values

    def visit(self, p):
        if type(p) is bool:
            return p
        op = p["op"]
        if op == "when_known":
            known = self.plan.known(p["field"], self.values)
            return self.visit(p["condition"]) if known else None
        if op == "present":
            return self.active(self.plan.nodes[p["field"]][1])
        if op == "is_null":
            return self.is_null(p["field"])
        if op == "not":
            x = self.visit(p["arg"])
            return None if x is None else not x
        if op in ("and", "or"):
            return _kleene(op, [self.visit(x) for x in p["args"]])
        if op == "has_key":
            return self.has_key(p)
        return self.leaf(op, p)

    def active(self, guards):
        return all(self.values[k] == v if op == "eq" else self.values[k] > v for k, op, v in guards)

    def indices(self, path):
        """Positions in use in the collection at path, or None when it is unknown."""
        count_path = path + ".__count"
        if not self.plan.known(count_path, self.values):
            return None
        return range(int(self.values[count_path]))

    def term(self, t):
        if "field" in t:
            k = t["field"]
            if not self.plan.known(k, self.values):
                return None
            return _exact(self.values[k])
        if "value" in t:
            return _exact(t["value"])
        if "length" in t:
            v = self.term(t["length"])
            return None if v is None else len(v)
        op = next(iter(t))
        return self.aggregate(op, t[op])

    def aggregate(self, op, path):
        count = self.term({"field": path + ".__count"})
        if count is None:
            return None
        if op == "count":
            return count
        items = [self.term({"field": path + "." + str(i)}) for i in range(int(count))]
        if any(v is None for v in items):
            return None
        return _fold(op, items, count)

    def is_null(self, path):
        s, exists, _ = self.plan.nodes[path]
        if not self.active(exists):
            return None
        if path in self.plan.unions:
            return s["oneOf"][self.values[path + ".__variant"]]["type"] == "null"
        return s["type"] == "null" or bool(s.get("nullable") and self.values[path + ".__null"])

    def has_key(self, p):
        path = p["field"]
        indices = self.indices(path)
        if indices is None:
            return None
        return any(self.values[path + "." + str(i) + ".key"] == p["key"] for i in indices)

    def leaf(self, op, p):
        a = self.term(p["left"])
        if a is None:
            return None
        if op == "in":
            return self.member(a, p)
        if op == "matches":
            return _regex_verdict(a, p["right"]["value"])
        b = self.term(p["right"])
        if b is None:
            return None
        return _CONCRETE_OPS[op](a, b)

    def member(self, a, p):
        if "values" in p:
            return any(a == self.term({"value": v}) for v in p["values"])
        path = p["right"]["field"]
        indices = self.indices(path)
        if indices is None:
            return None
        return any(self.term({"field": path + "." + str(i)}) == a for i in indices)


def symbolic(e, plan, symbols, literal):
    """(true, false) formulas of a validated predicate; unknown satisfies neither."""
    return _Symbolic(plan, symbols, literal).visit(e)


def _symbolic_ops():
    import z3

    return {
        **_ORDERINGS,
        "contains": z3.Contains,
        "starts_with": lambda a, b: z3.PrefixOf(b, a),
        "ends_with": lambda a, b: z3.SuffixOf(b, a),
    }


def _decided(known, result):
    import z3

    return z3.And(known, result), z3.And(known, z3.Not(result))


def _active_sum(count, items):
    import z3

    if not items:
        return z3.IntVal(0)
    return z3.Sum(*[z3.If(count > i, item, 0) for i, item in enumerate(items)])


def _active_extreme(op, count, items):
    """min/max folded over the active items; only meaningful when count > 0."""
    import z3

    expr = items[0]
    for i in range(1, len(items)):
        better = items[i] < expr if op == "min" else items[i] > expr
        expr = z3.If(count > i, z3.If(better, items[i], expr), expr)
    return expr


class _Symbolic:
    def __init__(self, plan, symbols, literal):
        self.plan = plan
        self.symbols = symbols
        self.literal = literal

    def visit(self, p):
        import z3

        if type(p) is bool:
            return z3.BoolVal(p), z3.BoolVal(not p)
        op = p["op"]
        if op == "when_known":
            known = self.active(self.plan.slots[p["field"]][1])
            t, f = self.visit(p["condition"])
            return z3.And(known, t), z3.And(known, f)
        if op == "present":
            present = self.active(self.plan.nodes[p["field"]][1])
            return present, z3.Not(present)
        if op == "is_null":
            return self.is_null(p["field"])
        if op == "not":
            t, f = self.visit(p["arg"])
            return f, t
        if op in ("and", "or"):
            pairs = [self.visit(x) for x in p["args"]]
            ts, fs = zip(*pairs)
            return (z3.And(*ts), z3.Or(*fs)) if op == "and" else (z3.Or(*ts), z3.And(*fs))
        if op == "has_key":
            return _decided(*self.has_key(p))
        return _decided(*self.leaf(op, p))

    def active(self, guards):
        return guard_formula(guards, self.symbols, self.literal)

    def term(self, t):
        """(value term, formula saying it is defined)."""
        import z3

        if "field" in t:
            k = t["field"]
            return self.symbols[k], self.active(self.plan.slots[k][1])
        if "value" in t:
            return self.literal(t["value"]), z3.BoolVal(True)
        if "length" in t:
            v, defined = self.term(t["length"])
            return z3.Length(v), defined
        op = next(iter(t))
        return self.aggregate(op, t[op])

    def aggregate(self, op, path):
        import z3

        count, known = self.term({"field": path + ".__count"})
        if op == "count":
            return count, known
        capacity = self.plan.nodes[path][0]["maxItems"]
        items = [self.symbols[path + "." + str(i)] for i in range(capacity)]
        if op == "sum":
            return _active_sum(count, items), known
        if op == "avg":
            total = _active_sum(count, items)
            return z3.ToReal(total) / z3.ToReal(count), z3.And(known, count > 0)
        return _active_extreme(op, count, items), z3.And(known, count > 0)

    def is_null(self, path):
        import z3

        s, exists, _ = self.plan.nodes[path]
        present = self.active(exists)
        if path in self.plan.unions:
            variant_is_null = [
                self.symbols[path + ".__variant"] == i
                for i, b in enumerate(s["oneOf"])
                if b["type"] == "null"
            ]
            null = z3.Or(*variant_is_null)
        elif s["type"] == "null":
            null = z3.BoolVal(True)
        elif s.get("nullable"):
            null = self.symbols[path + ".__null"]
        else:
            null = z3.BoolVal(False)
        return _decided(present, null)

    def has_key(self, p):
        import z3

        path = p["field"]
        count = self.symbols[path + ".__count"]
        known = self.active(self.plan.slots[path + ".__count"][1])
        result = z3.Or(
            *[
                z3.And(
                    count > i, self.symbols[path + "." + str(i) + ".key"] == self.literal(p["key"])
                )
                for i in range(self.plan.maps[path]["maxProperties"])
            ]
        )
        return known, result

    def leaf(self, op, p):
        """(operands defined, verdict) for a predicate with a left operand."""
        import z3

        a, known = self.term(p["left"])
        if op == "matches":
            from formal_regex import symbolic as regex_symbolic

            return known, z3.InRe(a, regex_symbolic(p["right"]["value"]))
        if op == "in" and "right" in p:
            return self.member_of_field(a, known, p["right"]["field"])
        if op == "in":
            return known, z3.Or(*[a == self.literal(v) for v in p["values"]])
        b, defined = self.term(p["right"])
        known = z3.And(known, defined)
        return known, _symbolic_ops()[op](a, b)

    def member_of_field(self, a, known, path):
        import z3

        count = self.symbols[path + ".__count"]
        known = z3.And(known, self.active(self.plan.slots[path + ".__count"][1]))
        result = z3.Or(
            *[
                z3.And(count > i, a == self.symbols[path + "." + str(i)])
                for i in range(self.plan.nodes[path][0]["maxItems"])
            ]
        )
        return known, result


def render(e):
    """Human-readable form of a predicate, for review screens."""
    if type(e) is bool:
        return "always" if e else "never"
    op = e["op"]
    if op in ("and", "or"):
        return "(" + (" " + op.upper() + " ").join(render(x) for x in e["args"]) + ")"
    if op == "not":
        return "NOT (" + render(e["arg"]) + ")"
    if op in ("exists", "present"):
        return "EXISTS(" + e["field"] + ")"
    if op == "is_null":
        return "IS_NULL(" + e["field"] + ")"
    if op in ("all", "any"):
        return op.upper() + "(" + e["field"] + ", " + render(e["condition"]) + ")"
    return _render_leaf(op, e)


def _render_leaf(op, e):
    from action_registry import canonical

    if op == "has_key":
        return "HAS_KEY(" + e["field"] + ", " + canonical(e["key"]) + ")"
    if op == "in":
        right = canonical(e["values"]) if "values" in e else _render_term(e["right"])
        return _render_term(e["left"]) + " IN " + right
    return (
        _render_term(e["left"])
        + " "
        + _OPERATOR_TEXT.get(op, op.upper())
        + " "
        + _render_term(e["right"])
    )


def _render_term(t):
    from action_registry import canonical

    if "field" in t:
        return t["field"]
    if "value" in t:
        return canonical(t["value"])
    name, arg = next(iter(t.items()))
    return name.upper() + "(" + (_render_term(arg) if isinstance(arg, dict) else arg) + ")"

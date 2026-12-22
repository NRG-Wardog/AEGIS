"""Typed predicate algebra. Concrete and SMT interpretations use the same AST.

Truth is three-valued: unknown never grants and an unknown deny condition
blocks. ALL(empty)=true, ANY(empty)=false. Missing/null is not zero or "".
"""

from aegis_limits import MAX_SYMBOLS
from decimal import Decimal

COMPARISONS = {"eq", "ne", "lt", "le", "gt", "ge"}
STRING_OPS = {"contains", "starts_with", "ends_with"}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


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
        require(depth <= 64 and count[0] <= MAX_SYMBOLS * 16, "expanded predicate budget exceeded")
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
            _, guards, _ = plan.nodes[e["field"]]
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
    from generic_policy import compatible

    e = expand(e, plan)

    def visit(p):
        if type(p) is bool:
            return
        op = p.get("op")
        if op in ("and", "or"):
            for x in p["args"]:
                visit(x)
        elif op == "not":
            visit(p["arg"])
        elif op == "when_known":
            require(
                set(p) == {"op", "field", "condition"} and p["field"] in plan.slots, "invalid guard"
            )
            visit(p["condition"])
        elif op == "present":
            require(set(p) == {"op", "field"} and p["field"] in plan.nodes, "invalid presence")
        elif op == "in":
            require(
                set(p) in ({"op", "left", "values"}, {"op", "left", "right"}), "invalid membership"
            )
            a = term_type(p["left"], plan)
            if "values" in p:
                require(
                    isinstance(p["values"], list) and 0 < len(p["values"]) <= MAX_SYMBOLS,
                    "invalid membership",
                )
                require(
                    all(compatible(a, term_type({"value": v}, plan)) for v in p["values"]),
                    "membership type mismatch",
                )
            else:
                r = p["right"]
                require(
                    isinstance(r, dict)
                    and set(r) == {"field"}
                    and r["field"] in plan.nodes
                    and plan.nodes[r["field"]][0]["type"] == "array",
                    "membership requires an array field",
                )
                require(
                    compatible(a, plan.nodes[r["field"]][0]["items"]["type"]),
                    "membership type mismatch",
                )
        elif op == "has_key":
            require(
                set(p) == {"op", "field", "key"} and p["field"] in plan.maps,
                "invalid key predicate",
            )
            from schema_tree import validate_node

            validate_node(plan.maps[p["field"]]["propertyNames"], p["key"])
        elif op == "matches":
            require(
                set(p) == {"op", "left", "right"}
                and term_type(p["left"], plan) == "string"
                and isinstance(p["right"], dict)
                and set(p["right"]) == {"value"},
                "regex requires a string and constant pattern",
            )
            from formal_regex import parsed

            parsed(p["right"]["value"])
        elif op == "is_null":
            require(
                set(p) == {"op", "field"} and p["field"] in plan.nodes, "invalid null predicate"
            )
        elif op in COMPARISONS | STRING_OPS:
            require(set(p) == {"op", "left", "right"}, "invalid comparison")
            a, b = term_type(p["left"], plan), term_type(p["right"], plan)
            require(compatible(a, b), "comparison type mismatch")
            if op in STRING_OPS:
                require(a == b == "string", "string operator requires strings")
            elif op not in ("eq", "ne"):
                # Ordered strings are code-point order: exact for ISO-8601
                # timestamps and Z3's str.<, but not locale-aware collation.
                require(
                    {a, b} <= {"integer", "number"} or a == b == "string",
                    "ordered comparison requires numbers or strings",
                )
        else:
            raise ValueError("unsupported operator")

    visit(e)
    return e


def concrete(e, plan, values):
    from generic_policy import numeric, number

    def guards(gs):
        return all(values[k] == v if op == "eq" else values[k] > v for k, op, v in gs)

    def term(t):
        if "field" in t:
            k = t["field"]
            if not plan.known(k, values):
                return None
            v = values[k]
            return number(v) if numeric(v) else v
        if "value" in t:
            v = t["value"]
            return number(v) if numeric(v) else v
        if "length" in t:
            v = term(t["length"])
            return None if v is None else len(v)
        op = next(iter(t))
        path = t[op]
        count = term({"field": path + ".__count"})
        if count is None:
            return None
        if op == "count":
            return count
        items = [term({"field": path + "." + str(i)}) for i in range(int(count))]
        if any(v is None for v in items):
            return None
        if op == "sum":
            return sum(items, Decimal(0))
        if op == "min":
            return min(items) if items else None
        if op == "max":
            return max(items) if items else None
        from fractions import Fraction

        return sum((Fraction(v) for v in items), Fraction(0)) / int(count) if count else None

    def visit(p):
        if type(p) is bool:
            return p
        op = p["op"]
        if op == "when_known":
            return visit(p["condition"]) if plan.known(p["field"], values) else None
        if op == "present":
            return guards(plan.nodes[p["field"]][1])
        if op == "is_null":
            path = p["field"]
            s, exists, _ = plan.nodes[path]
            if not guards(exists):
                return None
            if path in plan.unions:
                return s["oneOf"][values[path + ".__variant"]]["type"] == "null"
            return s["type"] == "null" or bool(s.get("nullable") and values[path + ".__null"])
        if op == "not":
            x = visit(p["arg"])
            return None if x is None else not x
        if op in ("and", "or"):
            v = [visit(x) for x in p["args"]]
            if op == "and":
                return False if False in v else None if None in v else True
            return True if True in v else None if None in v else False
        if op == "has_key":
            path = p["field"]
            count_path = path + ".__count"
            if not plan.known(count_path, values):
                return None
            return any(
                values[path + "." + str(i) + ".key"] == p["key"]
                for i in range(int(values[count_path]))
            )
        a = term(p["left"])
        if a is None:
            return None
        if op == "in":
            if "values" in p:
                return any(a == term({"value": v}) for v in p["values"])
            path = p["right"]["field"]
            count_path = path + ".__count"
            if not plan.known(count_path, values):
                return None
            return any(
                term({"field": path + "." + str(i)}) == a for i in range(int(values[count_path]))
            )
        if op == "matches":
            from formal_regex import matches, RegexBudget

            try:
                return matches(a, p["right"]["value"])
            except RegexBudget:
                return None  # unknown, never a grant
        b = term(p["right"])
        if b is None:
            return None
        return {
            "eq": lambda: a == b,
            "ne": lambda: a != b,
            "lt": lambda: a < b,
            "le": lambda: a <= b,
            "gt": lambda: a > b,
            "ge": lambda: a >= b,
            "contains": lambda: b in a,
            "starts_with": lambda: a.startswith(b),
            "ends_with": lambda: a.endswith(b),
        }[op]()

    return visit(e)


def symbolic(e, plan, symbols, literal):
    import z3

    def guards(gs):
        return z3.And(
            *[
                symbols[k] == literal(v) if op == "eq" else symbols[k] > literal(v)
                for k, op, v in gs
            ]
        )

    def term(t):
        if "field" in t:
            k = t["field"]
            return symbols[k], guards(plan.slots[k][1])
        if "value" in t:
            return literal(t["value"]), z3.BoolVal(True)
        if "length" in t:
            v, g = term(t["length"])
            return z3.Length(v), g
        op = next(iter(t))
        path = t[op]
        count, known = term({"field": path + ".__count"})
        if op == "count":
            return count, known
        n = plan.nodes[path][0]["maxItems"]
        items = [symbols[path + "." + str(i)] for i in range(n)]
        if op == "sum":
            return (
                z3.Sum(*[z3.If(count > i, items[i], 0) for i in range(n)]) if n else z3.IntVal(0)
            ), known
        if op == "avg":
            total = (
                z3.Sum(*[z3.If(count > i, items[i], 0) for i in range(n)]) if n else z3.IntVal(0)
            )
            return z3.ToReal(total) / z3.ToReal(count), z3.And(known, count > 0)
        # min/max fold over active items only; count>0 makes it defined.
        expr = items[0]
        for i in range(1, n):
            better = items[i] < expr if op == "min" else items[i] > expr
            expr = z3.If(count > i, z3.If(better, items[i], expr), expr)
        return expr, z3.And(known, count > 0)

    def visit(p):
        if type(p) is bool:
            return z3.BoolVal(p), z3.BoolVal(not p)
        op = p["op"]
        if op == "when_known":
            known = guards(plan.slots[p["field"]][1])
            t, f = visit(p["condition"])
            return z3.And(known, t), z3.And(known, f)
        if op == "present":
            g = guards(plan.nodes[p["field"]][1])
            return g, z3.Not(g)
        if op == "is_null":
            path = p["field"]
            s, exists, _ = plan.nodes[path]
            g = guards(exists)
            if path in plan.unions:
                n = z3.Or(
                    *[
                        symbols[path + ".__variant"] == i
                        for i, b in enumerate(s["oneOf"])
                        if b["type"] == "null"
                    ]
                )
            else:
                n = (
                    z3.BoolVal(True)
                    if s["type"] == "null"
                    else symbols[path + ".__null"]
                    if s.get("nullable")
                    else z3.BoolVal(False)
                )
            return z3.And(g, n), z3.And(g, z3.Not(n))
        if op == "not":
            t, f = visit(p["arg"])
            return f, t
        if op in ("and", "or"):
            pairs = [visit(x) for x in p["args"]]
            ts, fs = zip(*pairs)
            return (z3.And(*ts), z3.Or(*fs)) if op == "and" else (z3.Or(*ts), z3.And(*fs))
        if op == "has_key":
            path = p["field"]
            count = symbols[path + ".__count"]
            known = guards(plan.slots[path + ".__count"][1])
            result = z3.Or(
                *[
                    z3.And(count > i, symbols[path + "." + str(i) + ".key"] == literal(p["key"]))
                    for i in range(plan.maps[path]["maxProperties"])
                ]
            )
            return z3.And(known, result), z3.And(known, z3.Not(result))
        a, known = term(p["left"])
        if op == "matches":
            from formal_regex import symbolic as regex_symbolic

            result = z3.InRe(a, regex_symbolic(p["right"]["value"]))
        elif op == "in" and "right" in p:
            path = p["right"]["field"]
            count = symbols[path + ".__count"]
            known = z3.And(known, guards(plan.slots[path + ".__count"][1]))
            result = z3.Or(
                *[
                    z3.And(count > i, a == symbols[path + "." + str(i)])
                    for i in range(plan.nodes[path][0]["maxItems"])
                ]
            )
        elif op == "in":
            result = z3.Or(*[a == literal(v) for v in p["values"]])
        else:
            b, g = term(p["right"])
            known = z3.And(known, g)
            result = {
                "eq": lambda: a == b,
                "ne": lambda: a != b,
                "lt": lambda: a < b,
                "le": lambda: a <= b,
                "gt": lambda: a > b,
                "ge": lambda: a >= b,
                "contains": lambda: z3.Contains(a, b),
                "starts_with": lambda: z3.PrefixOf(b, a),
                "ends_with": lambda: z3.SuffixOf(b, a),
            }[op]()
        return z3.And(known, result), z3.And(known, z3.Not(result))

    return visit(e)


def render(e):
    from action_registry import canonical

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

    def t(x):
        if "field" in x:
            return x["field"]
        if "value" in x:
            return canonical(x["value"])
        k, v = next(iter(x.items()))
        return k.upper() + "(" + (t(v) if isinstance(v, dict) else v) + ")"

    if op == "has_key":
        return "HAS_KEY(" + e["field"] + ", " + canonical(e["key"]) + ")"
    if op == "in":
        return t(e["left"]) + " IN " + (canonical(e["values"]) if "values" in e else t(e["right"]))
    return (
        t(e["left"])
        + " "
        + {"eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}.get(op, op.upper())
        + " "
        + t(e["right"])
    )

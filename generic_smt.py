"""Dynamic Z3 domains and witnesses for the generic policy AST."""

import z3
import time
from generic_policy import decide, validate_rule, need, MAX_RULES
from action_registry import sha
from aegis_limits import MAX_SCENARIOS, SMT_QUERY_MS, SMT_DOCUMENT_SECONDS


def literal(v):
    if type(v) is bool:
        return z3.BoolVal(v)
    if type(v) is int:
        return z3.IntVal(v)
    if type(v) is float:
        return z3.RealVal(str(v))
    return z3.StringVal(v)


def model_string(model, value):
    """Decode a concrete Z3 string from a model without lossy escapes.

    SeqRef.as_string() returns SMT-LIB text where non-ASCII code points may
    appear as \\u{...} escapes; that is not the runtime JSON string. Evaluate
    the code points through the model instead of parsing the ambiguous text.
    """
    length = model.eval(z3.Length(value), model_completion=True).as_long()
    chars = []
    for i in range(length):
        code = model.eval(z3.StrToCode(z3.SubString(value, i, 1)), model_completion=True).as_long()
        chars.append(chr(code))
    return "".join(chars)


def translate(e, symbols):
    if type(e) is bool:
        return z3.BoolVal(e)
    op = e["op"]
    if op == "and":
        return z3.And(*[translate(x, symbols) for x in e["args"]])
    if op == "or":
        return z3.Or(*[translate(x, symbols) for x in e["args"]])
    if op == "not":
        return z3.Not(translate(e["arg"], symbols))

    def term(x):
        return symbols[x["field"]] if "field" in x else literal(x["value"])

    a = term(e["left"])
    if op == "in":
        return z3.Or(*[a == literal(v) for v in e["values"]])
    b = term(e["right"])
    return {
        "eq": lambda: a == b,
        "ne": lambda: a != b,
        "lt": lambda: a < b,
        "le": lambda: a <= b,
        "gt": lambda: a > b,
        "ge": lambda: a >= b,
    }[op]()


def model_for(registry, action, rules):
    from schema_tree import layout, dummy
    from policy_operators import validate, symbolic

    plan = layout(registry, action)
    symbols = {}
    constraints = []
    for i, (key, (spec, _)) in enumerate(sorted(plan.slots.items())):
        kind = spec["type"]
        symbols[key] = {
            "integer": z3.Int,
            "number": z3.Real,
            "string": z3.String,
            "boolean": z3.Bool,
        }[kind]("v" + str(i))
    for key, (spec, guards) in plan.slots.items():
        kind = spec["type"]
        s = symbols[key]
        bounds = []
        active = z3.And(
            *[
                symbols[k] == literal(v) if op == "eq" else symbols[k] > literal(v)
                for k, op, v in guards
            ]
        )
        if "enum" in spec:
            bounds.append(z3.Or(*[s == literal(v) for v in spec["enum"]]))
        if kind in ("integer", "number"):
            bounds.extend([s >= -(10**18), s <= 10**18])
            for k, p in (
                ("minimum", lambda a, b: a >= b),
                ("maximum", lambda a, b: a <= b),
                ("exclusiveMinimum", lambda a, b: a > b),
                ("exclusiveMaximum", lambda a, b: a < b),
            ):
                if k in spec:
                    bounds.append(p(s, literal(spec[k])))
        if kind == "string":
            bounds.extend(
                [
                    z3.Length(s) >= spec.get("minLength", 0),
                    z3.Length(s) <= spec.get("maxLength", 4096),
                ]
            )
        from schema_composition import KEYS, symbolic as schema_symbolic

        if any(k in spec for k in KEYS):
            bounds.append(schema_symbolic(spec, s, literal))
        constraints.append(z3.Implies(active, z3.And(*bounds)))
        constraints.append(z3.Implies(z3.Not(active), s == literal(dummy(spec))))
    from structured_composition import symbolic as structured_symbolic

    for path, (spec, _, guards) in plan.nodes.items():
        if spec["type"] in ("object", "array") and any(
            k in spec for k in ("allOf", "anyOf", "oneOf")
        ):
            active = z3.And(
                *[
                    symbols[k] == literal(v) if op == "eq" else symbols[k] > literal(v)
                    for k, op, v in guards
                ]
            )
            constraints.append(
                z3.Implies(active, structured_symbolic(plan, path, spec, symbols, literal))
            )
    for path, spec in plan.maps.items():
        count = symbols[path + ".__count"]
        for i in range(1, spec["maxProperties"]):
            # Python's canonical key order is lexicographic over strings.
            # Active keys are strictly increasing, hence unique.
            constraints.append(
                z3.Implies(
                    count > i,
                    symbols[path + "." + str(i - 1) + ".key"]
                    < symbols[path + "." + str(i) + ".key"],
                )
            )
    grants, restrictions, denials, local = [], [], [], []
    for rid, r in rules:
        if r["action"] != action:
            continue
        t, f = symbolic(validate(r["condition"], plan), plan, symbols, literal)
        p = z3.Not(f) if r["effect"] == "deny" else t
        local.append((rid, r, p))
        if r["effect"] in ("allow", "allow_only"):
            grants.append((rid, p))
        if r["effect"] in ("require", "allow_only"):
            restrictions.append((rid, p))
        if r["effect"] == "deny":
            denials.append((rid, p))
    permit = z3.And(
        z3.Or(*[p for _, p in grants]),
        *[p for _, p in restrictions],
        *[z3.Not(p) for _, p in denials],
    )
    solver = z3.Solver()
    solver.set(timeout=SMT_QUERY_MS)
    solver.add(*constraints)
    return solver, symbols, permit, grants, restrictions, denials, local


def solve(solver, *conditions, deadline=None):
    if deadline is not None:
        remaining = int((deadline - time.monotonic()) * 1000)
        if remaining <= 0:
            raise ValueError("SMT verification budget exhausted")
        solver.set(timeout=min(SMT_QUERY_MS, remaining))
    solver.push()
    try:
        solver.add(*conditions)
        status = solver.check()
        if status == z3.unknown:
            raise ValueError("SMT verification unknown")
        return solver.model() if status == z3.sat else None
    finally:
        solver.pop()


def verify(registry, rules):
    need(0 < len(rules) <= MAX_RULES, "policy rule limit")
    for _, r in rules:
        validate_rule(r, registry)
    findings = []
    deadline = time.monotonic() + SMT_DOCUMENT_SECONDS
    for action in sorted(registry["tools"]):
        solver, symbols, permit, grants, restrictions, denials, local = model_for(
            registry, action, rules
        )
        if not local:
            continue
        ids = [rid for rid, _, _ in local]

        def emit(severity, kind, rs, msg):
            findings.append(
                {
                    "severity": severity,
                    "kind": kind,
                    "rules": list(dict.fromkeys(rs)),
                    "message": msg,
                }
            )

        if solve(solver, deadline=deadline) is None:
            emit("error", "invalid_domain", ids, "No feasible arguments/context for " + action)
            continue
        for rid, g in grants:
            if solve(solver, g, permit, deadline=deadline) is None:
                emit(
                    "error",
                    "deadlock",
                    [rid, *ids],
                    "Grant "
                    + rid
                    + " can never authorize "
                    + action
                    + " under the combined policy.",
                )
            for did, d in denials:
                if solve(solver, g, d, deadline=deadline) is not None:
                    emit(
                        "error",
                        "contradiction",
                        [rid, did],
                        "Explicit allow and deny overlap for "
                        + action
                        + ". Make the grant and denial disjoint.",
                    )
        for rid, r, p in local:
            if solve(solver, p, deadline=deadline) is None:
                emit(
                    "warning",
                    "unreachable_condition",
                    [rid],
                    "Condition cannot hold in this action schema.",
                )
    return findings


def scenarios(registry, rules, previous=None):
    examples = {}
    deadline = time.monotonic() + SMT_DOCUMENT_SECONDS
    # First guarantee every feasible action outcome and every privilege delta,
    # then spend the remaining review budget on per-rule conditions.
    for phase in ("coverage", "conditions"):
        for action in sorted(registry["tools"]):
            solver, symbols, permit, grants, restrictions, denials, local = model_for(
                registry, action, rules
            )

            def add(target, label, mandatory=False):
                model = solve(solver, target, deadline=deadline)
                if model is None:
                    return
                from schema_tree import layout

                plan = layout(registry, action)
                values = {}
                for name, symbol in symbols.items():
                    value = model.eval(symbol, model_completion=True)
                    if z3.is_bool(symbol):
                        v = z3.is_true(value)
                    elif z3.is_int(symbol):
                        v = value.as_long()
                    elif z3.is_real(symbol):
                        v = value.numerator_as_long() / value.denominator_as_long()
                    else:
                        v = model_string(model, value)
                    values[name] = v
                args, ctx = plan.rebuild(values)
                allowed, reason = decide(registry, rules, action, args, ctx)
                if allowed != z3.is_true(model.eval(permit, model_completion=True)):
                    raise ValueError("symbolic/concrete decision mismatch")
                # A rational model must be representable by the runtime's JSON numbers.
                projected = plan.project(args, ctx)
                bindings = [s == literal(projected[k]) for k, s in symbols.items()]
                if solve(solver, target, *bindings, deadline=deadline) is None:
                    raise ValueError("SMT witness cannot be represented exactly as runtime JSON")
                outcome = "ALLOW" if allowed else "DENY"
                fixture = {"action": action, "args": args, "context": ctx}
                sid = sha({"fixture": fixture, "outcome": outcome})[:24]
                if sid in examples:
                    if label not in examples[sid]["labels"]:
                        examples[sid]["labels"].append(label)
                    return
                if len(examples) >= MAX_SCENARIOS:
                    if mandatory:
                        raise ValueError("mandatory scenario coverage exceeds limit")
                    return
                prior = None
                if previous is not None:
                    prior = "ALLOW" if decide(registry, previous, action, args, ctx)[0] else "DENY"
                examples[sid] = {
                    "id": sid,
                    "previous_outcome": prior,
                    "tool": action,
                    "outcome": outcome,
                    "reason": reason,
                    "reason_code": "generic",
                    "context": [
                        {"label": k, "value": str(v)}
                        for k, v in sorted(
                            {
                                **{"arg." + k: v for k, v in args.items()},
                                **{"ctx." + k: v for k, v in ctx.items()},
                            }.items()
                        )
                    ],
                    "fixture": fixture,
                    "rules": [rid for rid, _, _ in local],
                    "labels": [label],
                }

            if phase == "coverage":
                add(permit, "Allowed by full policy", mandatory=True)
                add(z3.Not(permit), "Denied by full policy", mandatory=True)
                if previous is not None:
                    _, _, old, _, _, _, _ = model_for(registry, action, previous)
                    add(
                        z3.And(permit, z3.Not(old)),
                        "Privilege expansion: previously denied",
                        mandatory=True,
                    )
                    add(
                        z3.And(old, z3.Not(permit)),
                        "Privilege reduction: previously allowed",
                        mandatory=True,
                    )
            elif len(examples) < MAX_SCENARIOS:
                for rid, r, p in local:
                    if len(examples) >= MAX_SCENARIOS:
                        break
                    add(p, rid + " condition true")
                    add(z3.Not(p), rid + " condition false")
    return list(examples.values())

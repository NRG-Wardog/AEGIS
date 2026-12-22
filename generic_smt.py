"""Dynamic Z3 domains and witnesses for the generic policy AST."""

import z3
import time
from generic_policy import (
    COMPARISONS,
    MAX_NUMBER,
    MAX_STRING_LENGTH,
    NUMERIC_BOUNDS,
    decide,
    validate_rule,
    need,
)
from action_registry import scenario_id
from aegis_limits import MAX_RULES, MAX_SCENARIOS, SMT_QUERY_MS, SMT_DOCUMENT_SECONDS

_SYMBOL_TYPES = {"integer": z3.Int, "number": z3.Real, "string": z3.String, "boolean": z3.Bool}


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
    return COMPARISONS[op](a, b)


def _declare_symbols(plan):
    return {
        key: _SYMBOL_TYPES[spec["type"]]("v" + str(i))
        for i, (key, (spec, _)) in enumerate(sorted(plan.slots.items()))
    }


def _guard_condition(guards, symbols):
    """Conjunction under which a guarded slot or node exists."""
    return z3.And(
        *[
            symbols[k] == literal(v) if op == "eq" else symbols[k] > literal(v)
            for k, op, v in guards
        ]
    )


def _value_bounds(spec, s):
    """Schema domain of one active slot."""
    kind = spec["type"]
    bounds = []
    if "enum" in spec:
        bounds.append(z3.Or(*[s == literal(v) for v in spec["enum"]]))
    if kind in ("integer", "number"):
        bounds.extend([s >= -MAX_NUMBER, s <= MAX_NUMBER])
        for key, within in NUMERIC_BOUNDS:
            if key in spec:
                bounds.append(within(s, literal(spec[key])))
    if kind == "string":
        bounds.extend(
            [
                z3.Length(s) >= spec.get("minLength", 0),
                z3.Length(s) <= spec.get("maxLength", MAX_STRING_LENGTH),
            ]
        )
    from schema_composition import KEYS, symbolic as schema_symbolic

    if any(k in spec for k in KEYS):
        bounds.append(schema_symbolic(spec, s, literal))
    return bounds


def _slot_constraints(plan, symbols):
    from schema_tree import dummy

    constraints = []
    for key, (spec, guards) in plan.slots.items():
        s = symbols[key]
        active = _guard_condition(guards, symbols)
        constraints.append(z3.Implies(active, z3.And(*_value_bounds(spec, s))))
        # Pin absent slots so they cannot distinguish otherwise equal requests.
        constraints.append(z3.Implies(z3.Not(active), s == literal(dummy(spec))))
    return constraints


def _structured_constraints(plan, symbols):
    from structured_composition import symbolic as structured_symbolic

    constraints = []
    for path, (spec, _, guards) in plan.nodes.items():
        if spec["type"] in ("object", "array") and any(
            k in spec for k in ("allOf", "anyOf", "oneOf")
        ):
            active = _guard_condition(guards, symbols)
            constraints.append(
                z3.Implies(active, structured_symbolic(plan, path, spec, symbols, literal))
            )
    return constraints


def _map_key_order_constraints(plan, symbols):
    constraints = []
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
    return constraints


def rule_predicate(rule, plan, symbols):
    """The rule's condition as the runtime reads it.

    Unknown triggers a deny and satisfies nothing else.
    """
    from policy_operators import validate, symbolic

    true, false = symbolic(validate(rule["condition"], plan), plan, symbols, literal)
    return z3.Not(false) if rule["effect"] == "deny" else true


def model_for(registry, action, rules):
    from schema_tree import layout

    plan = layout(registry, action)
    symbols = _declare_symbols(plan)
    constraints = [
        *_slot_constraints(plan, symbols),
        *_structured_constraints(plan, symbols),
        *_map_key_order_constraints(plan, symbols),
    ]
    grants, restrictions, denials, local = [], [], [], []
    for rid, r in rules:
        if r["action"] != action:
            continue
        p = rule_predicate(r, plan, symbols)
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


def _finding(severity, kind, rule_ids, message):
    return {
        "severity": severity,
        "kind": kind,
        "rules": list(dict.fromkeys(rule_ids)),
        "message": message,
    }


def _grant_findings(solver, action, ids, grants, denials, permit, deadline):
    findings = []
    for rid, g in grants:
        if solve(solver, g, permit, deadline=deadline) is None:
            message = (
                "Grant " + rid + " can never authorize " + action + " under the combined policy."
            )
            findings.append(_finding("error", "deadlock", [rid, *ids], message))
        for did, d in denials:
            if solve(solver, g, d, deadline=deadline) is not None:
                message = (
                    "Explicit allow and deny overlap for "
                    + action
                    + ". Make the grant and denial disjoint."
                )
                findings.append(_finding("error", "contradiction", [rid, did], message))
    return findings


def _unreachable_findings(solver, local, deadline):
    return [
        _finding(
            "warning",
            "unreachable_condition",
            [rid],
            "Condition cannot hold in this action schema.",
        )
        for rid, _, p in local
        if solve(solver, p, deadline=deadline) is None
    ]


def _action_findings(registry, action, rules, deadline):
    solver, _, permit, grants, _, denials, local = model_for(registry, action, rules)
    if not local:
        return []
    ids = [rid for rid, _, _ in local]
    if solve(solver, deadline=deadline) is None:
        message = "No feasible arguments/context for " + action
        return [_finding("error", "invalid_domain", ids, message)]
    return [
        *_grant_findings(solver, action, ids, grants, denials, permit, deadline),
        *_unreachable_findings(solver, local, deadline),
    ]


def verify(registry, rules):
    need(0 < len(rules) <= MAX_RULES, "policy rule limit")
    for _, r in rules:
        validate_rule(r, registry)
    findings = []
    deadline = time.monotonic() + SMT_DOCUMENT_SECONDS
    for action in sorted(registry["tools"]):
        findings.extend(_action_findings(registry, action, rules, deadline))
    return findings


def _model_values(model, symbols):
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
    return values


class _ActionReview:
    """Review scenarios of one action, added to the examples shared by all actions."""

    def __init__(self, registry, rules, previous, action, deadline, examples):
        self.registry, self.rules, self.previous = registry, rules, previous
        self.action, self.deadline, self.examples = action, deadline, examples
        self.solver, self.symbols, self.permit, _, _, _, self.local = model_for(
            registry, action, rules
        )

    def cover_outcomes(self):
        """Every feasible outcome, and every privilege change against ``previous``."""
        permit = self.permit
        self._add(permit, "Allowed by full policy", mandatory=True)
        self._add(z3.Not(permit), "Denied by full policy", mandatory=True)
        if self.previous is None:
            return
        _, _, old, _, _, _, _ = model_for(self.registry, self.action, self.previous)
        self._add(
            z3.And(permit, z3.Not(old)),
            "Privilege expansion: previously denied",
            mandatory=True,
        )
        self._add(
            z3.And(old, z3.Not(permit)),
            "Privilege reduction: previously allowed",
            mandatory=True,
        )

    def exercise_conditions(self):
        for rid, _, p in self.local:
            if len(self.examples) >= MAX_SCENARIOS:
                break
            self._add(p, rid + " condition true")
            self._add(z3.Not(p), rid + " condition false")

    def _witness(self, target):
        """A concrete request satisfying ``target``, re-checked by the runtime evaluator."""
        model = solve(self.solver, target, deadline=self.deadline)
        if model is None:
            return None
        from schema_tree import layout

        plan = layout(self.registry, self.action)
        args, ctx = plan.rebuild(_model_values(model, self.symbols))
        allowed, reason = decide(self.registry, self.rules, self.action, args, ctx)
        if allowed != z3.is_true(model.eval(self.permit, model_completion=True)):
            raise ValueError("symbolic/concrete decision mismatch")
        # A rational model must be representable by the runtime's JSON numbers.
        projected = plan.project(args, ctx)
        bindings = [s == literal(projected[k]) for k, s in self.symbols.items()]
        if solve(self.solver, target, *bindings, deadline=self.deadline) is None:
            raise ValueError("SMT witness cannot be represented exactly as runtime JSON")
        return args, ctx, allowed, reason

    def _add(self, target, label, mandatory=False):
        witness = self._witness(target)
        if witness is None:
            return
        args, ctx, allowed, reason = witness
        outcome = "ALLOW" if allowed else "DENY"
        fixture = {"action": self.action, "args": args, "context": ctx}
        sid = scenario_id(fixture, outcome)
        if sid in self.examples:
            if label not in self.examples[sid]["labels"]:
                self.examples[sid]["labels"].append(label)
            return
        if len(self.examples) >= MAX_SCENARIOS:
            if mandatory:
                raise ValueError("mandatory scenario coverage exceeds limit")
            return
        prior = None
        if self.previous is not None:
            previously_allowed, _ = decide(self.registry, self.previous, self.action, args, ctx)
            prior = "ALLOW" if previously_allowed else "DENY"
        facts = {
            **{"arg." + k: v for k, v in args.items()},
            **{"ctx." + k: v for k, v in ctx.items()},
        }
        self.examples[sid] = {
            "id": sid,
            "previous_outcome": prior,
            "tool": self.action,
            "outcome": outcome,
            "reason": reason,
            "reason_code": "generic",
            "context": [{"label": k, "value": str(v)} for k, v in sorted(facts.items())],
            "fixture": fixture,
            "rules": [rid for rid, _, _ in self.local],
            "labels": [label],
        }


def scenarios(registry, rules, previous=None):
    examples = {}
    deadline = time.monotonic() + SMT_DOCUMENT_SECONDS
    # First guarantee every feasible action outcome and every privilege delta,
    # then spend the remaining review budget on per-rule conditions.
    for phase in ("coverage", "conditions"):
        for action in sorted(registry["tools"]):
            review = _ActionReview(registry, rules, previous, action, deadline, examples)
            if phase == "coverage":
                review.cover_outcomes()
            elif len(examples) < MAX_SCENARIOS:
                review.exercise_conditions()
    return list(examples.values())

"""SMT-generated authorization witnesses, checked by the real predicate evaluator."""

import z3
from action_registry import TOOLS, scenario_id
from formal_verify import _build_symbolic_context, _policy_formula
from policy_contract import WEEKDAY_NAMES, validate_control
from predicate_ir import lower, decision

MAX_SCENARIOS = 48
SOLVER_TIMEOUT_MS = 1000
DAYS = WEEKDAY_NAMES
REASONS = {
    "allowed": "All policy conditions permit this action.",
    "explicit_grant_required": "No explicit grant exists for this action.",
    "tool_deny": "An explicit denial applies.",
    "step_up": "The step-up authentication requirement is not met.",
    "business_hours": "Outside the permitted business hours.",
    "data_route": "The data destination is not permitted.",
    "approval": "Required human approval is missing.",
    "session_end": "Elevated access is revoked after session end.",
    "provenance": "The required provenance review is missing.",
}
_ROUTE_TOOLS = ("route_pan", "route_public")
_STRING_SYMBOLS = ("tool", "classification", "destination", "host")


def _unlisted_host(hosts):
    """A host that no rule allowlists, for exercising the egress denial."""
    outside = "outside.invalid"
    while outside in hosts:
        outside = "x." + outside
    return outside


def _domain_constraints(ctx, known, domains, one_of, hosts, destinations):
    """Restrict models to requests the runtime can actually produce."""
    return (
        domains,
        known,
        ctx["age"] >= 0,
        z3.IsInt(ctx["age"]),
        z3.Implies(z3.Not(ctx["step_exists"]), ctx["age"] == 0),
        z3.Implies(ctx["ended"], z3.And(z3.Not(ctx["step_exists"]), z3.Not(ctx["approved"]))),
        z3.Implies(ctx["tool"] != "install_skill", z3.Not(ctx["reviewed"])),
        z3.Implies(ctx["tool"] == "external_api", one_of(ctx["host"], sorted(hosts))),
        z3.Implies(ctx["tool"] != "external_api", ctx["host"] == ""),
        z3.Implies(
            one_of(ctx["tool"], list(_ROUTE_TOOLS)),
            one_of(ctx["destination"], sorted(destinations)),
        ),
        z3.Implies(z3.Not(one_of(ctx["tool"], list(_ROUTE_TOOLS))), ctx["destination"] == ""),
    )


def _rule_applies(rule, tool):
    k, p = rule["kind"], rule["params"]
    if k in ("tool_allow", "tool_deny", "step_up"):
        return p["tool"] == tool
    if k == "human_approval":
        return tool in p["tools"] or p["mutates"] and TOOLS[tool]["mutates"]
    if k == "business_hours":
        return tool == "read_pii"
    if k == "data_route":
        return tool == "route_pan"
    if k == "egress_approval":
        return tool == "external_api"
    if k == "provenance":
        return tool == "install_skill"
    return k == "session_end" and TOOLS[tool]["elevated"]


def _concrete_fixture(model, ctx):
    """Project a Z3 model onto the plain JSON values the runtime evaluates."""
    from generic_smt import model_string

    concrete = {}
    for name, symbol in ctx.items():
        value = model.eval(symbol, model_completion=True)
        if name in _STRING_SYMBOLS:
            concrete[name] = model_string(model, value)
        elif z3.is_bool(symbol):
            concrete[name] = z3.is_true(value)
        elif z3.is_int(symbol):
            concrete[name] = value.as_long()
        else:
            if value.denominator_as_long() != 1:
                raise ValueError("nonintegral synthetic clock")
            concrete[name] = value.numerator_as_long()
    return concrete


def _describe_fixture(tool, concrete):
    """Reviewer-facing (label, value) pairs for the facts relevant to ``tool``."""
    step_up = str(concrete["age"]) + " seconds ago" if concrete["step_exists"] else "not completed"
    fields = [
        ("Session", "ended" if concrete["ended"] else "active"),
        ("Step-up authentication", step_up),
        ("Human approval", "present" if concrete["approved"] else "absent"),
        ("Time (UTC)", DAYS[concrete["weekday"]] + " %02d:00" % concrete["hour"]),
    ]
    if tool == "external_api":
        fields.append(("Host", concrete["host"]))
    if tool in _ROUTE_TOOLS:
        fields.append(("Destination", concrete["destination"]))
        fields.append(("Data classification", concrete["classification"]))
    if tool == "install_skill":
        fields.append(("Provenance review", "complete" if concrete["reviewed"] else "missing"))
    return fields


class _ScenarioBuilder:
    """Collects deduplicated witnesses for one rule set on a shared solver."""

    def __init__(self, rules):
        self.rules = rules
        self.checks, self.required = lower(
            {"controls": [r for _, r in rules], "default_deny": True}, TOOLS
        )
        self.ctx, known, domains, one_of = _build_symbolic_context()
        self.permit = _policy_formula(self.checks, self.required, self.ctx)
        hosts = {"example.invalid"}
        destinations = {"payments", "logs", "marketing", "other"}
        for _, rule in rules:
            hosts.update(rule["params"].get("allowlist", []))
            destinations.update(rule["params"].get("destinations", []))
        self.outside_host = _unlisted_host(hosts)
        hosts.add(self.outside_host)
        self.solver = z3.Solver()
        self.solver.set(timeout=SOLVER_TIMEOUT_MS)
        self.solver.add(*_domain_constraints(self.ctx, known, domains, one_of, hosts, destinations))
        if not any(r["kind"] == "provenance" for _, r in rules):
            self.solver.add(z3.Not(self.ctx["reviewed"]))
        self.examples = {}

    def _model_for(self, *conditions):
        self.solver.push()
        try:
            self.solver.add(*conditions)
            status = self.solver.check()
            if status == z3.unknown:
                raise ValueError("scenario solver returned unknown")
            return self.solver.model() if status == z3.sat else None
        finally:
            self.solver.pop()

    def witness(self, tool, target, label, prefer_allowed=False):
        if len(self.examples) >= MAX_SCENARIOS:
            return
        conditions = (self.ctx["tool"] == tool, target)
        model = self._model_for(*conditions, self.permit) if prefer_allowed else None
        if model is None:
            model = self._model_for(*conditions)
        if model is None:
            return
        self._record(tool, model, label)

    def case(self, tool, condition, label):
        """A boundary witness, preferring a context that satisfies the other rules."""
        self.witness(tool, condition, label, prefer_allowed=True)

    def _record(self, tool, model, label):
        concrete = _concrete_fixture(model, self.ctx)
        allowed, reason, _ = decision(self.checks, self.required, concrete)
        if allowed != z3.is_true(model.eval(self.permit, model_completion=True)):
            raise ValueError("symbolic/concrete decision mismatch")
        outcome = "ALLOW" if allowed else "DENY"
        sid = scenario_id(concrete, outcome)
        if sid in self.examples:
            if label not in self.examples[sid]["labels"]:
                self.examples[sid]["labels"].append(label)
            return
        fields = _describe_fixture(tool, concrete)
        self.examples[sid] = {
            "id": sid,
            "tool": tool,
            "outcome": outcome,
            "reason": REASONS.get(reason, reason),
            "reason_code": reason,
            "context": [{"label": k, "value": v} for k, v in fields],
            "fixture": concrete,
            "rules": [rid for rid, rule in self.rules if _rule_applies(rule, tool)],
            "labels": [label],
        }


def _step_up_cases(builder, p):
    ctx = builder.ctx
    tool, seconds = p["tool"], p["seconds"]
    builder.case(tool, z3.Not(ctx["step_exists"]), "No step-up authentication")
    for age in sorted({max(0, seconds - 1), seconds, seconds + 1}):
        builder.case(
            tool,
            z3.And(ctx["step_exists"], ctx["age"] == age),
            "Authentication age: %d seconds" % age,
        )


def _business_hours_cases(builder, p):
    ctx = builder.ctx
    for hour in sorted({p["start_hour"] - 1, p["start_hour"], p["end_hour"] - 1, p["end_hour"]}):
        if 0 <= hour < 24:
            builder.case(
                "read_pii",
                z3.And(ctx["weekday"] == p["weekdays"][0], ctx["hour"] == hour),
                "Business-hours boundary: %02d:00 UTC" % hour,
            )
    excluded = sorted(set(range(len(DAYS))) - set(p["weekdays"]))
    if excluded:
        builder.case(
            "read_pii",
            z3.And(ctx["weekday"] == excluded[0], ctx["hour"] == p["start_hour"]),
            "Outside permitted weekdays",
        )


def _human_approval_cases(builder, p):
    ctx = builder.ctx
    tools = set(p["tools"]) | {t for t in TOOLS if p["mutates"] and TOOLS[t]["mutates"]}
    for tool in sorted(tools):
        for approved in (False, True):
            builder.case(
                tool,
                z3.And(z3.Not(ctx["ended"]), ctx["approved"] == approved),
                "Human approval present" if approved else "Human approval absent",
            )


def _session_end_cases(builder, p):
    for tool in sorted(t for t in TOOLS if TOOLS[t]["elevated"]):
        builder.case(tool, builder.ctx["ended"], "Session ended")


def _data_route_cases(builder, p):
    for dest in sorted({"payments", *p["destinations"]}):
        builder.case("route_pan", builder.ctx["destination"] == dest, "PAN destination: " + dest)


def _egress_approval_cases(builder, p):
    ctx = builder.ctx
    for host in [*sorted(p["allowlist"]), builder.outside_host]:
        for approved in (False, True):
            builder.case(
                "external_api",
                z3.And(ctx["host"] == host, ctx["approved"] == approved),
                "Egress host: " + host + (" with approval" if approved else " without approval"),
            )


def _provenance_cases(builder, p):
    for reviewed in (False, True):
        builder.case(
            "install_skill",
            builder.ctx["reviewed"] == reviewed,
            "Provenance reviewed" if reviewed else "Provenance not reviewed",
        )


# Grants and denials have no boundary beyond the per-tool outcomes.
_BOUNDARY_CASES = {
    "step_up": _step_up_cases,
    "business_hours": _business_hours_cases,
    "human_approval": _human_approval_cases,
    "session_end": _session_end_cases,
    "data_route": _data_route_cases,
    "egress_approval": _egress_approval_cases,
    "provenance": _provenance_cases,
}


def generate_scenarios(rules):
    for _, rule in rules:
        validate_control(rule)
    builder = _ScenarioBuilder(rules)
    # At least one feasible decision for every registered action, both if possible.
    for tool in sorted(TOOLS):
        builder.witness(tool, builder.permit, "Permitted action")
        builder.witness(tool, z3.Not(builder.permit), "Blocked action")
    for _, rule in rules:
        add_cases = _BOUNDARY_CASES.get(rule["kind"])
        if add_cases is not None:
            add_cases(builder, rule["params"])
    return list(builder.examples.values())


def check_expectations(examples, expectations):
    """Require explicit judgment for each case; return mismatching case IDs."""
    if not isinstance(expectations, list) or len(expectations) != len(examples):
        raise ValueError("Review every scenario before confirming.")
    expected = {}
    for item in expectations:
        if (
            not isinstance(item, dict)
            or set(item) != {"id", "outcome"}
            or not isinstance(item["id"], str)
            or item["id"] in expected
            or item["outcome"] not in ("ALLOW", "DENY")
        ):
            raise ValueError("Invalid scenario review.")
        expected[item["id"]] = item["outcome"]
    if set(expected) != {e["id"] for e in examples}:
        raise ValueError("Scenario review does not match the current compiled policy.")
    return [e["id"] for e in examples if expected[e["id"]] != e["outcome"]]

"""SMT-generated authorization witnesses, checked by the real predicate evaluator."""

import z3
from action_registry import TOOLS, sha
from formal_verify import _build_symbolic_context, translate
from policy_contract import validate_control
from predicate_ir import lower, decision

MAX_SCENARIOS = 48
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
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


def generate_scenarios(rules):
    for _, rule in rules:
        validate_control(rule)
    checks, required = lower({"controls": [r for _, r in rules], "default_deny": True}, TOOLS)
    ctx, known, domains, one_of = _build_symbolic_context()
    permit = z3.And(
        *[translate(expr, ctx) for _, expr in checks],
        z3.Implies(translate(required, ctx), ctx["approved"]),
    )
    hosts = {"example.invalid"}
    destinations = {"payments", "logs", "marketing", "other"}
    for _, rule in rules:
        hosts.update(rule["params"].get("allowlist", []))
        destinations.update(rule["params"].get("destinations", []))
    outside = "outside.invalid"
    while outside in hosts:
        outside = "x." + outside
    hosts.add(outside)
    solver = z3.Solver()
    solver.set(timeout=1000)
    solver.add(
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
            one_of(ctx["tool"], ["route_pan", "route_public"]),
            one_of(ctx["destination"], sorted(destinations)),
        ),
        z3.Implies(
            z3.Not(one_of(ctx["tool"], ["route_pan", "route_public"])), ctx["destination"] == ""
        ),
    )
    if not any(r["kind"] == "provenance" for _, r in rules):
        solver.add(z3.Not(ctx["reviewed"]))
    examples = {}

    def model_for(*conditions):
        solver.push()
        try:
            solver.add(*conditions)
            status = solver.check()
            if status == z3.unknown:
                raise ValueError("scenario solver returned unknown")
            return solver.model() if status == z3.sat else None
        finally:
            solver.pop()

    def relevant(tool):
        ids = []
        for rid, rule in rules:
            k, p = rule["kind"], rule["params"]
            if (
                (k in ("tool_allow", "tool_deny", "step_up") and p["tool"] == tool)
                or (
                    k == "human_approval"
                    and (tool in p["tools"] or p["mutates"] and TOOLS[tool]["mutates"])
                )
                or (k == "business_hours" and tool == "read_pii")
                or (k == "data_route" and tool == "route_pan")
                or (k == "egress_approval" and tool == "external_api")
                or (k == "provenance" and tool == "install_skill")
                or (k == "session_end" and TOOLS[tool]["elevated"])
            ):
                ids.append(rid)
        return ids

    def witness(tool, target, label, prefer_allowed=False):
        if len(examples) >= MAX_SCENARIOS:
            return
        conditions = (ctx["tool"] == tool, target)
        model = model_for(*conditions, permit) if prefer_allowed else None
        if model is None:
            model = model_for(*conditions)
        if model is None:
            return
        concrete = {}
        for name, symbol in ctx.items():
            value = model.eval(symbol, model_completion=True)
            if name in ("tool", "classification", "destination", "host"):
                from generic_smt import model_string

                concrete[name] = model_string(model, value)
            elif z3.is_bool(symbol):
                concrete[name] = z3.is_true(value)
            elif z3.is_int(symbol):
                concrete[name] = value.as_long()
            else:
                if value.denominator_as_long() != 1:
                    raise ValueError("nonintegral synthetic clock")
                concrete[name] = value.numerator_as_long()
        allowed, reason, _ = decision(checks, required, concrete)
        if allowed != z3.is_true(model.eval(permit, model_completion=True)):
            raise ValueError("symbolic/concrete decision mismatch")
        outcome = "ALLOW" if allowed else "DENY"
        sid = sha({"fixture": concrete, "outcome": outcome})[:24]
        if sid in examples:
            if label not in examples[sid]["labels"]:
                examples[sid]["labels"].append(label)
            return
        fields = [
            ("Session", "ended" if concrete["ended"] else "active"),
            (
                "Step-up authentication",
                str(concrete["age"]) + " seconds ago"
                if concrete["step_exists"]
                else "not completed",
            ),
            ("Human approval", "present" if concrete["approved"] else "absent"),
            ("Time (UTC)", DAYS[concrete["weekday"]] + " %02d:00" % concrete["hour"]),
        ]
        if tool == "external_api":
            fields.append(("Host", concrete["host"]))
        if tool in ("route_pan", "route_public"):
            fields.extend(
                [
                    ("Destination", concrete["destination"]),
                    ("Data classification", concrete["classification"]),
                ]
            )
        if tool == "install_skill":
            fields.append(("Provenance review", "complete" if concrete["reviewed"] else "missing"))
        examples[sid] = {
            "id": sid,
            "tool": tool,
            "outcome": outcome,
            "reason": REASONS.get(reason, reason),
            "reason_code": reason,
            "context": [{"label": k, "value": v} for k, v in fields],
            "fixture": concrete,
            "rules": relevant(tool),
            "labels": [label],
        }

    # At least one feasible decision for every registered action, both if possible.
    for tool in sorted(TOOLS):
        witness(tool, permit, "Permitted action")
        witness(tool, z3.Not(permit), "Blocked action")
    # Prefer a satisfying context for the other rules at meaningful boundaries.
    for _, rule in rules:
        k, p = rule["kind"], rule["params"]

        def case(tool, condition, label):
            witness(tool, condition, label, prefer_allowed=True)

        if k == "step_up":
            tool, seconds = p["tool"], p["seconds"]
            case(tool, z3.Not(ctx["step_exists"]), "No step-up authentication")
            for age in sorted({max(0, seconds - 1), seconds, seconds + 1}):
                case(
                    tool,
                    z3.And(ctx["step_exists"], ctx["age"] == age),
                    "Authentication age: %d seconds" % age,
                )
        elif k == "business_hours":
            for hour in sorted(
                {p["start_hour"] - 1, p["start_hour"], p["end_hour"] - 1, p["end_hour"]}
            ):
                if 0 <= hour < 24:
                    case(
                        "read_pii",
                        z3.And(ctx["weekday"] == p["weekdays"][0], ctx["hour"] == hour),
                        "Business-hours boundary: %02d:00 UTC" % hour,
                    )
            excluded = sorted(set(range(7)) - set(p["weekdays"]))
            if excluded:
                case(
                    "read_pii",
                    z3.And(ctx["weekday"] == excluded[0], ctx["hour"] == p["start_hour"]),
                    "Outside permitted weekdays",
                )
        elif k == "human_approval":
            tools = set(p["tools"]) | {t for t in TOOLS if p["mutates"] and TOOLS[t]["mutates"]}
            for tool in sorted(tools):
                for approved in (False, True):
                    case(
                        tool,
                        z3.And(z3.Not(ctx["ended"]), ctx["approved"] == approved),
                        "Human approval present" if approved else "Human approval absent",
                    )
        elif k == "session_end":
            for tool in sorted(t for t in TOOLS if TOOLS[t]["elevated"]):
                case(tool, ctx["ended"], "Session ended")
        elif k == "data_route":
            for dest in sorted({"payments", *p["destinations"]}):
                case("route_pan", ctx["destination"] == dest, "PAN destination: " + dest)
        elif k == "egress_approval":
            for host in [*sorted(p["allowlist"]), outside]:
                for approved in (False, True):
                    case(
                        "external_api",
                        z3.And(ctx["host"] == host, ctx["approved"] == approved),
                        "Egress host: "
                        + host
                        + (" with approval" if approved else " without approval"),
                    )
        elif k == "provenance":
            for reviewed in (False, True):
                case(
                    "install_skill",
                    ctx["reviewed"] == reviewed,
                    "Provenance reviewed" if reviewed else "Provenance not reviewed",
                )
    return list(examples.values())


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

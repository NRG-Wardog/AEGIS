"""Executable predicate IR shared by the concrete gateway and SMT translator."""


def V(name):
    return ("var", name)


def E(a, b):
    return ("eq", a, b)


def L(a, b):
    return ("le", a, b)


def N(a):
    return ("not", a)


def A(*args):
    return ("and", *args)


def O(*args):
    return ("or", *args)


def I(a, b):
    return O(N(a), b)


def member(a, values):
    return O(*(E(a, v) for v in values))


def evaluate(expr, ctx):
    if not isinstance(expr, tuple):
        return expr
    op, *args = expr
    if op == "var":
        if args[0] == "revocation_delay" and args[0] not in ctx:
            return 0
        return ctx[args[0]]
    if op == "and":
        return all(evaluate(item, ctx) for item in args)
    if op == "or":
        return any(evaluate(item, ctx) for item in args)
    if op == "not":
        return not evaluate(args[0], ctx)
    left, right = (evaluate(item, ctx) for item in args)
    if op == "eq":
        return left == right
    if op == "le":
        return left <= right
    raise ValueError("unknown predicate")


def governed_tools(ir, tools):
    """Return the set of tools referenced positively by policy controls."""
    governed = set()
    for rule in ir["controls"]:
        kind = rule["kind"]
        params = rule["params"]
        if kind == "tool_allow":
            governed.add(params["tool"])
        elif kind == "step_up":
            governed.add(params["tool"])
        elif kind == "human_approval":
            governed.update(params["tools"])
            if params["mutates"]:
                governed.update(name for name, meta in tools.items() if meta["mutates"])
        elif kind == "data_route":
            governed.update(("route_pan", "route_public"))
        elif kind == "business_hours":
            governed.add("read_pii")
        elif kind == "egress_approval":
            governed.add("external_api")
        elif kind == "provenance":
            governed.add("install_skill")
    return governed


def lower(ir, tools):
    tool = V("tool")
    classification = V("classification")
    checks = [("unknown_tool", member(tool, tools))]
    approval = []

    explicit = [
        r["params"]["tool"] for r in ir["controls"] if r["kind"] == "tool_allow"
    ]
    if ir.get("default_deny"):
        checks.append(("explicit_grant_required", member(tool, explicit)))
    elif explicit:
        # Legacy: explicit permits do not shadow other governed tools.
        checks.append(("tool_allow", member(tool, sorted(governed_tools(ir, tools)))))

    # Session end takes priority for clear denial evidence and honors max delay bound.
    for rule in ir["controls"]:
        if rule["kind"] == "session_end":
            max_delay = rule["params"]["maximum_delay_seconds"]
            checks.append(
                (
                    "session_end",
                    I(
                        V("ended"),
                        A(
                            N(V("elevated")),
                            L(0, V("revocation_delay")),
                            L(V("revocation_delay"), max_delay),
                        ),
                    ),
                )
            )

    for rule in ir["controls"]:
        kind = rule["kind"]
        params = rule["params"]
        if kind == "tool_deny":
            checks.append((kind, N(E(tool, params["tool"]))))
        elif kind == "step_up":
            checks.append(
                (
                    kind,
                    I(
                        E(tool, params["tool"]),
                        A(
                            V("step_exists"),
                            L(0, V("age")),
                            L(V("age"), params["seconds"]),
                        ),
                    ),
                )
            )
        elif kind == "data_route":
            allowed_routes = [
                d for d in ("payments",) if d not in params["destinations"]
            ]
            checks.append(
                (
                    kind,
                    I(
                        E(classification, params["classification"]),
                        member(V("destination"), allowed_routes),
                    ),
                )
            )
        elif kind == "business_hours":
            if params["timezone"] != "UTC":
                raise ValueError("unsupported timezone")
            checks.append(
                (
                    kind,
                    I(
                        E(classification, params["classification"]),
                        A(
                            member(V("weekday"), params["weekdays"]),
                            L(params["start_hour"], V("hour")),
                            N(L(params["end_hour"], V("hour"))),
                        ),
                    ),
                )
            )
        elif kind == "egress_approval":
            approval.append(
                A(E(tool, "external_api"), N(member(V("host"), params["allowlist"])))
            )
        elif kind == "human_approval":
            approval.append(
                O(member(tool, params["tools"]), A(params["mutates"], V("mutates")))
            )
        elif kind == "provenance":
            checks.append((kind, I(E(tool, "install_skill"), V("reviewed"))))
        elif kind not in ("session_end", "tool_allow"):
            raise ValueError("unsupported control")

    return checks, O(*approval)


def decision(checks, required, ctx):
    for label, expr in checks:
        if not evaluate(expr, ctx):
            return False, label, False
    needs = evaluate(required, ctx)
    if needs and not ctx["approved"]:
        return False, "approval", True
    return True, "allowed", needs

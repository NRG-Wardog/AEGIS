"""Z3 verification of the executable hybrid bundle (not of free-text intent)."""

from action_registry import TOOLS, canonical
from policy_contract import validate_control
from predicate_ir import lower
from formal_verify import _build_symbolic_context, translate
import z3


def verify_controls(rules):
    """Input: ordered (rule_id, validated control) pairs."""
    for _, rule in rules:
        validate_control(rule)
    findings = []

    def emit(severity, kind, ids, message):
        findings.append(
            dict(severity=severity, kind=kind, rules=list(dict.fromkeys(ids)), message=message)
        )

    ctx, known, domains, _ = _build_symbolic_context()
    grants, denials, seen = {}, {}, {}
    constraints = []
    for rid, rule in rules:
        k, p = rule["kind"], rule["params"]
        key = canonical([k, p])
        if key in seen:
            emit("warning", "duplicate", [seen[key], rid], "These rules are identical.")
        else:
            seen[key] = rid
        if k == "tool_allow":
            grants.setdefault(p["tool"], []).append(rid)
        else:
            if k == "tool_deny":
                denials.setdefault(p["tool"], []).append(rid)
            checks, approval = lower({"controls": [rule]}, TOOLS)
            predicate = z3.And(
                *[translate(expr, ctx) for _, expr in checks],
                z3.Implies(translate(approval, ctx), ctx["approved"]),
            )
            constraints.append((rid, predicate))
    for tool, ids in sorted(grants.items()):
        solver = z3.Solver()
        solver.set(timeout=3000)
        solver.add(domains, known, ctx["tool"] == tool)
        markers = {}
        for index, (rid, predicate) in enumerate(constraints):
            marker = z3.Bool("rule_%d" % index)
            solver.assert_and_track(predicate, marker)
            markers[str(marker)] = rid
        status = solver.check()
        if status == z3.unknown:
            emit(
                "error",
                "verification_unknown",
                ids,
                "Z3 could not verify reachability of " + tool + ".",
            )
        elif status == z3.unsat:
            core = [markers[str(marker)] for marker in solver.unsat_core()]
            if tool in denials:
                emit(
                    "error",
                    "contradiction",
                    ids + denials[tool],
                    tool + " is both explicitly granted and denied. Remove or revise a rule.",
                )
            else:
                emit(
                    "error",
                    "deadlock",
                    ids + core,
                    "No feasible context permits " + tool + " under these combined rules.",
                )
    # Check the actual full runtime policy, including the explicit-grant default deny.
    if grants:
        checks, approval = lower({"controls": [r for _, r in rules], "default_deny": True}, TOOLS)
        full = z3.And(
            *[translate(expr, ctx) for _, expr in checks],
            z3.Implies(translate(approval, ctx), ctx["approved"]),
        )
        solver = z3.Solver()
        solver.set(timeout=3000)
        solver.add(domains, full)
        status = solver.check()
        if status == z3.unknown:
            emit(
                "error",
                "verification_unknown",
                list(grants.values())[0],
                "Z3 could not verify the complete policy.",
            )
        elif status == z3.unsat and not any(f["severity"] == "error" for f in findings):
            emit(
                "error",
                "deadlock",
                [rid for rid, _ in rules],
                "The complete policy has no permitted action.",
            )
    elif rules:
        emit(
            "warning",
            "deny_all",
            [rid for rid, _ in rules],
            "No explicit grants exist. The gateway will deny every tool until a grant is added.",
        )
    return findings

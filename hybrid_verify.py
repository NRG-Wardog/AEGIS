"""Z3 verification of the executable hybrid bundle (not of free-text intent)."""

from action_registry import TOOLS, canonical
from policy_contract import validate_control
from predicate_ir import lower
from formal_verify import _build_symbolic_context, _policy_formula
import z3

SOLVER_TIMEOUT_MS = 3000


def _finding(severity, kind, ids, message):
    return dict(severity=severity, kind=kind, rules=list(dict.fromkeys(ids)), message=message)


def _new_solver():
    solver = z3.Solver()
    solver.set(timeout=SOLVER_TIMEOUT_MS)
    return solver


def _index_rules(rules, ctx, findings):
    """Split rules into grants, denials and restriction predicates; report duplicates."""
    grants, denials, seen = {}, {}, {}
    constraints = []
    for rid, rule in rules:
        k, p = rule["kind"], rule["params"]
        key = canonical([k, p])
        if key in seen:
            message = "These rules are identical."
            findings.append(_finding("warning", "duplicate", [seen[key], rid], message))
        else:
            seen[key] = rid
        if k == "tool_allow":
            grants.setdefault(p["tool"], []).append(rid)
            continue
        if k == "tool_deny":
            denials.setdefault(p["tool"], []).append(rid)
        checks, approval = lower({"controls": [rule]}, TOOLS)
        constraints.append((rid, _policy_formula(checks, approval, ctx)))
    return grants, denials, constraints


def _grant_finding(tool, ids, denials, constraints, ctx, known, domains):
    """Why no context permits a granted tool under all restrictions, if none does."""
    solver = _new_solver()
    solver.add(domains, known, ctx["tool"] == tool)
    markers = {}
    for index, (rid, predicate) in enumerate(constraints):
        marker = z3.Bool("rule_%d" % index)
        solver.assert_and_track(predicate, marker)
        markers[str(marker)] = rid
    status = solver.check()
    if status == z3.unknown:
        message = "Z3 could not verify reachability of " + tool + "."
        return _finding("error", "verification_unknown", ids, message)
    if status != z3.unsat:
        return None
    core = [markers[str(marker)] for marker in solver.unsat_core()]
    if tool in denials:
        message = tool + " is both explicitly granted and denied. Remove or revise a rule."
        return _finding("error", "contradiction", ids + denials[tool], message)
    message = "No feasible context permits " + tool + " under these combined rules."
    return _finding("error", "deadlock", ids + core, message)


def _check_full_policy(rules, grants, ctx, domains, findings):
    """Check the actual full runtime policy, including the explicit-grant default deny."""
    checks, approval = lower({"controls": [r for _, r in rules], "default_deny": True}, TOOLS)
    full = _policy_formula(checks, approval, ctx)
    solver = _new_solver()
    solver.add(domains, full)
    status = solver.check()
    if status == z3.unknown:
        first_grant_ids = list(grants.values())[0]
        message = "Z3 could not verify the complete policy."
        findings.append(_finding("error", "verification_unknown", first_grant_ids, message))
    elif status == z3.unsat and not any(f["severity"] == "error" for f in findings):
        message = "The complete policy has no permitted action."
        findings.append(_finding("error", "deadlock", [rid for rid, _ in rules], message))


def verify_controls(rules):
    """Input: ordered (rule_id, validated control) pairs."""
    for _, rule in rules:
        validate_control(rule)
    findings = []
    ctx, known, domains, _ = _build_symbolic_context()
    grants, denials, constraints = _index_rules(rules, ctx, findings)
    for tool, ids in sorted(grants.items()):
        finding = _grant_finding(tool, ids, denials, constraints, ctx, known, domains)
        if finding is not None:
            findings.append(finding)
    if grants:
        _check_full_policy(rules, grants, ctx, domains, findings)
    elif rules:
        message = (
            "No explicit grants exist. The gateway will deny every tool until a grant is added."
        )
        findings.append(_finding("warning", "deny_all", [rid for rid, _ in rules], message))
    return findings

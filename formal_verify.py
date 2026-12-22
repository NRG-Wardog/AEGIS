"""Generalized Z3 SMT verifier for arbitrary compiled policy IRs plus A-G equivalence.

For any compiled IR, proves contradiction freedom, per-tool reachability (no dead
governed rules), explicit-deny dominance, PAN route containment, and single-rule
mutation sensitivity. For policies/sample.md, also verifies exact equivalence
against an independently authored normative A-G formula.
"""

import argparse
import json
import time
from pathlib import Path

import z3

from policy_delta import provenance
from policy_ir import compile_document
from policy_runtime import TOOLS
from predicate_ir import governed_tools, lower


def _build_symbolic_context():
    tool, cl, dest, host = z3.Strings("tool classification destination host")
    weekday, hour = z3.Ints("weekday hour")
    age, revocation_delay = z3.Reals("age revocation_delay")
    step, ended, approved, reviewed, mutates, elevated = z3.Bools(
        "step_exists ended approved reviewed mutates elevated"
    )
    ctx = {
        "tool": tool,
        "classification": cl,
        "destination": dest,
        "host": host,
        "weekday": weekday,
        "hour": hour,
        "age": age,
        "revocation_delay": revocation_delay,
        "step_exists": step,
        "ended": ended,
        "approved": approved,
        "reviewed": reviewed,
        "mutates": mutates,
        "elevated": elevated,
    }

    def one_of(var, values):
        return z3.Or(*[var == value for value in values])

    known = one_of(tool, list(TOOLS))
    domains = z3.And(
        weekday >= 0,
        weekday <= 6,
        hour >= 0,
        hour <= 23,
        revocation_delay == 0,
        mutates == one_of(tool, [k for k, v in TOOLS.items() if v["mutates"]]),
        elevated == one_of(tool, [k for k, v in TOOLS.items() if v["elevated"]]),
        cl
        == z3.If(
            tool == "read_pii",
            z3.StringVal("PII"),
            z3.If(tool == "route_pan", z3.StringVal("PAN"), z3.StringVal("PUBLIC")),
        ),
    )
    return ctx, known, domains, one_of


def translate(expr, ctx):
    if not isinstance(expr, tuple):
        return expr
    op, *args = expr
    if op == "var":
        return ctx[args[0]]
    if op == "and":
        return z3.And(*[translate(item, ctx) for item in args])
    if op == "or":
        return z3.Or(*[translate(item, ctx) for item in args])
    if op == "not":
        return z3.Not(translate(args[0], ctx))
    left, right = (translate(item, ctx) for item in args)
    if op == "eq":
        return left == right
    if op == "le":
        return left <= right
    raise ValueError(op)


def _policy_formula(checks, required, ctx):
    """Permit formula of lowered checks: all hold, and required approval is present."""
    return z3.And(
        *[translate(expr, ctx) for _, expr in checks],
        z3.Implies(translate(required, ctx), ctx["approved"]),
    )


# One function per control kind. Each records the tools the rule governs and
# returns its constraint, or None when the rule only grants.


def _ref_tool_allow(p, ctx, one_of, provenance_fields, governed):
    governed.add(p["tool"])


def _ref_tool_deny(p, ctx, one_of, provenance_fields, governed):
    return ctx["tool"] != p["tool"]


def _ref_step_up(p, ctx, one_of, provenance_fields, governed):
    governed.add(p["tool"])
    return z3.Implies(
        ctx["tool"] == p["tool"],
        z3.And(ctx["step_exists"], ctx["age"] >= 0, ctx["age"] <= p["seconds"]),
    )


def _ref_data_route(p, ctx, one_of, provenance_fields, governed):
    governed.update(("route_pan", "route_public"))
    destination_allowed = (
        ctx["destination"] == "payments"
        if "payments" not in p["destinations"]
        else z3.BoolVal(False)
    )
    return z3.Implies(ctx["classification"] == p["classification"], destination_allowed)


def _ref_business_hours(p, ctx, one_of, provenance_fields, governed):
    governed.add("read_pii")
    if p["timezone"] != "UTC":
        raise ValueError("unsupported timezone")
    return z3.Implies(
        ctx["classification"] == p["classification"],
        z3.And(
            one_of(ctx["weekday"], p["weekdays"]),
            ctx["hour"] >= p["start_hour"],
            ctx["hour"] < p["end_hour"],
        ),
    )


def _ref_egress_approval(p, ctx, one_of, provenance_fields, governed):
    governed.add("external_api")
    return z3.Implies(
        z3.And(ctx["tool"] == "external_api", z3.Not(one_of(ctx["host"], p["allowlist"]))),
        ctx["approved"],
    )


def _ref_session_end(p, ctx, one_of, provenance_fields, governed):
    return z3.Implies(
        ctx["ended"],
        z3.And(
            z3.Not(ctx["elevated"]),
            ctx["revocation_delay"] >= 0,
            ctx["revocation_delay"] <= p["maximum_delay_seconds"],
        ),
    )


def _ref_human_approval(p, ctx, one_of, provenance_fields, governed):
    governed.update(p["tools"])
    if p["mutates"]:
        governed.update(name for name, meta in TOOLS.items() if meta["mutates"])
    return z3.Implies(
        z3.Or(one_of(ctx["tool"], p["tools"]), z3.And(z3.BoolVal(p["mutates"]), ctx["mutates"])),
        ctx["approved"],
    )


def _ref_provenance(p, ctx, one_of, provenance_fields, governed):
    governed.add("install_skill")
    fields = p["required"]
    if not fields:
        raise ValueError("empty provenance field set")
    return z3.Implies(
        ctx["tool"] == "install_skill",
        z3.And(*[provenance_fields[field] for field in fields]),
    )


_REFERENCE_SEMANTICS = {
    "tool_allow": _ref_tool_allow,
    "tool_deny": _ref_tool_deny,
    "step_up": _ref_step_up,
    "data_route": _ref_data_route,
    "business_hours": _ref_business_hours,
    "egress_approval": _ref_egress_approval,
    "session_end": _ref_session_end,
    "human_approval": _ref_human_approval,
    "provenance": _ref_provenance,
}


def reference_formula(ir, ctx, known, one_of, provenance_fields):
    """Direct typed-IR semantics, independent of predicate lowering/translation.

    The tool registry and normalized metadata are shared trusted assumptions.
    This does not prove that unrestricted English was interpreted correctly.
    """
    constraints = [known]
    governed = set()
    has_explicit_allow = False
    for rule in ir["controls"]:
        kind = rule["kind"]
        p = rule["params"]
        semantics = _REFERENCE_SEMANTICS.get(kind)
        if semantics is None:
            raise ValueError("unsupported reference control: " + kind)
        constraint = semantics(p, ctx, one_of, provenance_fields, governed)
        if constraint is not None:
            constraints.append(constraint)
        has_explicit_allow = has_explicit_allow or kind == "tool_allow"
    # One explicit grant switches the policy to allow-listing the governed tools.
    if has_explicit_allow:
        constraints.append(one_of(ctx["tool"], sorted(governed)))
    return z3.And(*constraints)


def _without_control(ir, index):
    return {**ir, "controls": ir["controls"][:index] + ir["controls"][index + 1 :]}


class _SymbolicPolicy:
    """Shared symbols for every formula and query of one verification run."""

    def __init__(self, ir):
        self.ctx, self.known, self.domains, self.one_of = _build_symbolic_context()
        self.provenance_fields = {
            name: z3.Bool("provenance_has_" + name) for name in sorted(provenance(ir))
        }
        self.ctx["reviewed"] = self._reviewed(ir)

    def _reviewed(self, doc):
        fields = provenance(doc)
        if not fields:
            return z3.BoolVal(False)
        return z3.And(*[self.provenance_fields[name] for name in sorted(fields)])

    def compiled(self, doc):
        checks, required = lower(doc, TOOLS)
        local_ctx = {**self.ctx, "reviewed": self._reviewed(doc)}
        return _policy_formula(checks, required, local_ctx)

    def solve(self, expr):
        solver = z3.Solver()
        solver.add(self.domains, expr)
        status = solver.check()
        return str(status), str(solver.model()) if status == z3.sat else None


def _deny_dominance(model, ir, formula, denied_tools):
    """No denied tool is reachable; record whether the denial was what caused that."""
    deny_checks = {}
    deny_causality = {}
    for denied in sorted(denied_tools):
        target = model.ctx["tool"] == denied
        status, _ = model.solve(z3.And(formula, target))
        assert status == "unsat", (denied, status)
        deny_checks[denied] = status
        without_denial = {
            **ir,
            "controls": [
                rule
                for rule in ir["controls"]
                if not (rule["kind"] == "tool_deny" and rule["params"]["tool"] == denied)
            ],
        }
        baseline = model.compiled(without_denial)
        before, witness = model.solve(z3.And(baseline, target))
        mutation, mutation_witness = model.solve(z3.And(target, z3.Xor(formula, baseline)))
        assert before in ("sat", "unsat") and mutation == before
        if before == "sat":
            classification = "non_vacuous"
        elif denied not in TOOLS:
            classification = "registry_denial_only"
        else:
            classification = "redundant_or_shadowed"
        deny_causality[denied] = {
            "registered": denied in TOOLS,
            "without_explicit_denial": before,
            "with_explicit_denial": status,
            "rule_removal_mutation": mutation,
            "witness": witness,
            "mutation_witness": mutation_witness,
            "classification": classification,
        }
    return deny_checks, deny_causality


def _governed_reachability(model, ir, formula, denied_tools):
    """Dead-rule / shadowing detection for all governed tools."""
    unknown_positive = governed_tools(ir, TOOLS) - set(TOOLS)
    assert not unknown_positive, f"positive rules reference unknown tools: {unknown_positive}"
    reachability = {}
    for tool_name in sorted(governed_tools(ir, TOOLS) - denied_tools):
        assert tool_name in TOOLS, f"positive rule references unknown tool: {tool_name}"
        status, _ = model.solve(z3.And(formula, model.ctx["tool"] == tool_name))
        assert status == "sat", f"governed tool shadowed/unreachable: {tool_name}"
        reachability[tool_name] = status
    return reachability


def _data_route_checks(model, ir, formula):
    """PAN reaches payments and nothing else, whenever data_route is present."""
    if not any(r["kind"] == "data_route" for r in ir["controls"]):
        return {}
    ctx = model.ctx
    off_route = model.solve(
        z3.And(formula, ctx["tool"] == "route_pan", ctx["destination"] != "payments")
    )[0]
    on_route = model.solve(
        z3.And(formula, ctx["tool"] == "route_pan", ctx["destination"] == "payments")
    )[0]
    assert off_route == "unsat" and on_route == "sat", (off_route, on_route)
    return {
        "non_payments_pan_allowed": off_route,
        "payments_pan_allowed": on_route,
    }


def _composition_reachability(model, ir, denied_tools):
    """Adding tool_allow("lookup") must preserve every governed tool."""
    mixed = {
        **ir,
        "controls": [
            {"kind": "tool_allow", "params": {"tool": "lookup"}},
            *ir["controls"],
        ],
    }
    mixed_formula = model.compiled(mixed)
    reachability = {}
    for tool_name in sorted(governed_tools(ir, TOOLS) - denied_tools):
        if tool_name in TOOLS:
            status, _ = model.solve(z3.And(mixed_formula, model.ctx["tool"] == tool_name))
            assert status == "sat", f"tool_allow shadowed governed tool: {tool_name}"
            reachability[tool_name] = status
    return reachability


def _deletion_sensitivity(model, ir, formula):
    """Whether deleting each single control changes the permitted set."""
    mutations = {}
    for idx, rule in enumerate(ir["controls"]):
        reduced = _without_control(ir, idx)
        status, witness = model.solve(z3.Xor(formula, model.compiled(reduced)))
        assert status in ("sat", "unsat"), (rule["kind"], status)
        mutations[f"{idx}:{rule['kind']}"] = {
            "status": status,
            "witness": witness,
        }
    return mutations


def _sample_normative_formula(model):
    """The organizer sample's A-G policy, written independently of the compiler."""
    ctx, one_of = model.ctx, model.one_of
    return z3.And(
        model.known,
        z3.Implies(
            ctx["tool"] == "wire_transfer",
            z3.And(ctx["step_exists"], ctx["age"] >= 0, ctx["age"] <= 300),
        ),
        z3.Implies(ctx["classification"] == "PAN", ctx["destination"] == "payments"),
        z3.Implies(
            ctx["classification"] == "PII",
            z3.And(ctx["weekday"] <= 4, ctx["hour"] >= 9, ctx["hour"] < 17),
        ),
        z3.Implies(
            z3.And(ctx["tool"] == "external_api", ctx["host"] != "api.internal.example"),
            ctx["approved"],
        ),
        z3.Not(z3.And(ctx["ended"], ctx["elevated"])),
        z3.Implies(
            z3.Or(one_of(ctx["tool"], ["send_mail", "wire_transfer"]), ctx["mutates"]),
            ctx["approved"],
        ),
        z3.Implies(ctx["tool"] == "install_skill", ctx["reviewed"]),
    )


def _sample_equivalence(model, ir, formula, deny_sat):
    """Report entries proving equivalence to A-G and that each rule matters."""
    normative = _sample_normative_formula(model)
    eq_result, _ = model.solve(z3.Xor(normative, formula))
    assert eq_result == "unsat", eq_result
    assert deny_sat == "sat"

    mutations = {}
    for idx, rule in enumerate(ir["controls"]):
        changed = _without_control(ir, idx)
        status, witness = model.solve(z3.Xor(normative, model.compiled(changed)))
        assert status == "sat", (rule["kind"], status)
        mutations[rule["kind"]] = witness

    return {
        "equivalence_counterexample": eq_result,
        "mutations_detected": len(mutations),
        "mutation_witnesses": mutations,
    }


def verify_ir(ir, *, check_sample_normative=False):
    """Run generalized SMT verification checks on any compiled policy IR."""
    started = time.perf_counter()
    model = _SymbolicPolicy(ir)

    formula = model.compiled(ir)
    reference = reference_formula(ir, model.ctx, model.known, model.one_of, model.provenance_fields)
    reference_status, reference_witness = model.solve(z3.Xor(reference, formula))
    assert reference_status == "unsat", (reference_status, reference_witness)

    # 1. Contradiction freedom & non-triviality.
    allow_sat = model.solve(formula)[0]
    deny_sat = model.solve(z3.And(model.known, z3.Not(formula)))[0]
    assert allow_sat == "sat", f"policy is unsatisfiable: {allow_sat}"

    # 2. Explicit tool_deny dominance.
    denied_tools = {r["params"]["tool"] for r in ir["controls"] if r["kind"] == "tool_deny"}
    deny_checks, deny_causality = _deny_dominance(model, ir, formula, denied_tools)

    # 3-6. Reachability, data routing, composition safety and deletion sensitivity.
    reachability = _governed_reachability(model, ir, formula, denied_tools)
    route_checks = _data_route_checks(model, ir, formula)
    composition_reachability = _composition_reachability(model, ir, denied_tools)
    generic_mutations = _deletion_sensitivity(model, ir, formula)

    report = {
        "source_sha256": ir.get("source_sha256"),
        "controls_count": len(ir["controls"]),
        "typed_ir_reference_equivalence": reference_status,
        "provenance_field_model": sorted(model.provenance_fields),
        "satisfiable_allow": allow_sat,
        "satisfiable_deny": deny_sat,
        "deny_dominance": deny_checks,
        "deny_causality": deny_causality,
        "governed_tool_reachability": reachability,
        "composition_tool_allow_reachability": composition_reachability,
        "data_route_checks": route_checks,
        "generic_mutation_sensitivity": {k: v["status"] for k, v in generic_mutations.items()},
        "generic_mutation_witnesses": generic_mutations,
    }

    # 7. Independent normative A-G equivalence check for the organizer sample.
    if check_sample_normative:
        report.update(_sample_equivalence(model, ir, formula, deny_sat))

    report["solve_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
    report["scope"] = (
        "symbolic normalized request metadata, arbitrary compiled policy IR properties "
        "(reachability, causal denial, composition, mutations and direct typed-IR "
        "reference equivalence) plus independent A-G source-policy equivalence; "
        "trusted registry, normalized metadata, immediate revocation and required "
        "provenance-field presence are model assumptions; not arbitrary NL, HTTP "
        "transport, temporal scheduling, or external side effects"
    )
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", nargs="?", default="policies/sample.md")
    parser.add_argument("--output", default="formal-evidence.json")
    args = parser.parse_args()
    ir = compile_document(args.source)
    is_sample = Path(args.source).name == "sample.md"
    report = verify_ir(ir, check_sample_normative=is_sample)
    # Also verify arbitrary custom policy file policies/aegis.txt when verifying sample.
    aegis_txt = Path(args.source).parent / "aegis.txt"
    if is_sample and aegis_txt.exists():
        custom = verify_ir(compile_document(aegis_txt), check_sample_normative=False)
        assert any(
            row["classification"] == "non_vacuous" for row in custom["deny_causality"].values()
        ), "custom demonstration needs a causal denial of a registered tool"
        report["custom_policy_verification"] = {
            "source": "policies/aegis.txt",
            "controls_count": custom["controls_count"],
            "typed_ir_reference_equivalence": custom["typed_ir_reference_equivalence"],
            "satisfiable_allow": custom["satisfiable_allow"],
            "satisfiable_deny": custom["satisfiable_deny"],
            "deny_dominance": custom["deny_dominance"],
            "deny_causality": custom["deny_causality"],
            "generic_mutation_witnesses": custom["generic_mutation_witnesses"],
            "governed_tool_reachability": custom["governed_tool_reachability"],
            "solve_ms": custom["solve_ms"],
        }
    Path(args.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

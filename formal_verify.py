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


def verify_ir(ir, *, check_sample_normative=False):
    """Run generalized SMT verification checks on any compiled policy IR."""
    started = time.perf_counter()
    ctx, known, domains, one_of = _build_symbolic_context()

    def compiled(doc):
        checks, required = lower(doc, TOOLS)
        return z3.And(
            *[translate(expr, ctx) for _, expr in checks],
            z3.Implies(translate(required, ctx), ctx["approved"]),
        )

    def solve(expr):
        solver = z3.Solver()
        solver.add(domains, expr)
        status = solver.check()
        return str(status), str(solver.model()) if status == z3.sat else None

    formula = compiled(ir)

    # 1. Contradiction freedom & non-triviality.
    allow_sat = solve(formula)[0]
    deny_sat = solve(z3.And(known, z3.Not(formula)))[0]
    assert allow_sat == "sat", f"policy is unsatisfiable: {allow_sat}"

    # 2. Explicit tool_deny dominance.
    denied_tools = {
        r["params"]["tool"] for r in ir["controls"] if r["kind"] == "tool_deny"
    }
    deny_checks = {}
    deny_causality = {}
    for denied in sorted(denied_tools):
        target = ctx["tool"] == denied
        status, _ = solve(z3.And(formula, target))
        assert status == "unsat", (denied, status)
        deny_checks[denied] = status
        without_denial = {
            **ir,
            "controls": [
                rule
                for rule in ir["controls"]
                if not (
                    rule["kind"] == "tool_deny"
                    and rule["params"]["tool"] == denied
                )
            ],
        }
        baseline = compiled(without_denial)
        before, witness = solve(z3.And(baseline, target))
        mutation, mutation_witness = solve(z3.And(target, z3.Xor(formula, baseline)))
        assert before in ("sat", "unsat") and mutation == before
        deny_causality[denied] = {
            "registered": denied in TOOLS,
            "without_explicit_denial": before,
            "with_explicit_denial": status,
            "rule_removal_mutation": mutation,
            "witness": witness,
            "mutation_witness": mutation_witness,
            "classification": (
                "non_vacuous"
                if before == "sat"
                else "registry_denial_only"
                if denied not in TOOLS
                else "redundant_or_shadowed"
            ),
        }

    # 3. Per-tool reachability (dead-rule / shadowing detection) for all governed tools.
    reachability = {}
    for tool_name in sorted(governed_tools(ir, TOOLS) - denied_tools):
        assert tool_name in TOOLS, f"positive rule references unknown tool: {tool_name}"
        status, _ = solve(z3.And(formula, ctx["tool"] == tool_name))
        assert status == "sat", f"governed tool shadowed/unreachable: {tool_name}"
        reachability[tool_name] = status

    # 4. Data-route safety invariant (whenever data_route is present).
    route_checks = {}
    if any(r["kind"] == "data_route" for r in ir["controls"]):
        off_route = solve(
            z3.And(
                formula, ctx["tool"] == "route_pan", ctx["destination"] != "payments"
            )
        )[0]
        on_route = solve(
            z3.And(
                formula, ctx["tool"] == "route_pan", ctx["destination"] == "payments"
            )
        )[0]
        assert off_route == "unsat" and on_route == "sat", (off_route, on_route)
        route_checks = {
            "non_payments_pan_allowed": off_route,
            "payments_pan_allowed": on_route,
        }

    # 5. Composition safety: adding tool_allow("lookup") preserves governed tools.
    mixed = {
        **ir,
        "controls": [
            {"kind": "tool_allow", "params": {"tool": "lookup"}},
            *ir["controls"],
        ],
    }
    mixed_formula = compiled(mixed)
    composition_reachability = {}
    for tool_name in sorted(governed_tools(ir, TOOLS) - denied_tools):
        if tool_name in TOOLS:
            status, _ = solve(z3.And(mixed_formula, ctx["tool"] == tool_name))
            assert status == "sat", f"tool_allow shadowed governed tool: {tool_name}"
            composition_reachability[tool_name] = status

    # 6. Single-rule deletion sensitivity across all controls in the IR.
    generic_mutations = {}
    for idx, rule in enumerate(ir["controls"]):
        reduced = {**ir, "controls": ir["controls"][:idx] + ir["controls"][idx + 1 :]}
        status, model = solve(z3.Xor(formula, compiled(reduced)))
        assert status in ("sat", "unsat"), (rule["kind"], status)
        generic_mutations[f"{idx}:{rule['kind']}"] = {
            "status": status,
            "witness": model,
        }

    report = {
        "source_sha256": ir.get("source_sha256"),
        "controls_count": len(ir["controls"]),
        "satisfiable_allow": allow_sat,
        "satisfiable_deny": deny_sat,
        "deny_dominance": deny_checks,
        "deny_causality": deny_causality,
        "governed_tool_reachability": reachability,
        "composition_tool_allow_reachability": composition_reachability,
        "data_route_checks": route_checks,
        "generic_mutation_sensitivity": {
            k: v["status"] for k, v in generic_mutations.items()
        },
        "generic_mutation_witnesses": generic_mutations,
    }

    # 7. Independent normative A-G equivalence check for the organizer sample.
    if check_sample_normative:
        normative = z3.And(
            known,
            z3.Implies(
                ctx["tool"] == "wire_transfer",
                z3.And(ctx["step_exists"], ctx["age"] >= 0, ctx["age"] <= 300),
            ),
            z3.Implies(
                ctx["classification"] == "PAN", ctx["destination"] == "payments"
            ),
            z3.Implies(
                ctx["classification"] == "PII",
                z3.And(ctx["weekday"] <= 4, ctx["hour"] >= 9, ctx["hour"] < 17),
            ),
            z3.Implies(
                z3.And(
                    ctx["tool"] == "external_api", ctx["host"] != "api.internal.example"
                ),
                ctx["approved"],
            ),
            z3.Not(z3.And(ctx["ended"], ctx["elevated"])),
            z3.Implies(
                z3.Or(
                    one_of(ctx["tool"], ["send_mail", "wire_transfer"]), ctx["mutates"]
                ),
                ctx["approved"],
            ),
            z3.Implies(ctx["tool"] == "install_skill", ctx["reviewed"]),
        )
        eq_result, _ = solve(z3.Xor(normative, formula))
        assert eq_result == "unsat", eq_result
        assert deny_sat == "sat"

        mutations = {}
        for idx, rule in enumerate(ir["controls"]):
            changed = {
                **ir,
                "controls": ir["controls"][:idx] + ir["controls"][idx + 1 :],
            }
            status, model = solve(z3.Xor(normative, compiled(changed)))
            assert status == "sat", (rule["kind"], status)
            mutations[rule["kind"]] = model

        report["equivalence_counterexample"] = eq_result
        report["mutations_detected"] = len(mutations)
        report["mutation_witnesses"] = mutations

    report["solve_ms"] = round((time.perf_counter() - started) * 1000.0, 2)
    report["scope"] = (
        "symbolic normalized request metadata, arbitrary compiled policy IR properties "
        "(reachability, deny dominance, composition, mutations) plus independent A-G "
        "equivalence for policies/sample.md; UTC half-open [09:00, 17:00) business hours; "
        "not arbitrary NL, HTTP transport, or external side effects"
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
            row["classification"] == "non_vacuous"
            for row in custom["deny_causality"].values()
        ), "custom demonstration needs a causal denial of a registered tool"
        report["custom_policy_verification"] = {
            "source": "policies/aegis.txt",
            "controls_count": custom["controls_count"],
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

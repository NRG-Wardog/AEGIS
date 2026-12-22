"""Symbolic permission-set comparison between two compiled policy revisions.

The model is the normalized request domain of formal_verify.py, not a proof of
English intent, dispatch effects, or temporal revocation. Unknown solver results
are errors. The comparison uses shared symbolic inputs and provenance fields.
"""

import argparse
import json
from pathlib import Path

from policy_ir import compile_document
from policy_runtime import TOOLS
from predicate_ir import lower

SOLVER_TIMEOUT_MS = 10000
SORTS = {
    "String": ("tool", "classification", "destination", "host"),
    "Int": ("weekday", "hour"),
    "Real": ("age", "revocation_delay"),
    "Bool": ("step_exists", "ended", "approved", "mutates", "elevated"),
}


def app(op, *args):
    if op in ("and", "or"):
        if not args:
            return "true" if op == "and" else "false"
        if len(args) == 1:
            return args[0]
    return "(" + op + " " + " ".join(args) + ")"


def literal(value):
    if type(value) is bool:
        return str(value).lower()
    if type(value) is int:
        return str(value) if value >= 0 else f"(- {-value})"
    if isinstance(value, str):
        escaped = "".join(
            '""' if c == '"' else f"\\u{{{ord(c):x}}}" if c == "\\" or not 32 <= ord(c) < 127 else c
            for c in value
        )
        return '"' + escaped + '"'
    raise ValueError("unsupported literal")


def equals(name, value):
    return app("=", name, literal(value))


def member(name, values):
    return app("or", *(equals(name, value) for value in sorted(values)))


def provenance(ir):
    return {
        field
        for rule in ir["controls"]
        if rule["kind"] == "provenance"
        for field in rule["params"]["required"]
    }


def query_basis(old, new):
    names = {
        field: f"prov_{i}" for i, field in enumerate(sorted(provenance(old) | provenance(new)))
    }
    variables = {name for group in SORTS.values() for name in group}
    decl = [f"(declare-const {name} {sort})" for sort, group in SORTS.items() for name in group]
    decl.extend(f"(declare-const {name} Bool)" for name in names.values())
    domain = app(
        "and",
        "(>= weekday 0)",
        "(<= weekday 6)",
        "(>= hour 0)",
        "(<= hour 23)",
        "(= revocation_delay 0)",
        member("tool", TOOLS),
        app("=", "mutates", member("tool", [k for k, v in TOOLS.items() if v["mutates"]])),
        app("=", "elevated", member("tool", [k for k, v in TOOLS.items() if v["elevated"]])),
        '(= classification (ite (= tool "read_pii") "PII" (ite (= tool "route_pan") "PAN" "PUBLIC")))',
    )

    def formula(ir):
        reviewed = (
            app("and", *(names[field] for field in sorted(provenance(ir))))
            if provenance(ir)
            else "false"
        )

        def translate(expr):
            if not isinstance(expr, tuple):
                return literal(expr)
            op, *args = expr
            if op == "var":
                if args[0] == "reviewed":
                    return reviewed
                if args[0] not in variables:
                    raise ValueError("unsupported symbolic variable")
                return args[0]
            if op not in ("eq", "le", "and", "or", "not"):
                raise ValueError("unsupported symbolic operator")
            return app({"eq": "=", "le": "<="}.get(op, op), *map(translate, args))

        checks, approval = lower(ir, TOOLS)
        return app(
            "and",
            *(translate(expr) for _, expr in checks),
            app("=>", translate(approval), "approved"),
        )

    return "\n".join(decl) + "\n(assert " + domain + ")\n", formula(old), formula(new), names


def pinned_solve(query):
    import z3

    solver = z3.Solver()
    solver.set(timeout=SOLVER_TIMEOUT_MS)
    solver.from_string(query)
    status = solver.check()
    return str(status), str(solver.model()) if status == z3.sat else None


def _classify_change(expanded, restricted):
    if expanded and restricted:
        return "mixed"
    if expanded:
        return "expansion"
    return "restriction" if restricted else "equivalent"


def compare(old, new, solve=pinned_solve):
    basis, a, b, names = query_basis(old, new)
    outcomes = {}
    for tool in sorted(TOOLS):
        row = {}
        for direction, left, right in (("expanded", b, a), ("restricted", a, b)):
            expr = app("and", equals("tool", tool), left, app("not", right))
            status, witness = solve(basis + "(assert " + expr + ")\n")
            if status not in ("sat", "unsat") or (status == "sat" and not witness):
                raise RuntimeError(f"inconclusive policy comparison: {tool} {direction} {status}")
            row[direction] = {"status": status, "witness": witness}
        outcomes[tool] = row
    expanded = [tool for tool, row in outcomes.items() if row["expanded"]["status"] == "sat"]
    restricted = [tool for tool, row in outcomes.items() if row["restricted"]["status"] == "sat"]
    return {
        "old_source_sha256": old.get("source_sha256"),
        "new_source_sha256": new.get("source_sha256"),
        "classification": _classify_change(expanded, restricted),
        "expanded_tools": expanded,
        "restricted_tools": restricted,
        "provenance_symbols": names,
        "tools": outcomes,
        "scope": "normalized request model; same registry, shared context, immediate revocation; Policy H and temporal effects excluded",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old")
    parser.add_argument("new")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--require-no-expansion", action="store_true")
    args = parser.parse_args()
    report = compare(compile_document(args.old), compile_document(args.new))
    raw = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(raw, encoding="utf-8", newline="\n")
    print(raw, end="")
    return 2 if args.require_no_expansion and report["expanded_tools"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

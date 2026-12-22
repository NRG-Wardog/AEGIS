"""Z3 evidence for the visual demo: models, unsat cores, ranges and boundary probes.

Query order and report key order are part of the console's observable output.
"""

import re
import time

import z3

from generic_policy import decide
from generic_smt import model_for, model_string
from schema_tree import layout

SOLVER_TIMEOUT_MS = 3000
SMT2_DISPLAY_LIMIT = 12000
EXTREMES = (("min", "minimize"), ("max", "maximize"))


def deep_analyze(registry, rules, probes=None):
    """Every value here comes from a real z3 query over the compiled rules.

    ``rules`` is a list of (rule id, typed IR params, source, summary).
    """
    pairs = [(rid, params) for rid, params, _, _ in rules]
    meta = {rid: (source, summary) for rid, _, source, summary in rules}
    actions = {}
    report = {
        "rules": [rid for rid, *_ in rules],
        "probes": probes or [],
        "solver": z3.get_version_string(),
        "actions": actions,
    }
    for action in sorted({params["action"] for _, params in pairs}):
        actions[action] = _analyze_action(registry, action, pairs, meta, probes)
    return report


def _analyze_action(registry, action, pairs, meta, probes):
    solver, symbols, permit, grants, restrictions, denials, local = model_for(
        registry, action, pairs
    )
    ordered_symbols = sorted(symbols.items())
    entry = {
        "rules": [rid for rid, _, _ in local],
        "grants": [rid for rid, _ in grants],
        "restrictions": [rid for rid, _ in restrictions],
        "denials": [rid for rid, _ in denials],
        "effects": {rid: rule["effect"] for rid, rule, _ in local},
        "sources": {rid: meta.get(rid, ("", ""))[0] for rid, _, _ in local},
        "summaries": {rid: meta.get(rid, ("", ""))[1] for rid, _, _ in local},
        "conditions": {rid: _readable(predicate) for rid, _, predicate in local},
        "symbols": {str(symbol): name for name, symbol in ordered_symbols},
    }
    base = solver.assertions()

    domain, entry["domain_time_ms"] = _timed(solver.check)
    entry["domain"] = str(domain)
    if domain == z3.sat:
        entry["domain_model"] = _read_model(solver.model(), ordered_symbols)

    permit_solver = _solver(base)
    status, entry["permit_time_ms"] = _timed(lambda: permit_solver.check(permit))
    entry["permit"] = str(status)
    if status == z3.sat:
        entry["model"] = _read_model(permit_solver.model(), ordered_symbols)

    _add_unsat_core(entry, base, grants, restrictions, denials)
    entry["smt2"] = _smt2_listing(base, grants, restrictions, denials)

    numeric = _numeric_arguments(ordered_symbols)
    entry["ranges"] = {name: _bounds(base, permit, symbol) for name, symbol in numeric}
    # Per-rule numeric envelopes make an empty intersection visible.
    entry["rule_ranges"] = {
        rid: {name: _bounds(base, predicate, symbol) for name, symbol in numeric}
        for rid, predicate in grants
    }
    entry["reachable"] = {rid: _reachability(base, predicate, permit) for rid, predicate in grants}
    entry["redundant"] = _redundant_rules(registry, action, pairs, local, base, permit)

    entry["boundaries"] = []
    if status == z3.sat and entry.get("model"):
        entry["boundaries"] = _boundary_decisions(registry, action, pairs, entry, probes)
    entry["solver_time_ms"] = round(
        entry["domain_time_ms"] + entry["permit_time_ms"] + entry["core_time_ms"], 2
    )
    return entry


def _solver(constraints, factory=z3.Solver):
    solver = factory()
    solver.set(timeout=SOLVER_TIMEOUT_MS)
    for constraint in constraints:
        solver.add(constraint)
    return solver


def _timed(check):
    started = time.perf_counter()
    outcome = check()
    return outcome, round((time.perf_counter() - started) * 1000, 2)


def _read_value(model, symbol):
    value = model.eval(symbol, model_completion=True)
    if z3.is_bool(symbol):
        return z3.is_true(value)
    if z3.is_int(symbol):
        return value.as_long()
    if z3.is_real(symbol):
        return value.numerator_as_long() / value.denominator_as_long()
    return model_string(model, value)


def _read_model(model, ordered_symbols):
    return {name: _read_value(model, symbol) for name, symbol in ordered_symbols}


def _readable(value):
    # z3.And() with no arguments prints the malformed token ``and``.
    # An empty conjunction is true, so normalise that bare token only.
    text = value.sexpr() if hasattr(value, "sexpr") else str(value)
    return re.sub(r"(?<![\w(])and(?![\w])", "true", text)


def _add_unsat_core(entry, base, grants, restrictions, denials):
    """A named unsat core.

    Selectors keep the grant disjunction exact while letting Z3 name the
    individual grant that is blocked.
    """
    core = _solver(base)
    for rid, predicate in restrictions:
        core.assert_and_track(predicate, "restrict:" + rid)
    for rid, predicate in denials:
        core.assert_and_track(z3.Not(predicate), "deny:" + rid)
    selectors = []
    for rid, predicate in grants:
        selector = z3.Bool("select:" + rid)
        selectors.append(selector)
        core.assert_and_track(z3.Implies(selector, predicate), "grant:" + rid)
    core.add(z3.Or(*selectors) if selectors else z3.BoolVal(False))
    status, entry["core_time_ms"] = _timed(core.check)
    entry["core_status"] = str(status)
    if status == z3.unsat:
        labels = sorted(str(item) for item in core.unsat_core())
        entry["core_labels"] = labels
        entry["core"] = labels


def _smt2_listing(base, grants, restrictions, denials):
    """The constraints as SMT-LIB text; only built for display, never checked."""
    display = z3.Solver()
    for constraint in base:
        display.add(constraint)
    for rid, predicate in restrictions:
        display.assert_and_track(predicate, "restrict:" + rid)
    for rid, predicate in denials:
        display.assert_and_track(z3.Not(predicate), "deny:" + rid)
    display.assert_and_track(
        z3.Or(*[p for _, p in grants]) if grants else z3.BoolVal(False), "grants"
    )
    return _readable(display.sexpr())[:SMT2_DISPLAY_LIMIT]


def _numeric_arguments(ordered_symbols):
    """Top-level integer arguments, the only fields shown as intervals."""
    return [
        (name, symbol)
        for name, symbol in ordered_symbols
        if z3.is_int(symbol) and name.startswith("arg.") and "." not in name[4:]
    ]


def _bounds(base, predicate, symbol):
    bounds = {}
    for label, method in EXTREMES:
        optimizer = _solver(base, z3.Optimize)
        optimizer.add(predicate)
        handle = getattr(optimizer, method)(symbol)
        outcome = optimizer.check()
        bounds[label] = None
        if outcome == z3.sat:
            bound = optimizer.lower(handle) if label == "min" else optimizer.upper(handle)
            try:
                bounds[label] = bound.as_long()
            except Exception:
                pass  # unbounded: z3 reports infinity, which has no integer value
        bounds[label + "_status"] = str(outcome)
    return bounds


def _reachability(base, predicate, permit):
    check = _solver(base)
    check.add(predicate, permit)
    return str(check.check())


def _redundant_rules(registry, action, pairs, local, base, permit):
    """Rules whose removal leaves the permit formula equivalent (XOR is unsat)."""
    redundant = []
    for rid, _, _ in local:
        remaining = [(other, rule) for other, rule in pairs if other != rid]
        if not any(rule["action"] == action for _, rule in remaining):
            continue
        _, _, other_permit, *_ = model_for(registry, action, remaining)
        check = _solver(base)
        check.add(z3.Xor(permit, other_permit))
        if check.check() == z3.unsat:
            redundant.append(rid)
    return redundant


def _boundary_decisions(registry, action, pairs, entry, probes):
    """Ask the typed-IR evaluator, not Z3, what happens at each numeric edge."""
    plan = layout(registry, action)
    try:
        args, context = plan.rebuild(entry["model"])
    except Exception:
        return []
    if args is None:
        return []
    decisions = []
    for field_name, bounds in entry["ranges"].items():
        highest = bounds.get("max")
        values = probes or ([] if highest is None else [highest, highest + 1])
        for boundary in values:
            probe = dict(args)
            probe[field_name[4:]] = boundary
            try:
                allowed, reason = decide(registry, pairs, action, probe, context)
            except Exception as exc:
                allowed, reason = None, type(exc).__name__ + ": " + str(exc)
            decisions.append(
                {"field": field_name, "value": boundary, "allowed": allowed, "reason": reason}
            )
    return decisions

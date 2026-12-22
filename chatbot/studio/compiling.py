"""/api/compile: compile the document, derive review scenarios and issue a review token."""

from llm import FIXED_MESSAGES

from .authority import active_deployment, active_version, public_verifier, shared_authority
from .reviews import store_review
from .validation import check_answers, check_choices, check_document


def compile_policy(server, author: str, body: dict, banking_compiler) -> dict:
    """banking_compiler is adapter.compile_document, used when no action registry is configured."""
    document = check_document(body)
    answers, choices = check_answers(body), check_choices(body)
    real = server.settings.compiler_mode == "real"
    # One lock around compilation and analysis: they share one Z3 context.
    with server.compiler_lock:
        candidate, registry, catalog_changes, active = None, server.registry, None, None
        if server.manifest_path:
            candidate, registry, active, catalog_changes = _candidate_catalog(server)
        baseline = active_version(server)
        if server.registry is not None:
            result = _compile_generic(server, registry, document, answers, choices)
        else:
            result = banking_compiler(document, answers, choices)
        scenarios, catalog_gates = [], None
        if real and result["document_status"] == "ready":
            scenarios, catalog_gates = _analyse(
                server, registry, result, baseline, (active, candidate, catalog_changes)
            )
    token = None
    if real and result["document_status"] == "ready":
        token = store_review(
            server,
            document=document,
            result=result,
            scenarios=scenarios,
            baseline=baseline,
            registry=registry,
            deployment=candidate,
            catalog_gates=catalog_gates,
            author=author,
        )
    # Status is security-relevant; do not let model prose imply approval.
    if real:
        message = FIXED_MESSAGES[result["document_status"]]
    else:
        message = server.llm.message(result["document_status"])
    return {
        "result": result,
        "review_token": token,
        "scenarios": scenarios,
        "llm_status": server.llm.availability,
        "baseline_version": baseline,
        "catalog_changes": catalog_changes,
        "catalog_gates": catalog_gates,
        "confirmation_required": real,
        "message": message,
    }


def _candidate_catalog(server):
    """(candidate manifest, its registry, active manifest, changes between the manifests)."""
    from dynamic_catalog import load_manifest, validate_manifest, changes

    candidate = load_manifest(server.manifest_path)
    registry = validate_manifest(candidate)
    active = active_deployment(server)
    return candidate, registry, active, changes(active, candidate)


def _compile_generic(server, registry, document, answers, choices):
    from adapter import generic, check_response
    from adapter.types import failure

    try:
        return check_response(
            generic.compile_document(document, registry, answers, choices, server.llm)
        ) or failure(document)
    except (ValueError, TypeError, KeyError, RuntimeError):
        return failure(document)


# --- analysis of a ready policy in real mode -------------------------------------------


def _finding(severity, kind, rules, message):
    return {"severity": severity, "kind": kind, "rules": rules, "message": message}


def _rule_ids(result):
    return [r["id"] for r in result["rules"]]


def _previous_rules(server, registry, baseline):
    """Active rules comparable with the registry; None when the catalog or format differs."""
    from generic_store import previous_rules
    from action_registry import sha

    verifier = public_verifier(server)
    shared = shared_authority(server)
    if shared is None:
        return previous_rules(server.policy_db, registry, baseline, verifier)
    if not baseline:
        return []
    payload = shared.active_bundle()["payload"]
    return payload["rules"] if payload.get("registry_sha256") == sha(registry) else None


def _catalog_changed(changes) -> bool:
    return bool(
        changes
        and (
            changes["added"]
            or changes["removed"]
            or changes["changed"]
            or changes.get("renamed")
            or changes["context_changed"]
        )
    )


def _expansion_gates(catalog_diff, previous, typed, old_registry, new_registry):
    """Per-action check that the catalog change does not silently widen privileges."""
    from policy_evolution import expansion_gate

    gates = {
        action: expansion_gate(
            action,
            catalog_diff,
            previous,
            typed,
            old_registry=old_registry,
            new_registry=new_registry,
        )
        for action in sorted({rule["action"] for _, rule in typed})
    }
    return {
        "available": True,
        "allowed": all(g["allowed"] for g in gates.values()),
        "blocked": sorted(a for a, g in gates.items() if g["status"] == "blocked"),
        "expansion": sorted(
            a for a, g in gates.items() if g["status"] in ("expansion_witness", "inconclusive")
        ),
        "gates": gates,
    }


def _no_baseline_gates():
    return {
        "available": False,
        "allowed": False,
        "blocked": [],
        "expansion": [],
        "reason": "no compatible baseline for expansion analysis",
    }


def _evolution_finding(changes, gates, affected):
    return _finding(
        "error" if gates["blocked"] else "warning",
        "catalog_evolution",
        affected,
        "Catalog evolution: "
        + str(changes.get("classification", "unknown"))
        + ". Affected rules: "
        + (", ".join(affected) or "none")
        + ". Blocked actions: "
        + (", ".join(gates["blocked"]) or "none")
        + ". Possible expansion: "
        + (", ".join(gates["expansion"]) or "none")
        + ".",
    )


def _analyse(server, registry, result, baseline, catalog):
    """Derive review scenarios and catalog gates, adding findings to result.

    Returns (scenarios, catalog_gates). On a verification failure the result is
    marked incomplete and whatever was derived before the failure is returned.
    """
    from policy_scenarios import generate_scenarios

    active, candidate, catalog_changes = catalog
    scenarios, catalog_gates = [], None
    try:
        previous = None
        if server.registry is not None:
            from generic_smt import scenarios as generic_scenarios

            previous = _previous_rules(server, registry, baseline)
            if previous is None:
                result["policy_findings"].append(
                    _finding(
                        "warning",
                        "schema_change",
                        _rule_ids(result),
                        "Previous catalog or policy format differs; exact privilege delta cannot be computed. Review every scenario.",
                    )
                )
            scenarios = generic_scenarios(
                registry,
                [(r["id"], r["result"]["ir"]["params"]) for r in result["rules"]],
                previous=previous,
            )
        else:
            scenarios = generate_scenarios([(r["id"], r["result"]["ir"]) for r in result["rules"]])
        if not scenarios:
            raise ValueError("no scenario witnesses")
        # The first publication has no baseline to expand from; it is
        # an explicit full review, not a catalog evolution.
        if _catalog_changed(catalog_changes) and baseline:
            from dynamic_catalog import validate_manifest
            from policy_evolution import affected_rules, diff_manifests

            typed = [
                (r["id"], r["result"]["ir"]["params"])
                for r in result["rules"]
                if r["result"]["status"] == "ok"
            ]
            affected = []
            if active is not None and previous is not None:
                old_registry = validate_manifest(active)
                catalog_diff = diff_manifests(active, candidate)
                catalog_gates = _expansion_gates(
                    catalog_diff, previous, typed, old_registry, registry
                )
                affected = affected_rules(typed, catalog_diff).get("affected_ids", [])
            else:
                catalog_gates = _no_baseline_gates()
            result["policy_findings"].append(
                _evolution_finding(catalog_changes, catalog_gates, affected)
            )
    except (ValueError, RuntimeError):
        result["document_status"] = "incomplete"
        result["policy_findings"].append(
            _finding(
                "error",
                "scenario_verification",
                _rule_ids(result),
                "Could not verify executable policy scenarios. No activation is possible.",
            )
        )
    return scenarios, catalog_gates

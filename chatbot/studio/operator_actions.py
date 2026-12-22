"""Operator POSTs (generic mode only): history, simulation, pause and pending approvals."""

from contextlib import contextmanager

from .authority import public_verifier, shared_authority
from .web import BadRequest


@contextmanager
def _admitted_policy(server, shared):
    """(version, registry, rules) of the active policy, held for the duration of the block."""
    verifier = public_verifier(server)
    if shared is not None:
        with shared.admission() as (version, registry, rules, _):
            yield version, registry, rules
    elif server.manifest_path:
        from dynamic_store import DynamicLive

        with DynamicLive(server.policy_db, verifier).admission() as (version, registry, rules, _):
            yield version, registry, rules
    else:
        from generic_store import GenericLive

        live = GenericLive(server.policy_db, verifier=verifier)
        with live.admission(server.registry) as (version, rules):
            yield version, server.registry, rules


def _load_history(server, shared, body):
    from generic_policy import need
    from generic_store import revision_document

    need(set(body) == {"version"}, "invalid request")
    if shared is not None:
        document = shared.revision_document(body["version"])
    else:
        document = revision_document(server.policy_db, body["version"], public_verifier(server))
    return {"document": document, "version": body["version"]}


def _simulate(server, shared, body):
    from generic_policy import decide, need

    need(set(body) == {"action", "args", "context"}, "invalid simulation")
    with _admitted_policy(server, shared) as (version, registry, rules):
        allowed, reason = decide(registry, rules, body["action"], body["args"], body["context"])
    return {
        "outcome": "ALLOW" if allowed else "DENY",
        "reason": reason,
        "policy_version": version,
        "simulation_only": True,
    }


def _set_pause(server, shared, body):
    from generic_policy import need

    need(set(body) == {"paused", "revision", "reason"}, "invalid control request")
    control = shared if shared is not None else server.operations
    return control.set_pause(body["paused"], body["revision"], server.author_name, body["reason"])


def _review_request(server, shared, body):
    from generic_policy import decide, need

    need(set(body) == {"id", "version", "approve"}, "invalid review")
    if shared is not None:
        return shared.review(body["id"], body["version"], server.author_name, body["approve"])
    with _admitted_policy(server, shared) as (version, registry, rules):
        need(version == body["version"], "policy changed")

        def check(subject, action, args, snapshot):
            fields = registry["context"]
            context = {k: v for k, v in snapshot.items() if k in fields}
            if "subject" in fields:
                context["subject"] = subject
            if "request_approved" in fields:
                context["request_approved"] = True
            return decide(registry, rules, action, args, context)[0]

        result = server.operations.review(
            body["id"],
            version,
            server.author_name,
            body["approve"],
            check,
            with_context=True,
        )
    return result


OPERATOR_ACTIONS = {
    "/api/history/load": _load_history,
    "/api/simulate": _simulate,
    "/api/operations/pause": _set_pause,
    "/api/operations/review": _review_request,
}
# These also need an operator-control store.
CONTROL_PATHS = ("/api/operations/pause", "/api/operations/review")


def run_operator_action(server, path, body, respond) -> None:
    """respond is called with the payload while action errors still map to 409."""
    if server.registry is None:
        raise BadRequest(404, "generic mode required")
    shared = shared_authority(server)
    try:
        if path in CONTROL_PATHS and server.operations is None and shared is None:
            raise BadRequest(404, "operator control not configured")
        respond(OPERATOR_ACTIONS[path](server, shared, body))
    except (ValueError, TypeError, KeyError) as exc:
        raise BadRequest(409, "Operation rejected: " + str(exc)) from None

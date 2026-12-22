"""/api/confirm: who may approve a reviewed policy, and publishing it."""

from .web import BadRequest


def require_independent_approval(server, review, approver: str) -> None:
    directory = getattr(server, "studio_users", None)
    if (
        directory is not None
        and directory["require_independent_approval"]
        and review.author == approver
    ):
        raise BadRequest(403, "independent approval required: another principal must confirm")


def check_catalog_gates(review, body) -> None:
    gates = review.catalog_gates
    if gates is None:
        return
    if gates.get("blocked"):
        raise BadRequest(
            409, "Catalog change blocks activation for: " + ", ".join(gates["blocked"])
        )
    if not gates.get("allowed") and body.get("acknowledged_expansion") is not True:
        raise BadRequest(400, "Explicit privilege-expansion review required")


def _require_catalog_review(body) -> None:
    if body.get("acknowledged_catalog") is not True:
        raise BadRequest(400, "Explicit catalog review required")


def publish_shared(server, shared, review, body) -> dict:
    """Install a signed bundle in the PostgreSQL authority."""
    if review.deployment is None:
        raise BadRequest(409, "shared authority requires a deployment manifest")
    _require_catalog_review(body)
    if review.baseline != shared.status()["version"]:
        raise BadRequest(409, "Shared policy changed; compile and review again")
    from generic_store import build_payload, signed_bundle

    try:
        payload = build_payload(
            review.document,
            review.result,
            review.registry,
            review.scenarios,
            body["expectations"],
            author=server.author_name,
            deployment=review.deployment,
            signer=server.policy_signer,
        )
        bundle = signed_bundle(
            payload,
            review.baseline + 1,
            review.baseline,
            review.registry,
            server.policy_signer,
        )
        version = shared.install(bundle)
    except ValueError as exc:
        raise BadRequest(409, "Shared publication rejected: " + str(exc)) from None
    return {
        "policy_version": version,
        "authority": "postgresql",
        "message": "Approved policy installed in the shared PostgreSQL authority.",
    }


def _publish_generic(server, review, body) -> int:
    from generic_store import publish

    if server.manifest_path:
        from dynamic_catalog import load_manifest

        _require_catalog_review(body)
        if load_manifest(server.manifest_path) != review.deployment:
            raise BadRequest(409, "Action catalog changed; compile and review again")
    return publish(
        server.policy_db,
        review.document,
        review.result,
        review.registry,
        review.scenarios,
        body["expectations"],
        expected_version=review.baseline,
        signer=server.policy_signer,
        author=server.author_name,
        deployment=review.deployment,
    )


def _publish_banking(server, review, body) -> int:
    from policy_store import publish

    return publish(
        server.policy_db,
        review.document,
        review.result,
        scenarios=review.scenarios,
        expectations=body["expectations"],
        expected_version=review.baseline,
    )


def publish_local(server, review, body) -> dict:
    """Save the policy as the next version in the local SQLite store."""
    publish = _publish_generic if server.registry is not None else _publish_banking
    return {
        "policy_version": publish(server, review, body),
        "authority": "sqlite",
        "message": "Approved policy saved. The DB-backed gateway checks the active version at each new admission.",
    }

"""What GET serves: one payload builder per API route, plus the static files."""

import sqlite3
from pathlib import Path
from typing import Callable, NamedTuple

import roles
from policy_custody import read_revision

from .authority import active_deployment, active_version, public_verifier, shared_authority
from .web import BadRequest

BASE_DIR = Path(__file__).resolve().parents[1]
STATIC_DIR = BASE_DIR / "static"
TEXT_PLAIN = "text/plain; charset=utf-8"
SAMPLE_PATH = "/samples/bank-policy.txt"
STATIC_FILES = {  # fixed allowlist: URL path -> (file, content type)
    "/": (STATIC_DIR / "index.html", "text/html; charset=utf-8"),
    "/index.html": (STATIC_DIR / "index.html", "text/html; charset=utf-8"),
    "/styles.css": (STATIC_DIR / "styles.css", "text/css; charset=utf-8"),
    "/app.js": (STATIC_DIR / "app.js", "text/javascript; charset=utf-8"),
    SAMPLE_PATH: (BASE_DIR / "samples" / "bank-policy.txt", TEXT_PLAIN),
}
NO_CATALOG = "No valid signed catalog available"


def static_content(server, path) -> tuple[bytes, str]:
    entry = STATIC_FILES.get(path)
    if path == SAMPLE_PATH:
        # The sample must compile against whatever this server can enforce.
        if server.registry is not None:
            first = next(iter(server.registry["tools"]))
            return ("Agents may call " + first + ".\n").encode(), TEXT_PLAIN
        if server.settings.compiler_mode == "real":
            entry = (BASE_DIR / "samples" / "gateway-policy.txt", TEXT_PLAIN)
    if not entry or not entry[0].is_file():
        raise BadRequest(404, "not found")
    return entry[0].read_bytes(), entry[1]


def greeting(server):
    settings = server.settings
    return {
        "message": server.llm.message("greeting"),
        "modes": {"compiler": settings.compiler_mode, "llm": settings.llm_mode},
    }


def users(server):
    directory = getattr(server, "studio_users", None)
    if directory is None:
        return {
            "users": [roles.legacy_identity(server.author_name)],
            "require_independent_approval": False,
            "tenant": None,
            "legacy": True,
        }
    return {
        "users": [
            {"name": u["name"], "role": u["role"], "tenant": u["tenant"]}
            for u in directory["users"]
        ],
        "require_independent_approval": directory["require_independent_approval"],
        "tenant": directory["tenant"],
    }


def status(server):
    shared = shared_authority(server)
    version = active_version(server)
    if shared is not None:
        state = shared.status()
        authority = {
            "authority": "postgresql",
            "paused": state["paused"],
            "authority_revision": state["revision"],
            "authority_reason": state["reason"],
        }
    else:
        authority = {"authority": "sqlite"}
    return {
        "active_version": version,
        "signed_authoring": server.policy_signer is not None,
        "llm_status": server.llm.availability,
        "llm_model": server.settings.llm_model if server.settings.llm_mode == "real" else None,
        "catalog_size": len(server.registry["tools"]) if server.registry else None,
        **authority,
    }


def history(server):
    shared = shared_authority(server)
    if shared is not None:
        return {"revisions": shared.history(), "authority": "postgresql"}
    from generic_store import history as revisions

    verifier = public_verifier(server)
    return {"revisions": revisions(server.policy_db, verifier), "authority": "sqlite"}


def operations(server):
    shared = shared_authority(server)
    if shared is not None:
        state = shared.status()
        pending = [
            {**item, "created": item["created_ns"] / 1e9, "expires": item["expires_ns"] / 1e9}
            for item in shared.pending()
        ]
        control = {
            "paused": state["paused"],
            "revision": state["revision"],
            "reason": state["reason"],
            "changed": state["changed_ns"] / 1e9,
        }
        return {
            "control": control,
            "pending": pending,
            "policy_version": state["version"],
            "authority": "postgresql",
        }
    version = read_revision(server.policy_db)
    return {
        "control": server.operations.status(),
        "pending": server.operations.pending(version),
        "policy_version": version,
        "authority": "sqlite",
    }


def audit(server):
    shared = shared_authority(server)
    if shared is None:
        from audit_view import recent_decisions

        return {
            "decisions": recent_decisions(server.audit_db),
            "verified": False,
            "note": "Read-only operational projection; use the separate HMAC verifier for integrity evidence.",
        }
    try:
        detail = shared.verify_audit()
        verified = True
    except Exception as exc:
        verified = False
        detail = {"error": type(exc).__name__}
    decisions = [{**d, "policy_version": d["version"]} for d in shared.recent_decisions()]
    return {
        "decisions": decisions,
        "verified": verified,
        "checkpoint": detail,
        "authority": "postgresql",
    }


def deployment(server):
    from dynamic_catalog import load_manifest, changes

    candidate = load_manifest(server.manifest_path)
    return {"candidate": candidate, "changes": changes(active_deployment(server), candidate)}


def control_catalog(server):
    shared = shared_authority(server)
    if shared is not None:
        try:
            return shared.active_bundle()
        except ValueError as exc:
            raise BadRequest(409, NO_CATALOG) from exc
    from control_catalog import export_active

    try:
        if not server.manifest_path:
            return export_active(server.policy_db, server.registry, public_verifier(server))
        from dynamic_store import DynamicLive

        live = DynamicLive(server.policy_db, public_verifier(server))
        with live.admission() as (_, registry, _, _):
            bundle = export_active(server.policy_db, registry, public_verifier(server))
        return bundle
    except (ValueError, OSError, sqlite3.Error, KeyError, TypeError) as exc:
        raise BadRequest(409, NO_CATALOG) from exc


def registry(server):
    if server.manifest_path:
        from dynamic_catalog import load_manifest, validate_manifest

        return validate_manifest(load_manifest(server.manifest_path))
    return server.registry


def _has_registry(server):
    return server.registry is not None


def _has_operator_control(server):
    return server.operations is not None or shared_authority(server) is not None


def _has_audit(server):
    return server.audit_db is not None or shared_authority(server) is not None


def _has_manifest(server):
    return bool(server.manifest_path)


def _has_signed_catalog(server):
    return server.registry is not None and server.policy_signer is not None


class Route(NamedTuple):
    build: Callable  # (server) -> JSON payload
    available: Callable = lambda server: True  # otherwise the path is "not found"


GET_ROUTES = {
    "/api/greeting": Route(greeting),
    "/api/users": Route(users),
    "/api/status": Route(status),
    "/api/history": Route(history, _has_registry),
    "/api/operations": Route(operations, _has_operator_control),
    "/api/audit": Route(audit, _has_audit),
    "/api/deployment": Route(deployment, _has_manifest),
    "/api/control-catalog": Route(control_catalog, _has_signed_catalog),
    "/api/registry": Route(registry, _has_registry),
}

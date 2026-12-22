"""Configure a new server from settings and environment variables, failing closed."""

import os
import threading
from pathlib import Path

import roles
from adapter import real
from llm import LLM
from policy_custody import private_key

from .views import BASE_DIR

MIN_AUTHOR_TOKEN_CHARS = 24
MAX_AUTHOR_NAME_CHARS = 128
AUTHORITY_TABLES = {"operator_control", "request_approvals", "pending_requests", "operator_events"}


def configure_server(server, settings) -> None:
    """Attach all state the handlers use. Raises ValueError, closing the server."""
    server.settings = settings
    server.llm = LLM(settings)
    _load_registry(server, settings)
    real.configure(server.llm)
    server.review_lock = threading.Lock()
    server.compiler_lock = threading.Lock()  # serialize shared Z3 context use
    server.reviews = {}
    server.policy_db = Path(
        os.environ.get("POLICY_DB", str(BASE_DIR.parent / "policy-state" / "policies.sqlite3"))
    )
    _load_identities(server)
    _connect_shared_authority(server)
    _open_operator_state(server)


def _refuse(server, message):
    server.server_close()
    raise ValueError(message)


def _load_registry(server, settings):
    """A static action registry, or one derived from a deployment manifest, or neither."""
    server.registry = None
    registry_path = os.environ.get("ACTION_REGISTRY")
    server.manifest_path = os.environ.get("AEGIS_DEPLOYMENT_MANIFEST")
    if server.manifest_path:
        if (
            registry_path
            or settings.compiler_mode != "real"
            or not os.environ.get("AEGIS_SIGNING_KEY")
        ):
            _refuse(server, "dynamic mode requires signed real compiler and no static registry")
        from dynamic_catalog import load_manifest, validate_manifest

        server.registry = validate_manifest(load_manifest(server.manifest_path))
    if registry_path:
        if settings.compiler_mode != "real":
            _refuse(server, "ACTION_REGISTRY requires COMPILER_MODE=real")
        from generic_policy import read_registry

        server.registry = read_registry(registry_path)


def _load_identities(server):
    """The operator or users directory, and the signing key."""
    signing_path = os.environ.get("AEGIS_SIGNING_KEY")
    if signing_path and server.registry is None:
        _refuse(server, "signed policy mode requires a generic registry")
    server.author_name = os.environ.get("AEGIS_AUTHOR_NAME", "operator")
    server.author_token = os.environ.get("AEGIS_AUTHOR_TOKEN", "")
    server.studio_users = None
    users_path = os.environ.get("AEGIS_STUDIO_USERS")
    if users_path:
        server.studio_users = roles.load_users(users_path)
    if (
        signing_path
        and server.studio_users is None
        and (len(server.author_token) < MIN_AUTHOR_TOKEN_CHARS or not server.author_token.isascii())
    ):
        _refuse(
            server, "signed authoring requires a strong AEGIS_AUTHOR_TOKEN or AEGIS_STUDIO_USERS"
        )
    name = server.author_name
    if not name or ":" in name or len(name) > MAX_AUTHOR_NAME_CHARS:
        _refuse(server, "invalid author identity")
    server.policy_signer = private_key(signing_path) if signing_path else None


def _connect_shared_authority(server):
    """Optional shared PostgreSQL authority: the Studio then displays and mutates
    the same state the gateway uses, instead of a second local operator state.
    """
    server.pg_state = None
    state_dsn = os.environ.get("AEGIS_STATE_DSN")
    if not state_dsn:
        return
    if server.policy_signer is None:
        _refuse(server, "shared authority requires signed authoring")
    audit_key_path = os.environ.get("AEGIS_AUDIT_KEY")
    if not audit_key_path or not Path(audit_key_path).is_file():
        _refuse(server, "shared authority requires AEGIS_AUDIT_KEY")
    from pg_state import PGState
    from audit_chain import read_key
    from policy_custody import HighWater

    watermark = os.environ.get("AEGIS_STUDIO_WATERMARK")
    server.pg_state = PGState(
        state_dsn,
        server.policy_signer.public_key(),
        read_key(audit_key_path),
        HighWater(watermark) if watermark else None,
    )
    server.pg_state.status()
    server.pg_state.verify_audit()


def _open_operator_state(server):
    """The local operator-control database and the read-only audit projection."""
    authority_path = os.environ.get("AEGIS_AUTHORITY_DB")
    server.operations = None
    audit_path = os.environ.get("AEGIS_AUDIT_DB")
    server.audit_db = Path(audit_path) if audit_path and server.policy_signer else None
    if not authority_path or server.pg_state is not None:
        return
    if server.policy_signer is None or Path(authority_path).resolve() == server.policy_db.resolve():
        _refuse(server, "operator control requires signed authoring and distinct authority DB")
    from operations import Operations
    from deployment_state import require_state

    require_state(authority_path, AUTHORITY_TABLES, control=True)
    server.operations = Operations(authority_path)

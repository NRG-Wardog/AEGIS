"""Reading policy state: the optional shared PostgreSQL authority or the local SQLite store."""

from policy_custody import read_revision


def shared_authority(server):
    """The PostgreSQL authority, or None when the Studio uses local state."""
    return getattr(server, "pg_state", None)


def public_verifier(server):
    return server.policy_signer.public_key() if server.policy_signer else None


def active_version(server) -> int:
    shared = shared_authority(server)
    if shared is not None:
        return shared.status()["version"]
    return read_revision(server.policy_db) if server.settings.compiler_mode == "real" else 0


def active_deployment(server):
    """The deployment manifest of the active policy, or None before the first publication."""
    shared = shared_authority(server)
    if not active_version(server):
        return None
    if shared is not None:
        return shared.active_bundle()["payload"].get("deployment")
    from dynamic_store import DynamicLive

    live = DynamicLive(server.policy_db, server.policy_signer.public_key())
    with live.admission() as (_, _, _, manifest):
        pass
    return manifest

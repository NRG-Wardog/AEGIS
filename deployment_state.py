"""Explicit state provisioning and fail-closed startup for hardened deployments."""

import sqlite3
from pathlib import Path
from contextlib import closing
from generic_policy import need


def require_state(path, tables, *, control=False):
    # absolute() keeps the caller's spelling (important for Windows short
    # names and symlinked state directories); resolve() would silently
    # rewrite the path that callers use as their runtime identity.
    path = Path(path).absolute()
    need(path.is_file(), "missing provisioned runtime database: " + path.name)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
        names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        need(set(tables) <= names, "runtime database schema missing: " + path.name)
        if control:
            need(
                db.execute("SELECT COUNT(*) FROM operator_control WHERE slot=1").fetchone()[0] == 1,
                "operator control state missing",
            )
    return path


def require_runtime(authority, watermark, audit):
    require_state(
        authority,
        {"operator_control", "request_approvals", "pending_requests", "operator_events"},
        control=True,
    )
    require_state(watermark, {"policy_watermark"})
    require_state(audit, {"decisions", "audit_events"})


def provision_runtime(authority, watermark, audit, audit_key):
    from operations import Operations
    from policy_custody import HighWater
    from generic_mcp_gateway import Audit
    from audit_chain import read_key

    for path in (authority, watermark, audit):
        need(not Path(path).exists(), "refusing to overwrite provisioned state")
    Operations(authority)
    HighWater(watermark)
    Audit(audit, read_key(audit_key))
    require_runtime(authority, watermark, audit)

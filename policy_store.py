"""Versioned SQLite control plane; the gateway only reads approved snapshots."""

import datetime as dt
import hashlib
import json
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from action_registry import canonical, registry_digest, sha
from policy_contract import validate_control
from policy_custody import assert_revision


def publish(path, document, result, *, scenarios=None, expectations=None, expected_version=None):
    # Only call from the trusted authoring server after explicit human confirmation.
    from hybrid_verify import verify_controls

    if result["document_status"] != "ready" or not result["rules"]:
        raise ValueError("incomplete policy")
    if any(f["severity"] == "error" for f in result["policy_findings"]):
        raise ValueError("unresolved policy findings")
    rules = []
    for item in result["rules"]:
        if item["result"]["status"] != "ok":
            raise ValueError("unresolved rule")
        control = validate_control(item["result"]["ir"])
        if control["source"] != item["source"] or item["source"] not in document:
            raise ValueError("source mismatch")
        rules.append((item["id"], control))
    if len({rid for rid, _ in rules}) != len(rules):
        raise ValueError("duplicate rule IDs")
    findings = verify_controls(rules)
    if any(f["severity"] == "error" for f in findings):
        raise ValueError("formal verification failed")
    if scenarios is not None:
        from policy_scenarios import check_expectations

        if not scenarios or check_expectations(scenarios, expectations):
            raise ValueError("scenario review failed")
    payload = {
        "schema": 1,
        "default_deny": True,
        "registry_sha256": registry_digest(),
        "source_sha256": hashlib.sha256(document.encode()).hexdigest(),
        "document": document,
        "rules": [{"id": rid, "ir": ir} for rid, ir in rules],
        "findings": findings,
        "ignored": result["ignored"],
        "scenario_review": {"examples": scenarios, "expectations": expectations}
        if scenarios is not None
        else None,
    }
    path = Path(path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=5)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA journal_mode=DELETE")
        db.executescript("""
        CREATE TABLE IF NOT EXISTS policy_versions (
          id INTEGER PRIMARY KEY, payload TEXT NOT NULL, digest TEXT NOT NULL,
          confirmed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS active_policy (
          slot INTEGER PRIMARY KEY CHECK(slot=1),
          version_id INTEGER NOT NULL REFERENCES policy_versions(id)
        );
        """)
        with db:
            db.execute("BEGIN IMMEDIATE")
            assert_revision(db, expected_version)
            cur = db.execute(
                "INSERT INTO policy_versions(payload,digest,confirmed_at) VALUES(?,?,?)",
                (canonical(payload), sha(payload), dt.datetime.now(dt.timezone.utc).isoformat()),
            )
            version = cur.lastrowid
            db.execute(
                "INSERT INTO active_policy VALUES(1,?) ON CONFLICT(slot) DO UPDATE SET version_id=excluded.version_id",
                (version,),
            )
    return version


@contextmanager
def active_snapshot(path, *, signed=False):
    """Hold the read transaction through authorization, not tool execution."""
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=3)) as db:
        db.execute("PRAGMA query_only=ON")
        if db.execute("PRAGMA journal_mode").fetchone()[0].lower() != "delete":
            raise ValueError("unsupported policy journal mode")
        db.execute("BEGIN")
        try:
            if signed:
                row = db.execute("""SELECT v.id,v.payload,v.digest,s.parent_id,s.signature FROM active_policy a
                    JOIN policy_versions v ON v.id=a.version_id
                    JOIN policy_signatures s ON s.version_id=v.id WHERE a.slot=1""").fetchone()
            else:
                row = db.execute("""SELECT v.id,v.payload,v.digest FROM active_policy a
                                    JOIN policy_versions v ON v.id=a.version_id WHERE a.slot=1""").fetchone()
            if row is None:
                raise ValueError("no approved policy")
            yield row
        finally:
            db.rollback()


def load_active(path):
    with active_snapshot(path) as row:
        return decode_active(row)


def decode_active(row):
    version, raw, digest = row
    if type(version) is not int or version < 1:
        raise ValueError("invalid policy version")
    payload = json.loads(raw)
    if sha(payload) != digest or payload["schema"] != 1 or payload["default_deny"] is not True:
        raise ValueError("invalid approved policy")
    if payload["registry_sha256"] != registry_digest():
        raise ValueError("action registry mismatch; recompile and confirm")
    if hashlib.sha256(payload["document"].encode()).hexdigest() != payload["source_sha256"]:
        raise ValueError("source digest mismatch")
    if not payload["rules"] or any(f["severity"] == "error" for f in payload["findings"]):
        raise ValueError("unverified policy")
    controls = [validate_control(r["ir"]) for r in payload["rules"]]
    if any(r["source"] not in payload["document"] for r in controls):
        raise ValueError("source mismatch")
    return {
        "version": 1,
        "policy_version": version,
        "source_sha256": payload["source_sha256"],
        "default_deny": True,
        "controls": controls,
        "diagnostics": [],
    }

"""Versioned generic policy bundles; no legacy fallback."""

import datetime as dt
import hashlib
import json
import sqlite3
import threading
from contextlib import closing, contextmanager
from pathlib import Path
from action_registry import canonical, sha
from generic_policy import validate_rule, need, decide
from policy_store import active_snapshot
from policy_custody import (
    active_revision,
    assert_revision,
    create_signature_table,
    sign_revision,
    verify_revision,
    StaleReview,
)


def build_payload(
    document,
    result,
    registry,
    examples,
    expectations,
    *,
    author="local-operator",
    deployment=None,
    signer=None,
):
    """Validate a reviewed document and return the exact signed-payload body."""
    from generic_smt import verify
    from policy_scenarios import check_expectations
    from policy_source import check_coverage

    need(result["document_status"] == "ready" and result["rules"], "incomplete policy")
    check_coverage(document, result)
    need(
        not any(f["severity"] == "error" for f in result["policy_findings"]), "unresolved findings"
    )
    rules = []
    for item in result["rules"]:
        r = item["result"]
        need(
            r["status"] == "ok"
            and r["ir"]["kind"] == "generic"
            and r["ir"]["source"] == item["source"]
            and item["source"] in document,
            "invalid source or rule",
        )
        rules.append((item["id"], validate_rule(r["ir"]["params"], registry)))
    need(len({rid for rid, _ in rules}) == len(rules), "duplicate rule ID")
    findings = verify(registry, rules)
    need(not any(f["severity"] == "error" for f in findings), "formal verification failed")
    need(
        bool(examples) and not check_expectations(examples, expectations), "scenario review failed"
    )
    for e in examples:
        f = e["fixture"]
        allowed, _ = decide(registry, rules, f["action"], f["args"], f["context"])
        need(e["outcome"] == ("ALLOW" if allowed else "DENY"), "scenario mismatch")
    need(isinstance(author, str) and 0 < len(author) <= 128, "invalid author")
    payload = {
        "schema": 2,
        "author": author,
        "registry_sha256": sha(registry),
        "source_sha256": hashlib.sha256(document.encode()).hexdigest(),
        "document": document,
        "rules": rules,
        "findings": findings,
        "ignored": result["ignored"],
        "scenario_review": {"examples": examples, "expectations": expectations},
    }
    if deployment is not None:
        from dynamic_catalog import validate_manifest

        need(signer is not None, "dynamic publication requires signing")
        need(validate_manifest(deployment) == registry, "manifest does not match compiled registry")
        payload["deployment"] = deployment
    return payload


def signed_bundle(payload, version, parent, registry, signer):
    """Detached signed envelope for the shared PostgreSQL authority."""
    import base64
    from policy_custody import message
    from control_catalog import view

    need(
        signer is not None
        and type(version) is int
        and type(parent) is int
        and version > parent >= 0,
        "invalid bundle lineage",
    )
    digest = sha(payload)
    signature = signer.sign(message(version, digest, parent))
    return {
        "format": "aegis-control-catalog-v1",
        "revision": version,
        "parent": parent,
        "digest": digest,
        "signature": base64.b64encode(signature).decode("ascii"),
        "payload": payload,
        "catalog": view(payload, registry),
    }


def publish(
    path,
    document,
    result,
    registry,
    examples,
    expectations,
    *,
    expected_version=None,
    signer=None,
    author="local-operator",
    deployment=None,
):
    payload = build_payload(
        document,
        result,
        registry,
        examples,
        expectations,
        author=author,
        deployment=deployment,
        signer=signer,
    )
    path = Path(path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=5)) as db:
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript("""CREATE TABLE IF NOT EXISTS policy_versions
          (id INTEGER PRIMARY KEY,payload TEXT NOT NULL,digest TEXT NOT NULL,confirmed_at TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS active_policy
          (slot INTEGER PRIMARY KEY CHECK(slot=1),version_id INTEGER NOT NULL REFERENCES policy_versions(id));""")
        with db:
            db.execute("BEGIN IMMEDIATE")
            assert_revision(db, expected_version)
            parent = active_revision(db)
            create_signature_table(db)
            version = db.execute(
                "INSERT INTO policy_versions(payload,digest,confirmed_at) VALUES(?,?,?)",
                (canonical(payload), sha(payload), dt.datetime.now(dt.timezone.utc).isoformat()),
            ).lastrowid
            sign_revision(db, version, sha(payload), parent, signer)
            db.execute(
                "INSERT INTO active_policy VALUES(1,?) ON CONFLICT(slot) DO UPDATE SET version_id=excluded.version_id",
                (version,),
            )
    return version


def previous_rules(path, registry, expected_version, verifier=None):
    if expected_version == 0:
        return []
    with active_snapshot(path, signed=verifier is not None) as row:
        if row[0] != expected_version:
            raise StaleReview("Policy changed during compilation; recompile.")
        verify_revision(row, verifier)
        payload = json.loads(row[1])
        need(sha(payload) == row[2], "invalid previous policy")
        if payload.get("schema") != 2:
            # Different schemas cannot be compared soundly in the current language.
            return None
        rules = payload["rules"]
        if payload.get("registry_sha256") == sha(registry):
            for _, r in rules:
                validate_rule(r, registry)
            return rules
        return _rules_surviving_catalog_change(payload, rules, registry)


def _rules_surviving_catalog_change(payload, rules, registry):
    """Reuse only rules whose action change is compatible, else None.

    Everything else is dropped so it cannot execute against a widened schema.
    """
    deployment = payload.get("deployment")
    if not isinstance(deployment, dict) or not isinstance(deployment.get("registry"), dict):
        return None
    from generic_policy import load_registry
    from policy_evolution import diff_registries, reuse_decision

    try:
        old_registry = load_registry(deployment["registry"])
    except (ValueError, KeyError, TypeError):
        return None
    if sha(old_registry) != payload["registry_sha256"]:
        return None
    decisions = reuse_decision(diff_registries(old_registry, registry), rules)["actions"]
    reusable = []
    for rid, rule in rules:
        decision = decisions.get(rule["action"])
        if decision is None or decision["decision"] != "reusable":
            continue
        try:
            validate_rule(rule, registry)
        except ValueError:
            continue
        reusable.append([rid, rule])
    return reusable or None


class GenericLive:
    def __init__(self, path, *, verifier=None, watermark=None):
        self.path = path
        self.verifier = verifier
        self.watermark = watermark
        self._lock = threading.Lock()
        self._row = None
        self._rules = None

    @contextmanager
    def admission(self, registry):
        with active_snapshot(self.path, signed=self.verifier is not None) as row:
            with self._lock:
                version, raw, digest = row[:3]
                need(type(version) is int and version > 0, "invalid version")
                if self._row is not None:
                    need(
                        version >= self._row[0] and (version != self._row[0] or row == self._row),
                        "policy rollback or in-place modification",
                    )
                if row != self._row:
                    verify_revision(row, self.verifier)
                    payload = json.loads(raw)
                    need(payload["schema"] == 2 and sha(payload) == digest, "invalid bundle")
                    need("deployment" not in payload, "dynamic policy requires dynamic gateway")
                    need(payload["registry_sha256"] == sha(registry), "registry mismatch")
                    need(
                        hashlib.sha256(payload["document"].encode()).hexdigest()
                        == payload["source_sha256"],
                        "source digest mismatch",
                    )
                    rules = payload["rules"]
                    need(
                        bool(rules) and len({rid for rid, _ in rules}) == len(rules),
                        "invalid rules",
                    )
                    need(
                        not any(f["severity"] == "error" for f in payload["findings"]),
                        "unverified bundle",
                    )
                    for _, r in rules:
                        validate_rule(r, registry)
                    self._rules = rules
                    self._row = row
                    self._registry_digest = payload["registry_sha256"]
                need(self._registry_digest == sha(registry), "registry mismatch")
                if self.watermark is not None:
                    self.watermark.observe(version, digest)
                rules = self._rules
            yield version, rules


def history(path, verifier=None, limit=50):
    """Return verified revision metadata, never a mutable activation pointer."""
    path = Path(path).resolve()
    if not path.exists():
        return []
    need(type(limit) is int and 1 <= limit <= 100, "invalid history limit")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
        active = active_revision(db)
        if verifier is not None:
            rows = db.execute(
                """SELECT v.id,v.payload,v.digest,s.parent_id,s.signature,v.confirmed_at
                FROM policy_versions v LEFT JOIN policy_signatures s ON v.id=s.version_id ORDER BY v.id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT id,payload,digest,NULL,NULL,confirmed_at FROM policy_versions ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for row in rows:
            verify_revision(row[:5], verifier)
            payload = json.loads(row[1])
            need(sha(payload) == row[2], "history digest mismatch")
            out.append(
                {
                    "version": row[0],
                    "active": row[0] == active,
                    "author": payload.get("author", "legacy"),
                    "confirmed_at": row[5],
                    "rules": len(payload["rules"]),
                    "signed": verifier is not None,
                    "digest": row[2],
                }
            )
        return out


def revision_document(path, version, verifier=None):
    need(type(version) is int and version > 0, "invalid revision")
    with closing(
        sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=3)
    ) as db:
        sql = (
            (
                "SELECT v.id,v.payload,v.digest,s.parent_id,s.signature FROM policy_versions v "
                "JOIN policy_signatures s ON s.version_id=v.id WHERE v.id=?"
            )
            if verifier
            else "SELECT id,payload,digest,NULL,NULL FROM policy_versions WHERE id=?"
        )
        row = db.execute(sql, (version,)).fetchone()
        need(row is not None, "unknown revision")
        verify_revision(row, verifier)
        p = json.loads(row[1])
        need(sha(p) == row[2], "history digest mismatch")
        return p["document"]

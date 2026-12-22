"""Portable, signed compiler output. The signed payload is the runtime IR.
The readable catalog is derived, never a second source of authorization.
"""

import argparse
import base64
import datetime as dt
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from action_registry import canonical, sha
from aegis_limits import MAX_CATALOG_BYTES
from generic_policy import need, strict_json, read_registry, validate_rule, decide, render_condition
from policy_source import partition
from policy_custody import verify_revision, public_key, active_revision, create_signature_table
from policy_store import active_snapshot

FORMAT = "aegis-control-catalog-v1"


def view(payload, registry):
    clauses, ignored = partition(payload["document"])
    rules = payload["rules"]
    need(
        len(clauses) == len(rules) > 0 and payload["ignored"] == ignored, "source coverage mismatch"
    )
    controls = []
    for i, (rid, rule) in enumerate(rules, 1):
        need(rid == "r" + str(i), "source/rule identity mismatch")
        validate_rule(rule, registry)
        controls.append(
            {
                "id": rid,
                "source_clause": clauses[i - 1],
                "action": rule["action"],
                "effect": rule["effect"],
                "condition": rule["condition"],
                "condition_text": render_condition(rule["condition"]),
                "risk": "unauthorized invocation of " + rule["action"],
                "enforcement": "evaluate before dispatch",
            }
        )
    return {
        "default": "deny",
        "combining": "deny overrides; all requirements constrain grants",
        "controls": controls,
        "ignored_source": ignored,
        "verification_findings": payload["findings"],
        "review": payload["scenario_review"],
    }


def verify_bundle(bundle, registry, verifier, *, recheck=False):
    need(verifier is not None, "trusted verification key required")
    need(
        isinstance(bundle, dict)
        and set(bundle)
        == {"format", "revision", "parent", "digest", "signature", "payload", "catalog"}
        and bundle["format"] == FORMAT,
        "invalid catalog envelope",
    )
    version, parent, payload = bundle["revision"], bundle["parent"], bundle["payload"]
    need(
        type(version) is int and version > 0 and type(parent) is int and 0 <= parent < version,
        "invalid revision",
    )
    need(
        isinstance(payload, dict)
        and payload.get("schema") == 2
        and sha(payload) == bundle["digest"],
        "invalid payload digest",
    )
    sig = base64.b64decode(bundle["signature"], validate=True)
    verify_revision((version, canonical(payload), bundle["digest"], parent, sig), verifier)
    need(payload["registry_sha256"] == sha(registry), "catalog registry mismatch")
    need(
        hashlib.sha256(payload["document"].encode()).hexdigest() == payload["source_sha256"],
        "source digest mismatch",
    )
    need(
        not any(f["severity"] == "error" for f in payload["findings"]),
        "unresolved verification findings",
    )
    expected = view(payload, registry)
    need(canonical(bundle["catalog"]) == canonical(expected), "derived catalog mismatch")
    if "deployment" in payload:
        from dynamic_catalog import validate_manifest

        need(validate_manifest(payload["deployment"]) == registry, "invalid deployment manifest")
    review = payload["scenario_review"]
    examples, answers = review["examples"], review["expectations"]
    need(bool(examples), "missing reviewed scenarios")
    answer_map = {a["id"]: a["outcome"] for a in answers}
    need(
        len(answer_map) == len(answers) == len(examples)
        and set(answer_map) == {e["id"] for e in examples},
        "invalid review coverage",
    )
    for e in examples:
        f = e["fixture"]
        allowed, _ = decide(registry, payload["rules"], f["action"], f["args"], f["context"])
        need(
            e["outcome"] == answer_map[e["id"]] == ("ALLOW" if allowed else "DENY"),
            "review decision mismatch",
        )
    if recheck:
        from generic_smt import verify

        need(
            not any(f["severity"] == "error" for f in verify(registry, payload["rules"])),
            "independent formal recheck failed",
        )
    return version, parent, payload, sig


def export_active(path, registry, verifier):
    with active_snapshot(path, signed=True) as row:
        version, raw, digest, parent, sig = row
        payload = strict_json(raw)
        bundle = {
            "format": FORMAT,
            "revision": version,
            "parent": parent,
            "digest": digest,
            "signature": base64.b64encode(sig).decode("ascii"),
            "payload": payload,
            "catalog": view(payload, registry),
        }
        verify_bundle(bundle, registry, verifier)
        return bundle


def install(bundle, path, registry, verifier):
    """Import only the next signed revision of an existing trust lineage.
    No signing key, no policy rewriting, no activation of older revisions.
    A deployment must separately protect its rollback watermark and DB.
    """
    version, parent, payload, sig = verify_bundle(bundle, registry, verifier, recheck=True)
    path = Path(path).resolve()
    with closing(sqlite3.connect(path, timeout=5)) as db:
        need(
            db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "delete",
            "unsupported journal mode",
        )
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript("""CREATE TABLE IF NOT EXISTS policy_versions
            (id INTEGER PRIMARY KEY,payload TEXT NOT NULL,digest TEXT NOT NULL,confirmed_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS active_policy
            (slot INTEGER PRIMARY KEY CHECK(slot=1),version_id INTEGER NOT NULL REFERENCES policy_versions(id));""")
        create_signature_table(db)
        with db:
            db.execute("BEGIN IMMEDIATE")
            active = active_revision(db)
            need(
                active == parent and version > active,
                "catalog is not a forward successor of active policy",
            )
            if active:
                row = db.execute(
                    """SELECT v.id,v.payload,v.digest,s.parent_id,s.signature
                    FROM policy_versions v JOIN policy_signatures s ON s.version_id=v.id WHERE v.id=?""",
                    (active,),
                ).fetchone()
                need(
                    row is not None and sha(strict_json(row[1])) == row[2],
                    "invalid installed parent",
                )
                verify_revision(row, verifier)
            need(
                db.execute("SELECT MAX(id) FROM policy_versions").fetchone()[0] in (None, active),
                "nonlinear local history",
            )
            db.execute(
                "INSERT INTO policy_versions VALUES(?,?,?,?)",
                (
                    version,
                    canonical(payload),
                    bundle["digest"],
                    dt.datetime.now(dt.timezone.utc).isoformat(),
                ),
            )
            db.execute("INSERT INTO policy_signatures VALUES(?,?,?)", (version, parent, sig))
            db.execute(
                "INSERT INTO active_policy VALUES(1,?) ON CONFLICT(slot) DO UPDATE SET version_id=excluded.version_id",
                (version,),
            )
    return version


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("operation", choices=["export", "verify", "install"])
    p.add_argument("--registry", required=True, type=Path)
    p.add_argument("--verify-key", required=True, type=Path)
    p.add_argument("--db", type=Path)
    p.add_argument("--artifact", required=True, type=Path)
    a = p.parse_args()
    reg, key = read_registry(a.registry), public_key(a.verify_key)
    if a.operation == "export":
        need(a.db is not None, "--db required")
        bundle = export_active(a.db, reg, key)
        with a.artifact.open("x", encoding="utf-8") as f:
            json.dump(bundle, f, indent=2, ensure_ascii=False)
        version = bundle["revision"]
    else:
        with a.artifact.open(encoding="utf-8") as f:
            raw = f.read(MAX_CATALOG_BYTES + 1)
        need(len(raw) <= MAX_CATALOG_BYTES, "artifact too large")
        bundle = strict_json(raw)
        if a.operation == "install":
            need(a.db is not None, "--db required")
            version = install(bundle, a.db, reg, key)
        else:
            version = verify_bundle(bundle, reg, key, recheck=True)[0]
    print(json.dumps({"status": "PASS", "operation": a.operation, "revision": version}))


if __name__ == "__main__":
    main()

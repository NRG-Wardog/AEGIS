import copy
import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from action_registry import canonical, sha
from generic_policy import load_registry
from policy_custody import create_signature_table, sign_revision
from control_catalog import export_active, verify_bundle


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "policy.sqlite"
        self.key = Ed25519PrivateKey.generate()
        self.registry = load_registry(
            {
                "pay": {
                    "inputSchema": {
                        "type": "object",
                        "properties": {"amount": {"type": "integer"}},
                        "required": ["amount"],
                    }
                }
            }
        )
        rule = {
            "effect": "allow_only",
            "action": "pay",
            "condition": {"op": "lt", "left": {"field": "arg.amount"}, "right": {"value": 5}},
        }
        doc = "ALLOW pay only if amount < 5"
        examples = [
            {
                "id": "a",
                "fixture": {"action": "pay", "args": {"amount": 4}, "context": {}},
                "outcome": "ALLOW",
            },
            {
                "id": "b",
                "fixture": {"action": "pay", "args": {"amount": 5}, "context": {}},
                "outcome": "DENY",
            },
        ]
        payload = {
            "schema": 2,
            "author": "test",
            "registry_sha256": sha(self.registry),
            "source_sha256": hashlib.sha256(doc.encode()).hexdigest(),
            "document": doc,
            "rules": [["r1", rule]],
            "findings": [],
            "ignored": [],
            "scenario_review": {
                "examples": examples,
                "expectations": [{"id": e["id"], "outcome": e["outcome"]} for e in examples],
            },
        }
        # closing() releases the handle; sqlite's context manager only commits.
        # An open handle blocks TemporaryDirectory cleanup on Windows.
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript(
                "CREATE TABLE policy_versions(id INTEGER PRIMARY KEY,payload TEXT,digest TEXT,confirmed_at TEXT);CREATE TABLE active_policy(slot INTEGER PRIMARY KEY,version_id INTEGER);"
            )
            create_signature_table(db)
            db.execute(
                "INSERT INTO policy_versions VALUES(1,?,?,?)",
                (canonical(payload), sha(payload), "test"),
            )
            sign_revision(db, 1, sha(payload), 0, self.key)
            db.execute("INSERT INTO active_policy VALUES(1,1)")

    def test_export(self):
        b = export_active(self.path, self.registry, self.key.public_key())
        self.assertEqual(verify_bundle(b, self.registry, self.key.public_key())[0], 1)
        self.assertEqual(
            b["catalog"]["controls"][0]["source_clause"], "ALLOW pay only if amount < 5"
        )

    def test_tamper(self):
        b = export_active(self.path, self.registry, self.key.public_key())
        for field in ("payload", "catalog", "signature", "revision"):
            c = copy.deepcopy(b)
            if field == "payload":
                c[field]["rules"][0][1]["effect"] = "deny"
            elif field == "catalog":
                c[field]["default"] = "allow"
            elif field == "signature":
                c[field] = "AAAA"
            else:
                c[field] = 2
            with self.assertRaises(ValueError):
                verify_bundle(c, self.registry, self.key.public_key())

    def test_wrong_key_registry(self):
        b = export_active(self.path, self.registry, self.key.public_key())
        with self.assertRaises(ValueError):
            verify_bundle(b, self.registry, Ed25519PrivateKey.generate().public_key())
        with self.assertRaises(ValueError):
            verify_bundle(b, {"tools": {}, "context": {}}, self.key.public_key())


if __name__ == "__main__":
    unittest.main()

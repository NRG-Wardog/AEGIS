"""Cross-instance shared-authority qualification on a real disposable PostgreSQL.

Requires AEGIS_TEST_DISPOSABLE_PG_DSN (see tests_sandbox/pg_local.py). Every
test provisions a fresh `aegis` schema; none touches a real deployment.
"""

import hashlib
import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from action_registry import canonical, sha
from dynamic_catalog import build_manifest, validate_manifest
from control_catalog import export_active
from generic_policy import validate_rule
from generic_smt import verify, scenarios
from pg_state import PGState

DSN = os.environ.get("AEGIS_TEST_DISPOSABLE_PG_DSN", "")
CONTEXT = {
    "type": "object",
    "properties": {"subject": {"type": "string"}, "request_approved": {"type": "boolean"}},
    "required": ["subject", "request_approved"],
    "additionalProperties": False,
}


def catalog():
    return {
        "read": {
            "description": "read",
            "inputSchema": {
                "type": "object",
                "properties": {"amount": {"type": "integer", "minimum": 0}},
                "required": ["amount"],
                "additionalProperties": False,
            },
        },
        "write": {
            "description": "write",
            "inputSchema": {
                "type": "object",
                "properties": {"note": {"type": "string", "maxLength": 16}},
                "required": ["note"],
                "additionalProperties": False,
            },
        },
    }


def manifest():
    inventory = {
        "target": {"kind": "mcp", "url": "http://127.0.0.1:9/mcp", "token_env": "AEGIS_TEST_TOKEN"}
    }
    return build_manifest(inventory, {"target": (catalog(), {})}, CONTEXT)


@unittest.skipUnless(DSN, "requires AEGIS_TEST_DISPOSABLE_PG_DSN")
class SharedAuthorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        cls.key = Ed25519PrivateKey.generate()
        cls.audit_key = hashlib.sha256(b"disposable-audit-key").digest()
        cls.manifest = manifest()
        cls.registry = validate_manifest(cls.manifest)
        cls.temp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.temp.name)
        cls.policy_db = cls.base / "studio-policy.sqlite"
        cls.bundle1 = cls.publish(
            1,
            "ALLOW target__read only if amount < 5\nALLOW target__write only if ctx.request_approved == true",
        )
        cls.bundle2 = cls.publish(
            2,
            "ALLOW target__read only if amount < 10\nALLOW target__write only if ctx.request_approved == true",
        )
        cls.psycopg = psycopg

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    @classmethod
    def publish(cls, version, document):
        from policy_custody import create_signature_table, sign_revision

        rules = []
        for index, clause in enumerate(document.splitlines(), 1):
            action = "target__read" if "__read" in clause else "target__write"
            condition = (
                {
                    "op": "lt",
                    "left": {"field": "arg.amount"},
                    "right": {"value": 5 if version == 1 else 10},
                }
                if action.endswith("read")
                else {
                    "op": "eq",
                    "left": {"field": "ctx.request_approved"},
                    "right": {"value": True},
                }
            )
            rules.append(
                (
                    "r" + str(index),
                    validate_rule(
                        {"effect": "allow_only", "action": action, "condition": condition},
                        cls.registry,
                    ),
                )
            )
        findings = verify(cls.registry, rules)
        examples = scenarios(cls.registry, rules)
        assert examples and not [f for f in findings if f["severity"] == "error"], findings
        payload = {
            "schema": 2,
            "author": "test",
            "registry_sha256": sha(cls.registry),
            "source_sha256": hashlib.sha256(document.encode()).hexdigest(),
            "document": document,
            "rules": rules,
            "findings": findings,
            "ignored": [],
            "scenario_review": {
                "examples": examples,
                "expectations": [{"id": e["id"], "outcome": e["outcome"]} for e in examples],
            },
            "deployment": cls.manifest,
        }
        with closing(sqlite3.connect(cls.policy_db)) as db, db:
            if version == 1:
                db.executescript("""CREATE TABLE policy_versions(id INTEGER PRIMARY KEY,payload TEXT,digest TEXT,confirmed_at TEXT);
                    CREATE TABLE active_policy(slot INTEGER PRIMARY KEY,version_id INTEGER);""")
            create_signature_table(db)
            db.execute(
                "INSERT INTO policy_versions VALUES(?,?,?,?)",
                (version, canonical(payload), sha(payload), "test"),
            )
            sign_revision(db, version, sha(payload), version - 1, cls.key)
            db.execute(
                "INSERT INTO active_policy VALUES(1,?) ON CONFLICT(slot) DO UPDATE SET version_id=excluded.version_id",
                (version,),
            )
        return export_active(cls.policy_db, cls.registry, cls.key.public_key())

    def setUp(self):
        with self.psycopg.connect(DSN, autocommit=True) as db:
            db.execute("DROP SCHEMA IF EXISTS aegis CASCADE")
        self.a = PGState(DSN, self.key.public_key(), self.audit_key)
        self.a.provision()
        self.b = PGState(DSN, self.key.public_key(), self.audit_key)

    def tearDown(self):
        self.a.close()
        self.b.close()

    def test_connection_pool_is_bounded_and_reused(self):
        from pg_state import Pool

        pool = Pool(DSN, size=2)
        try:
            first, second = pool.acquire(), pool.acquire()
            pool.release(first)
            pool.release(second)
            third, fourth = pool.acquire(), pool.acquire()
            self.assertEqual({id(third), id(fourth)}, {id(first), id(second)})
            pool.release(third)
            pool.release(fourth)
        finally:
            pool.close()

    def activate(self, bundle=None):
        self.a.install(bundle or self.bundle1)

    def test_publication_is_shared_and_linear(self):
        self.activate()
        self.assertEqual(self.b.status()["version"], 1)
        with self.b.admission() as (version, registry, rules, deployment):
            self.assertEqual(version, 1)
            self.assertEqual(registry, self.registry)
            self.assertEqual([r["action"] for _, r in rules], ["target__read", "target__write"])
            self.assertEqual(validate_manifest(deployment), self.registry)
        self.a.install(self.bundle2)
        self.assertEqual(self.b.status()["version"], 2)
        with self.assertRaises(ValueError):
            self.a.install(self.bundle1)  # never activate an older revision
        history = self.b.history()
        self.assertEqual([(h["version"], h["active"]) for h in history], [(2, True), (1, False)])

    def test_approval_is_consumed_exactly_once_across_instances(self):
        self.activate()
        action, args = "target__write", {"note": "reviewed"}
        with self.a.admission() as (version, _, _, _):
            with self.a.admission("alice", version, action, args) as (_, ticket, _, enqueue):
                self.assertIsNone(ticket)
                request_id = enqueue({"subject": "alice", "request_approved": False})
        self.assertEqual(self.b.pending()[0]["id"], request_id)
        self.b.review(request_id, 1, "operator", True, ttl=60)
        outcomes = []

        def consume(state):
            try:
                with state.admission() as (version, _, _, _):
                    with state.admission("alice", version, action, args) as (
                        _,
                        ticket,
                        consume_ticket,
                        _,
                    ):
                        if ticket is None:
                            raise ValueError("approval already consumed")
                        consume_ticket()
                outcomes.append("consumed")
            except Exception as exc:
                outcomes.append(type(exc).__name__)

        threads = [threading.Thread(target=consume, args=(s,)) for s in (self.a, self.b)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)
        self.assertEqual(sorted(outcomes), ["ValueError", "consumed"])
        with self.a.admission() as (version, _, _, _):
            with self.a.admission("alice", version, action, args) as (_, ticket, _, _):
                self.assertIsNone(ticket)  # a consumed approval is never reissued

    def test_pause_is_shared_and_blocks_consumption(self):
        self.activate()
        state = self.a.set_pause(True, 0, "operator", "incident drill")
        self.assertTrue(state["paused"])
        self.assertTrue(self.b.status()["paused"])
        with self.b.admission() as (version, _, _, _):
            with self.b.admission("alice", version, "target__read", {"amount": 1}) as (
                control,
                ticket,
                _,
                _,
            ):
                self.assertTrue(control["paused"])
                self.assertIsNone(ticket)
        with self.assertRaises(ValueError):
            self.a.set_pause(False, 0, "operator", "stale revision")
        self.assertFalse(self.b.set_pause(False, 1, "operator", "resolved")["paused"])

    def test_temporal_counts_and_audit_are_shared(self):
        self.activate()
        self.a.record(
            "event-1", 1, "target__read", {"amount": 1}, "ALLOW", "allowed", subject="alice"
        )
        self.a.record(
            "event-2", 1, "target__read", {"amount": 2}, "DENY", "denied", subject="alice"
        )
        with self.b.admission() as (_, _, _, _):
            self.assertEqual(self.b.recent("alice", "target__read", 60), 1)
            self.assertEqual(self.b.recent("alice", None, 60), 1)
        self.assertEqual(self.b.recent_decisions()[0]["id"], "event-2")
        self.assertEqual(self.a.verify_audit()["events"], self.b.verify_audit()["events"])

    def test_temporal_aggregates_are_shared_and_durable(self):
        from temporal_facts import value

        self.activate()
        with self.a.admission() as (version, _, _, _):
            self.a.record(
                "t1",
                version,
                "target__read",
                {"amount": 10},
                "ALLOW",
                "ok",
                subject="alice",
                facts={"amount": 10},
            )
            self.a.record(
                "t2",
                version,
                "target__read",
                {"amount": 5},
                "ALLOW",
                "ok",
                subject="alice",
                facts={"amount": 5},
            )
            self.a.record(
                "t3",
                version,
                "target__read",
                {"amount": 7},
                "DENY",
                "no",
                subject="alice",
                facts={"amount": 7},
            )
            now_ns = int(self.a.clock_seconds() * 1_000_000_000)
            events = self.a.temporal_events(0)
            self.assertEqual(
                value("sum_amount_last_3600s", events, now_ns, "alice", "target__read"), 15
            )
            self.assertEqual(
                value("denials_last_3600s", events, now_ns, "alice", "target__read"), 1
            )
            self.assertEqual(
                value("previous_action", events, now_ns, "alice", "target__read"), "target__read"
            )
        with self.b.admission() as (_, _, _, _):
            events = self.b.temporal_events(0)
            self.assertEqual(len([e for e in events if e["outcome"] == "ALLOW"]), 2)

    def test_audit_tampering_is_detected(self):
        self.activate()
        with self.psycopg.connect(DSN) as db, db:
            db.execute("UPDATE aegis.audit_events SET payload = '{}' WHERE seq = 1")
        with self.assertRaises(ValueError):
            self.b.verify_audit()

    def test_interrupted_publication_rolls_back(self):
        self.activate()
        original = self.a._append
        self.a._append = lambda db, event: (_ for _ in ()).throw(
            RuntimeError("injected interruption")
        )
        try:
            with self.assertRaises(RuntimeError):
                self.a.install(self.bundle2)
        finally:
            self.a._append = original
        self.assertEqual(self.b.status()["version"], 1)
        with self.a.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM aegis.revisions").fetchone()[0], 1)

    def test_connection_loss_never_persists_partial_admission(self):
        self.activate()
        killer = self.psycopg.connect(DSN, autocommit=True)
        try:
            with self.assertRaises(self.psycopg.Error):
                with self.a.transaction() as db:
                    self.a.record(
                        "lost-event",
                        1,
                        "target__read",
                        {"amount": 1},
                        "ALLOW",
                        "allowed",
                        subject="alice",
                    )
                    killer.execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                        "WHERE datname = current_database() AND pid <> pg_backend_pid()"
                    )
                    db.execute("SELECT 1")
        finally:
            killer.close()
        with self.a.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM aegis.decisions").fetchone()[0], 0)
        # Only the publication event survives; the lost admission left no trace.
        self.assertGreaterEqual(self.a.verify_audit()["events"], 1)

    def test_independent_checkpoint_detects_rollback_and_tamper(self):
        import json

        self.activate()
        self.a.record(
            "checkpointed", 1, "target__read", {"amount": 1}, "DENY", "fixture", subject="alice"
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve() / "audit.checkpoint"
            saved = self.a.write_checkpoint(path)
            self.assertEqual(self.a.verify_checkpoint(path)["audit_seq"], saved["audit_seq"])
            forged = json.loads(path.read_text())
            forged["audit_seq"] += 1
            path.write_text(json.dumps(forged))
            with self.assertRaises(ValueError):
                self.a.verify_checkpoint(path)
            self.a.write_checkpoint(path)
            with self.a.transaction() as db:
                db.execute(
                    "UPDATE aegis.runtime SET audit_seq=0, audit_head=%s WHERE slot=1", ("0" * 64,)
                )
            with self.assertRaises(ValueError):
                self.a.verify_checkpoint(path)

    def test_studio_manages_the_shared_authority(self):
        import base64
        import json
        import threading
        from urllib.request import Request, urlopen
        from cryptography.hazmat.primitives import serialization
        import sys

        studio_dir = str(Path(__file__).resolve().parents[1] / "chatbot")
        sys.path.insert(0, studio_dir)  # Studio uses flat top-level imports
        try:
            import chatbot.server as studio
            from config import Settings
        finally:
            sys.path.remove(studio_dir)
        self.activate()
        with tempfile.TemporaryDirectory(prefix="aegis-studio-pg-") as temp:
            base = Path(temp)
            signing = base / "signing.pem"
            signing.write_bytes(
                self.key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            audit = base / "audit.key"
            audit.write_bytes(self.audit_key)
            manifest = base / "candidate.json"
            manifest.write_text(json.dumps(self.manifest), encoding="utf-8")
            token = "studio-test-token-" + "x" * 16
            env = {
                "AEGIS_STATE_DSN": DSN,
                "AEGIS_AUDIT_KEY": str(audit),
                "AEGIS_SIGNING_KEY": str(signing),
                "AEGIS_DEPLOYMENT_MANIFEST": str(manifest),
                "COMPILER_MODE": "real",
                "LLM_MODE": "offline",
                "AEGIS_AUTHOR_TOKEN": token,
                "AEGIS_AUTHOR_NAME": "operator",
                "POLICY_DB": str(base / "staging.sqlite"),
            }
            saved = {k: os.environ.get(k) for k in env}
            os.environ.update(env)
            server = None
            try:
                server = studio.make_server(Settings(compiler_mode="real", llm_mode="offline"), 0)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                port = server.server_address[1]
                auth = "Basic " + base64.b64encode(("operator:" + token).encode()).decode()

                def call(path, body=None):
                    request = Request(
                        "http://127.0.0.1:%d%s" % (port, path),
                        data=None if body is None else json.dumps(body).encode(),
                        headers={
                            "Authorization": auth,
                            "Host": "127.0.0.1:%d" % port,
                            **({} if body is None else {"Content-Type": "application/json"}),
                        },
                    )
                    with urlopen(request, timeout=20) as response:
                        return json.load(response)

                status = call("/api/status")
                self.assertEqual((status["authority"], status["active_version"]), ("postgresql", 1))
                self.assertEqual(call("/api/operations")["authority"], "postgresql")
                self.assertEqual(
                    [(h["version"], h["active"]) for h in call("/api/history")["revisions"]],
                    [(1, True)],
                )
                self.assertEqual(call("/api/control-catalog")["revision"], 1)
                self.assertTrue(call("/api/audit")["verified"])
                paused = call(
                    "/api/operations/pause",
                    {"paused": True, "revision": 0, "reason": "studio test"},
                )
                self.assertTrue(paused["paused"])
                self.assertTrue(self.b.status()["paused"])
                self.assertTrue(call("/api/status")["paused"])
                call("/api/operations/pause", {"paused": False, "revision": 1, "reason": "resume"})
                compiled = call(
                    "/api/compile", {"document": "ALLOW target__read only if amount < 5"}
                )
                self.assertEqual(compiled["result"]["document_status"], "ready", compiled)
                self.assertEqual(compiled["baseline_version"], 1)
                receipt = call(
                    "/api/confirm",
                    {
                        "review_token": compiled["review_token"],
                        "expectations": [
                            {"id": e["id"], "outcome": e["outcome"]} for e in compiled["scenarios"]
                        ],
                        "acknowledged_catalog": True,
                        "acknowledged_ignored": True,
                    },
                )
                self.assertEqual(
                    (receipt["policy_version"], receipt["authority"]), (2, "postgresql")
                )
                self.assertEqual(self.b.status()["version"], 2)
            finally:
                if server is not None:
                    server.shutdown()
                    server.server_close()
                for key, value in saved.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value

    def test_revocation_is_explicit_and_audited(self):
        self.activate()
        action, args = "target__write", {"note": "x"}
        with self.a.admission() as (version, _, _, _):
            with self.a.admission("alice", version, action, args) as (_, _, _, enqueue):
                request_id = enqueue({"subject": "alice", "request_approved": False})
        self.a.review(request_id, 1, "operator", True, ttl=60)
        with self.a.transaction() as db:
            ticket = db.execute("SELECT id FROM aegis.approvals WHERE state='issued'").fetchone()[0]
        self.assertTrue(self.b.revoke(ticket))
        self.assertFalse(self.b.revoke(ticket))
        with self.a.admission() as (version, _, _, _):
            with self.a.admission("alice", version, action, args) as (_, consumed, _, _):
                self.assertIsNone(consumed)


if __name__ == "__main__":
    unittest.main(verbosity=2)

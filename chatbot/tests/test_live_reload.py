"""Local database-backed reload tests, no model calls or external services."""

import hashlib
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from action_registry import canonical, registry_digest, sha
from live_policy import LivePolicy, PolicyUnavailable
from policy_runtime import Engine
from policy_store import load_active


def grant(tool):
    return {"kind": "tool_allow", "params": {"tool": tool}, "source": "synthetic " + tool}


def restriction(kind, **params):
    return {"kind": kind, "params": params, "source": "synthetic " + kind}


def write_policy(path, controls):
    """Runtime-only fixture; authoring and Z3 are tested separately."""
    doc = "\n".join(c["source"] for c in controls)
    bundle = {
        "schema": 1,
        "default_deny": True,
        "registry_sha256": registry_digest(),
        "document": doc,
        "source_sha256": hashlib.sha256(doc.encode()).hexdigest(),
        "rules": [{"id": str(i), "ir": c} for i, c in enumerate(controls)],
        "findings": [],
        "ignored": [],
    }
    with closing(sqlite3.connect(path, timeout=5)) as db, db:
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute(
            "CREATE TABLE IF NOT EXISTS policy_versions (id INTEGER PRIMARY KEY, payload TEXT, digest TEXT, confirmed_at TEXT)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS active_policy (slot INTEGER PRIMARY KEY, version_id INTEGER)"
        )
        db.execute("BEGIN IMMEDIATE")
        version = db.execute(
            "INSERT INTO policy_versions(payload,digest,confirmed_at) VALUES(?,?,?)",
            (canonical(bundle), sha(bundle), "fixture"),
        ).lastrowid
        db.execute("INSERT OR REPLACE INTO active_policy VALUES(1,?)", (version,))
    return version


def request(tool, id="one", **args):
    return {"id": id, "tool": tool, "args": args}


class ReloadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "policy.sqlite"
        self.state = Path(self.temp.name) / "state.sqlite"
        write_policy(self.path, [grant("lookup")])
        self.source = LivePolicy(self.path)
        self.engine = Engine(load_active(self.path), self.state, live_policy=self.source)

    def test_new_policy_without_restart(self):
        self.assertTrue(self.engine.decide(request("lookup"))[0])
        write_policy(self.path, [grant("send_mail")])
        self.assertFalse(self.engine.decide(request("lookup"))[0])
        self.assertTrue(self.engine.decide(request("send_mail"))[0])
        self.assertEqual(self.engine.policy_version, 2)

    def test_stale_approvals_and_step_up_cleared(self):
        controls = [
            grant("wire_transfer"),
            restriction("step_up", tool="wire_transfer", seconds=300),
            restriction("human_approval", tools=["wire_transfer"], mutates=False),
        ]
        write_policy(self.path, controls)
        p = request("wire_transfer")
        self.engine.operator({"action": "step_up"})
        self.engine.operator({"action": "approve", "request": p})
        write_policy(self.path, controls)
        self.assertFalse(self.engine.decide(p)[0])
        self.engine.operator({"action": "step_up"})
        self.assertFalse(self.engine.decide(p)[0])
        self.engine.operator({"action": "approve", "request": p})
        self.assertTrue(self.engine.decide(p)[0])

    def test_session_termination_and_provenance(self):
        controls = [
            grant("install_skill"),
            restriction("provenance", required=["author"]),
            restriction("session_end", maximum_delay_seconds=60, enforced_delay_seconds=0),
        ]
        write_policy(self.path, controls)
        self.engine.operator({"action": "review", "skill": "s", "author": "test"})
        self.assertTrue(self.engine.decide(request("install_skill", skill="s"))[0])
        write_policy(self.path, controls)
        self.assertFalse(self.engine.decide(request("install_skill", skill="s"))[0])
        self.engine.operator({"action": "end"})
        write_policy(self.path, controls)
        self.assertFalse(self.engine.decide(request("install_skill", skill="s"))[0])
        self.assertTrue(self.engine.ended)

    def test_corruption_and_rollback_fail_closed(self):
        self.assertTrue(self.engine.decide(request("lookup"))[0])
        write_policy(self.path, [grant("lookup")])
        self.assertTrue(self.engine.decide(request("lookup"))[0])
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE active_policy SET version_id=1")
        with self.assertRaises(PolicyUnavailable):
            self.engine.decide(request("lookup"))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE active_policy SET version_id=2")
            db.execute("UPDATE policy_versions SET digest='bad' WHERE id=2")
        with self.assertRaises(PolicyUnavailable):
            self.engine.decide(request("lookup"))

    def test_publication_cannot_commit_during_admission(self):
        started = threading.Event()
        done = threading.Event()

        def writer():
            started.set()
            result = write_policy(self.path, [grant("send_mail")])
            done.set()
            return result

        with ThreadPoolExecutor(max_workers=1) as executor:
            with self.source.admission() as snapshot:
                future = executor.submit(writer)
                self.assertTrue(started.wait(1))
                self.assertEqual(snapshot.version, 1)
                self.assertFalse(done.wait(0.15))
            self.assertEqual(future.result(timeout=6), 2)
        self.assertFalse(self.engine.decide(request("lookup"))[0])


if __name__ == "__main__":
    unittest.main()

"""Temporal fact semantics shared by SQLite and PostgreSQL event stores."""

import tempfile
import unittest
from pathlib import Path

from temporal_facts import describe, value

NOW = 1_700_000_000 * 1_000_000_000


def event(ago_ns, outcome="ALLOW", action="transfer", subject="alice", facts=None):
    return {
        "id": str(ago_ns),
        "time_ns": NOW - ago_ns,
        "subject": subject,
        "action": action,
        "outcome": outcome,
        "facts": facts or {},
    }


EVENTS = [
    event(5_000_000_000, action="approve", facts={"amount": 100}),
    event(3_000_000_000, facts={"amount": 20}),
    event(1_000_000_000, outcome="DENY", facts={"amount": 50}),
    event(100, facts={"amount": 30}),
]


class PureSemantics(unittest.TestCase):
    def check(self, name, expected, events=EVENTS):
        self.assertEqual(value(name, events, NOW, "alice", "transfer"), expected, name)

    def test_counts_and_windows(self):
        self.check("calls_last_60s", 2)  # current action, ALLOW
        self.check("subject_calls_last_60s", 3)  # all actions
        self.check("denials_last_60s", 1)
        self.check("violations_last_60s", 1)
        self.check("distinct_actions_last_60s", 2)
        self.check("calls_last_10s", 2)
        self.check("calls_last_86400s", 2)
        self.assertIsNone(describe("calls_last_86401s"))  # bounded window

    def test_fixed_utc_day(self):
        self.check("calls_utc_day", 2)
        self.check("subject_calls_utc_day", 3)
        self.check("denials_utc_day", 1)

    def test_aggregates(self):
        self.check("sum_amount_last_60s", 50)  # current action only
        self.check("subject_sum_amount_last_60s", 150)  # every action
        self.check("sum_amount_last_2s", 30)
        self.check("min_amount_last_60s", 20)
        self.check("max_amount_last_60s", 30)
        self.check("avg_amount_last_60s", 25.0)
        # A missing recorded fact makes the aggregate unknown, never smaller.
        self.check("sum_amount_last_60s", None, EVENTS + [event(200, facts={})])
        # No allowed events -> no evidence of zero.
        self.check("sum_amount_last_60s", None, [event(1, outcome="DENY", facts={"amount": 1})])

    def test_sequence_facts(self):
        self.check("previous_action", "transfer")
        self.check("previous_outcome", "ALLOW")
        self.check("seconds_since_previous_action", 0)
        empty = [event(1, outcome="DENY")]
        self.assertEqual(value("previous_action", empty, NOW, "alice", "transfer"), None)
        self.assertEqual(value("previous_outcome", empty, NOW, "alice", "transfer"), "DENY")
        self.assertEqual(
            value("seconds_since_previous_action", empty, NOW, "alice", "transfer"), None
        )

    def test_resource_keyed_quota(self):
        events = [
            event(3, facts={"customer_id": "a"}),
            event(2, facts={"customer_id": "b"}),
            event(1, facts={"customer_id": "a"}),
        ]
        name = "resource_customer_id_calls_last_60s"
        self.assertEqual(
            value(name, events, NOW, "alice", "transfer", current={"customer_id": "a"}), 2
        )
        self.assertEqual(
            value(name, events, NOW, "alice", "transfer", current={"customer_id": "b"}), 1
        )
        self.assertIsNone(value(name, events, NOW, "alice", "transfer", current=None))
        self.assertEqual(describe(name), "integer")

    def test_subject_isolation_and_unknowns(self):
        self.assertEqual(value("calls_last_60s", EVENTS, NOW, "bob", "transfer"), 0)
        with self.assertRaises(ValueError):
            value("not_a_provider", EVENTS, NOW, "alice", "transfer")

    def test_declared_types(self):
        for name, kind in [
            ("calls_last_60s", "integer"),
            ("avg_amount_last_60s", "number"),
            ("previous_action", "string"),
            ("files_clean", None),
            ("sum_x_last_99999s", None),
        ]:
            self.assertEqual(describe(name), kind, name)


class SQLiteJournal(unittest.TestCase):
    def test_audit_journal_feeds_context_and_records_facts(self):
        from audit_chain import create_key, read_key
        from generic_mcp_gateway import Audit
        from trusted_context import resolve, temporal_facts_for

        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            key_path = base / "audit.key"
            create_key(key_path)
            audit = Audit(base / "audit.sqlite", read_key(key_path))
            audit.record(
                "e1",
                1,
                "transfer",
                {"amount": 40},
                "ALLOW",
                "ok",
                subject="alice",
                facts={"amount": 40},
            )
            audit.record(
                "e2",
                1,
                "transfer",
                {"amount": 2},
                "ALLOW",
                "ok",
                subject="alice",
                facts={"amount": 2},
            )
            audit.record(
                "e3",
                1,
                "transfer",
                {"amount": 9},
                "DENY",
                "no",
                subject="alice",
                facts={"amount": 9},
            )
            fields = {
                "subject": {"type": "string"},
                "sum_amount_last_3600s": {"type": "integer"},
                "denials_last_3600s": {"type": "integer"},
                "previous_action": {"type": "string"},
            }
            resolved = resolve(fields, "alice", "transfer", {"amount": 5}, audit, "http")
            self.assertEqual(resolved["subject"], "alice")
            self.assertEqual(resolved["sum_amount_last_3600s"], 42)
            self.assertEqual(resolved["denials_last_3600s"], 1)
            self.assertEqual(resolved["previous_action"], "transfer")
            self.assertEqual(temporal_facts_for(fields, {"amount": 5}), {"amount": 5})
            self.assertEqual(
                temporal_facts_for({"sum_amount_last_3600s": {"type": "integer"}}, {"other": 5}), {}
            )
            self.assertEqual(
                temporal_facts_for(
                    {"resource_customer_id_calls_last_60s": {"type": "integer"}},
                    {"customer_id": "acme"},
                ),
                {"customer_id": "acme"},
            )

    def test_admission_records_referenced_facts(self):
        import sqlite3
        from contextlib import closing
        from audit_chain import create_key, read_key
        from generic_mcp_gateway import Audit
        from generic_policy import load_registry, strict_json
        from operations import Operations
        from enforcement_core import authorize

        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            key_path = base / "audit.key"
            create_key(key_path)
            audit = Audit(base / "audit.sqlite", read_key(key_path))
            operations = Operations(base / "operations.sqlite")
            registry = load_registry(
                {
                    "tools": {
                        "transfer": {
                            "inputSchema": {
                                "type": "object",
                                "properties": {"amount": {"type": "integer"}},
                                "required": ["amount"],
                                "additionalProperties": False,
                            }
                        }
                    },
                    "contextSchema": {
                        "type": "object",
                        "properties": {
                            "subject": {"type": "string"},
                            "sum_amount_last_3600s": {"type": "integer"},
                        },
                        "required": ["subject", "sum_amount_last_3600s"],
                        "additionalProperties": False,
                    },
                }
            )
            rules = [("r1", {"effect": "allow", "action": "transfer", "condition": True})]
            context = {"sum_amount_last_3600s": 0}
            allowed, reason, pending = authorize(
                registry,
                rules,
                0,
                "alice",
                "transfer",
                {"amount": 7},
                operations,
                audit,
                "event-1",
                context=context,
            )
            self.assertTrue(allowed, reason)
            with closing(sqlite3.connect(base / "audit.sqlite")) as db:
                facts = strict_json(
                    db.execute("SELECT facts FROM decisions WHERE id='event-1'").fetchone()[0]
                )
            self.assertEqual(facts, {"amount": 7})


if __name__ == "__main__":
    unittest.main(verbosity=2)

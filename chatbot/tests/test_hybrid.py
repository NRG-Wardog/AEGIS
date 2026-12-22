import sys
import tempfile
import unittest
from pathlib import Path

CHATBOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CHATBOT))
from adapter import real
from policy_store import publish, load_active
from policy_runtime import Engine


class Model:
    mode = "real"

    def chat(self, messages, **kwargs):
        return '{"candidates":[{"kind":"tool_deny","params":{"tool":"lookup"}}]}'


class HybridTests(unittest.TestCase):
    def test_unknown_tool_not_approved(self):
        result = real.compile_document(
            "Agents may call " + chr(96) + "delete_account" + chr(96) + "."
        )
        self.assertEqual(result["document_status"], "incomplete")

    def test_grant_deny_conflict(self):
        result = real.compile_document("Agents may call lookup.\nAgents must never call lookup.")
        self.assertEqual(result["document_status"], "incomplete")
        self.assertTrue(any(f["kind"] == "contradiction" for f in result["policy_findings"]))

    def test_multi_rule_deadlock(self):
        source = (
            "Agents may call read_pii.\n"
            "Agents must not access fields labeled "
            + chr(96)
            + "PII"
            + chr(96)
            + " outside business hours (UTC Mon 09:00-10:00).\n"
            "Agents must not access fields labeled "
            + chr(96)
            + "PII"
            + chr(96)
            + " outside business hours (UTC Tue 09:00-10:00)."
        )
        result = real.compile_document(source)
        self.assertEqual(result["document_status"], "incomplete")
        self.assertTrue(any(f["kind"] == "deadlock" for f in result["policy_findings"]))

    def test_model_disagreement(self):
        source = "Agents may call lookup."
        result = real.compile_document(source, client=Model())
        self.assertEqual(result["rules"][0]["result"]["status"], "ambiguous")

    def test_sqlite_to_gateway_decisions(self):
        source = "Agents may call lookup.\n" "Agents must never call install_skill."
        result = real.compile_document(source)
        self.assertEqual(result["document_status"], "ready")
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "policy.sqlite"
            self.assertEqual(publish(db, source, result), 1)
            ir = load_active(db)
            engine = Engine(ir, Path(tmp) / "state.sqlite")
            self.assertTrue(engine.decide({"id": "one", "tool": "lookup", "args": {}})[0])
            self.assertFalse(engine.decide({"id": "two", "tool": "wire_transfer", "args": {}})[0])
            self.assertFalse(
                engine.decide({"id": "three", "tool": "install_skill", "args": {"skill": "demo"}})[
                    0
                ]
            )
            source2 = "Agents must never call lookup."
            result2 = real.compile_document(source2)
            self.assertEqual(publish(db, source2, result2), 2)
            engine2 = Engine(load_active(db), Path(tmp) / "state.sqlite")
            self.assertFalse(engine2.decide({"id": "four", "tool": "lookup", "args": {}})[0])

    def test_missing_database_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(Exception):
                load_active(Path(tmp) / "missing.sqlite")

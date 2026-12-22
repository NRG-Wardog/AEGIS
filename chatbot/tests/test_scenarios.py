import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from policy_scenarios import generate_scenarios, check_expectations
from predicate_ir import lower, decision
from action_registry import TOOLS


def control(kind, **params):
    return {"kind": kind, "params": params, "source": "synthetic test"}


class ScenarioTests(unittest.TestCase):
    def setUp(self):
        self.rules = [
            ("r1", control("tool_allow", tool="wire_transfer")),
            ("r2", control("step_up", tool="wire_transfer", seconds=300)),
            ("r3", control("human_approval", tools=["wire_transfer"], mutates=False)),
        ]
        self.examples = generate_scenarios(self.rules)

    def test_boundaries_and_full_policy(self):
        checks, required = lower(
            {"controls": [r for _, r in self.rules], "default_deny": True}, TOOLS
        )
        for item in self.examples:
            expected = "ALLOW" if decision(checks, required, item["fixture"])[0] else "DENY"
            self.assertEqual(item["outcome"], expected)
        wire = [item for item in self.examples if item["tool"] == "wire_transfer"]
        self.assertTrue(any(x["fixture"]["age"] == 300 and x["outcome"] == "ALLOW" for x in wire))
        self.assertTrue(any(x["fixture"]["age"] == 301 and x["outcome"] == "DENY" for x in wire))
        self.assertTrue(
            any(x["fixture"]["approved"] is False and x["outcome"] == "DENY" for x in wire)
        )
        self.assertTrue(
            all(x["outcome"] == "DENY" for x in self.examples if x["tool"] != "wire_transfer")
        )

    def test_reject_mismatch_missing_and_duplicate(self):
        answers = [{"id": e["id"], "outcome": e["outcome"]} for e in self.examples]
        self.assertEqual(check_expectations(self.examples, answers), [])
        answers[0]["outcome"] = "DENY" if answers[0]["outcome"] == "ALLOW" else "ALLOW"
        self.assertEqual(check_expectations(self.examples, answers), [answers[0]["id"]])
        with self.assertRaises(ValueError):
            check_expectations(self.examples, answers[:-1])
        with self.assertRaises(ValueError):
            check_expectations(self.examples, answers[:-1] + [answers[0]])


if __name__ == "__main__":
    unittest.main()

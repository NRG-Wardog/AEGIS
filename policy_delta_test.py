"""Permission-delta tests: semantically equivalent, stronger, weaker and mixed."""

import unittest

from policy_delta import compare


def ir(*rules):
    return {"controls": [{"kind": kind, "params": params} for kind, params in rules]}


def deny(tool):
    return "tool_deny", {"tool": tool}


def step(seconds):
    return "step_up", {"tool": "wire_transfer", "seconds": seconds}


class PolicyDelta(unittest.TestCase):
    def test_rule_reordering_is_equivalent(self):
        a, b = deny("lookup"), step(300)
        self.assertEqual(compare(ir(a, b), ir(b, a))["classification"], "equivalent")

    def test_tighter_step_up_is_not_an_expansion(self):
        result = compare(ir(step(300)), ir(step(45)))
        self.assertEqual(result["classification"], "restriction")
        self.assertEqual(result["restricted_tools"], ["wire_transfer"])
        self.assertTrue(result["tools"]["wire_transfer"]["restricted"]["witness"])

    def test_rule_removal_has_a_counterexample(self):
        result = compare(ir(deny("lookup")), ir())
        self.assertEqual(result["classification"], "expansion")
        self.assertEqual(result["expanded_tools"], ["lookup"])
        self.assertTrue(result["tools"]["lookup"]["expanded"]["witness"])

    def test_mixed_change(self):
        result = compare(ir(deny("lookup")), ir(deny("read_pii")))
        self.assertEqual(result["classification"], "mixed")
        self.assertEqual(result["expanded_tools"], ["lookup"])
        self.assertEqual(result["restricted_tools"], ["read_pii"])

    def test_provenance_fields_share_the_same_world(self):
        old = ir(("provenance", {"required": ["author", "review_id"]}))
        new = ir(("provenance", {"required": ["author"]}))
        result = compare(old, new)
        self.assertEqual(result["expanded_tools"], ["install_skill"])
        self.assertEqual(result["restricted_tools"], [])
        self.assertEqual(set(result["provenance_symbols"]), {"author", "review_id"})

    def test_unknown_solver_is_not_pass(self):
        with self.assertRaisesRegex(RuntimeError, "inconclusive"):
            compare(ir(), ir(), solve=lambda _: ("unknown", None))


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Dependency-free concrete evaluator qualification against independent oracle."""

import random
import unittest
from generic_policy import load_registry, validate_rule, decide


class RuntimeCore(unittest.TestCase):
    def setUp(self):
        self.registry = load_registry(
            {
                "tools": {
                    "change_limit": {
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "amount": {"type": "integer", "minimum": 0, "maximum": 100000},
                                "destination": {"type": "string", "enum": ["internal", "external"]},
                            },
                            "required": ["amount", "destination"],
                            "additionalProperties": False,
                        }
                    },
                    "view": {
                        "inputSchema": {
                            "type": "object",
                            "properties": {},
                            "required": [],
                            "additionalProperties": False,
                        }
                    },
                },
                "contextSchema": {
                    "type": "object",
                    "properties": {"approved": {"type": "boolean"}},
                    "required": ["approved"],
                    "additionalProperties": False,
                },
            }
        )

        def rule(effect, condition):
            return validate_rule(
                {"effect": effect, "action": "change_limit", "condition": condition}, self.registry
            )

        def comparison(op, field, value):
            return {"op": op, "left": {"field": field}, "right": {"value": value}}

        self.rules = [
            ("r1", rule("allow", comparison("le", "arg.amount", 5000))),
            ("r2", rule("allow", comparison("eq", "ctx.approved", True))),
            ("r3", rule("require", comparison("le", "arg.amount", 10000))),
            ("r4", rule("deny", comparison("eq", "arg.destination", "external"))),
        ]

    def test_independent_oracle_2000_requests(self):
        rng = random.Random(20261217)
        amounts = [0, 1, 4999, 5000, 5001, 9999, 10000, 10001, 100000]
        for i in range(2000):
            amount = amounts[i % len(amounts)] if i % 2 else rng.randrange(100001)
            dest = rng.choice(["internal", "external"])
            approved = rng.choice([False, True])
            expected = (amount <= 5000 or approved) and amount <= 10000 and dest == "internal"
            self.assertEqual(
                decide(
                    self.registry,
                    self.rules,
                    "change_limit",
                    {"amount": amount, "destination": dest},
                    {"approved": approved},
                )[0],
                expected,
            )

    def test_default_deny_and_invalid_arguments(self):
        self.assertFalse(decide(self.registry, self.rules, "view", {}, {"approved": True})[0])
        for bad in [True, 1.5, "100", float("nan"), float("inf"), -1, 100001]:
            with self.assertRaises(ValueError):
                decide(
                    self.registry,
                    self.rules,
                    "change_limit",
                    {"amount": bad, "destination": "internal"},
                    {"approved": True},
                )
        with self.assertRaises(ValueError):
            decide(
                self.registry,
                self.rules,
                "change_limit",
                {"amount": 10, "destination": "internal", "approved": True},
                {"approved": False},
            )
        with self.assertRaises(ValueError):
            decide(self.registry, self.rules, "unknown", {}, {"approved": True})

    def test_type_checker_rejects_unknown_and_mismatched_fields(self):
        for condition in [
            {"op": "eq", "left": {"field": "arg.missing"}, "right": {"value": 1}},
            {"op": "eq", "left": {"field": "arg.amount"}, "right": {"value": "1"}},
            {"op": "lt", "left": {"field": "arg.destination"}, "right": {"value": 1}},
            {"op": "execute", "args": []},
        ]:
            with self.assertRaises(ValueError):
                validate_rule(
                    {"effect": "allow", "action": "change_limit", "condition": condition},
                    self.registry,
                )
        # Ordered string comparison is supported (code-point order, exact for
        # ISO-8601); a mixed string/number ordering stays rejected.
        validate_rule(
            {
                "effect": "allow",
                "action": "change_limit",
                "condition": {
                    "op": "lt",
                    "left": {"field": "arg.destination"},
                    "right": {"value": "internal"},
                },
            },
            self.registry,
        )


if __name__ == "__main__":
    unittest.main()

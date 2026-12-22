"""Extended operator algebra: NONE, MIN/MAX/AVG, ordered strings, membership, keys.

Runtime expectations are plain Python; the symbolic side is exercised through
scenario generation, which cross-checks every witness against the concrete
evaluator and raises on disagreement.
"""

import unittest
from generic_policy import load_registry, decide, validate_rule
from schema_tree import layout


def registry():
    return load_registry(
        {
            "ops": {
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "scores": {
                            "type": "array",
                            "items": {"type": "integer", "minimum": 0, "maximum": 100},
                            "maxItems": 3,
                        },
                        "opt_scores": {
                            "type": "array",
                            "items": {"type": "integer"},
                            "maxItems": 2,
                        },
                        "labels": {
                            "type": "object",
                            "additionalProperties": {"type": "string", "maxLength": 8},
                            "maxProperties": 2,
                            "propertyNames": {"maxLength": 8},
                        },
                        "name": {"type": "string", "enum": ["alpha", "beta"]},
                        "threshold": {"type": "integer", "minimum": 0, "maximum": 100},
                    },
                    "required": ["scores", "labels", "name", "threshold"],
                    "additionalProperties": False,
                }
            }
        }
    )


def field(path):
    return {"field": path}


def value(v):
    return {"value": v}


def cmp(op, left, right):
    return {"op": op, "left": left, "right": right}


class ExtendedOperatorTests(unittest.TestCase):
    def setUp(self):
        self.registry = registry()

    def decide(self, condition, args):
        rule = validate_rule(
            {"action": "ops", "effect": "allow_only", "condition": condition}, self.registry
        )
        return decide(self.registry, [("r1", rule)], "ops", args, {})[0]

    def base(self, **overrides):
        return {
            "scores": [10, 20],
            "labels": {"a": "x"},
            "name": "alpha",
            "threshold": 10,
            **overrides,
        }

    def test_none_quantifier(self):
        condition = {
            "op": "none",
            "field": "arg.scores",
            "condition": cmp("gt", field("item"), value(50)),
        }
        for scores, expected in [([], True), ([10, 20], True), ([10, 51], False), ([60], False)]:
            self.assertEqual(self.decide(condition, self.base(scores=scores)), expected)

    def test_none_missing_optional_array_is_unknown(self):
        condition = {
            "op": "none",
            "field": "arg.opt_scores",
            "condition": cmp("gt", field("item"), value(5)),
        }
        self.assertFalse(self.decide(condition, self.base()))  # missing is not empty
        self.assertTrue(self.decide(condition, self.base(opt_scores=[])))
        self.assertFalse(self.decide(condition, self.base(opt_scores=[9])))

    def test_min_max_avg(self):
        for scores in ([], [10, 20], [5, 50, 95], [100]):
            args = self.base(scores=scores)
            expected = bool(scores)
            self.assertEqual(
                self.decide(cmp("ge", {"min": "arg.scores"}, value(5)), args),
                expected and min(scores) >= 5,
            )
            self.assertEqual(
                self.decide(cmp("le", {"max": "arg.scores"}, value(95)), args),
                expected and max(scores) <= 95,
            )
            average = sum(scores) / len(scores) if scores else None
            self.assertEqual(
                self.decide(cmp("le", {"avg": "arg.scores"}, value(40)), args),
                expected and average <= 40,
            )

    def test_ordered_string_comparison(self):
        self.assertTrue(
            self.decide(cmp("lt", field("arg.name"), value("beta")), self.base(name="alpha"))
        )
        self.assertFalse(
            self.decide(cmp("lt", field("arg.name"), value("beta")), self.base(name="beta"))
        )
        self.assertTrue(
            self.decide(cmp("ge", field("arg.name"), value("alpha")), self.base(name="alpha"))
        )

    def test_membership_in_collection_field(self):
        condition = {"op": "in", "left": field("arg.threshold"), "right": field("arg.scores")}
        self.assertTrue(self.decide(condition, self.base(scores=[1, 10, 3], threshold=10)))
        self.assertFalse(self.decide(condition, self.base(scores=[1, 11, 3], threshold=10)))
        self.assertFalse(self.decide(condition, self.base(scores=[], threshold=10)))

    def test_has_key(self):
        condition = {"op": "has_key", "field": "arg.labels", "key": "a"}
        self.assertTrue(self.decide(condition, self.base(labels={"a": "x", "b": "y"})))
        self.assertFalse(self.decide(condition, self.base(labels={"b": "y"})))
        self.assertFalse(self.decide(condition, self.base(labels={})))

    def test_symbolic_and_concrete_agree(self):
        from generic_smt import verify, scenarios

        conditions = [
            {"op": "none", "field": "arg.scores", "condition": cmp("gt", field("item"), value(50))},
            cmp("ge", {"min": "arg.scores"}, value(5)),
            cmp("le", {"max": "arg.scores"}, value(95)),
            cmp("le", {"avg": "arg.scores"}, value(40)),
            cmp("lt", field("arg.name"), value("beta")),
            {"op": "in", "left": field("arg.threshold"), "right": field("arg.scores")},
            {"op": "has_key", "field": "arg.labels", "key": "a"},
        ]
        for condition in conditions:
            rule = validate_rule(
                {"action": "ops", "effect": "allow_only", "condition": condition}, self.registry
            )
            self.assertFalse(
                [f for f in verify(self.registry, [("r1", rule)]) if f["severity"] == "error"],
                condition,
            )
            examples = scenarios(self.registry, [("r1", rule)])
            self.assertTrue(examples, condition)
            for example in examples:
                fixture = example["fixture"]
                self.assertEqual(
                    self.decide(condition, fixture["args"]),
                    example["outcome"] == "ALLOW",
                    (condition, fixture),
                )

    def test_offline_grammar(self):
        from chatbot.adapter.generic import local_parse

        cases = [
            ("ALLOW ops only if none(scores, item > 50)", self.base(scores=[10]), True),
            ("ALLOW ops only if none(scores, item > 50)", self.base(scores=[90]), False),
            ("ALLOW ops only if min(scores) >= 10", self.base(scores=[10, 20]), True),
            ("ALLOW ops only if min(scores) >= 10", self.base(scores=[5, 20]), False),
            ("ALLOW ops only if max(scores) <= 20", self.base(scores=[5, 20]), True),
            ("ALLOW ops only if avg(scores) < 20", self.base(scores=[10, 20]), True),
            ('ALLOW ops only if has_key(labels, "a")', self.base(labels={"a": "x"}), True),
            ('ALLOW ops only if has_key(labels, "a")', self.base(labels={"b": "x"}), False),
            (
                "ALLOW ops only if threshold in scores",
                self.base(scores=[1, 10], threshold=10),
                True,
            ),
            ("ALLOW ops only if threshold in [1, 2]", self.base(threshold=2), True),
            ('ALLOW ops only if name < "beta"', self.base(name="alpha"), True),
            ('ALLOW ops only if name < "beta"', self.base(name="beta"), False),
        ]
        for source, args, expected in cases:
            rule = local_parse(source, self.registry)
            self.assertIsNotNone(rule, source)
            self.assertEqual(
                decide(self.registry, [("r1", rule)], "ops", args, {})[0], expected, source
            )

    def test_layout_roundtrip(self):
        plan = layout(self.registry, "ops")
        for args in (self.base(), self.base(scores=[], labels={"z": "q"}, opt_scores=[1, 2])):
            self.assertEqual(plan.rebuild(plan.project(args, {})), (args, {}))


def string_registry():
    return load_registry(
        {
            "text": {
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string", "maxLength": 12},
                        "words": {
                            "type": "array",
                            "items": {"type": "string", "maxLength": 8},
                            "maxItems": 3,
                        },
                    },
                    "required": ["name", "words"],
                    "additionalProperties": False,
                }
            }
        }
    )


class StringAndCollectionOperators(unittest.TestCase):
    def setUp(self):
        self.registry = string_registry()
        self.rule = lambda condition: validate_rule(
            {"action": "text", "effect": "allow_only", "condition": condition}, self.registry
        )

    def decide(self, condition, **args):
        args = {"name": "alpha", "words": [], **args}
        return decide(self.registry, [("r1", self.rule(condition))], "text", args, {})[0]

    def test_string_operators(self):
        cases = [
            (cmp("contains", field("arg.name"), value("lph")), {"name": "alpha"}, True),
            (cmp("contains", field("arg.name"), value("zzz")), {"name": "alpha"}, False),
            (cmp("starts_with", field("arg.name"), value("al")), {"name": "alpha"}, True),
            (cmp("starts_with", field("arg.name"), value("ph")), {"name": "alpha"}, False),
            (cmp("ends_with", field("arg.name"), value("ha")), {"name": "alpha"}, True),
            (cmp("ends_with", field("arg.name"), value("al")), {"name": "alpha"}, False),
            (cmp("ne", field("arg.name"), value("beta")), {"name": "alpha"}, True),
            (cmp("ne", field("arg.name"), value("alpha")), {"name": "alpha"}, False),
            (cmp("eq", {"length": field("arg.name")}, value(5)), {"name": "alpha"}, True),
            (cmp("eq", {"length": field("arg.name")}, value(4)), {"name": "alpha"}, False),
            (cmp("eq", {"count": "arg.words"}, value(2)), {"words": ["a", "b"]}, True),
            (cmp("eq", {"count": "arg.words"}, value(0)), {"words": []}, True),
            (
                {"op": "matches", "left": field("arg.name"), "right": value("a(l|m)[a-z]+")},
                {"name": "alpha"},
                True,
            ),
            (
                {"op": "matches", "left": field("arg.name"), "right": value("a(l|m)[a-z]+")},
                {"name": "beta"},
                False,
            ),
            (
                {"op": "in", "left": field("arg.name"), "values": ["alpha", "gamma"]},
                {"name": "alpha"},
                True,
            ),
            (
                {"op": "in", "left": field("arg.name"), "values": ["beta", "gamma"]},
                {"name": "alpha"},
                False,
            ),
        ]
        for condition, args, expected in cases:
            self.assertEqual(self.decide(condition, **args), expected, (condition, args))

    def test_regex_budget_is_unknown_not_an_error(self):
        from unittest.mock import patch
        import formal_regex

        condition = {"op": "matches", "left": field("arg.name"), "right": value("[a-z]+")}
        args = {"name": "alpha", "words": []}
        with patch("formal_regex.matches", side_effect=formal_regex.RegexBudget("budget")):
            # An unknown allow condition never grants ...
            self.assertFalse(
                decide(self.registry, [("r1", self.rule(condition))], "text", args, {})[0]
            )
            # ... and an unknown deny condition still blocks a valid grant.
            allow = self.rule(True)
            deny = validate_rule(
                {"action": "text", "effect": "deny", "condition": condition}, self.registry
            )
            self.assertFalse(
                decide(self.registry, [("a", allow), ("d", deny)], "text", args, {})[0]
            )

    def test_symbolic_agreement(self):
        from generic_smt import verify, scenarios

        for condition in [
            cmp("contains", field("arg.name"), value("a")),
            cmp("starts_with", field("arg.name"), value("a")),
            cmp("ends_with", field("arg.name"), value("a")),
            cmp("ne", field("arg.name"), value("alpha")),
            cmp("le", {"length": field("arg.name")}, value(6)),
            cmp("eq", {"count": "arg.words"}, value(1)),
            {"op": "matches", "left": field("arg.name"), "right": value("[a-z]+")},
        ]:
            rule = self.rule(condition)
            self.assertFalse(
                [f for f in verify(self.registry, [("r1", rule)]) if f["severity"] == "error"],
                condition,
            )
            examples = scenarios(self.registry, [("r1", rule)])
            self.assertTrue(examples, condition)
            for example in examples:
                fixture = example["fixture"]
                allowed = decide(
                    self.registry, [("r1", rule)], "text", fixture["args"], fixture["context"]
                )[0]
                self.assertEqual(allowed, example["outcome"] == "ALLOW", (condition, fixture))


if __name__ == "__main__":
    unittest.main(verbosity=2)

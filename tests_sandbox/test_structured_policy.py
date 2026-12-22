import unittest
from generic_policy import load_registry, decide, validate_rule
from schema_tree import layout


def schema():
    return load_registry(
        {
            "send": {
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "customer": {
                            "type": "object",
                            "properties": {
                                "id": {"type": "integer"},
                                "note": {"type": "string", "nullable": True},
                            },
                            "required": ["id"],
                            "additionalProperties": False,
                        },
                        "amounts": {
                            "type": "array",
                            "items": {"type": "integer", "minimum": 0},
                            "maxItems": 4,
                        },
                        "review": {"type": "boolean"},
                    },
                    "required": ["customer", "amounts"],
                    "additionalProperties": False,
                }
            }
        }
    )


def field(path):
    return {"field": path}


def value(v):
    return {"value": v}


def cmp(op, l, r):
    return {"op": op, "left": l, "right": r}


class StructuredTests(unittest.TestCase):
    def setUp(self):
        self.registry = schema()

    def decide(self, condition, args, effect="allow_only"):
        r = validate_rule(
            {"action": "send", "effect": effect, "condition": condition}, self.registry
        )
        return decide(self.registry, [("r1", r)], "send", args, {})[0]

    def test_nested_and_nullable_optional(self):
        cond = {
            "op": "and",
            "args": [
                cmp("eq", field("arg.customer.id"), value(7)),
                {"op": "exists", "field": "arg.customer.note"},
            ],
        }
        self.assertFalse(self.decide(cond, {"customer": {"id": 7}, "amounts": []}))
        self.assertTrue(self.decide(cond, {"customer": {"id": 7, "note": None}, "amounts": []}))
        self.assertFalse(
            self.decide(
                {"op": "not", "arg": cmp("eq", field("arg.customer.note"), value("secret"))},
                {"customer": {"id": 7}, "amounts": []},
            )
        )

    def test_quantifiers_sum_and_empty(self):
        cond = {
            "op": "and",
            "args": [
                {
                    "op": "all",
                    "field": "arg.amounts",
                    "condition": cmp("lt", field("item"), value(5000)),
                },
                cmp("le", {"sum": "arg.amounts"}, value(9000)),
            ],
        }
        for values, expected in [
            ([], True),
            ([4999, 4001], True),
            ([5000], False),
            ([4999, 4999], False),
        ]:
            self.assertEqual(
                self.decide(cond, {"customer": {"id": 1}, "amounts": values}), expected
            )
        self.assertFalse(
            self.decide(
                {
                    "op": "any",
                    "field": "arg.amounts",
                    "condition": cmp("gt", field("item"), value(0)),
                },
                {"customer": {"id": 1}, "amounts": []},
            )
        )

    def test_roundtrip(self):
        plan = layout(self.registry, "send")
        for args in [
            {"customer": {"id": 0}, "amounts": []},
            {"customer": {"id": 2, "note": None}, "amounts": [1, 2, 3], "review": False},
        ]:
            self.assertEqual(plan.rebuild(plan.project(args, {})), (args, {}))

    def test_unknown_deny_blocks(self):
        rule = {
            "action": "send",
            "effect": "deny",
            "condition": cmp("eq", field("arg.review"), value(False)),
        }
        allow = {"action": "send", "effect": "allow", "condition": True}
        self.assertFalse(
            decide(
                self.registry,
                [("a", allow), ("d", rule)],
                "send",
                {"customer": {"id": 0}, "amounts": []},
                {},
            )[0]
        )

    def test_symbolic_concrete_witnesses(self):
        from generic_smt import verify, scenarios

        r = validate_rule(
            {
                "action": "send",
                "effect": "allow_only",
                "condition": {
                    "op": "all",
                    "field": "arg.amounts",
                    "condition": cmp("lt", field("item"), value(5)),
                },
            },
            self.registry,
        )
        self.assertFalse(any(x["severity"] == "error" for x in verify(self.registry, [("r1", r)])))
        examples = scenarios(self.registry, [("r1", r)])
        self.assertEqual({e["outcome"] for e in examples}, {"ALLOW", "DENY"})
        for e in examples:
            self.assertEqual(
                all(x < 5 for x in e["fixture"]["args"]["amounts"]), e["outcome"] == "ALLOW"
            )


class OptionalCollectionGuard(unittest.TestCase):
    def test_missing_array_is_unknown_even_with_constant_predicate(self):
        reg = load_registry(
            {
                "f": {
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "xs": {"type": "array", "items": {"type": "integer"}, "maxItems": 2}
                        },
                        "required": [],
                        "additionalProperties": False,
                    }
                }
            }
        )
        r = {
            "effect": "allow_only",
            "action": "f",
            "condition": {"op": "all", "field": "arg.xs", "condition": True},
        }
        self.assertFalse(decide(reg, [("r1", r)], "f", {}, {})[0])
        self.assertTrue(decide(reg, [("r1", r)], "f", {"xs": []}, {})[0])

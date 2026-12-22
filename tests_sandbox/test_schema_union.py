import unittest
from generic_policy import load_registry, decide, schema_field
from schema_tree import layout


def reg():
    return load_registry(
        {
            "f": {
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "v": {
                            "oneOf": [
                                {"type": "integer", "minimum": 0},
                                {"type": "string"},
                                {"type": "null"},
                            ]
                        }
                    },
                    "required": ["v"],
                    "additionalProperties": False,
                }
            }
        }
    )


class UnionTests(unittest.TestCase):
    def test_value_and_guard(self):
        registry = reg()
        rule = {
            "effect": "allow_only",
            "action": "f",
            "condition": {
                "op": "and",
                "args": [
                    {"op": "exists", "field": "arg.v.as_integer"},
                    {"op": "lt", "left": {"field": "arg.v.as_integer"}, "right": {"value": 5}},
                ],
            },
        }
        for v, ok in [(2, True), (5, False), ("2", False), (None, False)]:
            self.assertEqual(decide(registry, [("r1", rule)], "f", {"v": v}, {})[0], ok)
            p = layout(registry, "f")
            self.assertEqual(p.rebuild(p.project({"v": v}, {})), ({"v": v}, {}))
        with self.assertRaises(ValueError):
            decide(registry, [("r1", rule)], "f", {"v": -1}, {})

    def test_null(self):
        registry = reg()
        rule = {
            "effect": "allow_only",
            "action": "f",
            "condition": {"op": "is_null", "field": "arg.v"},
        }
        for v in (None, 1, ""):
            self.assertEqual(decide(registry, [("r", rule)], "f", {"v": v}, {})[0], v is None)

    def test_overlap(self):
        with self.assertRaises(ValueError):
            schema_field({"oneOf": [{"type": "integer"}, {"type": "number"}]})

    def test_symbolic(self):
        from generic_smt import scenarios

        registry = reg()
        rule = {
            "effect": "allow_only",
            "action": "f",
            "condition": {"op": "exists", "field": "arg.v.as_string"},
        }
        examples = scenarios(registry, [("r", rule)])
        self.assertEqual({e["outcome"] for e in examples}, {"ALLOW", "DENY"})
        for e in examples:
            self.assertEqual(isinstance(e["fixture"]["args"]["v"], str), e["outcome"] == "ALLOW")

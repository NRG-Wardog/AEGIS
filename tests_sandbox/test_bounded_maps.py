import unittest
from generic_policy import load_registry, decide, validate_rule
from schema_tree import layout


def registry():
    return load_registry(
        {
            "labels": {
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tags": {
                            "type": "object",
                            "additionalProperties": {"type": "integer", "minimum": 0},
                            "maxProperties": 3,
                            "propertyNames": {"maxLength": 8},
                        }
                    },
                    "required": ["tags"],
                    "additionalProperties": False,
                }
            }
        }
    )


def rule():
    return {
        "action": "labels",
        "effect": "allow_only",
        "condition": {
            "op": "all",
            "field": "arg.tags",
            "condition": {"op": "lt", "left": {"field": "item.value"}, "right": {"value": 10}},
        },
    }


class MapTests(unittest.TestCase):
    def test_runtime(self):
        reg = registry()
        r = validate_rule(rule(), reg)
        for data, ok in [({}, True), ({"b": 9, "a": 1}, True), ({"x": 10}, False)]:
            args = {"tags": data}
            self.assertEqual(decide(reg, [("r1", r)], "labels", args, {})[0], ok)
            p = layout(reg, "labels")
            self.assertEqual(p.rebuild(p.project(args, {})), (args, {}))
        with self.assertRaises(ValueError):
            decide(reg, [("r1", r)], "labels", {"tags": {"a": 1, "b": 1, "c": 1, "d": 1}}, {})

    def test_symbolic(self):
        from generic_smt import scenarios, verify

        reg = registry()
        r = rule()
        self.assertFalse(any(x["severity"] == "error" for x in verify(reg, [("r1", r)])))
        ex = scenarios(reg, [("r1", r)])
        self.assertEqual({x["outcome"] for x in ex}, {"ALLOW", "DENY"})
        for x in ex:
            self.assertEqual(
                all(v < 10 for v in x["fixture"]["args"]["tags"].values()), x["outcome"] == "ALLOW"
            )

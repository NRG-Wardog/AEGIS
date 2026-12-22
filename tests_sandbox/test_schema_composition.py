import unittest
from generic_policy import schema_field, validate_values, load_registry


class CompositionTests(unittest.TestCase):
    def test_exactly_one(self):
        spec = schema_field({"type": "integer", "oneOf": [{"minimum": 0}, {"maximum": 10}]})
        for x, ok in [(-1, True), (0, False), (10, False), (11, True)]:
            if ok:
                self.assertEqual(validate_values({"v": spec}, {"v": x}), {"v": x})
            else:
                with self.assertRaises(ValueError):
                    validate_values({"v": spec}, {"v": x})

    def test_combination(self):
        spec = schema_field(
            {
                "type": "string",
                "allOf": [{"minLength": 2}],
                "anyOf": [{"enum": ["ab"]}, {"maxLength": 3}],
            }
        )
        for x in ("ab", "abc", "xy"):
            validate_values({"v": spec}, {"v": x})
        for x in ("a", "abcd"):
            with self.assertRaises(ValueError):
                validate_values({"v": spec}, {"v": x})

    def test_unsupported_union(self):
        with self.assertRaises(ValueError):
            schema_field({"type": "integer", "anyOf": [{"type": "string"}]})

    def test_symbolic_witness(self):
        from generic_smt import scenarios, verify

        reg = load_registry(
            {
                "pay": {
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "x": {"type": "integer", "oneOf": [{"minimum": 0}, {"maximum": 10}]}
                        },
                        "required": ["x"],
                        "additionalProperties": False,
                    }
                }
            }
        )
        r = {
            "action": "pay",
            "effect": "allow_only",
            "condition": {"op": "gt", "left": {"field": "arg.x"}, "right": {"value": 10}},
        }
        self.assertFalse(any(x["severity"] == "error" for x in verify(reg, [("r1", r)])))
        e = scenarios(reg, [("r1", r)])
        self.assertEqual({x["outcome"] for x in e}, {"ALLOW", "DENY"})
        for x in e:
            v = x["fixture"]["args"]["x"]
            self.assertTrue(v < 0 or v > 10)

import unittest
from generic_policy import schema_field, validate_values, load_registry


def obj(props, required):
    return {
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": False,
    }


class StructuredComposition(unittest.TestCase):
    def test_object_oneof(self):
        s = obj({"x": {"type": "integer"}, "y": {"type": "string"}}, [])
        s["oneOf"] = [obj({"x": {"type": "integer"}}, ["x"]), obj({"y": {"type": "string"}}, ["y"])]
        n = schema_field(s)
        self.assertEqual(schema_field(n), n)
        for value in [{"x": 1}, {"y": "a"}]:
            validate_values({"v": n}, {"v": value})
        for value in [{}, {"x": 1, "y": "a"}]:
            with self.assertRaises(ValueError):
                validate_values({"v": n}, {"v": value})

    def test_array_allof(self):
        s = {
            "type": "array",
            "items": {"type": "integer"},
            "maxItems": 4,
            "allOf": [{"minItems": 2}, {"items": {"type": "integer", "minimum": 1}}],
        }
        n = schema_field(s)
        validate_values({"v": n}, {"v": [1, 2]})
        for value in [[], [1], [0, 2]]:
            with self.assertRaises(ValueError):
                validate_values({"v": n}, {"v": value})

    def test_smt_domain(self):
        import z3
        from generic_smt import model_for

        s = obj({"x": {"type": "integer"}, "y": {"type": "string"}}, [])
        s["oneOf"] = [obj({"x": {"type": "integer"}}, ["x"]), obj({"y": {"type": "string"}}, ["y"])]
        r = load_registry({"f": {"inputSchema": obj({"v": s}, ["v"])}})
        solver, syms, *_ = model_for(r, "f", [])
        solver.add(syms["arg.v.x.__present"], syms["arg.v.y.__present"])
        self.assertEqual(solver.check(), z3.unsat)

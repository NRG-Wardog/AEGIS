import unittest
import z3

from generic_policy import load_registry, schema_field, validate_values


def obj(props, required=(), **extra):
    return {
        "type": "object",
        "properties": props,
        "required": list(required),
        "additionalProperties": False,
        **extra,
    }


def registry(field_schema):
    return load_registry({"f": {"inputSchema": obj({"v": field_schema}, ["v"])}})


def accepts(schema, value):
    try:
        validate_values({"v": schema}, {"v": value})
        return True
    except ValueError:
        return False


def oracle(raw, value):
    from jsonschema import Draft202012Validator

    return Draft202012Validator(raw).is_valid(value)


class ExtensionBase(unittest.TestCase):
    def roundtrip(self, field_schema, values):
        from schema_tree import layout

        plan = layout(registry(field_schema), "f")
        for value in values:
            args = {"v": value}
            self.assertEqual(plan.rebuild(plan.project(args, {})), (args, {}))

    def agreement(self, field_schema, condition):
        from generic_policy import decide, validate_rule
        from generic_smt import scenarios, verify

        reg = registry(field_schema)
        rule = {"action": "f", "effect": "allow_only", "condition": condition}
        findings = verify(reg, [("r", rule)])
        self.assertFalse([x for x in findings if x["severity"] == "error"], findings)
        examples = scenarios(reg, [("r", rule)])
        self.assertEqual({x["outcome"] for x in examples}, {"ALLOW", "DENY"})
        normalized = schema_field(field_schema)
        checked = validate_rule(rule, reg)
        for example in examples:
            value = example["fixture"]["args"]["v"]
            self.assertTrue(accepts(normalized, value), (value, example))
            allowed = decide(
                reg,
                [("r", checked)],
                "f",
                example["fixture"]["args"],
                example["fixture"]["context"],
            )[0]
            self.assertEqual(example["outcome"] == "ALLOW", allowed, example)


class ConstTests(ExtensionBase):
    def test_scalar_const_intersects_enum(self):
        spec = schema_field({"type": "string", "enum": ["a", "b"], "const": "b"})
        self.assertTrue(accepts(spec, "b"))
        self.assertFalse(accepts(spec, "a"))
        self.assertFalse(accepts(spec, "c"))

    def test_scalar_const_outside_enum_rejected(self):
        with self.assertRaises(ValueError):
            schema_field({"type": "string", "enum": ["a"], "const": "b"})

    def test_scalar_const_type_mismatch_rejected(self):
        for raw in (
            {"type": "integer", "const": "5"},
            {"type": "integer", "minimum": 10, "const": 5},
        ):
            with self.assertRaises(ValueError):
                schema_field(raw)

    def test_object_const(self):
        spec = schema_field(
            obj({"x": {"type": "integer"}, "y": {"type": "string"}}, ["x"], const={"x": 1})
        )
        self.assertTrue(accepts(spec, {"x": 1}))
        for value in ({"x": 2}, {"x": 1, "y": "a"}, {}):
            self.assertFalse(accepts(spec, value), value)
        self.assertTrue(
            oracle(
                obj({"x": {"type": "integer"}, "y": {"type": "string"}}, ["x"], const={"x": 1}),
                {"x": 1},
            )
        )
        self.assertFalse(
            oracle(
                obj({"x": {"type": "integer"}, "y": {"type": "string"}}, ["x"], const={"x": 1}),
                {"x": 1, "y": "a"},
            )
        )

    def test_array_const_lowers_to_tuple(self):
        spec = schema_field({"type": "array", "items": {"type": "integer"}, "const": [1, 2]})
        self.assertEqual(spec["minItems"], 2)
        self.assertEqual(spec["maxItems"], 2)
        self.assertTrue(accepts(spec, [1, 2]))
        for value in ([2, 1], [1], [1, 2, 3], [1, 3]):
            self.assertFalse(accepts(spec, value), value)

    def test_map_const(self):
        spec = schema_field(
            {
                "type": "object",
                "additionalProperties": {"type": "integer"},
                "maxProperties": 3,
                "const": {"a": 1},
            }
        )
        self.assertTrue(accepts(spec, {"a": 1}))
        for value in ({}, {"a": 2}, {"a": 1, "b": 2}):
            self.assertFalse(accepts(spec, value), value)

    def test_null_const(self):
        spec = schema_field({"type": "null", "const": None})
        self.assertTrue(accepts(spec, None))
        self.assertFalse(accepts(spec, 1))
        with self.assertRaises(ValueError):
            schema_field({"type": "string", "const": None})

    def test_const_requires_typed_schema(self):
        with self.assertRaises(ValueError):
            schema_field({"const": 5})

    def test_const_on_heterogeneous_union_rejected(self):
        with self.assertRaises(ValueError):
            schema_field({"oneOf": [{"type": "integer"}, {"type": "string"}], "const": 1})

    def test_const_layout_roundtrip(self):
        self.roundtrip(
            obj({"x": {"type": "integer"}, "y": {"type": "string"}}, ["x"], const={"x": 1}),
            [{"x": 1}],
        )
        self.roundtrip({"type": "array", "items": {"type": "integer"}, "const": [1, 2]}, [[1, 2]])
        self.roundtrip(
            {
                "type": "object",
                "additionalProperties": {"type": "integer"},
                "maxProperties": 3,
                "const": {"a": 1},
            },
            [{"a": 1}],
        )

    def test_const_symbolic_domain(self):
        from generic_smt import literal, model_for

        solver, symbols, *_ = model_for(registry({"type": "integer", "const": 3}), "f", [])
        solver.push()
        solver.add(symbols["arg.v"] == literal(4))
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.add(symbols["arg.v"] == literal(3))
        self.assertEqual(solver.check(), z3.sat)


class TupleArrayTests(ExtensionBase):
    schema = {
        "type": "array",
        "prefixItems": [{"type": "string"}, {"type": "integer"}],
        "items": {"type": "boolean"},
        "minItems": 2,
        "maxItems": 3,
    }

    def test_prefix_items_2020(self):
        spec = schema_field(self.schema)
        for value in (["a", 1], ["a", 1, True]):
            self.assertTrue(accepts(spec, value), value)
        for value in (["a"], ["a", 1, True, False], [1, "a"], ["a", "b"], ["a", 1, 2]):
            self.assertFalse(accepts(spec, value), value)

    def test_prefix_items_draft_oracle(self):
        spec = schema_field(self.schema)
        for value in (
            [],
            ["a"],
            ["a", 1],
            ["a", 1, True],
            ["a", 1, True, False],
            [1, "a"],
            ["a", "b"],
        ):
            self.assertEqual(accepts(spec, value), oracle(self.schema, value), value)

    def test_array_form_items_3_0_and_additional_items(self):
        raw = {
            "type": "array",
            "items": [{"type": "string"}, {"type": "integer"}],
            "additionalItems": {"type": "boolean"},
            "minItems": 2,
            "maxItems": 3,
        }
        spec = schema_field(raw)
        for value in (["a", 1], ["a", 1, True]):
            self.assertTrue(accepts(spec, value), value)
        for value in (["a"], ["a", "b"], [1, "a"], ["a", 1, 2]):
            self.assertFalse(accepts(spec, value), value)

    def test_tuple_without_tail_needs_bound(self):
        spec = schema_field(
            {
                "type": "array",
                "prefixItems": [{"type": "string"}, {"type": "integer"}],
                "maxItems": 2,
            }
        )
        self.assertTrue(accepts(spec, ["a", 1]))
        self.assertTrue(accepts(spec, ["a"]))
        with self.assertRaises(ValueError):
            schema_field({"type": "array", "prefixItems": [{"type": "string"}], "maxItems": 3})

    def test_conflicting_tuple_forms_rejected(self):
        with self.assertRaises(ValueError):
            schema_field(
                {
                    "type": "array",
                    "prefixItems": [{"type": "string"}],
                    "items": [{"type": "integer"}],
                }
            )
        with self.assertRaises(ValueError):
            schema_field(
                {
                    "type": "array",
                    "items": {"type": "integer"},
                    "additionalItems": {"type": "string"},
                }
            )

    def test_tuple_layout_roundtrip(self):
        self.roundtrip(self.schema, [["a", 1], ["a", 1, True]])

    def test_tuple_symbolic_agreement(self):
        self.agreement(
            self.schema, {"op": "eq", "left": {"field": "arg.v.0"}, "right": {"value": "a"}}
        )


class UniqueItemsTests(ExtensionBase):
    def test_unique_scalars(self):
        spec = schema_field(
            {"type": "array", "items": {"type": "integer"}, "uniqueItems": True, "maxItems": 3}
        )
        for value in ([], [1], [1, 2]):
            self.assertTrue(accepts(spec, value), value)
        for value in ([1, 1], [1, 2, 1]):
            self.assertFalse(accepts(spec, value), value)

    def test_unique_numbers_use_json_equality(self):
        spec = schema_field(
            {"type": "array", "items": {"type": "number"}, "uniqueItems": True, "maxItems": 2}
        )
        self.assertFalse(accepts(spec, [1, 1.0]))
        self.assertTrue(accepts(spec, [1, 2]))

    def test_unique_requires_scalar_items(self):
        for raw in (
            {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {},
                    "required": [],
                    "additionalProperties": False,
                },
                "uniqueItems": True,
            },
            {"type": "array", "items": {"type": "string", "nullable": True}, "uniqueItems": True},
        ):
            with self.assertRaises(ValueError):
                schema_field(raw)

    def test_unique_layout_roundtrip(self):
        self.roundtrip(
            {"type": "array", "items": {"type": "integer"}, "uniqueItems": True, "maxItems": 3},
            [[], [1, 2]],
        )

    def test_unique_symbolic_pairwise(self):
        from generic_smt import model_for

        solver, symbols, *_ = model_for(
            registry(
                {"type": "array", "items": {"type": "integer"}, "uniqueItems": True, "maxItems": 3}
            ),
            "f",
            [],
        )
        solver.push()
        solver.add(symbols["arg.v.__count"] == 2, symbols["arg.v.0"] == symbols["arg.v.1"])
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.add(symbols["arg.v.__count"] == 2, symbols["arg.v.0"] != symbols["arg.v.1"])
        self.assertEqual(solver.check(), z3.sat)

    def test_unique_symbolic_coerces_integer_number(self):
        from generic_smt import literal, model_for

        solver, symbols, *_ = model_for(
            registry(
                {
                    "type": "array",
                    "prefixItems": [{"type": "integer"}, {"type": "number"}],
                    "maxItems": 2,
                    "uniqueItems": True,
                }
            ),
            "f",
            [],
        )
        solver.add(
            symbols["arg.v.__count"] == 2,
            symbols["arg.v.0"] == literal(1),
            symbols["arg.v.1"] == literal(1.0),
        )
        self.assertEqual(solver.check(), z3.unsat)

    def test_unique_symbolic_agreement(self):
        self.agreement(
            {"type": "array", "items": {"type": "integer"}, "uniqueItems": True, "maxItems": 3},
            {"op": "le", "left": {"count": "arg.v"}, "right": {"value": 1}},
        )


class ContainsTests(ExtensionBase):
    schema = {
        "type": "array",
        "items": {"type": "integer"},
        "contains": {"minimum": 5},
        "minContains": 1,
        "maxContains": 2,
        "maxItems": 3,
    }

    def test_contains_bounds(self):
        spec = schema_field(self.schema)
        for value in ([5], [5, 6], [1, 5]):
            self.assertTrue(accepts(spec, value), value)
        for value in ([], [1, 2], [5, 6, 7]):
            self.assertFalse(accepts(spec, value), value)

    def test_contains_defaults(self):
        spec = schema_field(
            {
                "type": "array",
                "items": {"type": "integer"},
                "contains": {"minimum": 5},
                "maxItems": 2,
            }
        )
        self.assertEqual(spec["minContains"], 1)
        self.assertEqual(spec["maxContains"], 2)
        self.assertFalse(accepts(spec, [1]))
        self.assertTrue(accepts(spec, [5]))

    def test_min_contains_zero_allows_empty(self):
        spec = schema_field(
            {
                "type": "array",
                "items": {"type": "integer"},
                "contains": {"minimum": 5},
                "minContains": 0,
                "maxContains": 0,
                "maxItems": 2,
            }
        )
        self.assertTrue(accepts(spec, []))
        self.assertTrue(accepts(spec, [1]))
        self.assertFalse(accepts(spec, [5]))

    def test_contains_bounds_require_contains(self):
        with self.assertRaises(ValueError):
            schema_field({"type": "array", "items": {"type": "integer"}, "minContains": 1})
        with self.assertRaises(ValueError):
            schema_field(
                {
                    "type": "array",
                    "items": {"type": "integer"},
                    "contains": {"minimum": 5},
                    "minContains": 2,
                    "maxContains": 1,
                }
            )
        with self.assertRaises(ValueError):
            schema_field(
                {
                    "type": "array",
                    "items": {"type": "integer"},
                    "contains": {"minimum": 5},
                    "minContains": 3,
                    "maxItems": 2,
                }
            )

    def test_contains_type_must_restrict_items(self):
        with self.assertRaises(ValueError):
            schema_field(
                {"type": "array", "items": {"type": "integer"}, "contains": {"type": "string"}}
            )

    def test_contains_draft_oracle(self):
        spec = schema_field(self.schema)
        for value in ([], [1], [5], [5, 6], [5, 6, 7], [1, 5, 2]):
            self.assertEqual(accepts(spec, value), oracle(self.schema, value), value)

    def test_contains_layout_roundtrip(self):
        self.roundtrip(self.schema, [[5], [5, 6], [1, 5]])

    def test_contains_symbolic_count(self):
        from generic_smt import literal, model_for

        solver, symbols, *_ = model_for(registry(self.schema), "f", [])
        solver.push()
        solver.add(
            symbols["arg.v.__count"] == 3,
            symbols["arg.v.0"] >= literal(5),
            symbols["arg.v.1"] >= literal(5),
            symbols["arg.v.2"] >= literal(5),
        )
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.add(
            symbols["arg.v.__count"] == 2,
            symbols["arg.v.0"] >= literal(5),
            symbols["arg.v.1"] < literal(5),
        )
        self.assertEqual(solver.check(), z3.sat)

    def test_contains_symbolic_agreement(self):
        self.agreement(self.schema, {"op": "gt", "left": {"count": "arg.v"}, "right": {"value": 1}})

    def test_contains_tuple_items_must_be_homogeneous(self):
        with self.assertRaises(ValueError):
            schema_field(
                {
                    "type": "array",
                    "prefixItems": [{"type": "integer"}, {"type": "string"}],
                    "maxItems": 2,
                    "contains": {"type": "integer"},
                }
            )


class ConditionalTests(ExtensionBase):
    schema = obj(
        {"kind": {"type": "string"}, "amount": {"type": "integer"}},
        ["kind", "amount"],
        **{
            "if": {"properties": {"kind": {"const": "card"}}},
            "then": {"properties": {"amount": {"maximum": 100}}},
            "else": {"properties": {"amount": {"maximum": 1000}}},
        },
    )

    def test_object_if_then_else(self):
        spec = schema_field(self.schema)
        for value in (
            {"kind": "card", "amount": 50},
            {"kind": "cash", "amount": 500},
            {"kind": "cash", "amount": 1000},
        ):
            self.assertTrue(accepts(spec, value), value)
        for value in ({"kind": "card", "amount": 500}, {"kind": "cash", "amount": 5000}):
            self.assertFalse(accepts(spec, value), value)

    def test_object_if_then_else_draft_oracle(self):
        spec = schema_field(self.schema)
        for value in (
            {"kind": "card", "amount": 50},
            {"kind": "card", "amount": 500},
            {"kind": "cash", "amount": 500},
            {"kind": "cash", "amount": 5000},
        ):
            self.assertEqual(accepts(spec, value), oracle(self.schema, value), value)

    def test_array_if_then_else(self):
        raw = {
            "type": "array",
            "items": {"type": "integer", "minimum": 0},
            "maxItems": 4,
            "if": {"minItems": 2},
            "then": {"items": {"minimum": 10}},
            "else": {"maxItems": 1},
        }
        spec = schema_field(raw)
        for value in ([], [1], [10, 11]):
            self.assertTrue(accepts(spec, value), value)
        self.assertFalse(accepts(spec, [1, 2]))

    def test_then_else_require_if(self):
        with self.assertRaises(ValueError):
            schema_field(obj({"a": {"type": "integer"}}, [], then={"required": ["a"]}))

    def test_if_requires_a_branch(self):
        with self.assertRaises(ValueError):
            schema_field(obj({"a": {"type": "integer"}}, [], **{"if": {"required": ["a"]}}))

    def test_conditional_branch_must_restrict_base(self):
        with self.assertRaises(ValueError):
            schema_field(
                obj(
                    {"a": {"type": "integer"}},
                    [],
                    **{"if": {"properties": {"b": {"type": "integer"}}}, "then": {}},
                )
            )

    def test_conditional_layout_roundtrip(self):
        self.roundtrip(
            self.schema, [{"kind": "card", "amount": 50}, {"kind": "cash", "amount": 500}]
        )

    def test_conditional_symbolic(self):
        from generic_smt import literal, model_for

        solver, symbols, *_ = model_for(registry(self.schema), "f", [])
        solver.push()
        solver.add(symbols["arg.v.kind"] == literal("card"), symbols["arg.v.amount"] > literal(100))
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.push()
        solver.add(
            symbols["arg.v.kind"] == literal("cash"), symbols["arg.v.amount"] > literal(1000)
        )
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.add(
            symbols["arg.v.kind"] == literal("cash"), symbols["arg.v.amount"] == literal(500)
        )
        self.assertEqual(solver.check(), z3.sat)

    def test_conditional_symbolic_agreement(self):
        self.agreement(
            self.schema, {"op": "gt", "left": {"field": "arg.v.amount"}, "right": {"value": 100}}
        )


class DependentTests(ExtensionBase):
    required_schema = obj(
        {"a": {"type": "integer"}, "b": {"type": "integer"}}, [], dependentRequired={"a": ["b"]}
    )
    schema_schema = obj(
        {"a": {"type": "integer"}, "b": {"type": "integer"}},
        [],
        dependentSchemas={"a": {"required": ["b"], "properties": {"b": {"minimum": 10}}}},
    )

    def test_dependent_required(self):
        spec = schema_field(self.required_schema)
        self.assertTrue(accepts(spec, {"a": 1, "b": 2}))
        self.assertTrue(accepts(spec, {"b": 2}))
        self.assertTrue(accepts(spec, {}))
        self.assertFalse(accepts(spec, {"a": 1}))
        for value in ({}, {"a": 1, "b": 2}, {"a": 1}):
            self.assertEqual(accepts(spec, value), oracle(self.required_schema, value), value)

    def test_dependent_schemas(self):
        spec = schema_field(self.schema_schema)
        self.assertTrue(accepts(spec, {"a": 1, "b": 10}))
        self.assertTrue(accepts(spec, {"b": 5}))
        self.assertFalse(accepts(spec, {"a": 1, "b": 5}))
        self.assertFalse(accepts(spec, {"a": 1}))
        for value in ({}, {"a": 1, "b": 10}, {"a": 1, "b": 5}, {"a": 1}, {"b": 5}):
            self.assertEqual(accepts(spec, value), oracle(self.schema_schema, value), value)

    def test_dependent_trigger_must_exist(self):
        with self.assertRaises(ValueError):
            schema_field(obj({"a": {"type": "integer"}}, [], dependentRequired={"z": ["a"]}))
        with self.assertRaises(ValueError):
            schema_field(
                obj({"a": {"type": "integer"}}, [], dependentSchemas={"z": {"required": ["a"]}})
            )

    def test_dependent_layout_roundtrip(self):
        self.roundtrip(self.required_schema, [{"a": 1, "b": 2}, {"b": 2}, {}])
        self.roundtrip(self.schema_schema, [{"a": 1, "b": 10}, {"b": 5}, {}])

    def test_dependent_required_symbolic(self):
        from generic_smt import model_for

        solver, symbols, *_ = model_for(registry(self.required_schema), "f", [])
        solver.push()
        solver.add(symbols["arg.v.a.__present"], z3.Not(symbols["arg.v.b.__present"]))
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.add(symbols["arg.v.a.__present"], symbols["arg.v.b.__present"])
        self.assertEqual(solver.check(), z3.sat)

    def test_dependent_schemas_symbolic(self):
        from generic_smt import literal, model_for

        solver, symbols, *_ = model_for(registry(self.schema_schema), "f", [])
        solver.push()
        solver.add(
            symbols["arg.v.a.__present"],
            symbols["arg.v.b.__present"],
            symbols["arg.v.b"] < literal(10),
        )
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.add(
            symbols["arg.v.a.__present"],
            symbols["arg.v.b.__present"],
            symbols["arg.v.b"] >= literal(10),
        )
        self.assertEqual(solver.check(), z3.sat)

    def test_dependent_symbolic_agreement(self):
        self.agreement(
            self.schema_schema, {"op": "ge", "left": {"field": "arg.v.b"}, "right": {"value": 10}}
        )


class UnsupportedTests(unittest.TestCase):
    def test_unsupported_constructs_still_rejected(self):
        cases = [
            {"type": "string", "not": {"type": "integer"}},
            obj({}, [], patternProperties={}),
            {"type": "array", "items": {"type": "integer"}, "unevaluatedItems": False},
            {"type": "array", "items": {"type": "integer"}, "minContains": 1},
            {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {"x": {"type": "integer"}},
                    "required": ["x"],
                    "additionalProperties": False,
                },
                "uniqueItems": True,
                "maxItems": 1,
            },
            {"type": "string", "if": {"minLength": 1}, "then": {}, "else": {}},
            {
                "type": "array",
                "items": {"oneOf": [{"type": "integer"}, {"type": "string"}]},
                "contains": {"type": "integer"},
            },
            {"type": "array", "items": [{"type": "string"}], "additionalItems": True},
            {"type": "array", "items": {"type": "integer"}, "additionalItems": {"type": "string"}},
            {"oneOf": [{"type": "integer"}, {"type": "string"}], "const": 1},
            {"type": "array", "prefixItems": [{"type": "string"}], "items": [{"type": "integer"}]},
            obj({"a": {"type": "integer"}}, [], dependentRequired={"a": ["zz"]}),
            obj({"a": {"type": "integer"}}, [], then={"required": ["a"]}),
        ]
        for raw in cases:
            with self.assertRaises(ValueError, msg=raw):
                schema_field(raw)


if __name__ == "__main__":
    unittest.main()

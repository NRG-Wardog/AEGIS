"""Advanced object schemas: patternProperties, mixed tails, unevaluatedProperties.

Concrete agreement is checked against jsonschema Draft202012Validator, the
layout must round-trip every accepted value, and the shared Z3 encoding is
checked through the generic policy verifier/scenario generator.
"""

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


class AdvancedBase(unittest.TestCase):
    def roundtrip(self, field_schema, values):
        from schema_tree import layout

        plan = layout(registry(field_schema), "f")
        for value in values:
            args = {"v": value}
            self.assertEqual(plan.rebuild(plan.project(args, {})), (args, {}))

    def agrees(self, field_schema, values):
        normalized = schema_field(field_schema)
        accepted = []
        for value in values:
            self.assertEqual(
                accepts(normalized, value), oracle(field_schema, value), (field_schema, value)
            )
            if oracle(field_schema, value):
                accepted.append(value)
        self.roundtrip(field_schema, accepted)

    def agreement(self, field_schema, condition):
        """Verify a rule and check every SMT witness concretely."""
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
            self.assertTrue(oracle(field_schema, value), (value, example))
            allowed = decide(
                reg,
                [("r", checked)],
                "f",
                example["fixture"]["args"],
                example["fixture"]["context"],
            )[0]
            self.assertEqual(example["outcome"] == "ALLOW", allowed, example)


class PatternPropertiesTests(AdvancedBase):
    overlap = {
        "type": "object",
        "properties": {"x": {"type": "integer", "minimum": 0}},
        "patternProperties": {"x": {"type": "integer", "maximum": 5}},
        "additionalProperties": False,
        "maxProperties": 2,
    }

    def test_overlap_with_declared_property_applies_both(self):
        spec = schema_field(self.overlap)
        self.assertTrue(accepts(spec, {"x": 3}))
        self.assertTrue(accepts(spec, {}))
        self.assertFalse(accepts(spec, {"x": 6}))  # pattern maximum
        self.assertFalse(accepts(spec, {"x": -1}))  # declared minimum
        self.agrees(self.overlap, [{}, {"x": 3}, {"x": 6}, {"x": -1}, {"x": "s"}])

    def test_pattern_admits_undeclared_keys(self):
        raw = {
            "type": "object",
            "properties": {},
            "patternProperties": {"^a": {"type": "integer"}},
            "additionalProperties": False,
            "maxProperties": 3,
        }
        spec = schema_field(raw)
        self.assertTrue(accepts(spec, {"a1": 2}))
        self.assertTrue(accepts(spec, {"abc": 2, "a": 3}))
        self.assertFalse(accepts(spec, {"a1": "s"}))
        self.assertFalse(accepts(spec, {"b": 1}))
        self.agrees(raw, [{}, {"a1": 2}, {"a1": "s"}, {"b": 1}, {"abc": 2, "a": 3}])

    def test_patterns_on_bounded_map(self):
        raw = {
            "type": "object",
            "additionalProperties": {"type": "integer", "minimum": 0},
            "patternProperties": {"^a": {"type": "integer", "maximum": 10}},
            "propertyNames": {"pattern": "^[a-z]+$"},
            "maxProperties": 3,
        }
        spec = schema_field(raw)
        # A key matching the pattern is checked by the pattern only.
        self.assertTrue(accepts(spec, {"aa": -1}))
        self.assertFalse(accepts(spec, {"aa": 11}))
        # A key not matching the pattern is checked by additionalProperties.
        self.assertFalse(accepts(spec, {"b": -1}))
        self.assertTrue(accepts(spec, {"b": 11}))
        self.assertFalse(accepts(spec, {"A": 1}))
        self.agrees(
            raw, [{}, {"aa": -1}, {"aa": 11}, {"b": -1}, {"b": 11}, {"A": 1}, {"aa": 1, "b": 2}]
        )

    def test_map_pattern_value_type_must_agree(self):
        with self.assertRaises(ValueError):
            schema_field(
                {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "patternProperties": {"^a": {"type": "integer"}},
                    "maxProperties": 2,
                }
            )

    def test_optional_property_with_conflicting_pattern_is_absent_only(self):
        raw = {
            "type": "object",
            "properties": {"x": {"type": "string"}},
            "patternProperties": {"x": {"type": "integer"}},
            "additionalProperties": False,
            "maxProperties": 2,
        }
        spec = schema_field(raw)
        self.assertTrue(accepts(spec, {}))
        self.assertFalse(accepts(spec, {"x": "s"}))
        self.assertFalse(accepts(spec, {"x": 1}))
        self.agrees(raw, [{}, {"x": "s"}, {"x": 1}, {"ax": 1}])

    def test_required_property_with_conflicting_pattern_is_rejected(self):
        with self.assertRaises(ValueError):
            schema_field(
                obj({"x": {"type": "string"}}, ["x"], patternProperties={"x": {"type": "integer"}})
            )

    def test_empty_and_invalid_patterns_rejected(self):
        with self.assertRaises(ValueError):
            schema_field(obj({}, patternProperties={}))
        with self.assertRaises(ValueError):
            schema_field(obj({}, patternProperties={"(?=a)": {"type": "string"}}))
        with self.assertRaises(ValueError):
            schema_field(
                {
                    "type": "object",
                    "properties": {},
                    "patternProperties": {"a": {"type": "string"}},
                    "additionalProperties": False,
                    "maxProperties": 2,
                    "propertyNames": {"format": "email"},
                }
            )


class MixedTailTests(AdvancedBase):
    mixed = {
        "type": "object",
        "properties": {"a": {"type": "integer"}},
        "additionalProperties": {"type": "string"},
        "maxProperties": 3,
    }

    def test_fixed_plus_typed_tail(self):
        spec = schema_field(self.mixed)
        for value in ({}, {"a": 1}, {"b": "s"}, {"a": 1, "b": "s"}, {"b": "s", "c": "t"}):
            self.assertTrue(accepts(spec, value), value)
        for value in ({"b": 1}, {"a": "s"}, {"a": 1, "b": "s", "c": "t", "d": "u"}):
            self.assertFalse(accepts(spec, value), value)
        self.agrees(
            self.mixed,
            [
                {},
                {"a": 1},
                {"b": "s"},
                {"a": 1, "b": "s"},
                {"b": 1},
                {"a": "s"},
                {"a": 1, "b": "s", "c": "t", "d": "u"},
            ],
        )

    def test_property_names_apply_to_declared_and_tail(self):
        raw = {
            "type": "object",
            "properties": {"aa": {"type": "integer"}},
            "additionalProperties": {"type": "integer"},
            "propertyNames": {"maxLength": 2},
            "maxProperties": 3,
        }
        spec = schema_field(raw)
        self.assertTrue(accepts(spec, {"aa": 1, "b": 2}))
        self.assertFalse(accepts(spec, {"aaa": 1}))
        self.agrees(
            raw, [{}, {"aa": 1}, {"b": 2}, {"aa": 1, "b": 2}, {"aaa": 1}, {"a": 1, "b": 2, "c": 3}]
        )

    def test_min_and_max_properties_count_fixed_and_tail(self):
        raw = {
            "type": "object",
            "properties": {"a": {"type": "integer"}},
            "additionalProperties": {"type": "integer"},
            "minProperties": 2,
            "maxProperties": 3,
        }
        spec = schema_field(raw)
        self.assertFalse(accepts(spec, {}))
        self.assertFalse(accepts(spec, {"a": 1}))
        self.assertTrue(accepts(spec, {"a": 1, "b": 2}))
        self.assertTrue(accepts(spec, {"a": 1, "b": 2, "c": 3}))
        self.assertFalse(accepts(spec, {"a": 1, "b": 2, "c": 3, "d": 4}))
        self.agrees(
            raw,
            [
                {},
                {"a": 1},
                {"a": 1, "b": 2},
                {"a": 1, "b": 2, "c": 3},
                {"a": 1, "b": 2, "c": 3, "d": 4},
            ],
        )

    def test_additional_properties_true_needs_pattern_coverage(self):
        raw = {
            "type": "object",
            "properties": {},
            "propertyNames": {"enum": ["x1", "x2"]},
            "patternProperties": {"^x": {"type": "integer"}},
            "additionalProperties": True,
            "maxProperties": 2,
        }
        self.agrees(raw, [{}, {"x1": 1}, {"x2": 2}, {"x1": "s"}, {"x1": 1, "x2": 2}])
        with self.assertRaises(ValueError):
            schema_field(
                {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": True,
                    "maxProperties": 2,
                }
            )

    def test_additional_properties_empty_schema_is_true(self):
        raw = {
            "type": "object",
            "properties": {},
            "propertyNames": {"enum": ["x1"]},
            "patternProperties": {"^x": {"type": "integer"}},
            "additionalProperties": {},
            "maxProperties": 1,
        }
        spec = schema_field(raw)
        self.assertTrue(accepts(spec, {"x1": 1}))
        self.assertFalse(accepts(spec, {"x1": "s"}))
        with self.assertRaises(ValueError):
            schema_field(
                {"type": "object", "properties": {}, "additionalProperties": {}, "maxProperties": 2}
            )

    def test_typed_tail_default_bound_is_finite(self):
        raw = {"type": "object", "properties": {}, "additionalProperties": {"type": "integer"}}
        spec = schema_field(raw)
        self.assertTrue(accepts(spec, {str(i): i for i in range(16)}))
        self.assertFalse(accepts(spec, {str(i): i for i in range(17)}))

    def tail_solver(self, raw):
        from generic_smt import model_for

        return model_for(registry(raw), "f", [])

    def test_symbolic_tail_keys_are_ordered_unique_and_not_declared(self):
        solver, symbols, *_ = self.tail_solver(self.mixed)
        count = symbols["arg.v@tail.__count"]
        key = lambda i: symbols["arg.v@tail.%d.key" % i]
        solver.push()
        solver.add(count == 2, key(0) == key(1))
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.push()
        solver.add(count == 2, key(0) > key(1))
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.push()
        solver.add(count == 1, key(0) == "a")
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.push()
        solver.add(count == 2, key(0) == "b", key(1) == "c")
        self.assertEqual(solver.check(), z3.sat)
        solver.pop()

    def test_symbolic_min_max_count(self):
        solver, symbols, *_ = self.tail_solver(
            {
                "type": "object",
                "properties": {"a": {"type": "integer"}},
                "additionalProperties": {"type": "integer"},
                "minProperties": 2,
                "maxProperties": 3,
            }
        )
        solver.push()
        solver.add(symbols["arg.v@tail.__count"] == 0, z3.Not(symbols["arg.v.a.__present"]))
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.push()
        solver.add(symbols["arg.v@tail.__count"] == 3, symbols["arg.v.a.__present"])
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()

    def test_mixed_symbolic_agreement(self):
        self.agreement(self.mixed, {"op": "exists", "field": "arg.v.a"})


class PropertyNamesTests(AdvancedBase):
    def test_fixed_object_names_pattern(self):
        raw = {
            "type": "object",
            "properties": {"ab": {"type": "integer"}, "cd": {"type": "integer"}},
            "propertyNames": {"pattern": "^a"},
            "additionalProperties": False,
        }
        spec = schema_field(raw)
        self.assertTrue(accepts(spec, {}))
        self.assertTrue(accepts(spec, {"ab": 1}))
        self.assertFalse(accepts(spec, {"cd": 1}))
        self.assertFalse(accepts(spec, {"ab": 1, "cd": 2}))
        self.agrees(raw, [{}, {"ab": 1}, {"cd": 1}, {"ab": 1, "cd": 2}])

    def test_required_invalid_name_rejected(self):
        with self.assertRaises(ValueError):
            schema_field(obj({"cd": {"type": "integer"}}, ["cd"], propertyNames={"pattern": "^a"}))

    def test_map_key_pattern(self):
        raw = {
            "type": "object",
            "additionalProperties": {"type": "integer"},
            "propertyNames": {"pattern": "^[a-z]+$"},
            "maxProperties": 2,
        }
        spec = schema_field(raw)
        self.assertTrue(accepts(spec, {"ab": 1}))
        self.assertFalse(accepts(spec, {"A1": 1}))
        self.agrees(raw, [{}, {"ab": 1}, {"A1": 1}, {"ab": 1, "cd": 2}])

    def test_symbolic_map_key_pattern(self):
        from generic_smt import model_for

        raw = {
            "type": "object",
            "additionalProperties": {"type": "integer"},
            "propertyNames": {"pattern": "^[a-z]+$"},
            "maxProperties": 2,
        }
        solver, symbols, *_ = model_for(registry(raw), "f", [])
        solver.push()
        solver.add(symbols["arg.v.__count"] == 1, symbols["arg.v.0.key"] == "A1")
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.push()
        solver.add(symbols["arg.v.__count"] == 1, symbols["arg.v.0.key"] == "ab")
        self.assertEqual(solver.check(), z3.sat)
        solver.pop()

    def test_symbolic_optional_invalid_name_is_impossible(self):
        from generic_smt import model_for

        raw = {
            "type": "object",
            "properties": {"ab": {"type": "integer"}, "cd": {"type": "integer"}},
            "propertyNames": {"pattern": "^a"},
            "additionalProperties": False,
        }
        solver, symbols, *_ = model_for(registry(raw), "f", [])
        solver.push()
        solver.add(symbols["arg.v.cd.__present"])
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.push()
        solver.add(symbols["arg.v.ab.__present"])
        self.assertEqual(solver.check(), z3.sat)
        solver.pop()

    def test_unsupported_property_names_rejected(self):
        for key in ({"type": "integer"}, {"format": "email"}, {"pattern": "(?=a)"}):
            with self.assertRaises(ValueError):
                schema_field(obj({"a": {"type": "integer"}}, propertyNames=key))


class UnevaluatedPropertiesTests(AdvancedBase):
    oneof = {
        "type": "object",
        "maxProperties": 3,
        "oneOf": [
            {
                "properties": {},
                "patternProperties": {"^a": {"type": "integer"}},
                "additionalProperties": False,
            },
            {
                "properties": {},
                "patternProperties": {"^b": {"type": "integer"}},
                "additionalProperties": False,
            },
        ],
        "unevaluatedProperties": False,
    }

    def test_after_oneof(self):
        spec = schema_field(self.oneof)
        self.assertTrue(accepts(spec, {"a1": 1}))
        self.assertTrue(accepts(spec, {"b1": 2}))
        self.assertFalse(accepts(spec, {"c1": 1}))
        self.assertFalse(accepts(spec, {"a1": 1, "b1": 2}))
        self.assertFalse(accepts(spec, {"a1": "s"}))
        self.agrees(
            self.oneof,
            [
                {},
                {"a1": 1},
                {"b1": 2},
                {"c1": 1},
                {"a1": 1, "b1": 2},
                {"a1": "s"},
                {"a1": 1, "a2": 2},
            ],
        )

    def test_after_oneof_symbolic(self):
        from generic_smt import model_for

        solver, symbols, *_ = model_for(registry(self.oneof), "f", [])
        count = symbols["arg.v@tail.__count"]
        key = lambda i: symbols["arg.v@tail.%d.key" % i]
        value = lambda i: symbols["arg.v@tail.%d.value" % i]
        solver.push()
        solver.add(count == 1, key(0) == "zzz")
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        solver.push()
        solver.add(count == 1, key(0) == "abc", value(0) == 1)
        self.assertEqual(solver.check(), z3.sat)
        solver.pop()
        solver.push()
        solver.add(count == 2, key(0) == key(1))
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()

    def test_after_oneof_with_failing_pattern_value(self):
        raw = {
            "type": "object",
            "maxProperties": 3,
            "oneOf": [
                {
                    "properties": {},
                    "patternProperties": {"^a": {"type": "integer", "maximum": 5}},
                    "additionalProperties": False,
                },
                {
                    "properties": {},
                    "patternProperties": {"^b": {"type": "integer"}},
                    "additionalProperties": False,
                },
            ],
            "unevaluatedProperties": False,
        }
        from generic_smt import model_for

        solver, symbols, *_ = model_for(registry(raw), "f", [])
        solver.push()
        solver.add(
            symbols["arg.v@tail.__count"] == 1,
            symbols["arg.v@tail.0.key"] == "abc",
            symbols["arg.v@tail.0.value"] == 6,
        )
        self.assertEqual(solver.check(), z3.unsat)
        solver.pop()
        self.agrees(raw, [{"abc": 3}, {"abc": 6}, {"b": 6}, {"zzz": 1}])

    def test_after_if_then_else(self):
        raw = obj(
            {"a": {"type": "integer"}, "b": {"type": "integer"}, "c": {"type": "integer"}},
            **{
                "if": {"properties": {"a": {"type": "integer"}}, "required": ["a"]},
                "then": {"properties": {"b": {"minimum": 0}}},
                "else": {"properties": {"c": {"minimum": 0}}},
                "unevaluatedProperties": False,
            },
        )
        self.agrees(
            raw, [{}, {"a": 1}, {"a": 1, "b": -1}, {"a": 1, "b": 1}, {"c": -1}, {"c": 1}, {"b": 1}]
        )

    def test_unsupported_forms_rejected(self):
        for raw in (
            {"type": "object", "properties": {}, "unevaluatedProperties": True},
            {"type": "object", "properties": {}, "unevaluatedProperties": {"type": "string"}},
            {
                "type": "object",
                "properties": {"a": {"type": "integer"}},
                "unevaluatedProperties": False,
            },
        ):
            with self.assertRaises(ValueError, msg=raw):
                schema_field(raw)


class RejectionTests(unittest.TestCase):
    def test_unsupported_forms_stay_rejected(self):
        cases = [
            {"type": "object", "properties": {}, "additionalProperties": True, "maxProperties": 2},
            {"type": "object", "properties": {}, "additionalProperties": {}, "maxProperties": 2},
            {
                "type": "object",
                "properties": {},
                "additionalProperties": {"type": "integer"},
                "patternProperties": {"^a": {"type": "string"}},
                "maxProperties": 2,
            },
            {
                "type": "object",
                "properties": {},
                "patternProperties": {},
                "additionalProperties": False,
            },
            {
                "type": "object",
                "properties": {},
                "patternProperties": {"(?=a)": {"type": "string"}},
                "additionalProperties": False,
                "maxProperties": 2,
            },
            {
                "type": "object",
                "properties": {},
                "propertyNames": {"minItems": 1},
                "additionalProperties": {"type": "integer"},
                "maxProperties": 2,
            },
            {
                "type": "object",
                "properties": {},
                "propertyNames": {"pattern": "^a"},
                "additionalProperties": True,
                "maxProperties": 2,
            },
        ]
        for raw in cases:
            with self.assertRaises(ValueError, msg=raw):
                schema_field(raw)

    def test_open_conditional_over_tail_rejected(self):
        raw = {
            "type": "object",
            "maxProperties": 3,
            "properties": {"a": {"type": "integer"}},
            "if": {"properties": {"a": {"type": "integer"}}},
            "then": {"patternProperties": {"^b": {"type": "integer"}}},
            "unevaluatedProperties": False,
        }
        with self.assertRaises(ValueError):
            schema_field(raw)


if __name__ == "__main__":
    unittest.main()

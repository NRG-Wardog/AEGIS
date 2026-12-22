"""Semantic catalog evolution tests: fingerprints, diffs, reuse, gate.

Each test builds old/new manifests directly; no server or gateway is needed.
"""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from action_registry import canonical, sha
from dynamic_catalog import changes
from generic_policy import load_registry
from generic_store import previous_rules
from policy_evolution import (
    BREAKING,
    COMPATIBLE,
    REVIEW,
    action_fingerprint,
    affected_rules,
    classify,
    diff_manifests,
    expansion_gate,
    reuse_decision,
    rule_field_paths,
    smt_expansion_witness,
    subtree_fingerprints,
)


def z3_available():
    try:
        import z3  # noqa: F401

        return True
    except ImportError:
        return False


def context(properties=None, required=()):
    return {
        "type": "object",
        "properties": properties or {},
        "required": list(required),
        "additionalProperties": False,
    }


def action(properties, required=(), description="Example action"):
    return {
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": list(required),
            "additionalProperties": False,
        },
    }


def binding(
    action_id, *, kind="mcp", target_sha256="a" * 64, path=None, ingress=None, contract=None
):
    target, operation = action_id.split("__", 1)
    item = {
        "target": target,
        "target_sha256": target_sha256,
        "kind": kind,
        "operation": operation,
        "path": path,
        "ingress": ingress or "/api/" + target + "/" + operation,
    }
    if contract is not None:
        item["http_contract"] = contract
    return item


def manifest(tools, bindings=None, ctx=None):
    specs = {}
    for name, value in tools.items():
        specs[name] = value if "inputSchema" in value else action(value)
    if bindings is None:
        bindings = {name: binding(name) for name in specs}
    return {
        "format": "aegis-dynamic-v1",
        "registry": {"tools": specs, "contextSchema": ctx or context()},
        "bindings": bindings,
    }


def kinds(diff, action_id):
    return {change["kind"] for change in diff["actions"][action_id]["changes"]}


class FingerprintTests(unittest.TestCase):
    def test_order_insensitive_and_subtree_stable(self):
        first = manifest(
            {
                "bank__pay": action(
                    {
                        "amount": {"type": "integer", "minimum": 1, "enum": [2, 1]},
                        "note": {"type": "string"},
                    },
                    required=["amount"],
                )
            }
        )
        second = manifest(
            {
                "bank__pay": action(
                    {
                        "note": {"type": "string"},
                        "amount": {"type": "integer", "enum": [1, 2], "minimum": 1},
                    },
                    required=["amount"],
                )
            }
        )
        a = load_registry(first["registry"])
        b = load_registry(second["registry"])
        self.assertEqual(action_fingerprint(a, "bank__pay"), action_fingerprint(b, "bank__pay"))
        fa = subtree_fingerprints(a["tools"]["bank__pay"]["args"])
        fb = subtree_fingerprints(b["tools"]["bank__pay"]["args"])
        self.assertEqual(fa, fb)
        changed = manifest(
            {
                "bank__pay": action(
                    {
                        "amount": {"type": "integer", "minimum": 1, "enum": [2, 1]},
                        "note": {"type": "string", "maxLength": 4},
                    },
                    required=["amount"],
                )
            }
        )
        fc = subtree_fingerprints(load_registry(changed["registry"])["tools"]["bank__pay"]["args"])
        self.assertEqual(fa["arg.amount"], fc["arg.amount"])
        self.assertNotEqual(fa["arg.note"], fc["arg.note"])

    def test_enum_reorder_is_not_a_semantic_change(self):
        first = manifest({"bank__pay": action({"amount": {"type": "integer", "enum": [1, 2]}})})
        second = manifest({"bank__pay": action({"amount": {"type": "integer", "enum": [2, 1]}})})
        diff = diff_manifests(first, second)
        self.assertEqual(diff["changed"], [])
        self.assertEqual(classify(diff)["level"], COMPATIBLE)
        self.assertEqual(changes(first, second)["changed"], [])


class SemanticDiffTests(unittest.TestCase):
    def test_rename_is_paired_and_reported(self):
        old = manifest(
            {
                "bank__pay": action({"amount": {"type": "integer"}}),
                "bank__refund": action({"reason": {"type": "string"}}),
            }
        )
        new = manifest(
            {
                "gateway__pay": action({"amount": {"type": "integer"}}),
                "bank__refund": action({"reason": {"type": "string", "maxLength": 8}}),
            }
        )
        diff = diff_manifests(old, new)
        self.assertEqual(
            [(item["from"], item["to"]) for item in diff["renamed"]],
            [("bank__pay", "gateway__pay")],
        )
        self.assertEqual(diff["added"], [])
        self.assertEqual(diff["removed"], [])
        self.assertEqual(diff["actions"]["bank__pay"]["status"], "renamed")
        self.assertEqual(diff["changed"], ["bank__refund"])
        self.assertIn("length_bound_narrowed", kinds(diff, "bank__refund"))
        legacy = changes(old, new)
        self.assertEqual(legacy["added"], ["gateway__pay"])
        self.assertEqual(legacy["removed"], ["bank__pay"])

    def test_field_level_classification(self):
        old = manifest(
            {
                "bank__pay": action(
                    {
                        "amount": {"type": "integer", "minimum": 1, "maximum": 10, "enum": [1, 2]},
                        "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 2},
                        "labels": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                            "maxProperties": 2,
                        },
                        "mode": {"type": "string", "enum": ["a", "b"]},
                        "note": {"type": "string"},
                        "legacy": {"type": "string"},
                    },
                    required=["amount"],
                )
            }
        )
        new = manifest(
            {
                "bank__pay": action(
                    {
                        "amount": {
                            "type": "number",
                            "minimum": 0,
                            "maximum": 20,
                            "enum": [1, 2, 3],
                        },
                        "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 4},
                        "labels": {
                            "type": "object",
                            "additionalProperties": {"type": "string"},
                            "maxProperties": 4,
                        },
                        "mode": {"type": "string", "enum": ["b", "c"]},
                        "note": {"type": "string"},
                        "extra": {"type": "string"},
                        "must": {"type": "boolean"},
                    },
                    required=["amount", "note", "must"],
                )
            }
        )
        diff = diff_manifests(old, new)
        found = kinds(diff, "bank__pay")
        for expected in (
            "type_widened",
            "numeric_bound_widened",
            "enum_widened",
            "max_items_increased",
            "max_properties_increased",
            "enum_changed",
            "field_became_required",
            "field_added_optional",
            "field_added_required",
            "field_removed",
        ):
            self.assertIn(expected, found)
        verdict = classify(diff)
        self.assertEqual(verdict["level"], REVIEW)
        paths = {reason["path"] for reason in verdict["reasons"]}
        self.assertIn("arg.legacy", paths)
        self.assertIn("arg.extra", paths)

    def test_narrowing_is_compatible(self):
        old = manifest(
            {
                "bank__pay": action(
                    {
                        "amount": {
                            "type": "number",
                            "minimum": 0,
                            "maximum": 10,
                            "enum": [1, 2, 3],
                        },
                        "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 4},
                    },
                    required=["amount", "tags"],
                )
            }
        )
        new = manifest(
            {
                "bank__pay": action(
                    {
                        "amount": {"type": "integer", "minimum": 2, "maximum": 8, "enum": [1, 2]},
                        "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 2},
                    },
                    required=["amount"],
                )
            }
        )
        diff = diff_manifests(old, new)
        found = kinds(diff, "bank__pay")
        for expected in (
            "type_narrowed",
            "numeric_bound_narrowed",
            "enum_narrowed",
            "max_items_decreased",
            "field_became_optional",
        ):
            self.assertIn(expected, found)
        self.assertEqual(classify(diff)["level"], REVIEW)  # became_optional widens
        # A pure narrowing (no optionality change) is compatible.
        strict = diff_manifests(
            old,
            manifest(
                {
                    "bank__pay": action(
                        {
                            "amount": {
                                "type": "integer",
                                "minimum": 2,
                                "maximum": 8,
                                "enum": [1, 2],
                            },
                            "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 2},
                        },
                        required=["amount", "tags"],
                    )
                }
            ),
        )
        self.assertEqual(classify(strict)["level"], COMPATIBLE)

    def test_binding_and_type_changes_are_breaking(self):
        old = manifest(
            {
                "bank__pay": action({"amount": {"type": "string"}}),
                "bank__gone": action({"x": {"type": "integer"}}),
            }
        )
        new = manifest(
            {"bank__pay": action({"amount": {"type": "integer"}})},
            bindings={
                "bank__pay": binding("bank__pay", target_sha256="b" * 64, ingress="/api/elsewhere")
            },
        )
        diff = diff_manifests(old, new)
        found = kinds(diff, "bank__pay")
        self.assertIn("type_changed", found)
        self.assertIn("target_identity_changed", found)
        self.assertIn("ingress_changed", found)
        self.assertEqual(diff["actions"]["bank__gone"]["status"], "removed")
        self.assertIn("action_removed", kinds(diff, "bank__gone"))
        self.assertEqual(classify(diff)["level"], BREAKING)

    def test_description_only_change(self):
        old = manifest({"bank__pay": action({"amount": {"type": "integer"}}, description="A")})
        new = manifest({"bank__pay": action({"amount": {"type": "integer"}}, description="B")})
        diff = diff_manifests(old, new)
        self.assertEqual(kinds(diff, "bank__pay"), {"description_only"})
        self.assertEqual(classify(diff)["level"], COMPATIBLE)
        self.assertEqual(changes(old, new)["changed"], ["bank__pay"])

    def test_context_changes_are_reported(self):
        old = manifest(
            {"bank__pay": action({"amount": {"type": "integer"}})},
            ctx=context({"role": {"type": "string"}}, required=["role"]),
        )
        new = manifest(
            {"bank__pay": action({"amount": {"type": "integer"}})},
            ctx=context({"team": {"type": "string"}}),
        )
        diff = diff_manifests(old, new)
        self.assertTrue(diff["context_changed"])
        self.assertIn("field_removed", {c["kind"] for c in diff["context"]["changes"]})
        self.assertIn("field_added_optional", {c["kind"] for c in diff["context"]["changes"]})
        self.assertEqual(classify(diff)["level"], REVIEW)


class AffectedRuleTests(unittest.TestCase):
    def setUp(self):
        self.old = manifest(
            {
                "bank__pay": action(
                    {
                        "amount": {"type": "integer", "maximum": 10},
                        "note": {"type": "string"},
                        "stable": {"type": "string"},
                    }
                ),
                "bank__items": action(
                    {
                        "items": {
                            "type": "array",
                            "maxItems": 2,
                            "items": {
                                "type": "object",
                                "properties": {"amount": {"type": "integer"}},
                                "required": ["amount"],
                                "additionalProperties": False,
                            },
                        }
                    }
                ),
                "bank__gone": action({"x": {"type": "integer"}}),
            }
        )
        self.new = manifest(
            {
                "bank__pay": action(
                    {"amount": {"type": "integer", "maximum": 20}, "stable": {"type": "string"}}
                ),
                "bank__items": action(
                    {
                        "items": {
                            "type": "array",
                            "maxItems": 4,
                            "items": {
                                "type": "object",
                                "properties": {"amount": {"type": "integer"}},
                                "required": ["amount"],
                                "additionalProperties": False,
                            },
                        }
                    }
                ),
            }
        )
        self.diff = diff_manifests(self.old, self.new)

    def test_rule_paths_expand_quantifiers(self):
        condition = {
            "op": "all",
            "field": "arg.items",
            "condition": {"op": "lt", "left": {"field": "item.amount"}, "right": {"value": 5}},
        }
        self.assertEqual(rule_field_paths(condition), {"arg.items", "arg.items[].amount"})

    def test_affected_ids_and_reasons(self):
        rules = [
            (
                "r_amount",
                {
                    "effect": "allow",
                    "action": "bank__pay",
                    "condition": {
                        "op": "lt",
                        "left": {"field": "arg.amount"},
                        "right": {"value": 5},
                    },
                },
            ),
            (
                "r_note",
                {
                    "effect": "deny",
                    "action": "bank__pay",
                    "condition": {"op": "exists", "field": "arg.note"},
                },
            ),
            (
                "r_stable",
                {
                    "effect": "require",
                    "action": "bank__pay",
                    "condition": {
                        "op": "eq",
                        "left": {"field": "arg.stable"},
                        "right": {"value": "x"},
                    },
                },
            ),
            (
                "r_items",
                {
                    "effect": "allow",
                    "action": "bank__items",
                    "condition": {
                        "op": "all",
                        "field": "arg.items",
                        "condition": {
                            "op": "lt",
                            "left": {"field": "item.amount"},
                            "right": {"value": 5},
                        },
                    },
                },
            ),
            (
                "r_index",
                {
                    "effect": "allow",
                    "action": "bank__items",
                    "condition": {
                        "op": "lt",
                        "left": {"field": "arg.items.0.amount"},
                        "right": {"value": 5},
                    },
                },
            ),
            ("r_gone", {"effect": "allow", "action": "bank__gone", "condition": True}),
        ]
        result = affected_rules(rules, self.diff)
        self.assertEqual(
            set(result["affected_ids"]), {"r_amount", "r_note", "r_items", "r_index", "r_gone"}
        )
        self.assertEqual(result["unaffected_ids"], ["r_stable"])
        reasons = {item["id"]: item["reasons"] for item in result["affected"]}
        self.assertEqual(reasons["r_amount"][0]["path"], "arg.amount")
        self.assertEqual(reasons["r_note"][0]["new_fingerprint"], None)
        self.assertEqual(reasons["r_gone"][0]["kind"], "action_removed")

    def test_rule_on_unrelated_action_is_unaffected(self):
        rules = [
            (
                "r_stable",
                {
                    "effect": "allow",
                    "action": "bank__pay",
                    "condition": {
                        "op": "eq",
                        "left": {"field": "arg.stable"},
                        "right": {"value": "x"},
                    },
                },
            )
        ]
        self.assertEqual(affected_rules(rules, self.diff)["unaffected_ids"], ["r_stable"])


class ReuseDecisionTests(unittest.TestCase):
    def setUp(self):
        self.old = manifest(
            {
                "bank__same": action({"a": {"type": "integer"}}),
                "bank__narrow": action(
                    {"a": {"type": "array", "items": {"type": "string"}, "maxItems": 2}}
                ),
                "bank__wide": action(
                    {"a": {"type": "array", "items": {"type": "string"}, "maxItems": 1}}
                ),
                "bank__break": action({"a": {"type": "string"}}),
                "bank__drop": action({"note": {"type": "string"}}),
                "bank__renamed": action({"a": {"type": "integer"}}),
                "bank__gone": action({"a": {"type": "integer"}}),
            }
        )
        self.new = manifest(
            {
                "bank__same": action({"a": {"type": "integer"}}),
                "bank__narrow": action(
                    {"a": {"type": "array", "items": {"type": "string"}, "maxItems": 1}}
                ),
                "bank__wide": action(
                    {"a": {"type": "array", "items": {"type": "string"}, "maxItems": 2}}
                ),
                "bank__break": action({"a": {"type": "integer"}}),
                "bank__drop": action({"other": {"type": "string"}}),
                "other__renamed": action({"a": {"type": "integer"}}),
            }
        )
        self.diff = diff_manifests(self.old, self.new)
        self.rules = [
            ("r_same", {"effect": "allow", "action": "bank__same", "condition": True}),
            (
                "r_narrow",
                {
                    "effect": "allow",
                    "action": "bank__narrow",
                    "condition": {
                        "op": "lt",
                        "left": {"field": "arg.a.__count"},
                        "right": {"value": 2},
                    },
                },
            ),
            ("r_wide", {"effect": "allow", "action": "bank__wide", "condition": True}),
            ("r_break", {"effect": "allow", "action": "bank__break", "condition": True}),
            (
                "r_drop",
                {
                    "effect": "allow",
                    "action": "bank__drop",
                    "condition": {"op": "exists", "field": "arg.note"},
                },
            ),
            ("r_ren", {"effect": "allow", "action": "bank__renamed", "condition": True}),
            ("r_gone", {"effect": "allow", "action": "bank__gone", "condition": True}),
        ]

    def test_per_action_decisions(self):
        decision = reuse_decision(self.diff, self.rules)
        actions = decision["actions"]
        self.assertEqual(actions["bank__same"]["decision"], "reusable")
        self.assertEqual(actions["bank__narrow"]["decision"], "reusable")
        self.assertEqual(actions["bank__wide"]["decision"], "recompile")
        self.assertEqual(actions["bank__break"]["decision"], "blocked")
        self.assertEqual(actions["bank__drop"]["decision"], "blocked")
        self.assertEqual(actions["bank__renamed"]["decision"], "blocked")
        self.assertEqual(actions["bank__gone"]["decision"], "blocked")
        self.assertEqual(set(decision["reusable"]), {"r_same", "r_narrow"})
        self.assertEqual(decision["recompile"], ["r_wide"])
        self.assertEqual(set(decision["blocked"]), {"r_break", "r_drop", "r_ren", "r_gone"})

    def test_action_only_decision_without_rules(self):
        decision = reuse_decision(self.diff)
        self.assertEqual(decision["actions"]["bank__wide"]["decision"], "recompile")
        self.assertEqual(decision["actions"]["bank__same"]["decision"], "reusable")


class ExpansionGateTests(unittest.TestCase):
    def setUp(self):
        self.narrow_old = manifest(
            {"bank__pay": action({"amount": {"type": "integer", "maximum": 10}})}
        )
        self.narrow_new = manifest(
            {"bank__pay": action({"amount": {"type": "integer", "maximum": 8}})}
        )
        self.wide_old = manifest(
            {"bank__pay": action({"amount": {"type": "integer", "maximum": 8}})}
        )
        self.wide_new = manifest(
            {"bank__pay": action({"amount": {"type": "integer", "maximum": 10}})}
        )
        self.r1 = {
            "effect": "allow",
            "action": "bank__pay",
            "condition": {"op": "lt", "left": {"field": "arg.amount"}, "right": {"value": 5}},
        }
        self.r2 = {
            "effect": "allow",
            "action": "bank__pay",
            "condition": {"op": "lt", "left": {"field": "arg.amount"}, "right": {"value": 9}},
        }

    def gate(self, old, new, old_rules, new_rules, witness=None):
        return expansion_gate(
            "bank__pay",
            diff_manifests(old, new),
            old_rules,
            new_rules,
            old_registry=load_registry(old["registry"]),
            new_registry=load_registry(new["registry"]),
            witness=witness,
        )

    def test_compatible_subset_activates_without_solver(self):
        called = []
        result = self.gate(
            self.narrow_old,
            self.narrow_new,
            [("r1", self.r1)],
            [("r1", self.r1)],
            witness=lambda *a: called.append(a) or ("unsat", None),
        )
        self.assertTrue(result["allowed"])
        self.assertEqual(result["status"], "proven_no_expansion")
        self.assertEqual(called, [])

    def test_no_grant_activates(self):
        deny = {"effect": "deny", "action": "bank__pay", "condition": True}
        result = self.gate(self.wide_old, self.wide_new, [("r1", self.r1)], [("r9", deny)])
        self.assertTrue(result["allowed"])

    def test_solver_witnesses(self):
        sat = self.gate(
            self.narrow_old,
            self.narrow_new,
            [("r1", self.r1)],
            [("r2", self.r2)],
            witness=lambda *a: ("sat", "amount=7"),
        )
        self.assertFalse(sat["allowed"])
        self.assertEqual(sat["status"], "expansion_witness")
        unsat = self.gate(
            self.narrow_old,
            self.narrow_new,
            [("r1", self.r1)],
            [("r2", self.r2)],
            witness=lambda *a: ("unsat", None),
        )
        self.assertTrue(unsat["allowed"])
        unknown = self.gate(
            self.narrow_old,
            self.narrow_new,
            [("r1", self.r1)],
            [("r2", self.r2)],
            witness=lambda *a: ("unknown", None),
        )
        self.assertFalse(unknown["allowed"])
        self.assertEqual(unknown["status"], "inconclusive")

    def test_removed_field_blocks_without_registries(self):
        old = manifest({"bank__pay": action({"note": {"type": "string"}})})
        new = manifest({"bank__pay": action({"other": {"type": "string"}})})
        rule = {
            "effect": "allow",
            "action": "bank__pay",
            "condition": {"op": "exists", "field": "arg.note"},
        }
        result = expansion_gate(
            "bank__pay", diff_manifests(old, new), [("r1", rule)], [("r1", rule)]
        )
        self.assertFalse(result["allowed"])
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["reasons"][0]["kind"], "rule_field_missing")

    def test_incompatible_change_never_activates(self):
        for old, new in (
            (self.wide_old, self.wide_new),
            (
                manifest({"bank__pay": action({"amount": {"type": "string"}})}),
                manifest({"bank__pay": action({"amount": {"type": "integer"}})}),
            ),
            (
                manifest(
                    {
                        "bank__pay": action({"amount": {"type": "integer"}}),
                        "bank__other": action({"x": {"type": "integer"}}),
                    }
                ),
                manifest({"bank__other": action({"x": {"type": "integer"}})}),
            ),
        ):
            result = self.gate(
                old, new, [("r1", self.r1)], [("r1", self.r1)], witness=lambda *a: ("unsat", None)
            )
            self.assertFalse(result["allowed"], result)
            self.assertIn(result["status"], ("blocked", "inconclusive"))


@unittest.skipUnless(z3_available(), "z3 unavailable")
class RealSmtWitnessTests(unittest.TestCase):
    def setUp(self):
        self.manifest = manifest(
            {"bank__pay": action({"amount": {"type": "integer", "minimum": 0, "maximum": 100}})}
        )
        self.registry = load_registry(self.manifest["registry"])
        self.old = [
            (
                "r1",
                {
                    "effect": "allow",
                    "action": "bank__pay",
                    "condition": {
                        "op": "lt",
                        "left": {"field": "arg.amount"},
                        "right": {"value": 5},
                    },
                },
            )
        ]
        self.wider = [
            (
                "r1",
                {
                    "effect": "allow",
                    "action": "bank__pay",
                    "condition": {
                        "op": "lt",
                        "left": {"field": "arg.amount"},
                        "right": {"value": 9},
                    },
                },
            )
        ]
        self.narrower = [
            (
                "r1",
                {
                    "effect": "allow",
                    "action": "bank__pay",
                    "condition": {
                        "op": "lt",
                        "left": {"field": "arg.amount"},
                        "right": {"value": 3},
                    },
                },
            )
        ]

    def test_solver_witness(self):
        status, witness = smt_expansion_witness(
            "bank__pay", self.old, self.wider, self.registry, self.registry
        )
        self.assertEqual(status, "sat")
        self.assertTrue(witness)
        self.assertEqual(
            smt_expansion_witness(
                "bank__pay", self.old, self.narrower, self.registry, self.registry
            ),
            ("unsat", None),
        )

    def test_gate_uses_real_solver(self):
        diff = diff_manifests(self.manifest, self.manifest)
        blocked = expansion_gate(
            "bank__pay",
            diff,
            self.old,
            self.wider,
            old_registry=self.registry,
            new_registry=self.registry,
        )
        self.assertFalse(blocked["allowed"])
        self.assertEqual(blocked["status"], "expansion_witness")
        allowed = expansion_gate(
            "bank__pay",
            diff,
            self.old,
            self.narrower,
            old_registry=self.registry,
            new_registry=self.registry,
        )
        self.assertTrue(allowed["allowed"])
        self.assertEqual(allowed["status"], "proven_no_expansion")


class PreviousRulesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "policy.sqlite"
        self.old = manifest(
            {
                "bank__pay": action({"amount": {"type": "integer", "maximum": 10}}),
                "bank__refund": action({"amount": {"type": "integer", "maximum": 10}}),
            }
        )
        self.old_registry = load_registry(self.old["registry"])
        self.pay = {
            "effect": "allow",
            "action": "bank__pay",
            "condition": {"op": "lt", "left": {"field": "arg.amount"}, "right": {"value": 5}},
        }
        self.refund = {"effect": "allow", "action": "bank__refund", "condition": True}
        payload = {
            "schema": 2,
            "author": "test",
            "registry_sha256": sha(self.old_registry),
            "source_sha256": "0" * 64,
            "document": "ALLOW pay, refund",
            "rules": [["r1", self.pay], ["r2", self.refund]],
            "findings": [],
            "ignored": [],
            "scenario_review": {"examples": [], "expectations": []},
            "deployment": self.old,
        }
        self.payload = payload
        self._write(payload)

    def _write(self, payload):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""CREATE TABLE IF NOT EXISTS policy_versions
                (id INTEGER PRIMARY KEY,payload TEXT NOT NULL,digest TEXT NOT NULL,confirmed_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS active_policy
                (slot INTEGER PRIMARY KEY CHECK(slot=1),version_id INTEGER NOT NULL);""")
            db.execute("DELETE FROM active_policy")
            db.execute("DELETE FROM policy_versions")
            db.execute(
                "INSERT INTO policy_versions VALUES(1,?,?,?)",
                (canonical(payload), sha(payload), "test"),
            )
            db.execute("INSERT INTO active_policy VALUES(1,1)")

    def registry(self, tools):
        return load_registry({"tools": tools, "contextSchema": context()})

    def test_unchanged_registry_reuses_all(self):
        self.assertEqual(
            previous_rules(self.path, self.old_registry, 1), [["r1", self.pay], ["r2", self.refund]]
        )

    def test_narrowed_action_reuses_rules(self):
        new = self.registry(
            {
                "bank__pay": action({"amount": {"type": "integer", "maximum": 8}}),
                "bank__refund": action({"amount": {"type": "integer", "maximum": 10}}),
            }
        )
        self.assertEqual(previous_rules(self.path, new, 1), [["r1", self.pay], ["r2", self.refund]])

    def test_widened_action_drops_only_its_rules(self):
        new = self.registry(
            {
                "bank__pay": action({"amount": {"type": "integer", "maximum": 20}}),
                "bank__refund": action({"amount": {"type": "integer", "maximum": 10}}),
            }
        )
        self.assertEqual(previous_rules(self.path, new, 1), [["r2", self.refund]])

    def test_removed_action_drops_its_rules(self):
        new = self.registry(
            {"bank__refund": action({"amount": {"type": "integer", "maximum": 10}})}
        )
        self.assertEqual(previous_rules(self.path, new, 1), [["r2", self.refund]])

    def test_all_actions_incompatible_returns_none(self):
        new = self.registry(
            {
                "bank__pay": action({"amount": {"type": "integer", "maximum": 20}}),
                "bank__refund": action({"amount": {"type": "integer", "maximum": 20}}),
            }
        )
        self.assertIsNone(previous_rules(self.path, new, 1))

    def test_missing_deployment_fails_closed(self):
        payload = {k: v for k, v in self.payload.items() if k != "deployment"}
        self._write(payload)
        new = self.registry(
            {
                "bank__pay": action({"amount": {"type": "integer", "maximum": 20}}),
                "bank__refund": action({"amount": {"type": "integer", "maximum": 10}}),
            }
        )
        self.assertIsNone(previous_rules(self.path, new, 1))

    def test_registry_mismatch_against_deployment_fails_closed(self):
        payload = dict(self.payload)
        payload["registry_sha256"] = "f" * 64
        self._write(payload)
        new = self.registry(
            {
                "bank__pay": action({"amount": {"type": "integer", "maximum": 8}}),
                "bank__refund": action({"amount": {"type": "integer", "maximum": 10}}),
            }
        )
        self.assertIsNone(previous_rules(self.path, new, 1))


if __name__ == "__main__":
    unittest.main()

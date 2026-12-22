"""Focused descriptor and catalog tests (no MCP server dependency)."""

import json
import tempfile
import unittest
from pathlib import Path
from dynamic_catalog import targets, build_manifest, validate_manifest, changes
from generic_policy import decide
from action_registry import sha


def context():
    return {"type": "object", "properties": {}, "required": [], "additionalProperties": False}


def tool():
    return {
        "description": "Example action",
        "inputSchema": {
            "type": "object",
            "properties": {"amount": {"type": "integer"}},
            "required": ["amount"],
            "additionalProperties": False,
        },
    }


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "adapters.json"
        self.bank = {
            "kind": "rest",
            "origin": "http://127.0.0.1:8790",
            "spec": str(Path(self.temp.name) / "openapi.json"),
            "token_file": str(Path(self.temp.name) / "bank.token"),
            "ingress_prefix": "/api",
        }
        self.crm = {
            "kind": "mcp",
            "url": "https://crm.example.invalid:443/mcp",
            "token_env": "CRM_TOKEN",
        }

    def read(self, entries):
        self.path.write_text(
            json.dumps({"format": "aegis-adapters-v1", "targets": entries}), encoding="utf-8"
        )
        return targets(self.path)

    def build(self, entries):
        inventory = self.read(entries)
        discovered = {
            n: ({"pay": tool()}, {"pay": "/api/pay"} if t["kind"] == "rest" else {})
            for n, t in inventory.items()
        }
        return build_manifest(inventory, discovered, context())

    def test_same_endpoint_path(self):
        m = self.build({"bank": self.bank})
        self.assertEqual(m["bindings"]["bank__pay"]["ingress"], "/api/pay")
        self.assertEqual(m["bindings"]["bank__pay"]["target_sha256"], sha(self.bank))
        self.assertEqual(set(validate_manifest(m)["tools"]), {"bank__pay"})

    def test_hot_add_default_deny(self):
        before = self.build({"bank": self.bank})
        after = self.build({"bank": self.bank, "crm": self.crm})
        self.assertEqual(changes(before, after)["added"], ["crm__pay"])
        rules = [("r1", {"effect": "allow", "action": "bank__pay", "condition": True})]
        registry = validate_manifest(after)
        self.assertTrue(decide(registry, rules, "bank__pay", {"amount": 1}, {})[0])
        self.assertFalse(decide(registry, rules, "crm__pay", {"amount": 1}, {})[0])
        self.assertEqual(changes(after, before)["removed"], ["crm__pay"])

    def test_duplicate_routes(self):
        with self.assertRaises(ValueError):
            self.build({"bank": self.bank, "other": self.bank})

    def test_namespace_collision(self):
        inv = self.read({"a": self.crm, "a__b": self.crm})
        with self.assertRaises(ValueError):
            build_manifest(
                inv, {"a": ({"b__c": tool()}, {}), "a__b": ({"c": tool()}, {})}, context()
            )

    def test_unsafe_descriptors(self):
        for patch in (
            {"token_env": "OTHER"},
            {"token_file": "relative"},
            {"origin": "http://not-local.invalid:80"},
            {"ingress_prefix": "/api/../admin"},
            {"script": "print(1)"},
        ):
            with self.assertRaises(ValueError):
                self.read({"bank": {**self.bank, **patch}})

    def test_tampered_route(self):
        m = self.build({"bank": self.bank})
        m["bindings"]["bank__pay"]["ingress"] = "/api/admin"
        with self.assertRaises(ValueError):
            validate_manifest(m)

    def test_changed_binding(self):
        before = self.build({"bank": self.bank})
        after = self.build({"bank": {**self.bank, "origin": "http://127.0.0.1:8791"}})
        self.assertEqual(changes(before, after)["changed"], ["bank__pay"])


if __name__ == "__main__":
    unittest.main()

"""Generic compiler: schema independence, offline, hybrid disagreement, SMT."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "chatbot")]
from generic_policy import load_registry, decide, strict_json
from generic_smt import scenarios
from adapter import generic
from config import Settings, load_settings
from llm import LLM


def registry():
    return load_registry(
        {
            "tools": {
                "set_limit": {
                    "description": "Set a limit",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "limit": {"type": "integer", "minimum": 0},
                            "max": {"type": "integer", "minimum": 0},
                        },
                        "required": ["limit", "max"],
                        "additionalProperties": False,
                    },
                },
                "send_report": {
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "destination": {"type": "string", "enum": ["internal", "external"]}
                        },
                        "required": ["destination"],
                        "additionalProperties": False,
                    }
                },
            },
            "contextSchema": {
                "type": "object",
                "properties": {"reviewed": {"type": "boolean"}},
                "required": ["reviewed"],
                "additionalProperties": False,
            },
        }
    )


def compiled(result):
    return [
        (r["id"], r["result"]["ir"]["params"])
        for r in result["rules"]
        if r["result"]["status"] == "ok"
    ]


class GenericTests(unittest.TestCase):
    def test_offline_multi_domain_fields_and_connectives(self):
        reg = registry()
        with patch.object(LLM, "chat", side_effect=AssertionError("network")) as spy:
            result = generic.compile_document(
                "ALLOW set_limit only if limit <= max and (limit < 100 or ctx.reviewed == true)\n"
                'ALLOW send_report only if destination IN ["internal"]',
                reg,
                client=LLM(Settings(llm_mode="offline")),
            )
            spy.assert_not_called()
        self.assertEqual(result["document_status"], "ready", result)
        rules = compiled(result)
        for limit in [0, 99, 100, 101]:
            for maximum in [0, 99, 101]:
                for reviewed in [False, True]:
                    self.assertEqual(
                        decide(
                            reg,
                            rules,
                            "set_limit",
                            {"limit": limit, "max": maximum},
                            {"reviewed": reviewed},
                        )[0],
                        limit <= maximum and (limit < 100 or reviewed),
                    )
        for example in scenarios(reg, rules):
            f = example["fixture"]
            self.assertEqual(
                example["outcome"],
                "ALLOW" if decide(reg, rules, f["action"], f["args"], f["context"])[0] else "DENY",
            )

    def test_conflict_and_joint_deadlock(self):
        reg = registry()
        for policy in [
            "ALLOW set_limit\nDENY set_limit if limit > 10",
            "ALLOW set_limit\nREQUIRE set_limit if limit < 10\nREQUIRE set_limit if limit >= 10",
        ]:
            r = generic.compile_document(policy, reg)
            self.assertEqual(r["document_status"], "incomplete", r)
            self.assertTrue(any(f["severity"] == "error" for f in r["policy_findings"]))

    def test_unknown_and_spoofing(self):
        reg = registry()
        for text in [
            "ALLOW unknown",
            "ALLOW set_limit only if nonexistent == true",
            'ALLOW set_limit only if limit == "10"',
        ]:
            self.assertEqual(generic.compile_document(text, reg)["document_status"], "incomplete")
        rule = generic.local_parse("ALLOW set_limit only if ctx.reviewed", reg)
        with self.assertRaises(ValueError):
            decide(
                reg,
                [("r1", rule)],
                "set_limit",
                {"limit": 1, "max": 2, "reviewed": True},
                {"reviewed": False},
            )

    def test_model_failure_and_disagreement(self):
        reg = registry()

        class Model:
            mode = "real"

            def chat(self, *a, **k):
                raise TimeoutError()

        model = Model()
        r = generic.compile_document("ALLOW set_limit", reg, client=model)
        self.assertEqual(r["document_status"], "ready")
        self.assertTrue(any(f["kind"] == "llm_unavailable" for f in r["policy_findings"]))
        r = generic.compile_document("Do whatever seems wise", reg, client=model)
        self.assertEqual(r["document_status"], "incomplete")

        class Other:
            mode = "real"

            def chat(self, *a, **k):
                return '{"candidates":[{"effect":"deny","action":"set_limit","condition":true}]}'

        r = generic.compile_document("ALLOW set_limit", reg, client=Other())
        # A unique offline parse is never degraded by an LLM alternative; the
        # disagreement is surfaced as a warning instead.
        self.assertEqual(r["rules"][0]["result"]["status"], "ok")
        self.assertTrue(any(f["kind"] == "llm_disagreement" for f in r["policy_findings"]))

    def test_policy_delta(self):
        reg = registry()
        old = compiled(generic.compile_document("ALLOW set_limit only if limit < 10", reg))
        new = compiled(generic.compile_document("ALLOW set_limit only if limit < 20", reg))
        cases = scenarios(reg, new, previous=old)
        self.assertTrue(
            any(
                e["previous_outcome"] == "DENY"
                and e["outcome"] == "ALLOW"
                and 10 <= e["fixture"]["args"]["limit"] < 20
                for e in cases
            )
        )
        reverse = scenarios(reg, old, previous=new)
        self.assertTrue(
            any(e["previous_outcome"] == "ALLOW" and e["outcome"] == "DENY" for e in reverse)
        )

    def test_duplicate_json_and_unsupported_schema(self):
        for text in ['{"x":1,"x":2}', '{"x":NaN}']:
            with self.assertRaises(ValueError):
                strict_json(text)
        with self.assertRaises(ValueError):
            load_registry(
                {
                    "tool": {
                        "inputSchema": {
                            "type": "object",
                            "properties": {"x": {"type": "array"}},
                            "required": ["x"],
                        }
                    }
                }
            )

    def test_auto_and_nebius_aliases(self):
        path = Path("/nonexistent")
        self.assertEqual(load_settings(path, environ={"LLM_MODE": "auto"}).llm_mode, "offline")
        s = load_settings(
            path,
            environ={
                "LLM_MODE": "auto",
                "TF_API_KEY": "synthetic",
                "TF_BASE_URL": "https://provider.example/v1",
                "TF_MODEL": "test",
            },
        )
        self.assertEqual(
            (s.llm_mode, s.llm_model, s.llm_base_url),
            ("real", "test", "https://provider.example/v1"),
        )


if __name__ == "__main__":
    unittest.main()

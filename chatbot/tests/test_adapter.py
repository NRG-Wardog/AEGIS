"""Adapter contract tests (interface v2). Run from chatbot/:  python3 -m unittest discover -s tests"""

import copy
import os
import sys
import unittest
from pathlib import Path
from unittest import mock as patch

CHATBOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CHATBOT))

from adapter import check_response, compile_document  # noqa: E402
from adapter import mock as mock_impl  # noqa: E402
from adapter.summaries import TEMPLATES, generic_summary, summarize  # noqa: E402
from adapter.types import failure  # noqa: E402

SAMPLE = (CHATBOT / "samples" / "bank-policy.txt").read_text(encoding="utf-8")
CONFLICT = (CHATBOT / "samples" / "conflicting-policy.txt").read_text(encoding="utf-8")


def run(document, answers=None, choices=None, mode="mock"):
    with patch.patch.dict(os.environ, {"COMPILER_MODE": mode}):
        return compile_document(document, answers, choices)


def statuses(response):
    return {r["id"]: r["result"]["status"] for r in response["rules"]}


def is_fallback(response, document):
    return (
        response["document_status"] == "incomplete"
        and len(response["rules"]) == 1
        and response["rules"][0]["id"] == "r1"
        and response["rules"][0]["source"] == document
        and response["rules"][0]["result"]["missing"][0]["id"] == "rephrase"
    )


class SampleDocumentTest(unittest.TestCase):
    def test_sample_rules_and_statuses(self):
        response = run(SAMPLE)
        self.assertEqual(response["interface_version"], 2)
        self.assertEqual(response["document_status"], "incomplete")
        self.assertEqual(
            statuses(response),
            {
                "r1": "ok",
                "r2": "ok",
                "r3": "needs_info",
                "r4": "ambiguous",
                "r5": "ok",
                "r6": "ok",
                "r7": "ok",
            },
        )
        kinds = {
            r["id"]: r["result"]["ir"]["kind"]
            for r in response["rules"]
            if r["result"]["status"] == "ok"
        }
        self.assertEqual(
            kinds,
            {
                "r1": "step_up",
                "r2": "data_route",
                "r5": "tool_deny",
                "r6": "tool_allow",
                "r7": "session_end",
            },
        )
        self.assertEqual(
            response["rules"][0]["result"]["ir"]["params"],
            {"tool": "wire_transfer", "seconds": 300},
        )
        self.assertEqual(response["policy_findings"], [])

    def test_every_source_is_exact_text_from_the_document(self):
        for rule in run(SAMPLE)["rules"]:
            self.assertIn(rule["source"], SAMPLE)

    def test_headings_and_descriptions_are_ignored_not_dropped(self):
        ignored = run(SAMPLE)["ignored"]
        self.assertEqual([i["reason"] for i in ignored], ["heading", "description, not a rule"])
        self.assertTrue(ignored[0]["text"].startswith("# Retail banking"))

    def test_answers_and_choice_make_the_document_ready(self):
        answers = [
            {"rule_id": "r3", "id": "timezone", "value": "UTC"},
            {"rule_id": "r3", "id": "hours", "value": "09:00-17:00"},
        ]
        choices = [{"rule_id": "r4", "option_id": "b"}]
        response = run(SAMPLE, answers, choices)
        self.assertEqual(set(statuses(response).values()), {"ok"})
        self.assertEqual(response["document_status"], "ready")
        r3 = response["rules"][2]["result"]["ir"]["params"]
        self.assertEqual((r3["classification"], r3["start_hour"], r3["end_hour"]), ("PII", 9, 17))
        self.assertTrue(response["rules"][3]["result"]["ir"]["params"]["mutates"])

    def test_answers_are_matched_by_rule_id(self):
        answers = [
            {"rule_id": "r7", "id": "timezone", "value": "UTC"},
            {"rule_id": "r7", "id": "hours", "value": "09:00-17:00"},
        ]
        self.assertEqual(statuses(run(SAMPLE, answers))["r3"], "needs_info")

    def test_bad_answer_is_asked_again(self):
        answers = [
            {"rule_id": "r3", "id": "timezone", "value": "UTC"},
            {"rule_id": "r3", "id": "hours", "value": "nine to five"},
        ]
        missing = run(SAMPLE, answers)["rules"][2]["result"]["missing"]
        self.assertEqual([m["id"] for m in missing], ["hours"])
        self.assertTrue(missing[0]["question"].startswith("That answer"))

    def test_unknown_choice_keeps_the_rule_ambiguous(self):
        response = run(SAMPLE, choices=[{"rule_id": "r4", "option_id": "z"}])
        self.assertEqual(statuses(response)["r4"], "ambiguous")

    def test_ids_are_stable_for_the_same_document(self):
        self.assertEqual(
            [r["id"] for r in run(SAMPLE)["rules"]], [r["id"] for r in run(SAMPLE)["rules"]]
        )

    def test_list_markers_and_single_rule(self):
        response = run("- Agents must never call `delete_account`.")
        self.assertEqual(response["rules"][0]["source"], "Agents must never call `delete_account`.")
        self.assertEqual(response["document_status"], "ready")

    def test_unknown_rule_asks_to_rephrase(self):
        response = run("Agents should be careful with money.")
        self.assertEqual(response["rules"][0]["result"]["missing"][0]["id"], "rephrase")


class FindingsTest(unittest.TestCase):
    def test_contradiction_blocks_ready_and_duplicate_warns(self):
        response = run(CONFLICT)
        self.assertEqual(set(statuses(response).values()), {"ok"})
        self.assertEqual(response["document_status"], "incomplete")
        findings = {f["kind"]: f for f in response["policy_findings"]}
        self.assertEqual(findings["contradiction"]["severity"], "error")
        self.assertEqual(findings["contradiction"]["rules"], ["r1", "r2"])
        self.assertEqual(findings["duplicate"]["severity"], "warning")
        self.assertEqual(findings["duplicate"]["rules"], ["r3", "r4"])

    def test_warning_alone_does_not_block_ready(self):
        response = run("Agents may call `get_balance`.\nAgents can call `get_balance`.")
        self.assertEqual(response["document_status"], "ready")
        self.assertEqual(response["policy_findings"][0]["severity"], "warning")


class EntryPointTest(unittest.TestCase):
    def test_default_mode_is_mock(self):
        env = {k: v for k, v in os.environ.items() if k != "COMPILER_MODE"}
        with patch.patch.dict(os.environ, env, clear=True):
            self.assertEqual(len(compile_document(SAMPLE)["rules"]), 7)

    def test_real_mode_does_not_approve_unknown_tools(self):
        self.assertEqual(
            run("Agents may call unknown_tool.", mode="real")["document_status"], "incomplete"
        )

    def test_unknown_mode_fails_closed(self):
        self.assertTrue(is_fallback(run(SAMPLE, mode="banana"), SAMPLE))

    def test_never_raises(self):
        for bad in (None, 123, "", "   ", ["a"], "x" * 50000):
            response = run(bad, answers="junk", choices=[None, 5])
            self.assertEqual(response["document_status"], "incomplete")

    def test_compiler_claiming_ready_is_overruled(self):
        lying = copy.deepcopy(run(SAMPLE))
        lying["document_status"] = "ready"
        with patch.patch.dict("adapter.IMPLEMENTATIONS", {"mock": lambda d, a, c: lying}):
            self.assertEqual(run(SAMPLE)["document_status"], "incomplete")

    def test_bad_rule_result_affects_only_that_rule(self):
        broken = copy.deepcopy(run(SAMPLE))
        broken["rules"][0]["result"] = {"status": "ok", "ir": {"kind": "x"}, "summary": "s"}
        with patch.patch.dict("adapter.IMPLEMENTATIONS", {"mock": lambda d, a, c: broken}):
            response = run(SAMPLE)
        self.assertEqual(response["rules"][0]["result"]["missing"][0]["id"], "rephrase")
        self.assertEqual(statuses(response)["r2"], "ok")

    def test_ir_source_must_match_rule_source(self):
        broken = copy.deepcopy(run(SAMPLE))
        broken["rules"][0]["result"]["ir"]["source"] = "something else"
        with patch.patch.dict("adapter.IMPLEMENTATIONS", {"mock": lambda d, a, c: broken}):
            self.assertEqual(run(SAMPLE)["rules"][0]["result"]["status"], "needs_info")

    def test_malformed_responses_fall_back(self):
        good = run(SAMPLE)
        bad = [
            None,
            {},
            {**good, "interface_version": 1},
            {**good, "document_status": "done"},
            {**good, "rules": "r1"},
            {**good, "extra": 1},
            {**good, "rules": good["rules"] + [good["rules"][0]]},  # duplicate id
            {**good, "ignored": [{"text": "x"}]},
            {
                **good,
                "policy_findings": [
                    {"severity": "fatal", "kind": "k", "rules": [], "message": "m"}
                ],
            },
            {
                **good,
                "policy_findings": [
                    {"severity": "error", "kind": "k", "rules": ["r99"], "message": "m"}
                ],
            },
        ]
        for response in bad:
            with patch.patch.dict(
                "adapter.IMPLEMENTATIONS", {"mock": lambda d, a, c, r=response: r}
            ):
                self.assertTrue(is_fallback(run(SAMPLE), SAMPLE), response)

    def test_check_response_accepts_valid_output(self):
        response = run(SAMPLE)
        self.assertEqual(check_response(response), response)
        self.assertIsNone(check_response(failure(SAMPLE) | {"interface_version": 3}))


class SplittingTest(unittest.TestCase):
    def test_split_document(self):
        rules, ignored = mock_impl.split_document(
            "# Title\n\nIntro text here. Agents must never call `x_y`. Agents may call `a_b`.\n"
            "1. Refunds require approval.\n* Agents may call `c_d`."
        )
        self.assertEqual(
            rules,
            [
                "Agents must never call `x_y`.",
                "Agents may call `a_b`.",
                "Refunds require approval.",
                "Agents may call `c_d`.",
            ],
        )
        self.assertEqual(
            ignored,
            [
                {"text": "# Title", "reason": "heading"},
                {"text": "Intro text here.", "reason": "description, not a rule"},
            ],
        )


class SummaryTest(unittest.TestCase):
    SAMPLES = {
        "step_up": {"tool": "wire_transfer", "seconds": 300},
        "data_route": {"classification": "PAN", "destinations": ["logs", "marketing"]},
        "business_hours": {
            "classification": "PII",
            "timezone": "UTC",
            "weekdays": [0, 1, 2, 3, 4],
            "start_hour": 9,
            "end_hour": 17,
        },
        "egress_approval": {"default": "deny_unapproved", "allowlist": ["api.internal.example"]},
        "session_end": {"maximum_delay_seconds": 60, "enforced_delay_seconds": 0},
        "human_approval": {"tools": ["wire_transfer"], "mutates": True},
        "provenance": {"required": ["reviewer", "source_hash"]},
        "tool_allow": {"tool": "get_balance"},
        "tool_deny": {"tool": "delete_account"},
    }

    def test_every_kind_has_a_template(self):
        self.assertEqual(set(self.SAMPLES), set(TEMPLATES))
        for kind, params in self.SAMPLES.items():
            ir = {"kind": kind, "params": params, "source": "s"}
            self.assertNotEqual(summarize(ir), generic_summary(ir), kind)

    def test_unknown_kind_or_extra_param_uses_generic(self):
        unknown = {"kind": "new_kind", "params": {"a": 1}, "source": "s"}
        self.assertEqual(summarize(unknown), generic_summary(unknown))
        extra = {"kind": "tool_deny", "params": {"tool": "x", "scope": "all"}, "source": "s"}
        self.assertIn("scope", summarize(extra))


if __name__ == "__main__":
    unittest.main()

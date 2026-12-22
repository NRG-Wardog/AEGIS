"""Paragraph-level natural-language authoring with the offline grammar."""

import unittest
from generic_policy import load_registry, decide
from policy_source import partition
from chatbot.adapter.generic import local_parse, compile_document


def registry():
    return load_registry(
        {
            "tools": {
                "export_data": {
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "destination": {"type": "string", "enum": ["internal", "external"]}
                        },
                        "required": ["destination"],
                        "additionalProperties": False,
                    }
                },
                "wire_transfer": {
                    "inputSchema": {
                        "type": "object",
                        "properties": {"amount": {"type": "integer", "minimum": 0}},
                        "required": ["amount"],
                        "additionalProperties": False,
                    }
                },
            },
            "contextSchema": {
                "type": "object",
                "properties": {"request_approved": {"type": "boolean"}},
                "required": ["request_approved"],
                "additionalProperties": False,
            },
        }
    )


class ParagraphTests(unittest.TestCase):
    def setUp(self):
        self.registry = registry()

    def test_paragraph_is_segmented_into_normative_sentences(self):
        document = (
            "This policy applies to every AI agent. "
            "Customer data may only be exported to internal destinations. "
            "Wire transfers are permitted only for amounts below 5,000."
        )
        clauses, ignored = partition(document)
        self.assertEqual(len(clauses), 2, clauses)
        self.assertTrue(clauses[0].startswith("Customer data"))
        self.assertTrue(clauses[1].startswith("Wire transfers"))
        self.assertEqual([x["text"] for x in ignored], ["This policy applies to every AI agent."])
        self.assertIn("metadata", ignored[0]["reason"])

    def test_decimal_and_abbreviation_do_not_split(self):
        clauses, _ = partition(
            "Exports may continue for values below 5.000 units. "
            "You must use e.g. 5 items. Wire transfers must never exceed 100."
        )
        self.assertEqual(len(clauses), 3, clauses)

    def test_enum_phrase_maps_to_registered_field(self):
        rule = local_parse(
            "Customer data may only be exported to internal destinations.", self.registry
        )
        self.assertIsNotNone(rule)
        self.assertEqual(rule["action"], "export_data")
        self.assertEqual(rule["effect"], "allow_only")
        self.assertTrue(
            decide(
                self.registry,
                [("r1", rule)],
                "export_data",
                {"destination": "internal"},
                {"request_approved": False},
            )[0]
        )
        self.assertFalse(
            decide(
                self.registry,
                [("r1", rule)],
                "export_data",
                {"destination": "external"},
                {"request_approved": False},
            )[0]
        )

    def test_amount_and_approval_paragraph(self):
        source = "Wire transfers are permitted only for amounts below 5,000 and after a human approves the specific request."
        rule = local_parse(source, self.registry)
        self.assertIsNotNone(rule)
        self.assertEqual(rule["action"], "wire_transfer")
        cases = [
            ({"amount": 4999}, True, True),
            ({"amount": 5000}, True, False),
            ({"amount": 4999}, False, False),
            ({"amount": 5000}, False, False),
        ]
        for args, approved, expected in cases:
            self.assertEqual(
                decide(
                    self.registry,
                    [("r1", rule)],
                    "wire_transfer",
                    args,
                    {"request_approved": approved},
                )[0],
                expected,
                (args, approved),
            )

    def test_imperative_restriction_blocks_publication(self):
        result = compile_document("Block external exports.", self.registry)
        self.assertEqual(result["document_status"], "incomplete")
        self.assertEqual(len(result["rules"]), 1)
        self.assertNotEqual(result["rules"][0]["result"]["status"], "ok")

    def test_unfamiliar_terminology_asks_a_focused_question(self):
        result = compile_document(
            "Agents may frobnicate the widget when the moon is full.", self.registry
        )
        self.assertEqual(result["document_status"], "incomplete")
        question = result["rules"][0]["result"]["missing"][0]["question"]
        self.assertIn("No registered operation", question)
        self.assertIn("export_data", question)

    def test_exception_is_not_silently_folded(self):
        result = compile_document(
            "Wire transfers are allowed except for amounts above 100.", self.registry
        )
        self.assertEqual(result["document_status"], "incomplete")
        self.assertIn(
            "Exceptions cannot be represented",
            result["rules"][0]["result"]["missing"][0]["question"],
        )

    def test_restrictive_modal_without_mappable_condition_is_refused(self):
        self.assertIsNone(
            local_parse("Customer data may only be exported to somewhere unknown.", self.registry)
        )

    def test_conflicting_clauses_are_reported_by_verification(self):
        document = "ALLOW wire_transfer only if amount < 100\nDENY wire_transfer if amount < 100"
        result = compile_document(document, self.registry)
        kinds = {f["kind"] for f in result["policy_findings"]}
        self.assertIn("contradiction", kinds, result["policy_findings"])

    def test_overlapping_constraints_remain_reviewable(self):
        document = (
            "ALLOW wire_transfer only if amount < 100\n" "ALLOW wire_transfer only if amount > 200"
        )
        result = compile_document(document, self.registry)
        self.assertEqual(len(result["rules"]), 2)
        self.assertIn("deadlock", {f["kind"] for f in result["policy_findings"]})


if __name__ == "__main__":
    unittest.main(verbosity=2)

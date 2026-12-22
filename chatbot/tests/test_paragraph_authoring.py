"""Paragraph-level natural-language authoring with the offline grammar."""

import unittest
from generic_policy import load_registry, decide
from policy_source import partition
from chatbot.adapter.generic import local_parse, compile_document


def registry():
    return load_registry(
        {
            "tools": {
                "export_customer_data": {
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
        self.assertEqual(rule["action"], "export_customer_data")
        self.assertEqual(rule["effect"], "allow_only")
        self.assertTrue(
            decide(
                self.registry,
                [("r1", rule)],
                "export_customer_data",
                {"destination": "internal"},
                {"request_approved": False},
            )[0]
        )
        self.assertFalse(
            decide(
                self.registry,
                [("r1", rule)],
                "export_customer_data",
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
        self.assertIn("export_customer_data", question)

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


class UnmappedTextTests(unittest.TestCase):
    """A clause is compiled completely or not at all."""

    def setUp(self):
        self.registry = registry()

    def allowed(self, source, amount, approved):
        rule = local_parse(source, self.registry)
        self.assertIsNotNone(rule, source)
        return decide(
            self.registry,
            [("r1", rule)],
            "wire_transfer",
            {"amount": amount},
            {"request_approved": approved},
        )[0]

    def test_partly_understood_clause_is_never_compiled(self):
        for source in (
            # a limit the grammar cannot attach to a field
            "Wire transfers below 5,000 are permitted.",
            "Wire transfers are permitted up to 5,000.",
            "Wire transfers of less than 5,000 are allowed.",
            "Wire transfers above 5,000 are prohibited.",
            "Wire transfers must never exceed 100.",
            "Agents may call wire transfer up to 5,000.",
            "Wire transfers up to 5,000 are allowed only if request_approved == true.",
            # a second condition that used to disappear
            "Wire transfers are permitted only for amounts below 5,000 and after a manager signs off.",
            "Wire transfers are permitted only for amounts below 5,000 and only on weekdays.",
            "Wire transfers are permitted only for amounts below 5,000 or after a human approves the request.",
            "Wire transfers are permitted only for amounts below 5,000 and above 100.",
            "Wire transfers are permitted only for amounts below 5k.",
            "Wire transfers are permitted only for amounts below 5 thousand.",
            "Wire transfers are permitted only after a human does not approve the request.",
            "Wire transfers are permitted only after a senior manager approves the request.",
            # negation and scope
            "No agent may use wire_transfer.",
            "Human approval is not required for wire transfers.",
            "Wire transfers must be blocked if amount > 5000.",
            "Customer data may only be exported to internal or external destinations.",
            "Customer data may only be exported to destinations other than internal.",
        ):
            with self.subTest(source=source):
                result = compile_document(source, self.registry)
                self.assertEqual(result["document_status"], "incomplete", result)
                self.assertEqual(result["rules"][0]["result"]["status"], "needs_info", result)

    def test_allowed_unless_is_not_inverted(self):
        for source in (
            "Wire transfers are allowed unless amount > 5000.",
            "Wire transfers are allowed without request_approved.",
            "ALLOW wire_transfer without request_approved",
        ):
            with self.subTest(source=source):
                self.assertIsNone(local_parse(source, self.registry))

    def test_question_names_the_unmapped_words(self):
        for source, words in (
            ("Wire transfers below 5,000 are permitted.", ("below", "5,000")),
            (
                "Wire transfers are permitted only for amounts below 5,000 and after a manager signs off.",
                ("manager", "signs", "off"),
            ),
            ("Wire transfers are allowed unless amount > 5000.", ("unless",)),
        ):
            with self.subTest(source=source):
                result = compile_document(source, self.registry)
                question = result["rules"][0]["result"]["missing"][0]["question"]
                self.assertIn("could not be mapped", question)
                for word in words:
                    self.assertIn(word, question)

    def test_complete_clauses_still_compile(self):
        limit = "Wire transfers are permitted only for amounts below 5,000."
        self.assertTrue(self.allowed(limit, 4999, False))
        self.assertFalse(self.allowed(limit, 5000, False))
        for source in (
            "wire_transfer requires human approval before execution.",
            "Wire transfers must be approved by a human.",
            "Wire transfers are permitted only after a manager approves the request.",
        ):
            with self.subTest(source=source):
                self.assertTrue(self.allowed(source, 10, True))
                self.assertFalse(self.allowed(source, 10, False))
        for source in (
            "Agents may call wire_transfer.",
            "Agents may call the `wire_transfer` tool.",
            "AI agents may make wire transfers.",
            "wire_transfer may run regardless of the destination.",
        ):
            with self.subTest(source=source):
                self.assertTrue(self.allowed(source, 10**6, False))
        for source in (
            "Agents must never use wire_transfer.",
            "Under no circumstances may wire_transfer run.",
            "It is not permitted to run wire_transfer without amount < 5.",
        ):
            with self.subTest(source=source):
                self.assertFalse(self.allowed(source, 10, True))
        self.assertTrue(
            self.allowed("wire_transfer is prohibited unless amount is at least 5.", 5, False)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

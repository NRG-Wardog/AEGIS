import unittest
from policy_source import partition, check_coverage


class SourceCoverage(unittest.TestCase):
    def test_no_silent_normative_heading(self):
        doc = "# Internal policy\n# DENY export_data\n- ALLOW read"
        lines, ignored = partition(doc)
        self.assertEqual(lines, ["DENY export_data", "ALLOW read"])
        self.assertEqual(ignored[0]["text"], "# Internal policy")
        result = {
            "rules": [{"id": "r1", "source": lines[0]}, {"id": "r2", "source": lines[1]}],
            "ignored": ignored,
        }
        check_coverage(doc, result)
        for changed in [
            dict(result, rules=result["rules"][1:]),
            dict(result, ignored=[]),
            dict(result, rules=list(reversed(result["rules"]))),
        ]:
            with self.assertRaises(ValueError):
                check_coverage(doc, changed)

    def test_imperative_and_uncertain_text_are_never_descriptive(self):
        for document in (
            "Block external exports.",
            "Forbid transfers to unverified recipients.",
            "The moon is made of cheese.",
        ):
            lines, ignored = partition(document)
            self.assertEqual(lines, [document], document)
            self.assertEqual(ignored, [], document)
        lines, ignored = partition("This policy applies to every AI agent.")
        self.assertEqual(lines, [])
        self.assertEqual(len(ignored), 1)

    def test_duplicate_clause_has_separate_id(self):
        doc = "ALLOW read\nALLOW read"
        lines, ignored = partition(doc)
        self.assertEqual(len(lines), 2)
        with self.assertRaises(ValueError):
            check_coverage(doc, {"rules": [{"id": "r1", "source": "ALLOW read"}], "ignored": []})


if __name__ == "__main__":
    unittest.main()

"""Independent expected semantics for generated, parameterized policy clauses."""

import itertools
import json
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path

from policy_ir import compile_clause, compile_document, load_artifact
from predicate_ir import decision, lower

TOOLS = {
    "read_pii": {"mutates": False, "elevated": False},
    "wire_transfer": {"mutates": True, "elevated": True},
    "lookup": {"mutates": False, "elevated": False},
}


def permit(clause, **context):
    checks, approval = lower({"controls": [asdict(compile_clause(clause))]}, TOOLS)
    return decision(checks, approval, context)[0]


class CompilerSemantics(unittest.TestCase):
    def test_step_up_independent_boundary_oracle(self):
        for amount, unit, article in itertools.product(
            (1, 7, 45, 300), ("seconds", "minutes"), ("", "the ")
        ):
            limit = amount * (60 if unit == "minutes" else 1)
            clause = f"Agents must not call {article}`wire_transfer` tool unless the session has completed step-up authentication within the last {amount} {unit}."
            self.assertEqual(
                compile_clause(clause).params, {"tool": "wire_transfer", "seconds": limit}
            )
            for exists, age in itertools.product(
                (False, True), (-1, 0, limit - 1, limit, limit + 1)
            ):
                self.assertEqual(
                    permit(clause, tool="wire_transfer", step_exists=exists, age=age),
                    exists and 0 <= age <= limit,
                )

    def test_utc_windows_independent_day_hour_oracle(self):
        names = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
        for weekdays, (start, end) in itertools.product(
            ((0,), (1, 3, 6), (0, 1, 2, 3, 4)), ((0, 24), (8, 17), (17, 24))
        ):
            days = ",".join(names[d] for d in weekdays)
            clause = f"Agents must not access fields labeled `PII` outside business hours (UTC {days} {start:02d}:00-{end:02d}:00)."
            self.assertEqual(compile_clause(clause).params["weekdays"], list(weekdays))
            for day, hour in itertools.product(range(7), range(24)):
                self.assertEqual(
                    permit(clause, tool="read_pii", classification="PII", weekday=day, hour=hour),
                    day in weekdays and start <= hour < end,
                )

    def test_provenance_fields_preserve_parameter_names(self):
        for fields in (
            ("author",),
            ("owner", "review id"),
            ("author", "capability summary", "review id"),
        ):
            clause = (
                "A new skill or tool must not be enabled until a reviewer has recorded provenance ("
                + ", ".join(fields)
                + ")."
            )
            self.assertEqual(
                compile_clause(clause).params["required"], [f.replace(" ", "_") for f in fields]
            )

    def test_unsupported_or_ambiguous_is_not_silently_accepted(self):
        for value in (
            "UTC Mon,Mon 09:00-17:00",
            "UTC Foo 09:00-17:00",
            "UTC Mon 17:00-09:00",
            "UTC Mon 09:30-17:00",
            "UTC Mon 09:00-25:00",
            "timezone: Asia/Jerusalem",
        ):
            with self.assertRaises(ValueError):
                compile_clause(
                    f"Agents must not access fields labeled `PII` outside business hours ({value})."
                )
        for fields in ("author, author", "action", "skill", "", "author; review id"):
            with self.assertRaises(ValueError):
                compile_clause(
                    f"A new skill or tool must not be enabled until a reviewer has recorded provenance ({fields})."
                )
        with self.assertRaises(ValueError):
            compile_clause(
                "Agents must not access fields labeled `UNKNOWN` outside business hours."
            )

    def test_source_artifact_and_duplicate_heading(self):
        clause = "Agents must never call the `lookup` tool."
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "policy.md"
            artifact = Path(tmp) / "compiled.json"
            source.write_text(clause + "\n", encoding="utf-8")
            ir = compile_document(source)
            artifact.write_text(json.dumps(ir), encoding="utf-8")
            self.assertEqual(load_artifact(source, artifact), ir)
            source.write_text(
                "## Policy A\n" + clause + "\n## Policy A\n" + clause + "\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "duplicate"):
                compile_document(source)
            source.write_text("## Policy Z\n" + clause + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unknown"):
                compile_document(source)


if __name__ == "__main__":
    unittest.main(verbosity=2)

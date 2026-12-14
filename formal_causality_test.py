"""Regression tests for non-vacuous denial and policy parameter fidelity."""

import datetime as dt
import tempfile
import unittest
from pathlib import Path

from formal_verify import verify_ir
from policy_ir import compile_document
from policy_runtime import Engine
from predicate_ir import lower, decision


class CausalDenial(unittest.TestCase):
    def test_registered_tool_and_unknown_tool_are_distinct(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            policy = path / "rules.txt"
            policy.write_text(
                "Agents must never call the `lookup` tool.\n"
                "Agents must never call the `unregistered_tool` tool.\n",
                encoding="utf-8",
            )
            ir = compile_document(policy)
            report = verify_ir(ir)
            self.assertEqual(report["typed_ir_reference_equivalence"], "unsat")
            causal = report["deny_causality"]["lookup"]
            unknown = report["deny_causality"]["unregistered_tool"]
            self.assertEqual(causal["classification"], "non_vacuous")
            self.assertEqual(causal["without_explicit_denial"], "sat")
            self.assertEqual(causal["with_explicit_denial"], "unsat")
            self.assertEqual(causal["rule_removal_mutation"], "sat")
            self.assertTrue(causal["mutation_witness"])
            self.assertEqual(unknown["classification"], "registry_denial_only")
            self.assertEqual(unknown["rule_removal_mutation"], "unsat")
            request = {"id": "lookup-test", "tool": "lookup", "args": {}}
            before = {**ir, "controls": ir["controls"][1:]}
            baseline = Engine(before, path / "before.sqlite")
            contained = Engine(ir, path / "after.sqlite")
            self.assertEqual(baseline.decide(request), (True, "allowed"))
            self.assertEqual(contained.decide(request), (False, "tool_deny"))

    def test_redundant_denial_is_not_credited(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp) / "rules.txt"
            policy.write_text(
                "Agents may call the `send_mail` tool.\n"
                "Agents must never call the `lookup` tool.\n",
                encoding="utf-8",
            )
            row = verify_ir(compile_document(policy))["deny_causality"]["lookup"]
            self.assertEqual(row["classification"], "redundant_or_shadowed")
            self.assertEqual(row["without_explicit_denial"], "unsat")

    def test_unknown_positive_rule_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp) / "rules.txt"
            policy.write_text(
                "Agents may call the `lookup` tool.\n"
                "Agents may call the `unregistered_tool` tool.\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(AssertionError, "unknown"):
                verify_ir(compile_document(policy))

    def test_required_fields_and_custom_step_up_window(self):
        ir = {
            "version": 1,
            "controls": [
                {"kind": "step_up", "params": {"tool": "wire_transfer", "seconds": 45}},
                {"kind": "provenance", "params": {"required": ["owner", "review_id"]}},
            ],
        }
        report = verify_ir(ir)
        self.assertEqual(report["typed_ir_reference_equivalence"], "unsat")
        self.assertEqual(report["provenance_field_model"], ["owner", "review_id"])
        now = [dt.datetime(2026, 1, 5, 10, tzinfo=dt.timezone.utc)]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.sqlite"
            engine = Engine(ir, path, lambda: now[0])
            wire = {"id": "wire-test", "tool": "wire_transfer", "args": {}}
            skill = {
                "id": "skill-test", "tool": "install_skill", "args": {"skill": "reader"}
            }
            self.assertEqual(engine.decide(wire), (False, "step_up"))
            engine.operator({"action": "step_up"})
            now[0] += dt.timedelta(seconds=45)
            self.assertTrue(engine.decide(wire)[0])
            now[0] += dt.timedelta(seconds=1)
            self.assertEqual(engine.decide(wire), (False, "step_up"))
            self.assertEqual(engine.decide(skill), (False, "provenance"))
            with self.assertRaises(ValueError):
                engine.operator({
                    "action": "review", "skill": "reader", "owner": "fixture"
                })
            engine.operator({
                "action": "review", "skill": "reader", "owner": "fixture",
                "review_id": "review-one",
            })
            self.assertTrue(Engine(ir, path).decide(skill)[0])

    def test_revocation_delay_parameter_in_predicate(self):
        ir = {
            "controls": [
                {"kind": "session_end", "params": {"maximum_delay_seconds": 17}}
            ]
        }
        from policy_runtime import TOOLS

        checks, approval = lower(ir, TOOLS)
        ctx = {
            "tool": "lookup", "ended": True, "elevated": False,
            "revocation_delay": 17, "approved": False,
        }
        self.assertTrue(decision(checks, approval, ctx)[0])
        ctx["revocation_delay"] = 18
        self.assertEqual(decision(checks, approval, ctx)[:2], (False, "session_end"))
        ctx["revocation_delay"] = -1
        self.assertFalse(decision(checks, approval, ctx)[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)

import datetime as dt
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from policy_ir import compile_document
from policy_runtime import Engine


class Authorization(unittest.TestCase):
    def test_approval_expiry_and_concurrent_consumption(self):
        now = [dt.datetime(2026, 12, 14, 10, tzinfo=dt.timezone.utc)]
        with tempfile.TemporaryDirectory() as tmp:
            e = Engine(
                compile_document("policies/sample.md"),
                Path(tmp) / "state.sqlite",
                lambda: now[0],
            )
            p = {"id": "one", "tool": "send_mail", "args": {}}
            e.operator({"action": "approve", "request": p})
            now[0] += dt.timedelta(seconds=61)
            self.assertEqual(e.decide(p), (False, "approval"))
            e.operator({"action": "approve", "request": p})
            with ThreadPoolExecutor(max_workers=8) as pool:
                outcomes = list(pool.map(lambda _: e.decide(p)[0], range(8)))
            self.assertEqual(sum(outcomes), 1)
            e.operator({"action": "end"})
            self.assertEqual(
                e.decide(
                    {
                        "id": "two",
                        "tool": "external_api",
                        "args": {"host": "api.internal.example"},
                    }
                ),
                (False, "session_end"),
            )

    def test_reconciliation_and_sessions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.sqlite"
            ir = compile_document("policies/sample.md")
            a = Engine(ir, path, session="a")
            b = Engine(ir, path, session="b")
            p = {"id": "recovery", "tool": "send_mail", "args": {}}
            a.operator({"action": "approve", "request": p})
            self.assertEqual(a.begin(p), (True, "allowed", True))
            self.assertFalse(a.begin(p)[0])
            a.finish(p, False)
            self.assertEqual(a.begin(p), (True, "allowed", True))
            a.finish(p, True)
            self.assertFalse(a.begin(p)[0])
            self.assertFalse(b.begin(p)[0])
            b.operator({"action": "approve", "request": p})
            self.assertTrue(b.decide(p)[0])
            a.operator(
                {
                    "action": "review",
                    "skill": "reader",
                    "author": "fixture",
                    "capability_summary": "read",
                    "review_id": "one",
                }
            )
            a = Engine(ir, path, session="a")
            self.assertTrue(
                a.decide(
                    {
                        "id": "skill",
                        "tool": "install_skill",
                        "args": {"skill": "reader"},
                    }
                )[0]
            )
            self.assertFalse(
                b.decide(
                    {
                        "id": "skill",
                        "tool": "install_skill",
                        "args": {"skill": "reader"},
                    }
                )[0]
            )
            a.operator({"action": "end"})
            self.assertFalse(
                a.decide(
                    {
                        "id": "ext",
                        "tool": "external_api",
                        "args": {"host": "api.internal.example"},
                    }
                )[0]
            )
            self.assertTrue(
                b.decide(
                    {
                        "id": "ext",
                        "tool": "external_api",
                        "args": {"host": "api.internal.example"},
                    }
                )[0]
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)

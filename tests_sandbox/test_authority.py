import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from request_authority import Authority


class AuthorityTest(unittest.TestCase):
    def test_exact_binding_and_one_use(self):
        with tempfile.TemporaryDirectory() as directory:
            now = [100.0]
            a = Authority(Path(directory) / "approval.sqlite", clock=lambda: now[0])
            args = {"salary": 300}
            ticket = a.issue("alice", 1, "update", args, 60)
            for subject, version, tool, values in [
                ("bob", 1, "update", args),
                ("alice", 2, "update", args),
                ("alice", 1, "delete", args),
                ("alice", 1, "update", {"salary": 301}),
            ]:
                with a.reservation(subject, version, tool, values) as (found, _):
                    self.assertIsNone(found)
            with a.reservation("alice", 1, "update", args) as (found, consume):
                self.assertEqual(found, ticket)
                # A denied request does not consume.

            def invoke(_):
                with a.reservation("alice", 1, "update", args) as (found, consume):
                    if found:
                        consume()
                        return True
                    return False

            with ThreadPoolExecutor(max_workers=8) as pool:
                self.assertEqual(sum(pool.map(invoke, range(8))), 1)
            new = a.issue("alice", 1, "update", args, 60)
            now[0] = 160
            with a.reservation("alice", 1, "update", args) as (found, _):
                self.assertIsNone(found)
            self.assertTrue(a.revoke(new))
            self.assertFalse(a.revoke(new))

    def test_rollback_on_exception(self):
        with tempfile.TemporaryDirectory() as directory:
            a = Authority(Path(directory) / "approval.sqlite")
            ticket = a.issue("agent", 1, "tool", {}, 60)
            with self.assertRaises(RuntimeError):
                with a.reservation("agent", 1, "tool", {}) as (found, consume):
                    self.assertEqual(ticket, found)
                    consume()
                    raise RuntimeError("no dispatch")
            with a.reservation("agent", 1, "tool", {}) as (found, _):
                self.assertEqual(ticket, found)


if __name__ == "__main__":
    unittest.main()

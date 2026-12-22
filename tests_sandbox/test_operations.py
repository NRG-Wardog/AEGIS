import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from operations import Operations


class OperationsTest(unittest.TestCase):
    def test_queue_review_pause_and_replay(self):
        with tempfile.TemporaryDirectory() as d:
            now = [100.0]
            ops = Operations(Path(d) / "ops.sqlite", clock=lambda: now[0])
            args = {"value": 4}
            with ops.admission("a", 1, "tool", args) as (control, ticket, consume, enqueue):
                self.assertFalse(control["paused"])
                self.assertIsNone(ticket)
                rid = enqueue()
                self.assertEqual(rid, enqueue())
            self.assertEqual(ops.pending(1)[0]["args"], args)
            with self.assertRaises(ValueError):
                ops.review(rid, 1, "admin", True, lambda *a: False)
            ops.review(rid, 1, "admin", True, lambda s, t, a: (s, t, a) == ("a", "tool", args))
            self.assertEqual(ops.pending(1), [])
            with self.assertRaises(ValueError):
                ops.review(rid, 1, "admin", True, lambda *a: True)

            def use(_):
                with ops.admission("a", 1, "tool", args) as (_, ticket, consume, _):
                    if ticket:
                        consume()
                        return True
                    return False

            with ThreadPoolExecutor(max_workers=6) as pool:
                self.assertEqual(sum(pool.map(use, range(6))), 1)
            ops.issue("a", 1, "tool", args, 60)
            ops.set_pause(True, 0, "admin", "incident")
            with ops.admission("a", 1, "tool", args) as (control, ticket, _, enqueue):
                self.assertTrue(control["paused"])
                self.assertIsNone(ticket)
                with self.assertRaises(ValueError):
                    enqueue()
            with self.assertRaises(ValueError):
                ops.issue("a", 1, "tool", args, 60)
            with self.assertRaises(ValueError):
                ops.set_pause(False, 0, "admin", "stale")
            ops.set_pause(False, 1, "admin", "resolved")
            with ops.admission("a", 1, "tool", args) as (control, ticket, _, enqueue):
                self.assertFalse(control["paused"])
                self.assertIsNone(ticket)
                enqueue()
            self.assertEqual(ops.pending(2), [])
            self.assertEqual(len(ops.pending(1)), 1)

    def test_expired_request(self):
        with tempfile.TemporaryDirectory() as d:
            now = [100.0]
            ops = Operations(Path(d) / "ops.sqlite", clock=lambda: now[0])
            with ops.admission("a", 1, "tool", {}) as (_, _, _, enqueue):
                rid = enqueue()
            now[0] = 401.0
            with self.assertRaises(ValueError):
                ops.review(rid, 1, "admin", True, lambda *a: True)
            self.assertEqual(ops.pending(1), [])


if __name__ == "__main__":
    unittest.main()

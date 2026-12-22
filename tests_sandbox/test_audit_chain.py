import sqlite3
import unittest
from contextlib import closing
from audit_chain import initialize, append, verify, request_tag


class AuditChainTest(unittest.TestCase):
    def test_integrity(self):
        key = b"k" * 32
        with closing(sqlite3.connect(":memory:")) as db:
            initialize(db)
            append(db, key, {"type": "decision", "value": 1})
            append(db, key, {"type": "dispatch", "value": "done"})
            self.assertEqual(verify(db, key)[0], 2)
            with self.assertRaises(ValueError):
                verify(db, b"x" * 32)
            db.execute("UPDATE audit_events SET payload='{}' WHERE seq=1")
            with self.assertRaises(ValueError):
                verify(db, key)

    def test_privacy_binding(self):
        key = b"k" * 32
        tag = request_tag(key, "a", "send", {"v": 1})
        self.assertNotEqual(tag, request_tag(key, "b", "send", {"v": 1}))
        self.assertNotEqual(tag, request_tag(b"x" * 32, "a", "send", {"v": 1}))


if __name__ == "__main__":
    unittest.main()

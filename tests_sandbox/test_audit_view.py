import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from audit_view import recent_decisions


class AuditView(unittest.TestCase):
    def test_bounded_no_raw_args(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "audit.sqlite"
            with closing(sqlite3.connect(p)) as db, db:
                db.execute(
                    "CREATE TABLE decisions(id,time_ns,policy_version,action,outcome,reason,dispatch,subject,request_digest)"
                )
                db.executemany(
                    "INSERT INTO decisions VALUES(?,?,?,?,?,?,?,?,?)",
                    [
                        (
                            str(i),
                            i,
                            1,
                            "tool",
                            "DENY",
                            "reason",
                            "not_dispatched",
                            "a",
                            "secret-digest",
                        )
                        for i in range(5)
                    ],
                )
            rows = recent_decisions(p, 2)
            self.assertEqual([r["id"] for r in rows], ["4", "3"])
            self.assertNotIn("request_digest", rows[0])
            with self.assertRaises(ValueError):
                recent_decisions(p, 101)


if __name__ == "__main__":
    unittest.main()

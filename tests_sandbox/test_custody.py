import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from policy_custody import (
    generate,
    private_key,
    public_key,
    sign_revision,
    verify_revision,
    create_signature_table,
    HighWater,
    assert_revision,
    StaleReview,
)


class Custody(unittest.TestCase):
    def test_signature_and_persistent_rollback(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            generate(p / "private.pem", p / "public.pem")
            signer = private_key(p / "private.pem")
            verifier = public_key(p / "public.pem")
            with closing(sqlite3.connect(":memory:")) as db:
                create_signature_table(db)
                sign_revision(db, 2, "digest", 1, signer)
                parent, sig = db.execute(
                    "SELECT parent_id,signature FROM policy_signatures"
                ).fetchone()
                verify_revision((2, "payload", "digest", parent, sig), verifier)
                for row in [
                    (3, "payload", "digest", parent, sig),
                    (2, "payload", "other", parent, sig),
                    (2, "payload", "digest", 0, sig),
                    (2, "payload", "digest", parent, None),
                ]:
                    with self.assertRaises(ValueError):
                        verify_revision(row, verifier)
            HighWater(p / "mark.sqlite").observe(2, "digest")
            mark = HighWater(p / "mark.sqlite")
            for version, digest in [(1, "old"), (2, "changed")]:
                with self.assertRaises(ValueError):
                    mark.observe(version, digest)
            mark.observe(3, "next")

    def test_compare_and_swap(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE TABLE active_policy(slot INTEGER PRIMARY KEY, version_id INTEGER)")
            assert_revision(db, 0)
            db.execute("INSERT INTO active_policy VALUES(1,1)")
            with self.assertRaises(StaleReview):
                assert_revision(db, 0)
            assert_revision(db, 1)


if __name__ == "__main__":
    unittest.main()

"""Opt-in disposable PostgreSQL integration; never use an existing state schema."""

import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pg_state import PGState


@unittest.skipUnless(
    os.environ.get("AEGIS_TEST_DISPOSABLE_PG_DSN"),
    "requires an empty disposable PostgreSQL database",
)
class PGStateTests(unittest.TestCase):
    def test_shared_audit_and_pause(self):
        import psycopg

        dsn = os.environ["AEGIS_TEST_DISPOSABLE_PG_DSN"]
        key = b"x" * 32
        verifier = Ed25519PrivateKey.generate().public_key()
        a, b = PGState(dsn, verifier, key), PGState(dsn, verifier, key)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        # The configured database is disposable and may be shared with other
        # opt-in tests in the same process; never reuse an existing schema.
        with psycopg.connect(dsn, autocommit=True) as db:
            db.execute("DROP SCHEMA IF EXISTS aegis CASCADE")
        a.provision()
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(
                pool.map(
                    lambda n: (a if n % 2 else b).record(
                        str(n), None, "test", {}, "DENY", "fixture", subject="s"
                    ),
                    range(20),
                )
            )
        self.assertEqual(a.verify_audit()["events"], 20)
        st = a.set_pause(True, 0, "operator", "fixture")
        self.assertTrue(b.status()["paused"])
        self.assertEqual(st["revision"], 1)
        with self.assertRaises(ValueError):
            b.set_pause(False, 0, "operator", "stale")
        self.assertFalse(b.set_pause(False, 1, "operator", "resume")["paused"])
        self.assertEqual(a.verify_audit()["events"], 22)

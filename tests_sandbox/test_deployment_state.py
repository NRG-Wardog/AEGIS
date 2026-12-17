import sqlite3
import tempfile
import unittest
from pathlib import Path
from deployment_state import require_state

class ProvisioningTest(unittest.TestCase):
    def test_missing_state_never_created(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"missing.sqlite"
            with self.assertRaises(ValueError): require_state(path,{"operator_control"},control=True)
            self.assertFalse(path.exists())
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE operator_control(slot INTEGER PRIMARY KEY)")
            with self.assertRaises(ValueError): require_state(path,{"operator_control"},control=True)
            with sqlite3.connect(path) as db: db.execute("INSERT INTO operator_control VALUES(1)")
            self.assertEqual(require_state(path,{"operator_control"},control=True),path)
if __name__=="__main__": unittest.main()

"""Bounded read-only operational projection; not cryptographic evidence."""

import sqlite3
from pathlib import Path
from contextlib import closing


def recent_decisions(path, limit=50):
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("invalid audit limit")
    with closing(
        sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=3)
    ) as db:
        db.row_factory = sqlite3.Row
        return [
            dict(r)
            for r in db.execute(
                """SELECT id,time_ns,policy_version,action,outcome,reason,dispatch,subject
            FROM decisions ORDER BY rowid DESC LIMIT ?""",
                (limit,),
            )
        ]

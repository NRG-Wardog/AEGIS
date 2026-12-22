"""Operator-issued single-use approval bound to exact subject, action and policy."""

import argparse
import sqlite3
import time
import uuid
from contextlib import closing, contextmanager
from pathlib import Path
from action_registry import sha
from generic_policy import need, strict_json, validate_values, read_registry

MAX_APPROVAL_TTL_SECONDS = 300


def fingerprint(subject, version, action, args):
    return sha({"subject": subject, "policy_version": version, "action": action, "args": args})


class Authority:
    def __init__(self, path, clock=time.time):
        self.path = path
        self.clock = clock
        with closing(sqlite3.connect(path, timeout=3)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS request_approvals(
                id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, expires REAL NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('issued','consumed','revoked')),
                created REAL NOT NULL, consumed REAL)""")
            db.execute(
                "CREATE INDEX IF NOT EXISTS approvals_lookup ON request_approvals(fingerprint,state,expires)"
            )

    def issue(self, subject, version, action, args, ttl):
        need(isinstance(subject, str) and 0 < len(subject) <= 128, "invalid subject")
        need(
            type(version) is int
            and version > 0
            and type(ttl) is int
            and 1 <= ttl <= MAX_APPROVAL_TTL_SECONDS,
            "invalid approval lifetime/version",
        )
        key = fingerprint(subject, version, action, args)
        now = self.clock()
        ticket = uuid.uuid4().hex
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='operator_control'"
            ).fetchone():
                control = db.execute("SELECT paused FROM operator_control WHERE slot=1").fetchone()
                need(
                    control is not None and control[0] == 0, "gateway paused or control unavailable"
                )
            db.execute(
                "UPDATE request_approvals SET state='revoked' WHERE fingerprint=? AND state='issued'",
                (key,),
            )
            db.execute(
                "INSERT INTO request_approvals VALUES(?,?,?,'issued',?,NULL)",
                (ticket, key, now + ttl, now),
            )
        return ticket

    def revoke(self, ticket):
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            return (
                db.execute(
                    "UPDATE request_approvals SET state='revoked' WHERE id=? AND state='issued'",
                    (ticket,),
                ).rowcount
                == 1
            )

    @contextmanager
    def reservation(self, subject, version, action, args):
        key = fingerprint(subject, version, action, args)
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = self.clock()
            row = db.execute(
                """SELECT id FROM request_approvals
                WHERE fingerprint=? AND state='issued' AND created<=? AND expires>?
                ORDER BY created DESC LIMIT 1""",
                (key, now, now),
            ).fetchone()
            ticket = row[0] if row else None
            consumed = False

            def consume():
                nonlocal consumed
                need(ticket is not None and not consumed, "approval is not reservable")
                at = self.clock()
                count = db.execute(
                    """UPDATE request_approvals SET state='consumed',consumed=?
                    WHERE id=? AND state='issued' AND created<=? AND expires>?""",
                    (at, ticket, at, at),
                ).rowcount
                need(count == 1, "approval expired")
                consumed = True

            yield ticket, consume
            # Commit before returning to the dispatch path. On any exception,
            # rollback; an already dispatched action never reaches this scope.


def main():
    parser = argparse.ArgumentParser(
        description="Trusted operator approval CLI; not exposed to agents"
    )
    parser.add_argument("--authority-db", required=True, type=Path)
    sub = parser.add_subparsers(dest="command", required=True)
    issue = sub.add_parser("issue")
    issue.add_argument("--registry", required=True, type=Path)
    issue.add_argument("--policy", required=True, type=Path)
    issue.add_argument("--verify-key", required=True, type=Path)
    issue.add_argument("--subject", required=True)
    issue.add_argument("--action", required=True)
    issue.add_argument("--args-file", required=True, type=Path)
    issue.add_argument("--ttl", type=int, default=60)
    revoke = sub.add_parser("revoke")
    revoke.add_argument("ticket")
    args = parser.parse_args()
    authority = Authority(args.authority_db)
    if args.command == "revoke":
        if not authority.revoke(args.ticket):
            parser.error("no unconsumed approval found")
        print("revoked")
        return
    from generic_store import GenericLive
    from policy_custody import public_key

    registry = read_registry(args.registry)
    raw = args.args_file.read_text(encoding="utf-8")
    need(len(raw) <= 128 * 1024, "approval arguments too large")
    values = strict_json(raw)
    need(args.action in registry["tools"], "unknown action")
    validate_values(registry["tools"][args.action]["args"], values)
    with GenericLive(args.policy, verifier=public_key(args.verify_key)).admission(registry) as (
        version,
        rules,
    ):
        ticket = authority.issue(args.subject, version, args.action, values, args.ttl)
    print(ticket)


if __name__ == "__main__":
    main()

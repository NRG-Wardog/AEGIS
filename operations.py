"""Durable operator control and request review, using one SQLite transaction.

The database is trusted state, accessible only to the gateway and authorized
operator. Pending arguments are sensitive: do not expose or mount it to agents.
"""

import sqlite3
import uuid
from contextlib import closing, contextmanager
from action_registry import canonical
from aegis_limits import MAX_PENDING_REQUESTS, MAX_REVIEW_BYTES
from generic_policy import need, strict_json
from request_authority import MAX_APPROVAL_TTL_SECONDS, Authority, fingerprint

REVIEW_WINDOW_SECONDS = 300


class Operations(Authority):
    def __init__(self, path, clock=None):
        super().__init__(path, **({"clock": clock} if clock else {}))
        with closing(sqlite3.connect(path, timeout=3)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS operator_control(
                slot INTEGER PRIMARY KEY CHECK(slot=1), paused INTEGER NOT NULL CHECK(paused IN (0,1)),
                revision INTEGER NOT NULL, reason TEXT NOT NULL, changed REAL NOT NULL)""")
            db.execute(
                "INSERT OR IGNORE INTO operator_control VALUES(1,0,0,'initial',?)", (self.clock(),)
            )
            db.execute("""CREATE TABLE IF NOT EXISTS pending_requests(
                id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, subject TEXT NOT NULL,
                version INTEGER NOT NULL, action TEXT NOT NULL, args TEXT NOT NULL,
                created REAL NOT NULL, expires REAL NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending','approved','rejected','expired')),
                reviewer TEXT, ticket TEXT)""")
            if "review_context" not in {
                r[1] for r in db.execute("PRAGMA table_info(pending_requests)")
            }:
                db.execute(
                    "ALTER TABLE pending_requests ADD COLUMN review_context TEXT NOT NULL DEFAULT '{}'"
                )
            db.execute(
                "CREATE INDEX IF NOT EXISTS pending_lookup ON pending_requests(fingerprint,state,expires)"
            )
            db.execute("""CREATE TABLE IF NOT EXISTS operator_events(
                seq INTEGER PRIMARY KEY, at REAL NOT NULL, actor TEXT NOT NULL,
                event TEXT NOT NULL, target TEXT NOT NULL, reason TEXT NOT NULL)""")

    def _control(self, db):
        row = db.execute(
            "SELECT paused,revision,reason,changed FROM operator_control WHERE slot=1"
        ).fetchone()
        need(row is not None and row[0] in (0, 1), "control state unavailable")
        return {"paused": bool(row[0]), "revision": row[1], "reason": row[2], "changed": row[3]}

    def _expire(self, db, now):
        db.execute(
            "UPDATE pending_requests SET state='expired',args='{}',review_context='{}' WHERE state='pending' AND expires<=?",
            (now,),
        )
        db.execute(
            "UPDATE request_approvals SET state='revoked' WHERE state='issued' AND expires<=?",
            (now,),
        )

    def _event(self, db, actor, event, target, reason):
        db.execute(
            "INSERT INTO operator_events(at,actor,event,target,reason) VALUES(?,?,?,?,?)",
            (self.clock(), actor, event, target, reason),
        )

    def status(self):
        with closing(sqlite3.connect(self.path, timeout=3)) as db:
            return self._control(db)

    def set_pause(self, paused, expected, actor, reason):
        need(
            type(paused) is bool
            and type(expected) is int
            and isinstance(reason, str)
            and 0 < len(reason.strip()) <= 500
            and isinstance(actor, str)
            and 0 < len(actor) <= 128,
            "invalid control change",
        )
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            db.execute("PRAGMA secure_delete=ON")
            db.execute("BEGIN IMMEDIATE")
            old = self._control(db)
            need(old["revision"] == expected, "control revision changed")
            now = self.clock()
            db.execute(
                "UPDATE operator_control SET paused=?,revision=revision+1,reason=?,changed=? WHERE slot=1",
                (int(paused), reason.strip(), now),
            )
            # Revoke on either transition; no approval may cross a stop/resume boundary.
            db.execute("UPDATE request_approvals SET state='revoked' WHERE state='issued'")
            db.execute(
                "UPDATE pending_requests SET state='rejected',reviewer=?,args='{}',review_context='{}' WHERE state='pending'",
                (actor,),
            )
            self._event(db, actor, "pause" if paused else "resume", "gateway", reason.strip())
            return self._control(db)

    @contextmanager
    def admission(self, subject, version, action, args):
        key = fingerprint(subject, version, action, args)
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            db.execute("PRAGMA secure_delete=ON")
            db.execute("BEGIN IMMEDIATE")
            control = self._control(db)
            now = self.clock()
            self._expire(db, now)
            db.execute(
                "UPDATE pending_requests SET state='expired',args='{}',review_context='{}' WHERE state='pending' AND version<?",
                (version,),
            )
            row = (
                None
                if control["paused"]
                else db.execute(
                    """SELECT id FROM request_approvals
                WHERE fingerprint=? AND state='issued' AND created<=? AND expires>?
                ORDER BY created DESC LIMIT 1""",
                    (key, now, now),
                ).fetchone()
            )
            ticket = row[0] if row else None

            def consume():
                at = self.clock()
                need(
                    ticket is not None
                    and db.execute(
                        """UPDATE request_approvals SET state='consumed',consumed=?
                    WHERE id=? AND state='issued' AND expires>?""",
                        (at, ticket, at),
                    ).rowcount
                    == 1,
                    "approval expired or used",
                )

            def enqueue(context=None):
                need(not control["paused"], "gateway paused")
                existing = db.execute(
                    """SELECT id FROM pending_requests WHERE fingerprint=? AND state='pending'
                    AND expires>?""",
                    (key, now),
                ).fetchone()
                if existing:
                    return existing[0]
                count = db.execute(
                    "SELECT COUNT(*) FROM pending_requests WHERE state='pending'"
                ).fetchone()[0]
                need(count < MAX_PENDING_REQUESTS, "pending queue full")
                raw = canonical(args)
                need(len(raw.encode()) <= MAX_REVIEW_BYTES, "request exceeds review limit")
                rid = uuid.uuid4().hex
                ctx = canonical(context or {})
                need(len(ctx.encode()) <= MAX_REVIEW_BYTES, "review context too large")
                db.execute(
                    """INSERT INTO pending_requests(id,fingerprint,subject,version,action,args,created,expires,state,reviewer,ticket,review_context)
                    VALUES(?,?,?,?,?,?,?,?, 'pending',NULL,NULL,?)""",
                    (
                        rid,
                        key,
                        subject,
                        version,
                        action,
                        raw,
                        now,
                        now + REVIEW_WINDOW_SECONDS,
                        ctx,
                    ),
                )
                return rid

            yield control, ticket, consume, enqueue

    def pending(self, version):
        with closing(sqlite3.connect(self.path, timeout=3)) as db:
            rows = db.execute(
                """SELECT id,subject,version,action,args,created,expires,review_context FROM pending_requests
                WHERE state='pending' AND version=? AND expires>? ORDER BY created,id LIMIT ?""",
                (version, self.clock(), MAX_PENDING_REQUESTS),
            ).fetchall()
            return [
                {
                    "id": r[0],
                    "subject": r[1],
                    "version": r[2],
                    "action": r[3],
                    "args": strict_json(r[4]),
                    "created": r[5],
                    "expires": r[6],
                    "context": strict_json(r[7]),
                }
                for r in rows
            ]

    def review(self, rid, version, actor, approve, check, ttl=60, *, with_context=False):
        need(
            type(approve) is bool
            and type(version) is int
            and type(ttl) is int
            and 1 <= ttl <= MAX_APPROVAL_TTL_SECONDS
            and isinstance(rid, str)
            and len(rid) == 32
            and isinstance(actor, str)
            and 0 < len(actor) <= 128,
            "invalid review",
        )
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            db.execute("PRAGMA secure_delete=ON")
            db.execute("BEGIN IMMEDIATE")
            now = self.clock()
            self._expire(db, now)
            row = db.execute(
                """SELECT fingerprint,subject,version,action,args,review_context FROM pending_requests
                    WHERE id=? AND state='pending' AND expires>?""",
                (rid, now),
            ).fetchone()
            need(row is not None and row[2] == version, "request expired or policy changed")
            key, subject, _, action, raw, raw_ctx = row
            ticket = None
            if approve:
                need(not self._control(db)["paused"], "gateway paused")
                args = strict_json(raw)
                need(
                    key == fingerprint(subject, version, action, args), "request integrity failure"
                )
                need(
                    check(subject, action, args, strict_json(raw_ctx))
                    if with_context
                    else check(subject, action, args),
                    "request not permitted even with approval",
                )
                ticket = uuid.uuid4().hex
                db.execute(
                    "UPDATE request_approvals SET state='revoked' WHERE fingerprint=? AND state='issued'",
                    (key,),
                )
                db.execute(
                    "INSERT INTO request_approvals VALUES(?,?,?,'issued',?,NULL)",
                    (ticket, key, now + ttl, now),
                )
            db.execute(
                "UPDATE pending_requests SET state=?,reviewer=?,ticket=?,args='{}',review_context='{}' WHERE id=?",
                ("approved" if approve else "rejected", actor, ticket, rid),
            )
            self._event(db, actor, "approve" if approve else "reject", rid, "exact request review")
            return {"id": rid, "approved": approve, "expires": now + ttl if approve else None}

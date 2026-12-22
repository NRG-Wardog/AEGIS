"""PostgreSQL-backed shared dynamic admission authority.

One database row serializes policy publication, admission, approval
consumption, rate observations and HMAC audit append across gateway hosts.
A committed authorization precedes dispatch; never retry an uncertain
commit or downstream mutation. No separate Redis permission state.
"""

import argparse
import contextvars
import hashlib
import hmac
import json
import os
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path
from action_registry import canonical
from generic_policy import need, strict_json, decide
from request_authority import MAX_APPROVAL_TTL_SECONDS, fingerprint
from policy_custody import public_key
from dynamic_catalog import validate_manifest
from control_catalog import verify_bundle
from aegis_limits import MAX_PENDING_REQUESTS, MAX_REVIEW_BYTES, MAX_CATALOG_BYTES
import audit_chain

NANOSECONDS = 1_000_000_000
REVIEW_WINDOW_NS = 300 * NANOSECONDS

DDL = (
    """CREATE TABLE aegis.runtime (
 slot integer PRIMARY KEY CHECK(slot=1), version bigint NOT NULL DEFAULT 0,
 digest text NOT NULL DEFAULT '', paused boolean NOT NULL DEFAULT false,
 control_revision bigint NOT NULL DEFAULT 0, reason text NOT NULL DEFAULT 'initial',
 changed_ns bigint NOT NULL, audit_seq bigint NOT NULL DEFAULT 0,
 audit_head text NOT NULL, audit_key_id text NOT NULL, verify_key_id text NOT NULL)""",
    """CREATE TABLE aegis.revisions (
 version bigint PRIMARY KEY, parent bigint NOT NULL, digest text NOT NULL,
 bundle text NOT NULL, installed_ns bigint NOT NULL, CHECK(version>parent))""",
    """CREATE TABLE aegis.approvals (
 id text PRIMARY KEY, fingerprint text NOT NULL, version bigint NOT NULL,
 state text NOT NULL CHECK(state IN ('issued','consumed','revoked')),
 created_ns bigint NOT NULL, expires_ns bigint NOT NULL, consumed_ns bigint)""",
    """CREATE INDEX approvals_lookup ON aegis.approvals(fingerprint,state,expires_ns)""",
    """CREATE TABLE aegis.pending (
 id text PRIMARY KEY, fingerprint text NOT NULL, subject text NOT NULL,
 version bigint NOT NULL, action text NOT NULL, args text NOT NULL,
 context text NOT NULL, created_ns bigint NOT NULL, expires_ns bigint NOT NULL,
 state text NOT NULL CHECK(state IN ('pending','approved','rejected','expired')),
 reviewer text, ticket text)""",
    """CREATE INDEX pending_lookup ON aegis.pending(fingerprint,state,expires_ns)""",
    """CREATE TABLE aegis.decisions (
 id text PRIMARY KEY, time_ns bigint NOT NULL, version bigint,
 action text NOT NULL, request_digest text NOT NULL, outcome text NOT NULL,
 reason text NOT NULL, dispatch text NOT NULL, subject text, approval text,
 facts text NOT NULL DEFAULT '{}')""",
    """CREATE INDEX decisions_recent ON aegis.decisions(subject,time_ns,action) WHERE outcome='ALLOW'""",
    """CREATE TABLE aegis.audit_events (
 seq bigint PRIMARY KEY, previous text NOT NULL, payload text NOT NULL, tag text NOT NULL)""",
)


def now_ns(db):
    return db.execute(
        "SELECT (extract(epoch FROM clock_timestamp())*1000000000)::bigint"
    ).fetchone()[0]


class Pool:
    """Bounded, thread-safe connection pool for one PostgreSQL DSN."""

    def __init__(self, dsn, size=8, wait_seconds=5):
        need(
            type(size) is int and 1 <= size <= 64 and wait_seconds > 0,
            "invalid connection pool size",
        )
        self.dsn, self.size, self.wait_seconds = dsn, size, wait_seconds
        self.idle, self.opened = [], 0
        self.condition = threading.Condition()

    def _connect(self):
        import psycopg

        return psycopg.connect(
            self.dsn, connect_timeout=5, options="-c statement_timeout=10000 -c lock_timeout=5000"
        )

    def acquire(self):
        import time

        deadline = time.monotonic() + self.wait_seconds
        while True:
            with self.condition:
                if self.idle:
                    db = self.idle.pop()
                elif self.opened < self.size:
                    self.opened += 1
                    db = None
                else:
                    remaining = deadline - time.monotonic()
                    need(remaining > 0, "shared authority connection pool exhausted")
                    self.condition.wait(remaining)
                    continue
            if db is not None:
                # A pooled connection may have died with a database restart;
                # drop it and try again rather than failing the request.
                try:
                    db.execute("SELECT 1")
                    db.rollback()
                    return db
                except Exception:
                    db.close()
                    with self.condition:
                        self.opened -= 1
                        self.condition.notify()
                    continue
            try:
                return self._connect()
            except BaseException:
                with self.condition:
                    self.opened -= 1
                    self.condition.notify()
                raise

    def release(self, db):
        with self.condition:
            if not db.closed and not db.broken:
                try:
                    if db.info.transaction_status != 0:
                        db.rollback()
                except Exception:
                    db.close()
            if db.closed or db.broken:
                self.opened -= 1
            else:
                self.idle.append(db)
            self.condition.notify()

    def close(self):
        with self.condition:
            for db in self.idle:
                db.close()
            self.opened -= len(self.idle)
            self.idle.clear()


class PGState:
    supports_atomic_admission = True

    def __init__(self, dsn, verifier, key, watermark=None):
        from psycopg.conninfo import conninfo_to_dict
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        cfg = conninfo_to_dict(dsn)
        # A Unix socket is local trusted deployment; all TCP must verify TLS.
        host = cfg.get("host", "")
        need(
            bool(host)
            and "," not in host
            and not cfg.get("hostaddr")
            and (host.startswith("/") or cfg.get("sslmode") == "verify-full"),
            "state DSN requires local Unix socket or verified TLS",
        )
        need(
            verifier is not None and isinstance(key, bytes) and len(key) == 32,
            "state custody keys required",
        )
        self.dsn, self.verifier, self.key, self.watermark = dsn, verifier, key, watermark
        self.pool = Pool(dsn, int(os.environ.get("AEGIS_PG_POOL_SIZE", "8")))
        self.key_id = hmac.new(key, b"AEGIS_PG_AUDIT_KEY_ID", hashlib.sha256).hexdigest()
        self.verify_id = hashlib.sha256(
            verifier.public_bytes(Encoding.Raw, PublicFormat.Raw)
        ).hexdigest()
        self._db = contextvars.ContextVar("aegis_pg_transaction", default=None)
        self._cache = None

    def connect(self):
        return self.pool.acquire()

    def close(self):
        self.pool.close()

    def provision(self):
        # Explicit operator command only; refuses existing schema, no reset.
        db = self.connect()
        try:
            with db.transaction():
                db.execute("CREATE SCHEMA aegis")
                for sql in DDL:
                    db.execute(sql)
                db.execute(
                    "INSERT INTO aegis.runtime(slot,changed_ns,audit_head,audit_key_id,verify_key_id) VALUES(1,%s,%s,%s,%s)",
                    (now_ns(db), audit_chain.ZERO, self.key_id, self.verify_id),
                )
        finally:
            self.pool.release(db)

    @contextmanager
    def transaction(self):
        current = self._db.get()
        if current is not None:
            yield current
            return
        db = self.connect()
        try:
            with db.transaction():
                row = db.execute(
                    "SELECT audit_key_id,verify_key_id FROM aegis.runtime WHERE slot=1 FOR UPDATE"
                ).fetchone()
                need(
                    row is not None
                    and hmac.compare_digest(row[0], self.key_id)
                    and hmac.compare_digest(row[1], self.verify_id),
                    "shared authority custody unavailable",
                )
                marker = self._db.set(db)
                try:
                    yield db
                finally:
                    self._db.reset(marker)
        except BaseException:
            self.pool.release(db)
            raise
        else:
            self.pool.release(db)

    def _status(self, db):
        row = db.execute(
            "SELECT version,digest,paused,control_revision,reason,changed_ns FROM aegis.runtime WHERE slot=1"
        ).fetchone()
        need(row is not None, "shared authority missing")
        return dict(zip(("version", "digest", "paused", "revision", "reason", "changed_ns"), row))

    def status(self):
        with self.transaction() as db:
            return self._status(db)

    def _active(self, db):
        st = self._status(db)
        v = st["version"]
        need(v > 0, "no approved shared policy")
        row = db.execute(
            "SELECT parent,digest,bundle FROM aegis.revisions WHERE version=%s", (v,)
        ).fetchone()
        need(
            row is not None and row[1] == st["digest"], "active shared revision missing or replaced"
        )
        raw = row[2]
        need(len(raw.encode("utf-8")) <= MAX_CATALOG_BYTES, "shared catalog budget exceeded")
        identity = (v, row[0], row[1], raw)
        if self._cache is None or self._cache[0] != identity:
            bundle = strict_json(raw)
            payload = bundle["payload"]
            registry = validate_manifest(payload["deployment"])
            version, parent, _, _ = verify_bundle(bundle, registry, self.verifier)
            need(
                (version, parent, bundle["digest"]) == (v, row[0], row[1]),
                "shared revision identity mismatch",
            )
            self._cache = (identity, registry, payload)
        _, registry, payload = self._cache
        if self.watermark is not None:
            self.watermark.observe(v, st["digest"])
        return v, registry, payload["rules"], payload["deployment"]

    def install(self, bundle):
        # Bundle is author-signed and scenario-reviewed by existing Studio.
        registry = validate_manifest(bundle["payload"]["deployment"])
        version, parent, _, _ = verify_bundle(bundle, registry, self.verifier, recheck=True)
        raw = canonical(bundle)
        need(len(raw.encode("utf-8")) <= MAX_CATALOG_BYTES, "shared catalog budget exceeded")
        with self.transaction() as db:
            st = self._status(db)
            need(st["version"] == parent and version > parent, "catalog is not forward successor")
            if parent:
                self._active(db)
            last = db.execute("SELECT MAX(version) FROM aegis.revisions").fetchone()[0]
            need(last == (parent or None), "nonlinear shared history")
            t = now_ns(db)
            db.execute(
                "INSERT INTO aegis.revisions VALUES(%s,%s,%s,%s,%s)",
                (version, parent, bundle["digest"], raw, t),
            )
            db.execute(
                "UPDATE aegis.runtime SET version=%s,digest=%s WHERE slot=1",
                (version, bundle["digest"]),
            )
            self._revoke(db)
            self._append(
                db,
                {
                    "type": "publication",
                    "version": version,
                    "parent": parent,
                    "digest": bundle["digest"],
                    "time_ns": t,
                },
            )
        return version

    @contextmanager
    def admission(self, *args):
        if not args:
            with self.transaction() as db:
                yield self._active(db)
            return
        need(
            len(args) == 4 and self._db.get() is not None,
            "approval reservation requires active policy transaction",
        )
        subject, version, action, arguments = args
        db = self._db.get()
        st = self._status(db)
        need(st["version"] == version, "shared policy changed")
        t = now_ns(db)
        self._expire(db, t)
        key = fingerprint(subject, version, action, arguments)
        row = (
            None
            if st["paused"]
            else db.execute(
                """SELECT id FROM aegis.approvals WHERE fingerprint=%s AND version=%s
            AND state='issued' AND created_ns<=%s AND expires_ns>%s ORDER BY created_ns DESC LIMIT 1""",
                (key, version, t, t),
            ).fetchone()
        )
        ticket = row[0] if row else None

        def consume():
            at = now_ns(db)
            need(
                ticket is not None
                and db.execute(
                    """UPDATE aegis.approvals SET state='consumed',consumed_ns=%s
                WHERE id=%s AND state='issued' AND expires_ns>%s""",
                    (at, ticket, at),
                ).rowcount
                == 1,
                "approval expired or consumed",
            )

        def enqueue(context=None):
            need(not st["paused"], "gateway paused")
            existing = db.execute(
                "SELECT id FROM aegis.pending WHERE fingerprint=%s AND state='pending' AND expires_ns>%s",
                (key, t),
            ).fetchone()
            if existing:
                return existing[0]
            need(
                db.execute("SELECT COUNT(*) FROM aegis.pending WHERE state='pending'").fetchone()[0]
                < MAX_PENDING_REQUESTS,
                "pending queue full",
            )
            raw, ctx = canonical(arguments), canonical(context or {})
            need(
                len(raw.encode()) <= MAX_REVIEW_BYTES and len(ctx.encode()) <= MAX_REVIEW_BYTES,
                "review budget exceeded",
            )
            rid = uuid.uuid4().hex
            db.execute(
                """INSERT INTO aegis.pending VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,'pending',NULL,NULL)""",
                (rid, key, subject, version, action, raw, ctx, t, t + REVIEW_WINDOW_NS),
            )
            return rid

        yield st, ticket, consume, enqueue

    def _expire(self, db, t):
        db.execute(
            "UPDATE aegis.approvals SET state='revoked' WHERE state='issued' AND expires_ns<=%s",
            (t,),
        )
        db.execute(
            "UPDATE aegis.pending SET state='expired',args='{}',context='{}' WHERE state='pending' AND expires_ns<=%s",
            (t,),
        )

    def _revoke(self, db):
        db.execute("UPDATE aegis.approvals SET state='revoked' WHERE state='issued'")
        db.execute(
            "UPDATE aegis.pending SET state='expired',args='{}',context='{}' WHERE state='pending'"
        )

    def set_pause(self, paused, expected, actor, reason):
        need(
            type(paused) is bool
            and type(expected) is int
            and isinstance(actor, str)
            and 0 < len(actor) <= 128
            and isinstance(reason, str)
            and 0 < len(reason.strip()) <= 500,
            "invalid pause change",
        )
        with self.transaction() as db:
            st = self._status(db)
            need(st["revision"] == expected, "control revision changed")
            t = now_ns(db)
            db.execute(
                "UPDATE aegis.runtime SET paused=%s,control_revision=control_revision+1,reason=%s,changed_ns=%s WHERE slot=1",
                (paused, reason.strip(), t),
            )
            self._revoke(db)
            self._append(
                db,
                {
                    "type": "pause" if paused else "resume",
                    "actor": actor,
                    "reason": reason.strip(),
                    "time_ns": t,
                },
            )
            return self._status(db)

    def pending(self):
        with self.transaction() as db:
            st = self._status(db)
            t = now_ns(db)
            self._expire(db, t)
            rows = db.execute(
                """SELECT id,subject,version,action,args,context,created_ns,expires_ns FROM aegis.pending
                WHERE state='pending' AND version=%s ORDER BY created_ns,id LIMIT %s""",
                (st["version"], MAX_PENDING_REQUESTS),
            ).fetchall()
            return [
                {
                    "id": r[0],
                    "subject": r[1],
                    "version": r[2],
                    "action": r[3],
                    "args": strict_json(r[4]),
                    "context": strict_json(r[5]),
                    "created_ns": r[6],
                    "expires_ns": r[7],
                }
                for r in rows
            ]

    def revoke(self, ticket):
        need(isinstance(ticket, str) and len(ticket) == 32, "invalid approval ticket")
        with self.transaction() as db:
            t = now_ns(db)
            changed = db.execute(
                "UPDATE aegis.approvals SET state='revoked' WHERE id=%s AND state='issued'",
                (ticket,),
            ).rowcount
            if changed:
                self._append(db, {"type": "revoke", "approval": ticket, "time_ns": t})
            return changed == 1

    def history(self, limit=50):
        need(type(limit) is int and 1 <= limit <= 100, "invalid history limit")
        with self.transaction() as db:
            st = self._status(db)
            rows = db.execute(
                "SELECT version,parent,digest,installed_ns,bundle FROM aegis.revisions ORDER BY version DESC LIMIT %s",
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                payload = strict_json(r[4])["payload"]
                out.append(
                    {
                        "version": r[0],
                        "parent": r[1],
                        "digest": r[2],
                        "installed_ns": r[3],
                        "active": r[0] == st["version"],
                        "author": payload.get("author", "unknown"),
                        "rules": len(payload.get("rules", [])),
                        "signed": True,
                    }
                )
            return out

    def active_bundle(self):
        with self.transaction() as db:
            st = self._status(db)
            need(st["version"] > 0, "no approved shared policy")
            row = db.execute(
                "SELECT bundle FROM aegis.revisions WHERE version=%s", (st["version"],)
            ).fetchone()
            need(row is not None, "active shared revision missing")
            return strict_json(row[0])

    def revision_document(self, version):
        need(type(version) is int and version > 0, "invalid revision")
        with self.transaction() as db:
            row = db.execute(
                "SELECT bundle FROM aegis.revisions WHERE version=%s", (version,)
            ).fetchone()
            need(row is not None, "unknown shared revision")
            return strict_json(row[0])["payload"]["document"]

    def recent_decisions(self, limit=50):
        need(type(limit) is int and 1 <= limit <= 100, "invalid decision limit")
        with self.transaction() as db:
            rows = db.execute(
                """SELECT id,time_ns,version,action,outcome,reason,dispatch,subject,approval
                FROM aegis.decisions ORDER BY time_ns DESC,id DESC LIMIT %s""",
                (limit,),
            ).fetchall()
            return [
                dict(
                    zip(
                        (
                            "id",
                            "time_ns",
                            "version",
                            "action",
                            "outcome",
                            "reason",
                            "dispatch",
                            "subject",
                            "approval",
                        ),
                        r,
                    )
                )
                for r in rows
            ]

    def review(self, rid, version, actor, approve, ttl=60):
        need(
            isinstance(rid, str)
            and len(rid) == 32
            and type(version) is int
            and type(approve) is bool
            and isinstance(actor, str)
            and 0 < len(actor) <= 128
            and type(ttl) is int
            and 1 <= ttl <= MAX_APPROVAL_TTL_SECONDS,
            "invalid review",
        )
        with self.transaction() as db:
            active, reg, rules, _ = self._active(db)
            need(active == version, "review version changed")
            t = now_ns(db)
            self._expire(db, t)
            r = db.execute(
                """SELECT fingerprint,subject,action,args,context FROM aegis.pending
                WHERE id=%s AND version=%s AND state='pending' AND expires_ns>%s""",
                (rid, version, t),
            ).fetchone()
            need(r is not None, "request expired or changed")
            key, subject, action, raw, ctx = r
            ticket = None
            if approve:
                need(not self._status(db)["paused"], "gateway paused")
                args = strict_json(raw)
                context = strict_json(ctx)
                need(
                    key == fingerprint(subject, version, action, args)
                    and "request_approved" in reg["context"],
                    "request identity mismatch",
                )
                need(
                    decide(reg, rules, action, args, {**context, "request_approved": True})[0],
                    "request is not permitted even after approval",
                )
                ticket = uuid.uuid4().hex
                db.execute(
                    "UPDATE aegis.approvals SET state='revoked' WHERE fingerprint=%s AND state='issued'",
                    (key,),
                )
                db.execute(
                    "INSERT INTO aegis.approvals VALUES(%s,%s,%s,'issued',%s,%s,NULL)",
                    (ticket, key, version, t, t + ttl * NANOSECONDS),
                )
            db.execute(
                "UPDATE aegis.pending SET state=%s,reviewer=%s,ticket=%s,args='{}',context='{}' WHERE id=%s",
                ("approved" if approve else "rejected", actor, ticket, rid),
            )
            self._append(
                db,
                {
                    "type": "approval" if approve else "rejection",
                    "request_id": rid,
                    "actor": actor,
                    "version": version,
                    "time_ns": t,
                },
            )
            return {
                "id": rid,
                "approved": approve,
                "expires_ns": t + ttl * NANOSECONDS if approve else None,
            }

    def _append(self, db, event):
        seq, previous = db.execute(
            "SELECT audit_seq,audit_head FROM aegis.runtime WHERE slot=1"
        ).fetchone()
        seq += 1
        tag = audit_chain.tag(
            self.key, "AEGIS_AUDIT_V1", {"seq": seq, "previous": previous, "event": event}
        )
        db.execute(
            "INSERT INTO aegis.audit_events VALUES(%s,%s,%s,%s)",
            (seq, previous, canonical(event), tag),
        )
        db.execute("UPDATE aegis.runtime SET audit_seq=%s,audit_head=%s WHERE slot=1", (seq, tag))

    def record(
        self,
        event,
        version,
        name,
        args,
        outcome,
        reason,
        *,
        subject=None,
        approval=None,
        facts=None,
    ):
        with self.transaction() as db:
            t = now_ns(db)
            digest = audit_chain.request_tag(self.key, subject, name, args)
            dispatch = "admitted" if outcome == "ALLOW" else "not_dispatched"
            recorded = canonical(facts or {})
            db.execute(
                "INSERT INTO aegis.decisions VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    event,
                    t,
                    version,
                    name,
                    digest,
                    outcome,
                    reason,
                    dispatch,
                    subject,
                    approval,
                    recorded,
                ),
            )
            self._append(
                db,
                {
                    "type": "decision",
                    "id": event,
                    "time_ns": t,
                    "version": version,
                    "action": name,
                    "request_digest": digest,
                    "outcome": outcome,
                    "reason": reason,
                    "dispatch": dispatch,
                    "subject": subject,
                    "approval": approval,
                    "facts": strict_json(recorded),
                },
            )

    def temporal_events(self, since_ns):
        db = self._db.get()
        need(db is not None, "temporal query requires active admission transaction")
        rows = db.execute(
            """SELECT id,time_ns,subject,action,outcome,facts FROM aegis.decisions
            WHERE time_ns>=%s ORDER BY time_ns,id""",
            (since_ns,),
        ).fetchall()
        return [
            {
                "id": r[0],
                "time_ns": r[1],
                "subject": r[2],
                "action": r[3],
                "outcome": r[4],
                "facts": strict_json(r[5] or "{}"),
            }
            for r in rows
        ]

    def finish(self, event, status):
        need(status in ("backend_error", "backend_returned", "unknown"), "invalid dispatch status")
        with self.transaction() as db:
            changed = db.execute(
                "UPDATE aegis.decisions SET dispatch=%s WHERE id=%s AND dispatch='admitted'",
                (status, event),
            ).rowcount
            if changed:
                self._append(
                    db, {"type": "dispatch", "id": event, "time_ns": now_ns(db), "status": status}
                )

    def recent(self, subject, action, seconds):
        db = self._db.get()
        need(db is not None, "temporal query requires active admission transaction")
        cutoff = now_ns(db) - seconds * NANOSECONDS
        if action is None:
            return db.execute(
                "SELECT COUNT(*) FROM aegis.decisions WHERE subject=%s AND outcome='ALLOW' AND time_ns>=%s",
                (subject, cutoff),
            ).fetchone()[0]
        return db.execute(
            "SELECT COUNT(*) FROM aegis.decisions WHERE subject=%s AND action=%s AND outcome='ALLOW' AND time_ns>=%s",
            (subject, action, cutoff),
        ).fetchone()[0]

    def clock_seconds(self):
        db = self._db.get()
        need(db is not None, "shared clock requires admission")
        return now_ns(db) / NANOSECONDS

    CHECKPOINT_FORMAT = "aegis-audit-checkpoint-v1"

    def _checkpoint_tag(self, doc):
        return hmac.new(
            self.key, b"AEGIS_CHECKPOINT_V1" + canonical(doc).encode(), hashlib.sha256
        ).hexdigest()

    def checkpoint_document(self):
        with self.transaction() as db:
            st = self._status(db)
            seq, head = db.execute(
                "SELECT audit_seq,audit_head FROM aegis.runtime WHERE slot=1"
            ).fetchone()
            return {
                "format": self.CHECKPOINT_FORMAT,
                "version": st["version"],
                "digest": st["digest"],
                "audit_seq": seq,
                "audit_head": head,
            }

    def write_checkpoint(self, path):
        # The checkpoint lives outside the database and is bound to the
        # host-held audit key, so a restored database alone cannot bless a
        # rollback or a truncated audit tail.
        path = Path(path)
        need(
            path.is_absolute() and path.parent.is_dir(),
            "absolute checkpoint path in an existing directory required",
        )
        doc = self.checkpoint_document()
        body = canonical({**doc, "tag": self._checkpoint_tag(doc)}) + "\n"
        temp = path.with_suffix(path.suffix + ".tmp")
        fd = os.open(temp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(body)
        os.replace(temp, path)
        return doc

    def verify_checkpoint(self, path):
        path = Path(path)
        need(path.is_absolute() and path.is_file(), "provisioned absolute checkpoint required")
        with path.open(encoding="utf-8") as f:
            raw = f.read(4097)
        need(len(raw) <= 4096, "checkpoint exceeds budget")
        saved = strict_json(raw)
        need(
            isinstance(saved, dict)
            and set(saved) == {"format", "version", "digest", "audit_seq", "audit_head", "tag"}
            and saved["format"] == self.CHECKPOINT_FORMAT,
            "invalid checkpoint",
        )
        doc = {k: saved[k] for k in ("format", "version", "digest", "audit_seq", "audit_head")}
        need(
            hmac.compare_digest(saved["tag"], self._checkpoint_tag(doc)),
            "checkpoint authentication failed",
        )
        current = self.checkpoint_document()
        need(saved["version"] <= current["version"], "shared policy rolled back below checkpoint")
        need(
            saved["audit_seq"] <= current["audit_seq"], "shared audit rolled back below checkpoint"
        )
        need(
            saved["audit_seq"] != current["audit_seq"]
            or saved["audit_head"] == current["audit_head"],
            "shared audit head replaced below checkpoint",
        )
        if saved["version"] == current["version"]:
            need(
                saved["digest"] == current["digest"],
                "shared policy digest replaced at checkpoint version",
            )
        return current

    def verify_audit(self):
        with self.transaction() as db:
            seq = 0
            head = audit_chain.ZERO
            for i, prior, raw, tag in db.execute(
                "SELECT seq,previous,payload,tag FROM aegis.audit_events ORDER BY seq"
            ):
                event = strict_json(raw)
                expected = audit_chain.tag(
                    self.key, "AEGIS_AUDIT_V1", {"seq": i, "previous": prior, "event": event}
                )
                need(
                    i == seq + 1 and prior == head and hmac.compare_digest(expected, tag),
                    "shared audit chain mismatch",
                )
                seq, head = i, tag
            need(
                (seq, head)
                == db.execute(
                    "SELECT audit_seq,audit_head FROM aegis.runtime WHERE slot=1"
                ).fetchone(),
                "shared audit head mismatch",
            )
            return {"events": seq, "head": head}


def from_env(verify_key, audit_key, watermark=None):
    dsn = os.environ.get("AEGIS_STATE_DSN", "")
    need(bool(dsn), "AEGIS_STATE_DSN is required")
    return PGState(dsn, public_key(verify_key), audit_chain.read_key(audit_key), watermark)


def _provision(state):
    state.provision()
    return state.status()


def _install_file(state, path):
    with path.open(encoding="utf-8") as f:
        raw = f.read(MAX_CATALOG_BYTES + 1)
    need(len(raw) <= MAX_CATALOG_BYTES, "bundle exceeds budget")
    return {"version": state.install(strict_json(raw))}


def _run_command(state, a):
    """Run the chosen operator subcommand and return its JSON-ready result."""
    commands = {
        "init": lambda: _provision(state),
        "install": lambda: _install_file(state, a.bundle),
        "status": lambda: state.status(),
        "pending": lambda: state.pending(),
        "verify-audit": lambda: state.verify_audit(),
        "history": lambda: state.history(),
        "decisions": lambda: state.recent_decisions(),
        "revoke": lambda: {"revoked": state.revoke(a.ticket)},
        "checkpoint": lambda: state.write_checkpoint(a.out),
        "verify-checkpoint": lambda: state.verify_checkpoint(a.path),
        "review": lambda: state.review(a.id, a.version, a.actor, a.decision == "approve", a.ttl),
        "pause": lambda: state.set_pause(True, a.expected, a.actor, a.reason),
        "resume": lambda: state.set_pause(False, a.expected, a.actor, a.reason),
    }
    return commands[a.command]()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--verify-key", required=True, type=Path)
    p.add_argument("--audit-key", required=True, type=Path)
    sub = p.add_subparsers(dest="command", required=True)
    for k in ("init", "status", "pending", "verify-audit", "history", "decisions"):
        sub.add_parser(k)
    revoke = sub.add_parser("revoke")
    revoke.add_argument("ticket")
    checkpoint = sub.add_parser("checkpoint")
    checkpoint.add_argument("--out", required=True, type=Path)
    verifycp = sub.add_parser("verify-checkpoint")
    verifycp.add_argument("path", type=Path)
    install = sub.add_parser("install")
    install.add_argument("bundle", type=Path)
    review = sub.add_parser("review")
    review.add_argument("id")
    review.add_argument("--version", required=True, type=int)
    review.add_argument("--actor", required=True)
    review.add_argument("--decision", required=True, choices=("approve", "reject"))
    review.add_argument("--ttl", type=int, default=60)
    for k in ("pause", "resume"):
        op = sub.add_parser(k)
        op.add_argument("--expected", required=True, type=int)
        op.add_argument("--actor", required=True)
        op.add_argument("--reason", required=True)
    a = p.parse_args()
    state = from_env(a.verify_key, a.audit_key)
    print(json.dumps(_run_command(state, a), ensure_ascii=False))


if __name__ == "__main__":
    main()

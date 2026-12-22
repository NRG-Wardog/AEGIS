"""Append-only keyed event chain, written in the caller's SQLite transaction."""

import argparse
import hashlib
import hmac
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

ZERO = "0" * 64
KEY_BYTES = 32
# Domain separation between chain entries and request fingerprints.
_EVENT_DOMAIN = "AEGIS_AUDIT_V1"
_REQUEST_DOMAIN = "AEGIS_REQUEST_V1"


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def read_key(path):
    raw = Path(path).read_bytes()
    if len(raw) != KEY_BYTES:
        raise ValueError("audit key must be exactly 32 random bytes")
    return raw


def create_key(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(os.urandom(KEY_BYTES))


def tag(key, domain, data):
    return hmac.new(key, domain.encode() + b"\0" + canonical(data), hashlib.sha256).hexdigest()


def request_tag(key, subject, action, args):
    return tag(key, _REQUEST_DOMAIN, {"subject": subject, "action": action, "args": args})


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS audit_events (
        seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, payload TEXT NOT NULL, tag TEXT NOT NULL)""")


def append(db, key, event):
    last = db.execute("SELECT seq,tag FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
    seq, previous = (last[0] + 1, last[1]) if last else (1, ZERO)
    digest = tag(key, _EVENT_DOMAIN, {"seq": seq, "previous": previous, "event": event})
    db.execute(
        "INSERT INTO audit_events VALUES(?,?,?,?)",
        (seq, previous, canonical(event).decode(), digest),
    )
    return seq, digest


def verify(db, key):
    previous = ZERO
    seq = 0
    for index, prior, raw, mac in db.execute(
        "SELECT seq,previous,payload,tag FROM audit_events ORDER BY seq"
    ):
        event = json.loads(raw)
        expected = tag(key, _EVENT_DOMAIN, {"seq": index, "previous": prior, "event": event})
        if index != seq + 1 or prior != previous or not hmac.compare_digest(expected, mac):
            raise ValueError("audit chain verification failed at sequence " + str(index))
        seq, previous = index, mac
    return seq, previous


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    key = sub.add_parser("keygen")
    key.add_argument("key")
    check = sub.add_parser("verify")
    check.add_argument("db")
    check.add_argument("key")
    args = parser.parse_args()
    if args.command == "keygen":
        create_key(args.key)
        return
    with closing(sqlite3.connect(Path(args.db).resolve().as_uri() + "?mode=ro", uri=True)) as db:
        seq, head = verify(db, read_key(args.key))
    print(json.dumps({"events": seq, "head": head}))


if __name__ == "__main__":
    main()

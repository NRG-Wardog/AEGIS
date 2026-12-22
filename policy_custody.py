"""Atomic revision preconditions and detached Ed25519 policy signatures."""

import argparse
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path


class StaleReview(ValueError):
    pass


def active_revision(db):
    row = db.execute("SELECT version_id FROM active_policy WHERE slot=1").fetchone()
    return row[0] if row else 0


def create_policy_tables(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS policy_versions (
          id INTEGER PRIMARY KEY, payload TEXT NOT NULL, digest TEXT NOT NULL,
          confirmed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS active_policy (
          slot INTEGER PRIMARY KEY CHECK(slot=1),
          version_id INTEGER NOT NULL REFERENCES policy_versions(id)
        );
        """)


def set_active_revision(db, version):
    db.execute(
        "INSERT INTO active_policy VALUES(1,?) "
        "ON CONFLICT(slot) DO UPDATE SET version_id=excluded.version_id",
        (version,),
    )


def read_revision(path):
    p = Path(path).resolve()
    if not p.exists():
        return 0
    with closing(sqlite3.connect(p.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
        return active_revision(db)


def assert_revision(db, expected):
    if expected is not None and active_revision(db) != expected:
        raise StaleReview("Active policy changed; review the new baseline and recompile.")


def message(version, digest, parent):
    return json.dumps(
        {"domain": "AEGIS_POLICY_V1", "version": version, "parent": parent, "digest": digest},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def private_key(path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Ed25519 signing key required")
    return key


def public_key(path):
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key = load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Ed25519 verification key required")
    return key


def create_signature_table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS policy_signatures(
        version_id INTEGER PRIMARY KEY REFERENCES policy_versions(id),
        parent_id INTEGER NOT NULL, signature BLOB NOT NULL)""")


def sign_revision(db, version, digest, parent, signer):
    if signer is not None:
        db.execute(
            "INSERT INTO policy_signatures VALUES(?,?,?)",
            (version, parent, signer.sign(message(version, digest, parent))),
        )


def verify_revision(row, verifier):
    if verifier is None:
        return
    from cryptography.exceptions import InvalidSignature

    version, _, digest, parent, signature = row
    if type(parent) is not int or not 0 <= parent < version or not isinstance(signature, bytes):
        raise ValueError("missing or invalid policy signature")
    try:
        verifier.verify(signature, message(version, digest, parent))
    except InvalidSignature:
        raise ValueError("policy signature verification failed") from None


class HighWater:
    """Persistent local rollback protection; state must not be writable by agents."""

    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path, timeout=3)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS policy_watermark(
                slot INTEGER PRIMARY KEY CHECK(slot=1),version INTEGER NOT NULL,digest TEXT NOT NULL)""")

    def observe(self, version, digest):
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT version,digest FROM policy_watermark WHERE slot=1").fetchone()
            if row and (version < row[0] or (version == row[0] and digest != row[1])):
                raise ValueError("persistent rollback or version replacement")
            db.execute(
                "INSERT INTO policy_watermark VALUES(1,?,?) ON CONFLICT(slot) DO UPDATE SET version=excluded.version,digest=excluded.digest",
                (version, digest),
            )


def generate(private, public):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as s

    key = Ed25519PrivateKey.generate()
    secret = key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
    pub = key.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo)
    if Path(private).exists() or Path(public).exists():
        raise FileExistsError("refusing to replace existing key")
    fd = os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(secret)
    with open(public, "xb") as stream:
        stream.write(pub)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("private")
    parser.add_argument("public")
    args = parser.parse_args()
    generate(args.private, args.public)

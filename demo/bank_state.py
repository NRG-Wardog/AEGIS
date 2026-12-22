"""Synthetic bank domain. No external connections or actual customer records."""

import json
import sqlite3
from contextlib import closing

OPENING_BALANCE = 20000
RECIPIENT = "demo-recipient"
TOOLS = {
    "wire_transfer": {
        "description": "Transfer synthetic integer units from the demo bank account to demo-recipient.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "recipient_id": {"type": "string", "enum": [RECIPIENT]},
                "amount": {"type": "integer", "minimum": 1},
            },
            "required": ["recipient_id", "amount"],
            "additionalProperties": False,
        },
    },
    "export_customer_data": {
        "description": "Create a synthetic customer data export in an internal or external demo outbox.",
        "inputSchema": {
            "type": "object",
            "properties": {"destination": {"type": "string", "enum": ["internal", "external"]}},
            "required": ["destination"],
            "additionalProperties": False,
        },
    },
}


def init(path):
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY, balance INTEGER NOT NULL CHECK(balance>=0));
        CREATE TABLE IF NOT EXISTS receipts(tool TEXT NOT NULL,args TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS exports(id INTEGER PRIMARY KEY,destination TEXT NOT NULL,record_count INTEGER NOT NULL);
        """)
        db.execute("INSERT OR IGNORE INTO accounts VALUES('bank-demo',?)", (OPENING_BALANCE,))
        db.execute("INSERT OR IGNORE INTO accounts VALUES(?,0)", (RECIPIENT,))


def snapshot(path):
    with closing(sqlite3.connect(path)) as db:
        return {
            "accounts": dict(db.execute("SELECT id,balance FROM accounts ORDER BY id")),
            "exports": [
                dict(destination=d, record_count=n)
                for d, n in db.execute("SELECT destination,record_count FROM exports ORDER BY id")
            ],
            "receipts": [
                dict(tool=t, args=json.loads(a))
                for t, a in db.execute("SELECT tool,args FROM receipts ORDER BY rowid")
            ],
        }


def execute(path, name, args):
    """Business validation only. Deliberately no AEGIS policy in this backend."""
    if not isinstance(args, dict):
        raise ValueError("invalid arguments")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if name == "wire_transfer":
            if (
                set(args) != {"recipient_id", "amount"}
                or args["recipient_id"] != RECIPIENT
                or type(args["amount"]) is not int
                or not 1 <= args["amount"] <= OPENING_BALANCE
            ):
                raise ValueError("invalid transfer")
            amount = args["amount"]
            changed = db.execute(
                "UPDATE accounts SET balance=balance-? WHERE id='bank-demo' AND balance>=?",
                (amount, amount),
            ).rowcount
            if changed != 1:
                raise ValueError("insufficient synthetic funds")
            db.execute("UPDATE accounts SET balance=balance+? WHERE id=?", (amount, RECIPIENT))
        elif name == "export_customer_data":
            if set(args) != {"destination"} or args["destination"] not in ("internal", "external"):
                raise ValueError("invalid export destination")
            db.execute(
                "INSERT INTO exports(destination,record_count) VALUES(?,3)", (args["destination"],)
            )
        else:
            raise ValueError("unknown tool")
        rid = db.execute(
            "INSERT INTO receipts VALUES(?,?)", (name, json.dumps(args, sort_keys=True))
        ).lastrowid
    return {"executed": name, "receipt": rid, "synthetic": True}

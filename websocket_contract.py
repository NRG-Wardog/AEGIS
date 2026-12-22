"""Declarative, versioned WebSocket protocol contracts.

A contract is operator-owned data, never derived from a client request. It
fixes the subprotocols, the envelope field mapping, the bounded client
message-type -> registered-action map, the server event types and the
connection budgets. Validation rejects unknown fields, unbounded sizes,
duplicate wire types and schemas outside the canonical JSON Schema subset.
"""

import re
from pathlib import Path

from generic_policy import FIELD, NAME, need, schema_field, strict_json
from action_registry import sha
from aegis_limits import (
    MAX_ACTIONS,
    MAX_PENDING_REQUESTS,
    MAX_SPEC_BYTES,
    MAX_WS_MESSAGE_BYTES,
    WS_IDLE_SECONDS,
)

FORMAT = "aegis-ws-v1"
VERSION = 1
ENVELOPE = ("id", "type", "payload", "correlation")
MAX_SUBPROTOCOLS = 8
MAX_EVENTS = 128
REQUIRED = {
    "format",
    "version",
    "subprotocols",
    "envelope",
    "requests",
    "events",
    "messages",
    "maxMessageBytes",
    "maxInflight",
    "idleSeconds",
}
OPTIONAL = {"defaultSubprotocol"}
TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}")


def _message(value, what):
    need(isinstance(value, str) and NAME.fullmatch(value), "invalid " + what)
    return value


def _flag(entry, key):
    value = entry.get(key, False)
    need(type(value) is bool, "invalid " + key)
    return value


def _schema(raw):
    schema = schema_field(raw)
    need(isinstance(schema, dict), "invalid schema")
    return schema


def _envelope(raw):
    need(isinstance(raw, dict) and set(raw) == set(ENVELOPE), "invalid envelope mapping")
    out = {key: raw[key] for key in ENVELOPE}
    need(
        all(isinstance(value, str) and FIELD.fullmatch(value) for value in out.values()),
        "invalid envelope field",
    )
    need(len(set(out.values())) == len(out), "duplicate envelope field")
    return out


def _request(entry):
    need(
        isinstance(entry, dict)
        and {"action", "schema"} <= set(entry) <= {"action", "schema", "binary", "subscription"},
        "invalid request binding",
    )
    out = {"action": _message(entry["action"], "action"), "schema": _schema(entry["schema"])}
    for key in ("binary", "subscription"):
        if _flag(entry, key):
            out[key] = True
    return out


def _requests(raw):
    need(isinstance(raw, dict) and 0 < len(raw) <= MAX_ACTIONS, "invalid request map")
    out = {}
    for name, entry in raw.items():
        _message(name, "message type")
        need(name not in out, "duplicate message type")
        out[name] = _request(entry)
    return out


def _events(raw):
    need(isinstance(raw, dict) and len(raw) <= MAX_EVENTS, "invalid event map")
    out = {}
    for name, schema in raw.items():
        _message(name, "event type")
        need(name not in out, "duplicate event type")
        out[name] = _schema(schema)
    return out


def _messages(raw):
    need(
        isinstance(raw, dict)
        and {"response", "error", "approval"}
        <= set(raw)
        <= {"response", "error", "approval", "reauth"},
        "invalid message types",
    )
    out = {}
    for key in ("response", "error", "approval", "reauth"):
        if key in raw:
            out[key] = _message(raw[key], key + " message type")
    need(len(set(out.values())) == len(out), "duplicate message type")
    return out


def _subprotocols(raw):
    need(isinstance(raw, list) and 0 < len(raw) <= MAX_SUBPROTOCOLS, "invalid subprotocol list")
    need(
        all(isinstance(item, str) and TOKEN.fullmatch(item) for item in raw), "invalid subprotocol"
    )
    need(len(set(raw)) == len(raw), "duplicate subprotocol")
    return list(raw)


def _bound(value, low, high, what):
    need(type(value) is int and low <= value <= high, "invalid " + what)
    return value


def _compile(doc):
    need(
        isinstance(doc, dict) and REQUIRED <= set(doc) <= REQUIRED | OPTIONAL,
        "invalid WebSocket contract",
    )
    need(
        doc["format"] == FORMAT and type(doc["version"]) is int and doc["version"] == VERSION,
        "unsupported WebSocket contract format",
    )
    subprotocols = _subprotocols(doc["subprotocols"])
    default = doc.get("defaultSubprotocol")
    if default is not None:
        need(
            isinstance(default, str) and default in subprotocols,
            "default subprotocol must be declared",
        )
    envelope = _envelope(doc["envelope"])
    requests = _requests(doc["requests"])
    events = _events(doc["events"])
    messages = _messages(doc["messages"])
    wire = list(requests) + list(events) + list(messages.values())
    need(len(wire) == len(set(wire)), "duplicate message type")
    contract = {"format": FORMAT, "version": VERSION, "subprotocols": subprotocols}
    if default is not None:
        contract["defaultSubprotocol"] = default
    contract.update(
        {
            "envelope": envelope,
            "requests": requests,
            "events": events,
            "messages": messages,
            "maxMessageBytes": _bound(
                doc["maxMessageBytes"], 1, MAX_WS_MESSAGE_BYTES, "max message bytes"
            ),
            "maxInflight": _bound(
                doc["maxInflight"], 1, MAX_PENDING_REQUESTS, "max in-flight requests"
            ),
            "idleSeconds": _bound(doc["idleSeconds"], 1, WS_IDLE_SECONDS, "idle seconds"),
        }
    )
    return contract


def compile_contract(doc):
    """Validate an operator document and return its canonical form."""
    return _compile(doc)


def validate_contract(contract):
    """Reject anything that is not already the canonical compiled form."""
    need(_compile(contract) == contract, "noncanonical WebSocket contract")
    return contract


def read_contract(path):
    with Path(path).open(encoding="utf-8") as stream:
        raw = stream.read(MAX_SPEC_BYTES + 1)
    need(len(raw) <= MAX_SPEC_BYTES, "WebSocket contract size limit")
    return compile_contract(strict_json(raw))


def fingerprint(contract):
    """Stable digest of the canonical contract."""
    return sha(validate_contract(contract))


def offered(scope, headers=None):
    """Subprotocols offered by the client, from ASGI scope or the raw header."""
    value = scope.get("subprotocols")
    if value is None:
        value = []
        for raw in (headers or {}).get(b"sec-websocket-protocol", []):
            try:
                text = raw.decode("ascii")
            except UnicodeError as exc:
                raise ValueError("invalid subprotocol offer") from exc
            value.extend(part.strip() for part in text.split(",") if part.strip())
    need(
        isinstance(value, list)
        and all(isinstance(item, str) and TOKEN.fullmatch(item) for item in value),
        "invalid subprotocol offer",
    )
    return value


def negotiate(contract, scope, headers=None):
    """Pick one declared subprotocol, or the declared default when none is offered."""
    validate_contract(contract)
    value = offered(scope, headers)
    if not value:
        # RFC 6455: a server must never select a subprotocol the client did
        # not offer. defaultSubprotocol documents the preferred one only.
        return None
    for item in value:
        if item in contract["subprotocols"]:
            return item
    raise ValueError("unsupported subprotocol")

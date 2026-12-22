"""Declarative trusted-context providers with explicit value types.

No request field or unverified token claim becomes a trusted context field.
State-derived counts are sampled while the Operations admission transaction
serializes authorization and audit recording.
"""

import datetime as dt
import time
import os
from pathlib import Path
from action_registry import canonical
from auth_providers import CURRENT
from generic_policy import need, strict_json
from schema_tree import OPTIONAL

MAX_CONTEXT_FILE_BYTES = 1024 * 1024

TYPES = {
    "subject": "string",
    "request_approved": "boolean",
    "role": "string",
    "auth_method": "string",
    "source_ip": "string",
    "transport": "string",
    "utc_hour": "integer",
    "utc_weekday": "integer",
    "epoch_seconds": "integer",
    "argument_bytes": "integer",
    "session_age_seconds": "integer",
    "utc_minute_of_day": "integer",
    "files_clean": "boolean",
    "file_count": "integer",
    "file_bytes": "integer",
    "external": "object",
    "external_live": "object",
}


def kind(name):
    import temporal_facts

    value = temporal_facts.describe(name)
    return value if value is not None else TYPES.get(name)


def _unique_argument(name, args, types):
    """The one argument path ending in `name` with an accepted type, else None."""
    candidates = [
        key
        for key, value in args.items()
        if (key == name or key.rsplit(".", 1)[-1] == name) and type(value) in types
    ]
    return candidates[0] if len(candidates) == 1 else None


def temporal_argument_fields(fields, args):
    """Aggregate fact keys referenced by the context schema -> argument path."""
    import temporal_facts

    wanted = [(name, (int, float)) for name in temporal_facts.aggregate_fields(fields)]
    wanted += [(name, (str, int, float)) for name in temporal_facts.resource_fields(fields)]
    out = {}
    for name, types in wanted:
        path = _unique_argument(name, args, types)
        if path is not None:
            out[name] = path
    return out


def temporal_facts_for(fields, args):
    return {name: args[path] for name, path in temporal_argument_fields(fields, args).items()}


def validate_context_schema(fields):
    need(all(kind(k) is not None for k in fields), "unknown trusted context provider")
    for k, s in fields.items():
        need(s["type"] == kind(k) and not s.get("nullable"), "wrong trusted context type")
        if k in ("subject", "request_approved"):
            need(not s.get(OPTIONAL), "identity and approval cannot be optional")
    return fields


def external(subject):
    # Operator-owned, atomic snapshot from an identity/resource service.
    # Never read agent-supplied paths, claims or arbitrary URLs.
    path = os.environ.get("AEGIS_CONTEXT_FILE")
    if not path:
        return None
    need(Path(path).is_absolute(), "absolute external context path required")
    with Path(path).open(encoding="utf-8") as f:
        raw = f.read(MAX_CONTEXT_FILE_BYTES + 1)
    need(len(raw) <= MAX_CONTEXT_FILE_BYTES, "external context exceeds budget")
    doc = strict_json(raw)
    need(
        isinstance(doc, dict)
        and set(doc) == {"format", "expires_at", "subjects"}
        and doc["format"] == "aegis-context-v1",
        "invalid external context",
    )
    need(
        type(doc["expires_at"]) is int and doc["expires_at"] > time.time(),
        "external context expired",
    )
    need(isinstance(doc["subjects"], dict), "invalid context subjects")
    return doc["subjects"].get(subject)


def resolve(fields, subject, action, args, audit, transport, *, measured=None):
    validate_context_schema(fields)
    ident = CURRENT.get()
    now = (
        dt.datetime.fromtimestamp(audit.clock_seconds(), dt.timezone.utc)
        if hasattr(audit, "clock_seconds")
        else dt.datetime.now(dt.timezone.utc)
    )
    out = {}
    measured = measured or {}

    def live_facts():
        data = measured.get("external_live")
        if data is None:
            return None
        from action_registry import sha

        need(
            data["subject"] == subject
            and data["action"] == action
            and data["request_sha256"] == sha({"subject": subject, "action": action, "args": args})
            and data["expires_at"] > time.time(),
            "stale or mismatched live context",
        )
        return data["facts"]

    providers = {
        "subject": lambda: subject,
        "role": lambda: ident.role if ident else None,
        "auth_method": lambda: ident.method if ident else None,
        "source_ip": lambda: ident.source_ip if ident else None,
        "transport": lambda: transport,
        "utc_hour": lambda: now.hour,
        "utc_weekday": lambda: now.weekday(),
        "utc_minute_of_day": lambda: now.hour * 60 + now.minute,
        "external": lambda: external(subject),
        "external_live": live_facts,
        "files_clean": lambda: measured.get("files_clean"),
        "file_count": lambda: measured.get("file_count"),
        "file_bytes": lambda: measured.get("file_bytes"),
        "epoch_seconds": lambda: int(now.timestamp()),
        "argument_bytes": lambda: len(canonical(args).encode("utf-8")),
        "session_age_seconds": lambda: int(now.timestamp()) - ident.issued_at
        if ident and ident.issued_at is not None
        else None,
    }
    import temporal_facts

    now_ns = int(now.timestamp() * 1_000_000_000)
    events = [None]
    current = temporal_facts_for(fields, args)

    def temporal(name):
        need(audit is not None, "audit required for stateful policy")
        if events[0] is None:
            windows = [temporal_facts.window_seconds(n) for n in fields]
            window = max([w for w in windows if w] or [0])
            events[0] = (
                audit.temporal_events(now_ns - window * 1_000_000_000)
                if window and hasattr(audit, "temporal_events")
                else []
            )
        return temporal_facts.value(name, events[0], now_ns, subject, action, current=current)

    for k, s in fields.items():
        if k == "request_approved":
            continue
        v = temporal(k) if temporal_facts.is_temporal(k) else providers[k]()
        if v is None:
            need(s.get(OPTIONAL), "trusted context unavailable: " + k)
        else:
            out[k] = v
    return out

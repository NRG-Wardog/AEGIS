"""Backend role enforcement for the Policy Studio.

The UI may hide actions, but every decision here is made from the authenticated
principal on the server. With no users file the historical single operator is
an administrator (backward compatible); a configured file enables separation
of duties. Secrets are references, never values in the file.
"""

import base64
import hmac
import json
import os
from pathlib import Path

FORMAT = "aegis-studio-users-v1"
ROLES = ("admin", "author", "reviewer", "approver", "auditor")
PERMISSIONS = {
    "read": {"admin", "author", "reviewer", "approver", "auditor"},
    "author": {"admin", "author"},
    "review": {"admin", "reviewer"},
    "approve": {"admin", "approver"},
    "admin": {"admin"},
}
SECRET_ENV = __import__("re").compile(r"[A-Z_][A-Z0-9_]{0,127}")


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _secret_ref(value):
    _need(
        isinstance(value, dict) and set(value) in ({"token_env"}, {"token_file"}),
        "invalid studio secret reference",
    )
    if "token_env" in value:
        _need(
            isinstance(value["token_env"], str) and SECRET_ENV.fullmatch(value["token_env"]),
            "invalid studio secret environment",
        )
    else:
        _need(
            isinstance(value["token_file"], str) and Path(value["token_file"]).is_absolute(),
            "absolute studio secret file required",
        )


def read_secret(reference):
    _secret_ref(reference)
    if "token_env" in reference:
        value = os.environ.get(reference["token_env"], "")
    else:
        with Path(reference["token_file"]).open(encoding="utf-8") as stream:
            value = stream.read(4097).strip()
    _need(
        0 < len(value) <= 4096 and value.isascii() and all(32 < ord(c) < 127 for c in value),
        "studio secret missing or invalid",
    )
    return value


def load_users(path):
    """Parse and validate the operator-owned user directory."""
    raw = Path(path).read_text(encoding="utf-8")
    _need(len(raw) <= 1024 * 1024, "studio user directory too large")
    document = json.loads(raw)
    _need(
        isinstance(document, dict)
        and document.get("format") == FORMAT
        and set(document) <= {"format", "users", "require_independent_approval", "tenant"},
        "invalid studio user directory",
    )
    users = document.get("users")
    _need(isinstance(users, list) and 0 < len(users) <= 64, "invalid studio users")
    seen = set()
    normalized = []
    for item in users:
        _need(
            isinstance(item, dict)
            and {"name", "role", "secret"} <= set(item) <= {"name", "role", "secret", "tenant"},
            "invalid studio user",
        )
        name, role = item["name"], item["role"]
        _need(
            isinstance(name, str) and 0 < len(name) <= 128 and ":" not in name and name not in seen,
            "invalid or duplicate studio user name",
        )
        _need(role in ROLES, "invalid studio role")
        _secret_ref(item["secret"])
        tenant = item.get("tenant")
        _need(tenant is None or isinstance(tenant, str) and 0 < len(tenant) <= 64, "invalid tenant")
        seen.add(name)
        normalized.append({"name": name, "role": role, "secret": item["secret"], "tenant": tenant})
    independent = document.get("require_independent_approval", False)
    _need(type(independent) is bool, "invalid independent approval setting")
    tenant = document.get("tenant")
    _need(
        tenant is None or isinstance(tenant, str) and 0 < len(tenant) <= 64,
        "invalid directory tenant",
    )
    return {"users": normalized, "require_independent_approval": independent, "tenant": tenant}


def legacy_identity(name):
    return {"name": name, "role": "admin", "tenant": None}


def authenticate(authorization, directory):
    """Verify one Basic credential against the directory. Returns a principal."""
    _need(isinstance(authorization, list) and len(authorization) == 1, "unauthorized")
    header = authorization[0]
    _need(header.startswith("Basic "), "unauthorized")
    try:
        decoded = base64.b64decode(header[6:], validate=True).decode("utf-8")
    except (ValueError, UnicodeError):
        raise ValueError("unauthorized") from None
    name, separator, password = decoded.partition(":")
    _need(bool(separator) and bool(name), "unauthorized")
    principal = None
    for user in directory["users"]:
        expected = read_secret(user["secret"])
        if hmac.compare_digest(password.encode(), expected.encode()) and user["name"] == name:
            principal = {"name": user["name"], "role": user["role"], "tenant": user["tenant"]}
    _need(principal is not None, "unauthorized")
    if directory["tenant"] is not None:
        _need(principal["tenant"] == directory["tenant"], "principal is outside this tenant")
    return principal


def allowed(principal, permission):
    _need(permission in PERMISSIONS, "unknown permission")
    return principal is not None and principal["role"] in PERMISSIONS[permission]


def permission_for(method, path):
    if path in ("/api/compile", "/api/history/load", "/api/simulate"):
        return "author"
    if path in ("/api/confirm", "/api/operations/pause", "/api/operations/review"):
        return "approve"
    if path == "/api/users":
        return "admin"
    return "read"

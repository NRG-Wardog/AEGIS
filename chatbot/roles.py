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
import re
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
SECRET_ENV = re.compile(r"[A-Z_][A-Z0-9_]{0,127}")
MAX_SECRET_CHARS = 4096
MAX_DIRECTORY_CHARS = 1024 * 1024
MAX_USERS = 64
MAX_NAME_CHARS = 128
MAX_TENANT_CHARS = 64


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
            value = stream.read(MAX_SECRET_CHARS + 1).strip()
    _need(
        0 < len(value) <= MAX_SECRET_CHARS
        and value.isascii()
        and all(32 < ord(c) < 127 for c in value),
        "studio secret missing or invalid",
    )
    return value


def _valid_tenant(tenant) -> bool:
    return tenant is None or isinstance(tenant, str) and 0 < len(tenant) <= MAX_TENANT_CHARS


def _principal(name, role, tenant):
    return {"name": name, "role": role, "tenant": tenant}


def load_users(path):
    """Parse and validate the operator-owned user directory."""
    raw = Path(path).read_text(encoding="utf-8")
    _need(len(raw) <= MAX_DIRECTORY_CHARS, "studio user directory too large")
    document = json.loads(raw)
    _need(
        isinstance(document, dict)
        and document.get("format") == FORMAT
        and set(document) <= {"format", "users", "require_independent_approval", "tenant"},
        "invalid studio user directory",
    )
    users = document.get("users")
    _need(isinstance(users, list) and 0 < len(users) <= MAX_USERS, "invalid studio users")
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
            isinstance(name, str)
            and 0 < len(name) <= MAX_NAME_CHARS
            and ":" not in name
            and name not in seen,
            "invalid or duplicate studio user name",
        )
        _need(role in ROLES, "invalid studio role")
        _secret_ref(item["secret"])
        tenant = item.get("tenant")
        _need(_valid_tenant(tenant), "invalid tenant")
        seen.add(name)
        normalized.append({"name": name, "role": role, "secret": item["secret"], "tenant": tenant})
    independent = document.get("require_independent_approval", False)
    _need(type(independent) is bool, "invalid independent approval setting")
    tenant = document.get("tenant")
    _need(_valid_tenant(tenant), "invalid directory tenant")
    return {"users": normalized, "require_independent_approval": independent, "tenant": tenant}


def legacy_identity(name):
    """The single operator of a server without a users file."""
    return _principal(name, "admin", None)


def authenticate_request(authorization, directory, operator_name, operator_token):
    """The principal behind a request's Authorization headers, or None when rejected.

    A users directory takes precedence. Without one the single operator token is
    checked, and with no token configured every local request is the operator.
    """
    if directory is not None:
        try:
            return authenticate(authorization, directory)
        except ValueError:
            return None
    if not operator_token:
        return legacy_identity(operator_name)
    expected = "Basic " + base64.b64encode((operator_name + ":" + operator_token).encode()).decode()
    if len(authorization) == 1 and hmac.compare_digest(
        authorization[0].encode(), expected.encode()
    ):
        return legacy_identity(operator_name)
    return None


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
            principal = _principal(user["name"], user["role"], user["tenant"])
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

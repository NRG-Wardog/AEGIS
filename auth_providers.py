"""Trusted authentication providers. Credentials are never policy arguments."""

import base64
import contextvars
import hmac
import os
import re
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from generic_policy import need, strict_json


@dataclass(frozen=True)
class Identity:
    subject: str
    role: str
    method: str
    source_ip: str
    issued_at: int | None = None


CURRENT = contextvars.ContextVar("aegis_identity", default=None)
SECRET_ENV = re.compile(r"[A-Z_][A-Z0-9_]{0,127}")

MAX_TOKEN_CHARS = 16384
MAX_NAME_CHARS = 128
MAX_PROVIDERS = 256
MAX_JWKS_KEYS = 128
MAX_AUTH_CONFIG_BYTES = 1024 * 1024
MAX_JWKS_BYTES = 1024 * 1024
MAX_VERIFIER_KEY_BYTES = 65536
MAX_TOKEN_RESPONSE_BYTES = 65536
MAX_SCOPE_CHARS = 1024
INTROSPECTION_SECONDS = 5
TOKEN_REQUEST_SECONDS = 15
_JWT_KINDS = ("jwt_rs256", "jwt_jwks")
# Authorization scheme each local verifier accepts; all others take bearer.
_SCHEMES = {"api_key": b"x-api-key", "basic": b"basic"}


def secret_ref(s):
    need(
        isinstance(s, dict) and set(s) in ({"token_env"}, {"token_file"}),
        "invalid secret reference",
    )
    if "token_env" in s:
        need(
            isinstance(s["token_env"], str) and SECRET_ENV.fullmatch(s["token_env"]),
            "invalid secret environment reference",
        )
    else:
        need(
            isinstance(s["token_file"], str) and Path(s["token_file"]).is_absolute(),
            "absolute secret file required",
        )
    return s


def read_secret(s):
    secret_ref(s)
    if "token_env" in s:
        value = os.environ.get(s["token_env"], "")
    else:
        with Path(s["token_file"]).open(encoding="utf-8") as f:
            value = f.read(MAX_TOKEN_CHARS + 1).strip()
    need(_is_token(value), "secret missing or invalid")
    return value


def _is_token(value):
    """A bounded visible-ASCII credential: safe to place in a header."""
    return (
        isinstance(value, str)
        and 0 < len(value) <= MAX_TOKEN_CHARS
        and value.isascii()
        and all(32 < ord(c) < 127 for c in value)
    )


def _text(v):
    return (
        isinstance(v, str) and 0 < len(v) <= MAX_NAME_CHARS and all(32 <= ord(c) < 127 for c in v)
    )


def _principal_map(value):
    return (
        isinstance(value, dict)
        and value
        and all(
            _text(key)
            and isinstance(principal, dict)
            and set(principal) == {"subject", "role"}
            and _text(principal["subject"])
            and _text(principal["role"])
            for key, principal in value.items()
        )
    )


def _check_static_provider(item):
    kind = item["kind"]
    required = {"kind", "subject", "role", "secret"} | ({"username"} if kind == "basic" else set())
    need(
        set(item) == required and _text(item["subject"]) and _text(item["role"]),
        "invalid principal",
    )
    secret_ref(item["secret"])
    if kind == "basic":
        need(_text(item["username"]) and ":" not in item["username"], "invalid basic username")


def _check_jwt_provider(item):
    key_name = "public_key" if item["kind"] == "jwt_rs256" else "jwks_file"
    need(
        set(item) == {"kind", "issuer", "audience", key_name, "principals"},
        "invalid JWT provider",
    )
    need(
        _text(item["issuer"])
        and _text(item["audience"])
        and isinstance(item[key_name], str)
        and Path(item[key_name]).is_absolute(),
        "invalid JWT verifier",
    )
    need(_principal_map(item["principals"]), "invalid JWT principal mapping")


def _check_introspection_provider(item):
    need(
        set(item)
        == {"kind", "issuer", "audience", "introspection_url", "client_id", "secret", "principals"},
        "invalid introspection provider",
    )
    need(
        all(_text(item[x]) for x in ("issuer", "audience", "client_id")),
        "invalid introspection identity",
    )
    url = urlsplit(item["introspection_url"])
    need(
        url.scheme == "https"
        and bool(url.hostname)
        and not url.username
        and not url.password
        and not url.query
        and not url.fragment
        and bool(url.path),
        "HTTPS introspection endpoint required",
    )
    secret_ref(item["secret"])
    need(_principal_map(item["principals"]), "invalid principal mapping")


def _check_provider(item):
    need(isinstance(item, dict), "invalid auth provider")
    kind = item.get("kind")
    if kind in ("bearer", "basic", "api_key"):
        _check_static_provider(item)
    elif kind in _JWT_KINDS:
        _check_jwt_provider(item)
    elif kind == "oauth2_introspection":
        _check_introspection_provider(item)
    else:
        raise ValueError("unsupported authentication provider")


def auth_entries(path):
    with Path(path).open(encoding="utf-8") as f:
        raw = f.read(MAX_AUTH_CONFIG_BYTES + 1)
    need(len(raw) <= MAX_AUTH_CONFIG_BYTES, "authentication configuration too large")
    doc = strict_json(raw)
    need(
        isinstance(doc, dict)
        and set(doc) == {"format", "providers"}
        and doc["format"] == "aegis-auth-v1",
        "invalid auth config",
    )
    entries = doc["providers"]
    need(
        isinstance(entries, list) and 0 < len(entries) <= MAX_PROVIDERS,
        "invalid auth provider list",
    )
    for item in entries:
        _check_provider(item)
    return entries


def _jwt(token, item):
    import jwt

    # Reject duplicate JSON fields and untrusted key-location metadata.
    parts = token.split(".")
    need(len(parts) == 3 and len(token) <= MAX_TOKEN_CHARS, "invalid JWT")

    def decode(s):
        need(re.fullmatch(r"[A-Za-z0-9_-]+", s), "invalid JWT encoding")
        return strict_json(base64.urlsafe_b64decode(s + "=" * ((-len(s)) % 4)).decode("utf-8"))

    header = decode(parts[0])
    decode(parts[1])
    need(
        isinstance(header, dict)
        and header.get("alg") == "RS256"
        and set(header) <= {"alg", "typ", "kid"},
        "unsupported JWT header",
    )
    if item["kind"] == "jwt_jwks":
        need(
            isinstance(header.get("kid"), str) and 0 < len(header["kid"]) <= MAX_NAME_CHARS,
            "JWT key identifier required",
        )
        with Path(item["jwks_file"]).open("rb") as f:
            raw = f.read(MAX_JWKS_BYTES + 1)
        need(len(raw) <= MAX_JWKS_BYTES, "JWKS size budget")
        jwks = strict_json(raw.decode("utf-8"))
        need(
            isinstance(jwks, dict)
            and isinstance(jwks.get("keys"), list)
            and len(jwks["keys"]) <= MAX_JWKS_KEYS,
            "invalid JWKS",
        )
        candidates = [
            j for j in jwks["keys"] if isinstance(j, dict) and j.get("kid") == header["kid"]
        ]
        need(len(candidates) == 1, "missing or ambiguous JWKS key")
        j = candidates[0]
        need(
            j.get("kty") == "RSA"
            and j.get("alg", "RS256") == "RS256"
            and j.get("use", "sig") == "sig"
            and "d" not in j,
            "invalid signing key",
        )
        key = jwt.PyJWK.from_dict(j, algorithm="RS256").key
    else:
        with Path(item["public_key"]).open("rb") as f:
            key = f.read(MAX_VERIFIER_KEY_BYTES + 1)
        need(len(key) <= MAX_VERIFIER_KEY_BYTES, "JWT verifier key too large")
    claims = jwt.decode(
        token,
        key,
        algorithms=["RS256"],
        issuer=item["issuer"],
        audience=item["audience"],
        options={"require": ["exp", "iat", "iss", "aud", "sub"]},
    )
    need(
        type(claims["iat"]) is int and 0 <= claims["iat"] <= int(time.time()), "invalid issue time"
    )
    p = item["principals"].get(claims["sub"])
    need(p is not None, "unmapped JWT principal")
    return p, claims["iat"]


def introspect(token, item):
    """RFC7662, fail closed; no redirects, no token in URLs or logs."""
    import httpx

    need(_is_token(token), "invalid access token")
    with httpx.Client(
        timeout=INTROSPECTION_SECONDS,
        trust_env=False,
        follow_redirects=False,
        auth=httpx.BasicAuth(item["client_id"], read_secret(item["secret"])),
    ) as client:
        with client.stream(
            "POST",
            item["introspection_url"],
            data={"token": token, "token_type_hint": "access_token"},
            headers={"Accept": "application/json", "Accept-Encoding": "identity"},
        ) as r:
            need(
                r.status_code == 200
                and r.headers.get("content-encoding", "identity") == "identity",
                "introspection failed",
            )
            raw = bytearray()
            for chunk in r.iter_bytes():
                raw.extend(chunk)
                need(len(raw) <= MAX_TOKEN_RESPONSE_BYTES, "introspection response too large")
    claims = strict_json(raw.decode("utf-8"))
    need(
        isinstance(claims, dict)
        and claims.get("active") is True
        and claims.get("iss") == item["issuer"],
        "inactive or wrong issuer",
    )
    aud = claims.get("aud")
    need(
        aud == item["audience"]
        or isinstance(aud, list)
        and all(isinstance(x, str) for x in aud)
        and item["audience"] in aud,
        "wrong audience",
    )
    now = int(time.time())
    need(
        type(claims.get("exp")) is int
        and claims["exp"] > now
        and type(claims.get("iat")) is int
        and 0 <= claims["iat"] <= now,
        "invalid token lifetime",
    )
    p = item["principals"].get(claims.get("sub"))
    need(p is not None, "unmapped introspected principal")
    return p, claims["iat"]


def _scheme(raw):
    # RFC 7235 auth schemes are case-insensitive.
    if not raw:
        return None, b""
    head, _, rest = raw.partition(b" ")
    return head.lower(), rest


def _legacy_identity(scheme, candidate, has_api_key, legacy_token, subject, ip):
    need(
        not has_api_key
        and scheme == b"bearer"
        and hmac.compare_digest(candidate, legacy_token.encode()),
        "unauthorized",
    )
    return Identity(subject, "agent", "bearer", ip)


def _secret_matches(item, candidate):
    kind = item["kind"]
    raw = candidate if kind != "basic" else base64.b64decode(candidate, validate=True)
    expected = read_secret(item["secret"])
    if kind == "basic":
        expected = item["username"] + ":" + expected
    return hmac.compare_digest(raw, expected.encode("ascii"))


def _local_match(item, candidate, ip):
    """The identity this local verifier vouches for, else None."""
    kind = item["kind"]
    try:
        issued = None
        if kind in _JWT_KINDS:
            principal, issued = _jwt(candidate.decode("ascii"), item)
        elif _secret_matches(item, candidate):
            principal = item
        else:
            return None
        return Identity(principal["subject"], principal["role"], kind, ip, issued)
    except Exception:
        return None


def authenticate(headers, scope, *, config=None, legacy_token="", legacy_subject="agent"):
    auth = headers.get(b"authorization", [])
    keys = headers.get(b"x-api-key", [])
    need(len(auth) <= 1 and len(keys) <= 1 and not (auth and keys), "ambiguous credentials")
    ip = (scope.get("client") or ("unknown", 0))[0]
    scheme, candidate = _scheme(auth[0] if auth else None)
    if keys:
        scheme, candidate = b"x-api-key", keys[0]
    if config is None:
        return _legacy_identity(scheme, candidate, bool(keys), legacy_token, legacy_subject, ip)
    entries = auth_entries(config)
    # Only verifiers compatible with the presented credential run. Remote
    # introspection is attempted at most once, and only after no local
    # verifier matched, so a bogus token cannot fan out to every provider.
    local, remote = [], []
    for item in entries:
        kind = item["kind"]
        if scheme != _SCHEMES.get(kind, b"bearer"):
            continue
        (remote if kind == "oauth2_introspection" else local).append(item)
    matches = [
        identity for item in local if (identity := _local_match(item, candidate, ip)) is not None
    ]
    need(len(matches) <= 1, "ambiguous identity")
    if matches:
        return matches[0]
    for item in remote[:1]:
        try:
            principal, issued = introspect(candidate.decode("ascii"), item)
            return Identity(principal["subject"], principal["role"], item["kind"], ip, issued)
        except Exception:
            continue
    raise ValueError("unauthorized")


def validate_backend_auth(a):
    need(isinstance(a, dict), "invalid backend auth")
    kind = a.get("kind")
    if kind == "none":
        need(set(a) == {"kind"}, "invalid anonymous auth")
    elif kind in ("bearer", "basic", "api_key"):
        expected = {"kind", "secret"} | (
            {"username"} if kind == "basic" else {"header"} if kind == "api_key" else set()
        )
        need(set(a) == expected, "invalid backend credential")
        secret_ref(a["secret"])
        if kind == "basic":
            need(_text(a["username"]) and ":" not in a["username"], "invalid username")
        if kind == "api_key":
            need(a["header"] in ("x-api-key", "api-key"), "unsupported API-key header")
    elif kind == "oauth2_client_credentials":
        need(
            set(a) == {"kind", "token_url", "client_id", "secret", "scope"}
            and _text(a["client_id"])
            and isinstance(a["scope"], str)
            and len(a["scope"]) <= MAX_SCOPE_CHARS,
            "invalid OAuth client",
        )
        secret_ref(a["secret"])
        from rest_registry import origin

        u = urlsplit(a["token_url"])
        origin(u.scheme + "://" + u.netloc)
        need(bool(u.path) and not u.query and not u.fragment, "invalid token endpoint")
    elif kind == "mtls":
        need(
            set(a) == {"kind", "cert_file", "key_file", "ca_file"}
            and all(
                isinstance(a[k], str) and Path(a[k]).is_absolute()
                for k in ("cert_file", "key_file", "ca_file")
            ),
            "invalid mTLS files",
        )
    else:
        raise ValueError("unsupported backend auth")
    return a


async def backend_options(target):
    import httpx

    a = target.get("auth")
    if a is None:
        a = {
            "kind": "bearer",
            "secret": {k: target[k] for k in ("token_env", "token_file") if k in target},
        }
    validate_backend_auth(a)
    kind = a["kind"]
    if kind == "none":
        return {}
    if kind == "mtls":
        ctx = ssl.create_default_context(cafile=a["ca_file"])
        ctx.load_cert_chain(a["cert_file"], a["key_file"])
        return {"verify": ctx}
    secret = read_secret(a["secret"])
    if kind == "bearer":
        return {"headers": {"Authorization": "Bearer " + secret}}
    if kind == "basic":
        return {"auth": httpx.BasicAuth(a["username"], secret)}
    if kind == "api_key":
        return {"headers": {a["header"]: secret}}
    value = await _client_credentials_token(a, secret)
    return {"headers": {"Authorization": "Bearer " + value}}


async def _client_credentials_token(a, secret):
    import httpx

    async with httpx.AsyncClient(
        timeout=TOKEN_REQUEST_SECONDS,
        trust_env=False,
        follow_redirects=False,
        auth=httpx.BasicAuth(a["client_id"], secret),
    ) as client:
        async with client.stream(
            "POST",
            a["token_url"],
            data={"grant_type": "client_credentials", "scope": a["scope"]},
            headers={"Accept": "application/json"},
        ) as r:
            need(r.status_code == 200, "OAuth token request failed")
            data = bytearray()
            async for chunk in r.aiter_bytes():
                data.extend(chunk)
                need(len(data) <= MAX_TOKEN_RESPONSE_BYTES, "OAuth token response too large")
            token = strict_json(data.decode("utf-8"))
            need(
                isinstance(token, dict) and str(token.get("token_type", "")).lower() == "bearer",
                "invalid OAuth response",
            )
            value = token.get("access_token")
            need(_is_token(value), "invalid access token")
            return value

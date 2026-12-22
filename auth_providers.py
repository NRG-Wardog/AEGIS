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
            value = f.read(16385).strip()
    need(
        0 < len(value) <= 16384 and value.isascii() and all(32 < ord(c) < 127 for c in value),
        "secret missing or invalid",
    )
    return value


def _text(v):
    return isinstance(v, str) and 0 < len(v) <= 128 and all(32 <= ord(c) < 127 for c in v)


def auth_entries(path):
    with Path(path).open(encoding="utf-8") as f:
        raw = f.read(1024 * 1024 + 1)
    need(len(raw) <= 1024 * 1024, "authentication configuration too large")
    doc = strict_json(raw)
    need(
        isinstance(doc, dict)
        and set(doc) == {"format", "providers"}
        and doc["format"] == "aegis-auth-v1",
        "invalid auth config",
    )
    entries = doc["providers"]
    need(isinstance(entries, list) and 0 < len(entries) <= 256, "invalid auth provider list")
    for item in entries:
        need(isinstance(item, dict), "invalid auth provider")
        k = item.get("kind")
        if k in ("bearer", "basic", "api_key"):
            required = {"kind", "subject", "role", "secret"} | (
                {"username"} if k == "basic" else set()
            )
            need(
                set(item) == required and _text(item["subject"]) and _text(item["role"]),
                "invalid principal",
            )
            secret_ref(item["secret"])
            if k == "basic":
                need(
                    _text(item["username"]) and ":" not in item["username"],
                    "invalid basic username",
                )
        elif k in ("jwt_rs256", "jwt_jwks"):
            key_name = "public_key" if k == "jwt_rs256" else "jwks_file"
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
            need(
                isinstance(item["principals"], dict)
                and item["principals"]
                and all(
                    _text(k)
                    and isinstance(v, dict)
                    and set(v) == {"subject", "role"}
                    and _text(v["subject"])
                    and _text(v["role"])
                    for k, v in item["principals"].items()
                ),
                "invalid JWT principal mapping",
            )
        elif k == "oauth2_introspection":
            need(
                set(item)
                == {
                    "kind",
                    "issuer",
                    "audience",
                    "introspection_url",
                    "client_id",
                    "secret",
                    "principals",
                },
                "invalid introspection provider",
            )
            need(
                all(_text(item[x]) for x in ("issuer", "audience", "client_id")),
                "invalid introspection identity",
            )
            u = urlsplit(item["introspection_url"])
            need(
                u.scheme == "https"
                and bool(u.hostname)
                and not u.username
                and not u.password
                and not u.query
                and not u.fragment
                and bool(u.path),
                "HTTPS introspection endpoint required",
            )
            secret_ref(item["secret"])
            need(
                isinstance(item["principals"], dict)
                and item["principals"]
                and all(
                    _text(k)
                    and isinstance(v, dict)
                    and set(v) == {"subject", "role"}
                    and _text(v["subject"])
                    and _text(v["role"])
                    for k, v in item["principals"].items()
                ),
                "invalid principal mapping",
            )
        else:
            raise ValueError("unsupported authentication provider")
    return entries


def _jwt(token, item):
    import jwt

    # Reject duplicate JSON fields and untrusted key-location metadata.
    parts = token.split(".")
    need(len(parts) == 3 and len(token) <= 16384, "invalid JWT")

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
            isinstance(header.get("kid"), str) and 0 < len(header["kid"]) <= 128,
            "JWT key identifier required",
        )
        with Path(item["jwks_file"]).open("rb") as f:
            raw = f.read(1024 * 1024 + 1)
        need(len(raw) <= 1024 * 1024, "JWKS size budget")
        jwks = strict_json(raw.decode("utf-8"))
        need(
            isinstance(jwks, dict)
            and isinstance(jwks.get("keys"), list)
            and len(jwks["keys"]) <= 128,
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
            key = f.read(65537)
        need(len(key) <= 65536, "JWT verifier key too large")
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

    need(
        isinstance(token, str)
        and 0 < len(token) <= 16384
        and token.isascii()
        and all(32 < ord(c) < 127 for c in token),
        "invalid access token",
    )
    with httpx.Client(
        timeout=5,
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
                need(len(raw) <= 65536, "introspection response too large")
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


def authenticate(headers, scope, *, config=None, legacy_token="", legacy_subject="agent"):
    auth = headers.get(b"authorization", [])
    keys = headers.get(b"x-api-key", [])
    need(len(auth) <= 1 and len(keys) <= 1 and not (auth and keys), "ambiguous credentials")
    ip = (scope.get("client") or ("unknown", 0))[0]
    scheme, candidate = _scheme(auth[0] if auth else None)
    if keys:
        scheme, candidate = b"x-api-key", keys[0]
    if config is None:
        need(
            not keys
            and scheme == b"bearer"
            and hmac.compare_digest(candidate, legacy_token.encode()),
            "unauthorized",
        )
        return Identity(legacy_subject, "agent", "bearer", ip)
    entries = auth_entries(config)
    # Only verifiers compatible with the presented credential run. Remote
    # introspection is attempted at most once, and only after no local
    # verifier matched, so a bogus token cannot fan out to every provider.
    local, remote = [], []
    for item in entries:
        kind = item["kind"]
        if kind == "api_key":
            compatible = scheme == b"x-api-key"
        elif kind == "basic":
            compatible = scheme == b"basic"
        else:
            compatible = scheme == b"bearer"
        if not compatible:
            continue
        (remote if kind == "oauth2_introspection" else local).append(item)
    matches = []
    for item in local:
        kind = item["kind"]
        try:
            issued = None
            if kind in ("jwt_rs256", "jwt_jwks"):
                principal, issued = _jwt(candidate.decode("ascii"), item)
            else:
                raw = candidate if kind != "basic" else base64.b64decode(candidate, validate=True)
                expected = read_secret(item["secret"])
                if kind == "basic":
                    expected = item["username"] + ":" + expected
                if not hmac.compare_digest(raw, expected.encode("ascii")):
                    continue
                principal = item
            matches.append(Identity(principal["subject"], principal["role"], kind, ip, issued))
        except Exception:
            continue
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
            and len(a["scope"]) <= 1024,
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
    async with httpx.AsyncClient(
        timeout=15,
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
                need(len(data) <= 65536, "OAuth token response too large")
            token = strict_json(data.decode("utf-8"))
            need(
                isinstance(token, dict) and str(token.get("token_type", "")).lower() == "bearer",
                "invalid OAuth response",
            )
            value = token.get("access_token")
            need(
                isinstance(value, str)
                and 0 < len(value) <= 16384
                and value.isascii()
                and all(32 < ord(c) < 127 for c in value),
                "invalid access token",
            )
            return {"headers": {"Authorization": "Bearer " + value}}

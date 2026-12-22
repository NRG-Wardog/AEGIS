"""Operator-owned HTTPS context lookup bound to the exact normalized request.

The provider returns data, not permission. AEGIS remains the sole policy
decision point. Never forward client credentials, raw files or arbitrary
provider-selected URLs. A stale response cannot be used at admission.
"""

import os
import time
from urllib.parse import urlsplit
from action_registry import sha
from generic_policy import need, strict_json

MAX_RESPONSE_BYTES = 1024 * 1024
MAX_LIFETIME_SECONDS = 300


async def lookup(subject, action, args, fields):
    if "external_live" not in fields:
        return {}
    import httpx

    url = os.environ.get("AEGIS_CONTEXT_URL", "")
    u = urlsplit(url)
    need(
        u.scheme == "https"
        and u.hostname
        and not u.username
        and not u.password
        and not u.fragment
        and not u.query,
        "trusted HTTPS context endpoint required",
    )
    from auth_providers import read_secret

    secret = read_secret({"token_env": "AEGIS_CONTEXT_TOKEN"})
    key = sha({"subject": subject, "action": action, "args": args})
    async with httpx.AsyncClient(timeout=5, trust_env=False, follow_redirects=False) as client:
        async with client.stream(
            "POST",
            url,
            json={"subject": subject, "action": action, "request_sha256": key},
            headers={
                "Authorization": "Bearer " + secret,
                "Accept": "application/json",
                "Accept-Encoding": "identity",
            },
        ) as r:
            need(
                r.status_code == 200
                and r.headers.get("content-encoding", "identity") == "identity",
                "context provider failed",
            )
            raw = bytearray()
            async for part in r.aiter_bytes():
                raw.extend(part)
                need(len(raw) <= MAX_RESPONSE_BYTES, "context provider response exceeds budget")
    data = strict_json(raw.decode("utf-8"))
    need(
        isinstance(data, dict)
        and set(data) == {"subject", "action", "request_sha256", "expires_at", "facts"},
        "invalid context response",
    )
    need(
        data["subject"] == subject and data["action"] == action and data["request_sha256"] == key,
        "context response identity mismatch",
    )
    now = time.time()
    need(
        type(data["expires_at"]) is int
        and now < data["expires_at"] <= now + MAX_LIFETIME_SECONDS
        and isinstance(data["facts"], dict),
        "invalid context lifetime",
    )
    return {"external_live": data}

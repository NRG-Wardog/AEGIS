"""Shared Redis bandwidth pacing using an atomic reservation on server time.

A Redis failure is never treated as an unlimited budget. All replicas of
one configured deployment must use identical rates and a shared namespace.
This controls transport throughput, not policy approval state.
"""

import asyncio
import re
from pathlib import Path
from generic_policy import need

MICROSECONDS = 1_000_000

SCRIPT = """
local rate = tonumber(ARGV[1])
local size = tonumber(ARGV[2])
local maxwait = tonumber(ARGV[3])
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000000 + tonumber(t[2])
local oldrate = redis.call('HGET', KEYS[1], 'rate')
if oldrate and tonumber(oldrate) ~= rate then return -2 end
local next_at = tonumber(redis.call('HGET', KEYS[1], 'next_at') or '0')
local finish = math.max(now, next_at) + math.ceil(size * 1000000 / rate)
local wait = finish - now
if wait > maxwait then return -1 end
redis.call('HSET', KEYS[1], 'rate', ARGV[1], 'next_at', string.format('%.0f', finish))
return math.floor(wait)
"""


class RedisPacer:
    def __init__(self, client, key, rate, max_wait_seconds=30, sleep=asyncio.sleep):
        need(
            isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9:_-]{1,128}", key),
            "invalid shared bandwidth key",
        )
        need(type(rate) is int and 0 <= rate <= 10**12, "invalid bandwidth rate")
        self.client, self.key, self.rate, self.sleep = client, key, rate, sleep
        self.max_wait = max_wait_seconds * MICROSECONDS

    async def charge(self, n):
        from bandwidth import TransportLimited, TransportUnavailable

        if not self.rate or not n:
            return
        need(type(n) is int and 0 < n <= 10**9, "invalid transport chunk")
        try:
            wait = await self.client.eval(SCRIPT, 1, self.key, self.rate, n, self.max_wait)
        except Exception as exc:
            raise TransportUnavailable("shared bandwidth authority unavailable") from exc
        if wait == -1:
            raise TransportLimited("shared bandwidth budget exhausted")
        need(wait != -2, "shared bandwidth rate mismatch")
        need(
            type(wait) is int and 0 <= wait <= self.max_wait,
            "shared bandwidth reservation rejected",
        )
        if wait:
            await self.sleep(wait / MICROSECONDS)


async def configured(ingress, egress):
    import os
    from bandwidth import Pacer
    from urllib.parse import urlsplit

    url = os.environ.get("AEGIS_BANDWIDTH_REDIS_URL")
    if not url:
        return None, Pacer(ingress), Pacer(egress)
    from redis.asyncio import Redis

    u = urlsplit(url)
    need(
        u.scheme == "rediss" and bool(u.hostname) and not u.query and not u.fragment,
        "shared Redis requires TLS",
    )
    ns = os.environ.get("AEGIS_BANDWIDTH_NAMESPACE", "aegis")
    need(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ns), "invalid bandwidth namespace")
    ca = os.environ.get("AEGIS_BANDWIDTH_CA_FILE", "")
    need(not ca or Path(ca).is_file(), "configured bandwidth CA file missing")
    client = Redis.from_url(
        url,
        socket_connect_timeout=3,
        socket_timeout=3,
        ssl_cert_reqs="required",
        ssl_check_hostname=True,
        ssl_ca_certs=ca or None,
        decode_responses=False,
    )
    try:
        await client.ping()
    except BaseException:
        await client.aclose()
        raise
    return (
        client,
        RedisPacer(client, ns + ":ingress", ingress),
        RedisPacer(client, ns + ":egress", egress),
    )

"""Discovery and dispatch for operator-approved MCP HTTP and REST targets.

Credentials are read from the gateway environment, never from the artifact or
agent. Each request uses one pinned target snapshot and one pooled upstream
session; discovery keeps the original one-shot connection path.
"""

from contextlib import asynccontextmanager
import asyncio
import os
import httpx
from aegis_limits import BACKEND_IDLE_SECONDS
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from generic_mcp_gateway import catalog_for
from http_transport import HTTPUpstream
from generic_policy import need
from http_contract import read_contracts
from dynamic_catalog import targets, build_manifest
from upstream_pool import UpstreamPools


def _client(options):
    return httpx.AsyncClient(
        **options,
        http2=True,
        timeout=httpx.Timeout(BACKEND_IDLE_SECONDS, connect=10),
        trust_env=False,
        follow_redirects=False,
    )


@asynccontextmanager
async def connect(target):
    """One-shot connection retained for discovery (no reuse across calls)."""
    from auth_providers import backend_options

    options = await backend_options(target)
    async with _client(options) as http:
        if target["kind"] == "rest":
            raw, contracts = read_contracts(target["spec"], target["origin"])
            yield HTTPUpstream(contracts, target["origin"], http), raw["tools"], contracts
        else:
            async with streamable_http_client(
                target["url"], http_client=http, terminate_on_close=False
            ) as (r, w, _):
                async with ClientSession(r, w) as session:
                    await asyncio.wait_for(session.initialize(), timeout=10)
                    yield session, await catalog_for(session), {}


class RESTSession:
    """Reused REST client; parsed contracts invalidated by spec mtime/size."""

    def __init__(self, target, http):
        self.target, self.http = target, http
        self._signature = None
        self._raw = None
        self._contracts = None
        self._upstream = None

    def catalog(self):
        stat = os.stat(self.target["spec"])
        signature = (stat.st_mtime_ns, stat.st_size)
        if signature != self._signature:
            raw, contracts = read_contracts(self.target["spec"], self.target["origin"])
            self._raw, self._contracts, self._signature = raw, contracts, signature
            self._upstream = HTTPUpstream(contracts, self.target["origin"], self.http)
        return self._raw["tools"], self._contracts

    async def send_ping(self):
        """Health check before reuse; a closed client is reconnected."""
        need(self.http is not None and not self.http.is_closed, "upstream HTTP client closed")
        return None

    async def dispatch(self, name, args, *, parts=None, respond=None):
        need(self._upstream is not None, "upstream contract not loaded")
        return await self._upstream.dispatch(name, args, parts=parts, respond=respond)

    async def call_tool(self, name, arguments):
        return (await self.dispatch(name, arguments)).as_mcp()


@asynccontextmanager
async def _mcp_session(target):
    from auth_providers import backend_options

    options = await backend_options(target)
    http = _client(options)
    try:
        async with streamable_http_client(
            target["url"], http_client=http, terminate_on_close=False
        ) as (r, w, _):
            async with ClientSession(r, w) as session:
                await asyncio.wait_for(session.initialize(), timeout=10)
                yield session
    finally:
        await http.aclose()


@asynccontextmanager
async def _rest_session(target):
    from auth_providers import backend_options

    options = await backend_options(target)
    async with _client(options) as http:
        yield RESTSession(target, http)


class _MCPUpstream:
    """Session-bound facade: every operation runs in the owning worker task."""

    def __init__(self, lease):
        self._lease = lease

    async def call_tool(self, name, arguments):
        return await self._lease.run(lambda session: session.call_tool(name, arguments))


class _RESTUpstream:
    def __init__(self, lease):
        self._lease = lease

    async def dispatch(self, name, args, *, parts=None, respond=None):
        return await self._lease.run(
            lambda session: session.dispatch(name, args, parts=parts, respond=respond)
        )

    async def call_tool(self, name, arguments):
        return (await self.dispatch(name, arguments)).as_mcp()


class PooledConnector:
    """Gateway connector: reuse upstream sessions, refresh catalog per request."""

    def __init__(self, *, size=None, idle_seconds=None, factory=None):
        self.pools = UpstreamPools(size=size, idle_seconds=idle_seconds)
        self._factory = factory

    def _open(self, target):
        if self._factory is not None:
            return lambda: self._factory(target)
        if target["kind"] == "mcp":
            return lambda: _mcp_session(target)
        return lambda: _rest_session(target)

    @asynccontextmanager
    async def connect(self, target):
        async with self.pools.lease(target, self._open(target)) as lease:
            if target["kind"] == "mcp":
                catalog = await lease.run(lambda session: catalog_for(session))
                yield _MCPUpstream(lease), catalog, {}
            else:

                async def snapshot(session):
                    return session.catalog()

                catalog, paths = await lease.run(snapshot)
                yield _RESTUpstream(lease), catalog, paths

    async def aclose(self):
        await self.pools.aclose()


async def discover_manifest(inventory_path, subject, context_schema=None):
    inventory = targets(inventory_path)
    discovered = {}
    for name, target in sorted(inventory.items()):
        async with asyncio.timeout(20):
            async with connect(target) as (_, catalog, paths):
                discovered[name] = (catalog, paths)
    ctx = {
        "type": "object",
        "properties": {
            "subject": {"type": "string", "enum": [subject]},
            "request_approved": {"type": "boolean"},
        },
        "required": ["subject", "request_approved"],
        "additionalProperties": False,
    }
    return build_manifest(
        inventory, discovered, context_schema if context_schema is not None else ctx
    )

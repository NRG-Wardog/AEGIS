"""Discovery and dispatch for operator-approved MCP HTTP and REST targets.

Credentials are read from the gateway environment, never from the artifact or
agent. Each request uses one pinned target snapshot and one MCP session.
"""
from contextlib import asynccontextmanager
from types import SimpleNamespace
import asyncio
import os
from pathlib import Path
import httpx
from aegis_limits import BACKEND_IDLE_SECONDS
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from generic_mcp_gateway import catalog_for
from http_transport import HTTPUpstream
from generic_policy import need
from http_contract import read_contracts
from dynamic_catalog import targets,build_manifest

@asynccontextmanager
async def connect(target):
    if "token_file" in target:
        with Path(target["token_file"]).open(encoding="utf-8") as f: key=f.read(4097).strip()
    else: key=os.environ.get(target["token_env"],"")
    need(0<len(key)<=4096 and key.isascii() and not any(c.isspace() for c in key),"backend credential missing or invalid")
    async with httpx.AsyncClient(headers={"Authorization":"Bearer "+key},
                  timeout=httpx.Timeout(BACKEND_IDLE_SECONDS,connect=10),trust_env=False,follow_redirects=False) as http:
        if target["kind"]=="rest":
            raw,contracts=read_contracts(target["spec"],target["origin"])
            yield HTTPUpstream(contracts,target["origin"],http),raw["tools"],contracts
        else:
            async with streamable_http_client(target["url"],http_client=http,terminate_on_close=False) as (r,w,_):
                async with ClientSession(r,w) as session:
                    await asyncio.wait_for(session.initialize(),timeout=10)
                    yield session,await catalog_for(session),{}

async def discover_manifest(inventory_path,subject):
    inventory=targets(inventory_path)
    discovered={}
    for name,target in sorted(inventory.items()):
        async with asyncio.timeout(20):
            async with connect(target) as (_,catalog,paths):
                discovered[name]=(catalog,paths)
    ctx={"type":"object","properties":{"subject":{"type":"string","enum":[subject]},
         "request_approved":{"type":"boolean"}},"required":["subject","request_approved"],"additionalProperties":False}
    return build_manifest(inventory,discovered,ctx)

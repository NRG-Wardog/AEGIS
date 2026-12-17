"""Registry-driven enforcing MCP proxy for a trusted stdio MCP backend.

The operator launches this process in a trusted execution boundary, not in the
untrusted agent's OS identity. Upstream command/config/credentials and context
are never supplied by an MCP tool call. Only flat, required primitive argument
schemas are currently supported. Unknown or changed catalogs fail closed.
"""
import argparse
import asyncio
import json
import os
import sqlite3
import time
import uuid
from contextlib import closing
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent, CallToolResult

from action_registry import sha
from generic_policy import load_registry, read_registry, decide, validate_values, need, strict_json
from generic_store import GenericLive

async def catalog_for(session):
    from mcp.types import PaginatedRequestParams
    catalog, cursors = {}, set()
    cursor = None
    for _ in range(100):
        result = await session.list_tools(params=PaginatedRequestParams(cursor=cursor)) if cursor else await session.list_tools()
        for tool in result.tools:
            need(tool.name not in catalog and len(catalog) < 48, "duplicate or oversized tool catalog")
            catalog[tool.name] = {"description": tool.description or "", "inputSchema": tool.inputSchema}
        cursor = result.nextCursor
        if not cursor:
            return catalog
        need(cursor not in cursors, "cyclic tool pagination")
        cursors.add(cursor)
    raise ValueError("tool pagination limit")

def context_from_file(path, schema):
    if not schema:
        return {}
    need(path is not None, "trusted context provider missing")
    with open(path, encoding="utf-8") as stream:
        raw = stream.read(65537)
        need(len(raw)<=65536,"trusted context size limit")
        values = strict_json(raw)
    return validate_values(schema, values)

def error(code, reason):
    return CallToolResult(isError=True, content=[TextContent(type="text",
        text=json.dumps({"status":code, "denied":reason}, sort_keys=True))])

class Audit:
    """Operator-owned local evidence. Arguments are identified by digest, not copied."""
    def __init__(self,path):
        self.path=path
        with closing(sqlite3.connect(path,timeout=3)) as db,db:
            db.execute("""CREATE TABLE IF NOT EXISTS decisions (
                id TEXT PRIMARY KEY, time_ns INTEGER NOT NULL, policy_version INTEGER,
                action TEXT NOT NULL, request_digest TEXT NOT NULL, outcome TEXT NOT NULL,
                reason TEXT NOT NULL, dispatch TEXT NOT NULL)""")
    def record(self,event,version,name,args,outcome,reason):
        with closing(sqlite3.connect(self.path,timeout=3)) as db,db:
            db.execute("INSERT INTO decisions VALUES(?,?,?,?,?,?,?,?)",
                       (event,time.time_ns(),version,name,sha(args),outcome,reason,
                        "admitted" if outcome=="ALLOW" else "not_dispatched"))
    def finish(self,event,status):
        with closing(sqlite3.connect(self.path,timeout=3)) as db,db:
            db.execute("UPDATE decisions SET dispatch=? WHERE id=?",(status,event))

class Proxy:
    def __init__(self, upstream, registry, db, context_provider, audit=None):
        self.upstream = upstream
        self.registry = registry
        self.live = GenericLive(db)
        self.context_provider = context_provider
        self.audit = audit
        self.lock = asyncio.Lock()

    async def checked_catalog(self):
        catalog = await catalog_for(self.upstream)
        current = load_registry(catalog)
        # Descriptions are part of the approved identity, as they can change
        # the author's interpretation. Context comes from trusted configuration.
        need(current["tools"] == self.registry["tools"], "upstream catalog changed")
        return catalog

    async def list_tools(self):
        async with self.lock:
            catalog = await self.checked_catalog()
            return [Tool(name=name, description=entry["description"],
                         inputSchema={"type":"object","properties": self.registry["tools"][name]["args"],
                                      "required":list(self.registry["tools"][name]["args"]),
                                      "additionalProperties":False})
                    for name,entry in sorted(catalog.items())]

    async def call(self, name, arguments):
        async with self.lock:
            try:
                # Check the actual backend on every new call, including when
                # the current policy was compiled against a different schema.
                await self.checked_catalog()
                if name not in self.registry["tools"]:
                    return error(403,"unknown_action")
                if arguments is None:
                    arguments = {}
                validate_values(self.registry["tools"][name]["args"], arguments)
            except Exception:
                return error(503,"catalog_or_argument_validation_failed")
            event = uuid.uuid4().hex
            try:
                with self.live.admission(self.registry) as (version,rules):
                    context = self.context_provider()
                    allowed,reason = decide(self.registry,rules,name,arguments,context)
                    if self.audit is not None:
                        self.audit.record(event,version,name,arguments,"ALLOW" if allowed else "DENY",reason)
                    if not allowed:
                        return error(403,reason)
                    # Authorization linearization point. SQLite read transaction
                    # prevents a replacement commit before this decision. Once
                    # admitted, an effect may finish after a policy update.
            except (OSError,sqlite3.Error,ValueError,TypeError,KeyError,AttributeError):
                return error(503,"policy_or_context_unavailable")
            try:
                result = await self.upstream.call_tool(name,arguments)
            except Exception:
                if self.audit is not None:
                    try: self.audit.finish(event,"unknown")
                    except sqlite3.Error: pass
                return error(503,"upstream_outcome_unknown")
            if self.audit is not None:
                try: self.audit.finish(event,"backend_error" if result.isError else "backend_returned")
                except sqlite3.Error:
                    # The action may already have executed. Never retry it here.
                    return error(503,"upstream_completed_audit_unavailable")
            return result

def build_server(proxy):
    app = Server("aegis-generic-policy-gateway")
    @app.list_tools()
    async def list_tools():
        return await proxy.list_tools()
    @app.call_tool()
    async def call_tool(name, arguments):
        return await proxy.call(name,arguments)
    return app

async def serve(args):
    registry = read_registry(args.registry)
    # Explicit environment allowlist. Do not propagate all host credentials.
    keys = {"PATH","SYSTEMROOT","WINDIR","HOME","USERPROFILE","TMP","TEMP"}
    keys.update(args.upstream_env)
    env = {k:os.environ[k] for k in keys if k in os.environ}
    async with stdio_client(StdioServerParameters(command=args.command[0],
                    args=args.command[1:],env=env)) as (up_read,up_write):
        async with ClientSession(up_read,up_write) as upstream:
            await upstream.initialize()
            proxy = Proxy(upstream,registry,args.db,
                          lambda: context_from_file(args.context,registry["context"]),
                          Audit(args.audit) if args.audit else None)
            await proxy.checked_catalog()
            # Do not expose an apparently usable proxy without an approved policy.
            with proxy.live.admission(registry):
                pass
            app = build_server(proxy)
            async with stdio_server() as (read,write):
                await app.run(read,write,app.create_initialization_options())

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry",required=True,type=Path)
    parser.add_argument("--db",required=True,type=Path)
    parser.add_argument("--context",type=Path)
    parser.add_argument("--audit",type=Path,help="operator-owned decision audit SQLite path")
    parser.add_argument("--upstream-env",action="append",default=[])
    parser.add_argument("command",nargs=argparse.REMAINDER)
    args=parser.parse_args()
    if args.command and args.command[0]=="--": args.command=args.command[1:]
    if not args.command: parser.error("trusted backend command required")
    asyncio.run(serve(args))

if __name__=="__main__":
    main()

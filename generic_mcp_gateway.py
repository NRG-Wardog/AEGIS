"""Registry-driven enforcing MCP proxy for a trusted stdio MCP backend.

The operator launches this process in a trusted execution boundary, not in the
untrusted agent's OS identity. Upstream command/config/credentials and context
are never supplied by an MCP tool call. Only flat, required primitive argument
schemas are currently supported. Unknown or changed catalogs fail closed.
"""
import argparse
import asyncio
import hmac
import json
import os
import sqlite3
import time
import uuid
from contextlib import closing, nullcontext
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
from policy_custody import public_key, HighWater
from request_authority import Authority
from operations import Operations
from deployment_state import require_runtime
import audit_chain

async def catalog_for(session):
    from mcp.types import PaginatedRequestParams
    catalog, cursors = {}, set()
    cursor = None
    for _ in range(100):
        result = await asyncio.wait_for(session.list_tools(params=PaginatedRequestParams(cursor=cursor)) if cursor else session.list_tools(), timeout=5)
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

def error(code, reason, **details):
    return CallToolResult(isError=True, content=[TextContent(type="text",
        text=json.dumps({"status":code, "denied":reason, **details}, sort_keys=True))])

class Audit:
    """Operator-owned local evidence. Arguments are identified by digest, not copied."""
    def __init__(self,path,key=None):
        self.path=path
        self.key=key
        with closing(sqlite3.connect(path,timeout=3)) as db,db:
            if key is not None:
                audit_chain.initialize(db)
                audit_chain.verify(db,key)
            db.execute("""CREATE TABLE IF NOT EXISTS decisions (
                id TEXT PRIMARY KEY, time_ns INTEGER NOT NULL, policy_version INTEGER,
                action TEXT NOT NULL, request_digest TEXT NOT NULL, outcome TEXT NOT NULL,
                reason TEXT NOT NULL, dispatch TEXT NOT NULL)""")
            columns={row[1] for row in db.execute("PRAGMA table_info(decisions)")}
            if "subject" not in columns:
                db.execute("ALTER TABLE decisions ADD COLUMN subject TEXT")
            if "approval" not in columns:
                db.execute("ALTER TABLE decisions ADD COLUMN approval TEXT")
    def record(self,event,version,name,args,outcome,reason,*,subject=None,approval=None):
        with closing(sqlite3.connect(self.path,timeout=3)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            request_digest=(audit_chain.request_tag(self.key,subject,name,args) if self.key is not None
                            else sha({"subject":subject,"action":name,"args":args}))
            at=time.time_ns()
            dispatch="admitted" if outcome=="ALLOW" else "not_dispatched"
            db.execute("""INSERT INTO decisions(id,time_ns,policy_version,action,request_digest,outcome,reason,dispatch,subject,approval)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""",
                       (event,at,version,name,request_digest,outcome,reason,dispatch,subject,approval))
            if self.key is not None:
                audit_chain.append(db,self.key,{"type":"decision","id":event,"time_ns":at,
                    "version":version,"action":name,"request_digest":request_digest,"outcome":outcome,
                    "reason":reason,"dispatch":dispatch,"subject":subject,"approval":approval})
    def finish(self,event,status):
        with closing(sqlite3.connect(self.path,timeout=3)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            changed=db.execute("UPDATE decisions SET dispatch=? WHERE id=?",(status,event)).rowcount
            if changed and self.key is not None:
                audit_chain.append(db,self.key,{"type":"dispatch","id":event,
                    "time_ns":time.time_ns(),"status":status})

class Proxy:
    def __init__(self, upstream, registry, db, context_provider, audit=None, *, verifier=None, watermark=None,
                 subject='local-agent', authority=None, production=False):
        self.upstream = upstream
        self.registry = registry
        self.live = GenericLive(db,verifier=verifier,watermark=watermark)
        self.context_provider = context_provider
        self.audit = audit
        self.subject = subject
        self.authority = authority
        self.production = production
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
            event = uuid.uuid4().hex
            try:
                # Check the actual backend on every new call, including when
                # the current policy was compiled against a different schema.
                await self.checked_catalog()
                if name not in self.registry["tools"]:
                    raise ValueError("unknown action")
                if arguments is None:
                    arguments = {}
                validate_values(self.registry["tools"][name]["args"], arguments)
            except Exception:
                if self.audit is not None:
                    try:
                        self.audit.record(event,None,name if name in self.registry["tools"] else "<unknown>",{},
                                          "DENY","catalog_or_argument_validation_failed",subject=self.subject)
                    except (sqlite3.Error,ValueError,TypeError):
                        pass
                return error(503,"catalog_or_argument_validation_failed")
            try:
                with self.live.admission(self.registry) as (version,rules):
                    fields=self.registry["context"]
                    reservation=(self.authority.admission(self.subject,version,name,arguments)
                                 if isinstance(self.authority,Operations)
                                 else nullcontext(({"paused":False},None,None,None)))
                    with reservation as (control,ticket,consume,enqueue):
                        context={} if self.production else dict(self.context_provider())
                        if "subject" in fields:
                            context["subject"]=self.subject
                        if "request_approved" in fields:
                            context["request_approved"]=ticket is not None
                        allowed,reason = decide(self.registry,rules,name,arguments,context)
                        pending=None
                        if control["paused"]:
                            allowed,reason=False,"gateway_paused"
                        elif not allowed and enqueue is not None and "request_approved" in fields and not ticket:
                            alternative={**context,"request_approved":True}
                            if decide(self.registry,rules,name,arguments,alternative)[0]:
                                pending=enqueue()
                                reason="human_approval_required"
                        if allowed and ticket is not None and "request_approved" in fields:
                            consume()
                        if self.audit is not None:
                            self.audit.record(event,version,name,arguments,"ALLOW" if allowed else "DENY",reason,
                                              subject=self.subject,approval=ticket if allowed else None)
                        if not allowed:
                            return error(403,reason,**({"request_id":pending} if pending else {}))
                    # Authorization linearization point. SQLite read transaction
                    # prevents a replacement commit before this decision. Once
                    # admitted, an effect may finish after a policy update.
            except (OSError,sqlite3.Error,ValueError,TypeError,KeyError,AttributeError):
                if self.audit is not None:
                    try:
                        self.audit.finish(event,"admission_failed")
                        # If admission failed before the normal decision event,
                        # preserve a denied incident rather than silently dropping it.
                        with closing(sqlite3.connect(self.audit.path,timeout=3)) as conn:
                            exists=conn.execute("SELECT 1 FROM decisions WHERE id=?",(event,)).fetchone()
                        if not exists:
                            self.audit.record(event,None,name,{},"DENY","policy_or_context_unavailable",subject=self.subject)
                    except (sqlite3.Error,ValueError,TypeError):
                        pass
                return error(503,"policy_or_context_unavailable")
            try:
                result = await asyncio.wait_for(self.upstream.call_tool(name,arguments),timeout=15)
            except (Exception,asyncio.CancelledError) as exc:
                if self.audit is not None:
                    try: self.audit.finish(event,"unknown")
                    except sqlite3.Error: pass
                if isinstance(exc,asyncio.CancelledError):
                    raise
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

async def serve_http(app, args, proxy, *, rest_adapter=None):
    """Trusted HTTP boundary, with agent-only bearer credential."""
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    from mcp.server.transport_security import TransportSecuritySettings
    from starlette.responses import Response
    import uvicorn
    token = os.environ.get("AEGIS_AGENT_TOKEN","")
    need(len(token)>=24 and token.isascii(),"set a strong AEGIS_AGENT_TOKEN")
    hosts = args.allowed_host or ["127.0.0.1:*","localhost:*"]
    manager = StreamableHTTPSessionManager(app=app,stateless=True,json_response=True,
        security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=True,
            allowed_hosts=hosts,allowed_origins=[]))
    async def boundary(scope,receive,send):
        if scope["type"]!="http":
            return
        headers={}
        for k,v in scope.get("headers",[]):
            headers.setdefault(k,[]).append(v)
        auth=headers.get(b"authorization",[])
        if len(auth)!=1 or not hmac.compare_digest(auth[0],("Bearer "+token).encode()):
            return await Response("unauthorized",status_code=401)(scope,receive,send)
        if headers.get(b"origin"):
            return await Response("browser origins not accepted",status_code=403)(scope,receive,send)
        if scope.get("path") in ("/healthz","/readyz") and scope.get("method")=="GET":
            from starlette.responses import JSONResponse
            host=headers.get(b"host",[])
            def match_host(value):
                return any(value==h or (h.endswith(":*") and value.startswith(h[:-1])) for h in hosts)
            if len(host)!=1 or not match_host(host[0].decode("ascii",errors="replace")):
                return await Response("invalid host",status_code=421)(scope,receive,send)
            if scope["path"]=="/healthz":
                return await JSONResponse({"healthy":True})(scope,receive,send)
            try:
                async with asyncio.timeout(6):
                    async with proxy.lock:
                        await proxy.checked_catalog()
                        with proxy.live.admission(proxy.registry) as (version,_):
                            paused=proxy.authority.status()["paused"] if isinstance(proxy.authority,Operations) else False
                return await JSONResponse({"ready":not paused,"policy_version":version,"paused":paused},
                    status_code=503 if paused else 200)(scope,receive,send)
            except Exception:
                return await JSONResponse({"ready":False},status_code=503)(scope,receive,send)
        if rest_adapter is not None and scope.get("path","").startswith("/api/"):
            host=headers.get(b"host",[])
            value=host[0].decode("ascii",errors="replace") if len(host)==1 else ""
            if not any(value==h or (h.endswith(":*") and value.startswith(h[:-1])) for h in hosts):
                return await Response("invalid host",status_code=421)(scope,receive,send)
            return await rest_adapter.handle(scope,receive,send,headers,proxy)
        if scope.get("path")!="/mcp":
            return await Response("not found",status_code=404)(scope,receive,send)
        if scope.get("method")=="POST":
            try:
                lengths=headers.get(b"content-length",[])
                if len(lengths)!=1 or headers.get(b"transfer-encoding"):
                    raise ValueError()
                length=int(lengths[0])
                if not 0<length<=128*1024:
                    raise ValueError()
            except (ValueError,TypeError):
                return await Response("invalid request size",status_code=413)(scope,receive,send)
        await manager.handle_request(scope,receive,send)
    config=uvicorn.Config(boundary,host=args.http_host,port=args.http_port,
        lifespan="off",access_log=False,limit_concurrency=32,
        timeout_keep_alive=5,log_level="warning",proxy_headers=False,
        ssl_certfile=str(args.tls_cert) if args.tls_cert else None,
        ssl_keyfile=str(args.tls_key) if args.tls_key else None)
    async with manager.run():
        await uvicorn.Server(config).serve()

async def serve(args):
    registry = read_registry(args.registry)
    if args.production:
        require_runtime(args.authority_db,args.watermark,args.audit)
        need(set(registry["context"]) <= {"subject","request_approved"},
             "production context requires an implemented trusted provider")
        need(args.context is None,"static context file is disabled in production")
        if "subject" in registry["context"]:
            need(registry["context"]["subject"]["type"]=="string","subject must be a string")
        if "request_approved" in registry["context"]:
            need(registry["context"]["request_approved"]["type"]=="boolean" and args.authority_db,
                 "request_approved requires trusted authority database")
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
                          Audit(args.audit,audit_chain.read_key(args.audit_key) if args.audit_key else None) if args.audit else None,
                          verifier=public_key(args.verify_key) if args.verify_key else None,
                          watermark=HighWater(args.watermark) if args.watermark else None,
                          subject=args.subject,authority=Operations(args.authority_db) if args.authority_db else None,
                          production=args.production)
            await proxy.checked_catalog()
            # Do not expose an apparently usable proxy without an approved policy.
            with proxy.live.admission(registry):
                pass
            app = build_server(proxy)
            if args.http:
                await serve_http(app,args,proxy)
            else:
                async with stdio_server() as (read,write):
                    await app.run(read,write,app.create_initialization_options())

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry",required=True,type=Path)
    parser.add_argument("--db",required=True,type=Path)
    parser.add_argument("--context",type=Path)
    parser.add_argument("--audit",type=Path,help="operator-owned decision audit SQLite path")
    parser.add_argument("--verify-key",type=Path)
    parser.add_argument("--watermark",type=Path)
    parser.add_argument("--subject")
    parser.add_argument("--authority-db",type=Path)
    parser.add_argument("--audit-key",type=Path)
    parser.add_argument("--production",action="store_true",help="require signed policy, rollback state and audit")
    parser.add_argument("--upstream-env",action="append",default=[])
    parser.add_argument("--http",action="store_true",help="authenticated Streamable HTTP transport")
    parser.add_argument("--http-host",default="127.0.0.1")
    parser.add_argument("--http-port",type=int,default=8766)
    parser.add_argument("--allowed-host",action="append",default=[])
    parser.add_argument("--tls-cert",type=Path)
    parser.add_argument("--tls-key",type=Path)
    parser.add_argument("--internal-http",action="store_true",
        help="allow cleartext ONLY on an externally isolated private transport network")
    parser.add_argument("command",nargs=argparse.REMAINDER)
    args=parser.parse_args()
    if args.command and args.command[0]=="--": args.command=args.command[1:]
    if not args.command: parser.error("trusted backend command required")
    state_paths=[p.resolve() for p in (args.db,args.watermark,args.audit,args.authority_db) if p is not None]
    if len(state_paths)!=len(set(state_paths)):
        parser.error("policy, audit, watermark and approval databases must be distinct")
    if args.production and not (args.verify_key and args.watermark and args.audit and args.audit_key and args.authority_db):
        parser.error("production requires --verify-key, --watermark, --audit, --audit-key and --authority-db")
    if args.production and not args.subject:
        parser.error("production requires explicit --subject")
    args.subject=args.subject or "local-agent"
    if not 0<len(args.subject)<=128:
        parser.error("invalid trusted subject")
    if bool(args.tls_cert)!=bool(args.tls_key):
        parser.error("TLS certificate and private key must be supplied together")
    if args.production and args.http and args.http_host not in ("127.0.0.1","::1","localhost") and not args.tls_cert and not args.internal_http:
        parser.error("non-loopback production HTTP requires TLS or explicit isolated internal transport")
    if args.verify_key and not args.watermark:
        parser.error("signed mode requires persistent --watermark")
    asyncio.run(serve(args))

if __name__=="__main__":
    main()

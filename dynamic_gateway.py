"""One endpoint, one admission engine, hot signed routing snapshots.

The gateway has no business-specific actions. The operator inventory is read
for every new request; a binding only becomes active after signed publication.
"""
import argparse
import asyncio
import json
import sqlite3
import uuid
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from mcp.types import Tool
from action_registry import sha
from generic_policy import need,validate_values
from generic_mcp_gateway import Audit,error,build_server,serve_http
from generic_rest_gateway import RestIngress
from dynamic_store import DynamicLive
from dynamic_catalog import targets
from dynamic_connectors import connect
from enforcement_core import authorize
from policy_custody import public_key,HighWater
from operations import Operations
from deployment_state import require_runtime
from audit_chain import read_key

class DynamicProxy:
    def __init__(self,live,inventory,subject,authority,audit,connector=connect):
        self.live,self.inventory,self.subject=live,inventory,subject
        self.authority,self.audit,self.connector=authority,audit,connector
        self.lock=asyncio.Lock()

    def target(self,binding):
        t=targets(self.inventory).get(binding["target"])
        need(t is not None and sha(t)==binding["target_sha256"] and t["kind"]==binding["kind"],"target removed or changed")
        need(t.get("ingress_prefix","/api/"+binding["target"])==binding.get("ingress_prefix","/api/"+binding["target"]),"ingress binding changed")
        return t

    async def readiness(self):
        async with self.lock:
            with self.live.admission() as (v,registry,rules,manifest):
                for b in manifest["bindings"].values(): self.target(b)
                return v,self.authority.status()["paused"]

    async def list_tools(self):
        async with self.lock:
            with self.live.admission() as (_,registry,_,manifest):
                return [Tool(name=n,description=s["description"],
                    inputSchema=s["inputSchema"]) for n,s in sorted(manifest["registry"]["tools"].items())]

    async def call_http(self,path,args):
        return await self.call(path,args,http=True)

    def denied_event(self,event,action,version,reason):
        try:
            self.audit.record(event,version,action,{},"DENY",reason,subject=self.subject)
        except (ValueError,TypeError,sqlite3.Error,OSError):
            pass

    async def call(self,name,arguments,http=False):
        async with self.lock:
            event=uuid.uuid4().hex
            version=None
            action="<unknown>"
            admitted=False
            recorded=False
            def reject(code,reason,**details):
                return SimpleNamespace(status=code,payload={"status":code,"denied":reason,**details}) if http else error(code,reason,**details)
            try:
                # Pin the selected catalog before opening an upstream session.
                # Recheck revision and binding under a fresh read transaction
                # immediately before admission. Never route using mixed versions.
                with self.live.admission() as (v,reg,_,manifest):
                    version=v
                    action=(next((n for n,b in manifest["bindings"].items() if b["ingress"]==name),None) if http else name)
                    need(action in reg["tools"],"unknown action")
                    binding=manifest["bindings"][action]
                    target=self.target(binding)
                    args={} if arguments is None else arguments
                    validate_values(reg["tools"][action]["args"],args)
                    expected=manifest["registry"]["tools"][action]
                async with asyncio.timeout(35):
                    async with self.connector(target) as (upstream,catalog,paths):
                        need(catalog.get(binding["operation"])==expected,"upstream action schema changed")
                        if binding["kind"]=="rest":
                            need(paths.get(binding["operation"])==binding["path"],"upstream path changed")
                        with self.live.admission() as (current,registry,rules,active):
                            need(current==version and active["bindings"].get(action)==binding,"deployment changed; retry request")
                            need(self.target(binding)==target,"target changed during admission")
                            allowed,reason,pending=authorize(registry,rules,current,self.subject,action,args,
                                self.authority,self.audit,event)
                            recorded=True
                            if not allowed: return reject(403,reason,**({"request_id":pending} if pending else {}))
                            admitted=True
                        # Admission is linearized before dispatch, not after it.
                        # Do not retry once a request may have executed.
                        result=await asyncio.wait_for(upstream.call_tool(binding["operation"],args),timeout=15)
                        self.audit.finish(event,"backend_error" if result.isError else "backend_returned")
                        if http:
                            # The transport status is gateway-owned; an upstream
                            # payload cannot manufacture an authorization status.
                            return SimpleNamespace(status=502 if result.isError else 200,
                                payload={"backend_error":bool(result.isError),
                                    "content":[c.model_dump(mode="json") for c in result.content]})
                        return result
            except asyncio.CancelledError:
                if admitted:
                    try: self.audit.finish(event,"unknown")
                    except (ValueError,sqlite3.Error,OSError): pass
                raise
            except Exception:
                if admitted:
                    try: self.audit.finish(event,"unknown")
                    except (ValueError,sqlite3.Error,OSError): pass
                    return reject(503,"upstream_outcome_unknown")
                if not recorded:
                    self.denied_event(event,action or "<unknown>",version,"catalog_or_policy_unavailable")
                return reject(503,"catalog_or_policy_unavailable")

async def run(a):
    require_runtime(a.authority_db,a.watermark,a.audit)
    live=DynamicLive(a.db,public_key(a.verify_key),HighWater(a.watermark))
    proxy=DynamicProxy(live,a.targets,a.subject,Operations(a.authority_db),Audit(a.audit,read_key(a.audit_key)))
    # A new gateway may start before the first publication, but /readyz and all
    # tool calls remain fail-closed until a valid signed revision is available.
    await serve_http(build_server(proxy),a,proxy,rest_adapter=RestIngress(None))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("db","targets","audit","audit-key","verify-key","watermark","authority-db"):
        p.add_argument("--"+name,required=True,type=Path)
    p.add_argument("--subject",required=True)
    p.add_argument("--http-port",type=int,default=8766)
    p.add_argument("--allowed-host",action="append",default=[])
    a=p.parse_args()
    a.http_host="127.0.0.1"
    a.tls_cert=a.tls_key=None
    need(0<len(a.subject)<=128,"invalid subject")
    paths=[x.resolve() for x in (a.db,a.audit,a.watermark,a.authority_db)]
    need(len(set(paths))==len(paths),"state paths must be distinct")
    asyncio.run(run(a))

if __name__=="__main__": main()

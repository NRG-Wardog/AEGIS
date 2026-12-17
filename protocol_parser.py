"""Ingress selection and request normalization. No authorization or dispatch."""
from dataclasses import dataclass
from typing import Any
from generic_policy import need,strict_json,validate_values
from http_contract import METHODS,segments,match,decode_arguments,MAX_BODY

@dataclass(frozen=True)
class MCPRequest:
    action: str
    arguments: dict

@dataclass(frozen=True)
class HTTPRequest:
    method: str
    path: str
    query: bytes
    headers: dict
    body: bytes

@dataclass(frozen=True)
class NormalizedRequest:
    action: str
    arguments: dict
    binding: dict

def classify(scope,*,rest=False,all_paths=False):
    path=scope.get("path","")
    need(isinstance(path,str) and path.isascii() and scope.get("raw_path",b"")==path.encode("ascii"),"noncanonical endpoint")
    if path in ("/healthz","/readyz"): return "control"
    if path=="/mcp": return "mcp"
    if rest and (all_paths or path.startswith("/api/")): return "http"
    return "unknown"

def parse_mcp(name,args):
    need(isinstance(name,str),"invalid MCP action")
    need(args is None or isinstance(args,dict),"invalid MCP arguments")
    return MCPRequest(name,{} if args is None else args)

def legacy_body(raw):
    need(bool(raw),"JSON body required")
    result=strict_json(raw.decode("utf-8"))
    need(isinstance(result,dict),"JSON object required")
    return result

def normalized(request,registry,manifest):
    if isinstance(request,MCPRequest):
        action,args=request.action,request.arguments
        need(action in registry["tools"],"unknown action")
        binding=manifest["bindings"][action]
    else:
        need(isinstance(request,HTTPRequest) and request.method in METHODS,"unsupported HTTP method")
        segments(request.path)
        candidates=[]
        for action,b in manifest["bindings"].items():
            c=b.get("http_contract")
            if request.method!=(c["method"] if c else "POST"): continue
            values=match(b["ingress"],request.path)
            if values is not None: candidates.append((action,b,c,values))
        need(len(candidates)==1,"unknown or ambiguous route")
        action,binding,c,values=candidates[0]
        if c:
            if c["body"]:
                body=legacy_body(request.body)
            else:
                need(not request.body,"unexpected body")
                body={}
            args=decode_arguments(c,values,request.query,request.headers,body)
        else:
            need(not request.query,"unexpected query")
            args=legacy_body(request.body)
    validate_values(registry["tools"][action]["args"],args)
    return NormalizedRequest(action,args,binding)

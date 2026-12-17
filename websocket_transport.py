"""A registered-action WebSocket protocol, not a transparent arbitrary tunnel.

Every complete text frame is a new tools/call request and traverses the
same active catalog/admission/dispatch path. Authentication is repeated
for each request so expired or revoked credentials cannot keep a session.
"""
import asyncio
import json
from generic_policy import need,strict_json
from aegis_limits import MAX_WS_MESSAGE_BYTES,WS_IDLE_SECONDS
from auth_providers import CURRENT

def parse(text):
    need(isinstance(text,str) and len(text.encode("utf-8"))<=MAX_WS_MESSAGE_BYTES,"invalid WS message")
    obj=strict_json(text)
    need(isinstance(obj,dict) and set(obj)=={"id","action","arguments"},"invalid WS request envelope")
    need(isinstance(obj["id"],str) and 0<len(obj["id"])<=128 and isinstance(obj["action"],str) and isinstance(obj["arguments"],dict),"invalid WS request")
    return obj

async def handle(scope,receive,send,proxy,authenticate,hosts):
    headers={}
    for k,v in scope.get("headers",[]):headers.setdefault(k,[]).append(v)
    first=await receive()
    if first["type"]!="websocket.connect":return
    host=headers.get(b"host",[])
    allowed=len(host)==1 and any(host[0].decode("ascii",errors="replace")==h or (h.endswith(":*") and host[0].decode("ascii",errors="replace").startswith(h[:-1])) for h in hosts)
    if scope.get("path")!="/ws" or scope.get("raw_path")!=b"/ws" or scope.get("query_string") or headers.get(b"origin") or not allowed:
        return await send({"type":"websocket.close","code":1008})
    try:await authenticate(headers,scope)
    except Exception:return await send({"type":"websocket.close","code":1008})
    await send({"type":"websocket.accept"})
    while True:
        try:event=await asyncio.wait_for(receive(),WS_IDLE_SECONDS)
        except TimeoutError:return await send({"type":"websocket.close","code":1001})
        if event["type"]=="websocket.disconnect":return
        if event["type"]!="websocket.receive" or event.get("bytes") is not None:
            return await send({"type":"websocket.close","code":1003})
        try:
            obj=parse(event.get("text"))
            ident=await authenticate(headers,scope)
        except Exception:return await send({"type":"websocket.close","code":1008})
        marker=CURRENT.set(ident)
        try:
            result=await proxy.call_websocket(obj["action"],obj["arguments"])
            out=json.dumps({"id":obj["id"],"error":bool(result.isError),"content":[c.model_dump(mode="json") for c in result.content]},allow_nan=False)
            if len(out.encode("utf-8"))>MAX_WS_MESSAGE_BYTES:return await send({"type":"websocket.close","code":1009})
            await send({"type":"websocket.send","text":out})
        finally:CURRENT.reset(marker)

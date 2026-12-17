"""HTTP parsing and dispatch. This layer never decides policy."""
import asyncio
import base64
import json
from dataclasses import dataclass
from mcp.types import CallToolResult,TextContent
from starlette.responses import Response,JSONResponse
from generic_policy import need,strict_json
from http_contract import MAX_BODY,METHODS,encode_arguments
from protocol_parser import HTTPRequest

MAX_RESPONSE=2*1024*1024
SAFE_RESPONSE_HEADERS={"content-type","content-language","etag","last-modified"}

@dataclass(frozen=True)
class HTTPResult:
    status: int
    body: bytes
    headers: dict
    def as_mcp(self):
        content_type=self.headers.get("content-type","").split(";")[0].lower()
        if not self.body: payload=None
        elif content_type=="application/json" or content_type.endswith("+json"):
            try: payload=strict_json(self.body.decode("utf-8"))
            except (ValueError,UnicodeError): payload={"base64":base64.b64encode(self.body).decode("ascii")}
        else:
            payload={"base64":base64.b64encode(self.body).decode("ascii"),"content_type":content_type}
        return CallToolResult(isError=not 200<=self.status<300,content=[TextContent(type="text",
            text=json.dumps({"backend_status":self.status,"result":payload},allow_nan=False))])

class HTTPUpstream:
    def __init__(self,contracts,origin,client):
        self.contracts,self.origin,self.client=contracts,origin,client
    async def dispatch(self,name,args):
        c=self.contracts[name]
        path,query,headers,body=encode_arguments(c,args)
        headers={**headers,"Accept":"*/*","Accept-Encoding":"identity"}
        kwargs={"params":query,"headers":headers}
        if body is not None: kwargs["json"]=body
        async with self.client.stream(c["method"],self.origin+path,**kwargs) as r:
            # Redirects, upgrades and informational responses never escape as
            # alternate routes or transport instructions.
            need(200<=r.status_code<=599 and not 300<=r.status_code<400,"unsupported upstream status")
            need(r.headers.get("content-encoding","identity").lower()=="identity","encoded response unsupported")
            data=bytearray()
            async for part in r.aiter_bytes():
                data.extend(part)
                need(len(data)<=MAX_RESPONSE,"upstream body too large")
            safe={k:v for k,v in r.headers.items() if k in SAFE_RESPONSE_HEADERS}
            return HTTPResult(r.status_code,bytes(data),safe)
    async def call_tool(self,name,arguments):
        return (await self.dispatch(name,arguments)).as_mcp()

async def read_body(receive,headers,*,limit=MAX_BODY):
    lengths=headers.get(b"content-length",[])
    transfer=headers.get(b"transfer-encoding",[])
    need(len(lengths)<=1 and len(transfer)<=1 and not (lengths and transfer),"ambiguous framing")
    need(not transfer or transfer==[b"chunked"],"unsupported transfer encoding")
    need(not headers.get(b"content-encoding"),"encoded body unsupported")
    size=None
    if lengths:
        size=int(lengths[0])
        need(0<=size<=limit and lengths[0]==str(size).encode(),"invalid content length")
    data=bytearray()
    async with asyncio.timeout(8):
        while True:
            event=await receive()
            need(event.get("type")=="http.request","disconnected request")
            data.extend(event.get("body",b""))
            need(len(data)<=limit and (size is None or len(data)<=size),"request exceeds size limit")
            if not event.get("more_body",False): break
    need(size is None or len(data)==size,"content length mismatch")
    return bytes(data)

class HTTPIngress:
    all_paths=True
    async def handle(self,scope,receive,send,headers,proxy):
        method=scope.get("method","")
        if method not in METHODS:
            return await JSONResponse({"error":"unsupported HTTP method"},status_code=405)(scope,receive,send)
        try:
            data=await read_body(receive,headers)
            types=headers.get(b"content-type",[])
            need(len(types)<=1,"ambiguous content type")
            if data:
                need(len(types)==1 and types[0].split(b";")[0].strip().lower()==b"application/json","JSON body required")
            request=HTTPRequest(method,scope["path"],scope.get("query_string",b""),headers,data)
        except (ValueError,TypeError,UnicodeError,TimeoutError):
            return await JSONResponse({"error":"invalid HTTP request"},status_code=400)(scope,receive,send)
        result=await proxy.call_http(request)
        if isinstance(result,HTTPResult):
            # A real HTTP origin preserves native status and body. Cookies,
            # redirects, hop-by-hop headers and content encodings are stripped.
            headers={**result.headers,"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-AEGIS-Decision":"allow"}
            return await Response(content=b"" if method=="HEAD" or result.status in (204,205) else result.body,
                status_code=result.status,headers=headers)(scope,receive,send)
        return await JSONResponse(result.payload,status_code=result.status,
            headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                     "X-AEGIS-Decision":getattr(result,"decision","deny")})(scope,receive,send)

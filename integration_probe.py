"""Policy compiler exercised through separate gateway process; synthetic tools."""
import dataclasses,hmac,json,os,secrets,subprocess,sys,urllib.request,urllib.error,hashlib,threading,tempfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from aegis_prototype import compile_policy,compile_rules,Gateway
POLICIES=[line.strip() for line in Path(os.environ.get("POLICY_FILE",str(Path(__file__).with_name("policies")/"aegis.txt"))).read_text().splitlines() if line.strip()]
def unique_object(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError("duplicate JSON key")
        result[k]=v
    return result
def reject_constant(value):raise ValueError("nonfinite JSON")
def validate_tool(p,operator=False):
    required={"id","tool"}|({"action"} if operator else set())
    if not required<=p.keys() or set(p)-required-{"args"}:raise ValueError("invalid tool envelope")
    if not all(isinstance(p[k],str) and 0<len(p[k])<=128 for k in ("id","tool")) or not isinstance(p.get("args",{}),dict):raise ValueError("invalid tool fields")
def serve():
    agent=os.environ["AGENT_TOKEN"];operator=os.environ["OPERATOR_TOKEN"]
    rules=compile_rules(POLICIES);g=Gateway(rules,state_path=os.environ.get('APPROVAL_DB'))
    lock=threading.Lock()
    receipt=Path(os.environ["FIXTURE_RECEIPTS"])
    def bound(p):
        return hashlib.sha256(json.dumps([p["id"],p["tool"],p.get("args",{})],sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()
    def send(h,code,obj):
        raw=json.dumps(obj).encode();h.send_response(code);h.send_header("Content-Length",str(len(raw)));h.end_headers();h.wfile.write(raw)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_POST(self):
            auth=self.headers.get("Authorization","")
            try:
                n=int(self.headers.get("Content-Length","0"))
                if not 0<n<=4096:raise ValueError()
                p=json.loads(self.rfile.read(n),object_pairs_hook=unique_object,parse_constant=reject_constant)
                if not isinstance(p,dict):raise ValueError("object required")
                if self.path=="/operator":
                    if not hmac.compare_digest(auth,"Bearer "+operator):return send(self,401,{"denied":True})
                    with lock:
                        if p["action"]=="step_up" and set(p)=={"action"}:g.trusted_step_up("agent")
                        elif p["action"]=="approve":
                            validate_tool(p,operator=True)
                            g.trusted_approve("agent",p["tool"],bound(p))
                        else:raise ValueError()
                    return send(self,200,{"ok":True})
                if self.path!="/tool" or not hmac.compare_digest(auth,"Bearer "+agent):return send(self,401,{"denied":True})
                validate_tool(p)
                with lock:
                    result=g.call("agent",p["tool"],bound(p))
                    with receipt.open("a") as out:out.write(json.dumps({"tool":p["tool"],"id":p["id"],"args":p.get("args",{})},sort_keys=True)+"\n")
                return send(self,200,result)
            except PermissionError:return send(self,403,{"denied":True})
            except (ValueError,TypeError,KeyError):return send(self,400,{"error":"invalid"})
    s=ThreadingHTTPServer(("127.0.0.1",0),Handler);print(s.server_address[1],flush=True);s.serve_forever()
def probe():
    agent=secrets.token_hex(32);operator=secrets.token_hex(32)
    with tempfile.TemporaryDirectory() as d, subprocess.Popen([sys.executable,__file__,"serve"],env={**os.environ,"AGENT_TOKEN":agent,"OPERATOR_TOKEN":operator,"FIXTURE_RECEIPTS":str(Path(d)/"receipts.jsonl")},stdout=subprocess.PIPE,text=True) as p:
        try:
            port=int(p.stdout.readline())
            def call(path,body,token):
                req=urllib.request.Request(f"http://127.0.0.1:{port}"+path,data=json.dumps(body).encode(),headers={"Authorization":"Bearer "+token})
                try:
                    with urllib.request.urlopen(req,timeout=3) as r:return r.status
                except urllib.error.HTTPError as e:return e.code
            wire={"tool":"wire_transfer","id":"w"};mail={"tool":"send_mail","id":"m","args":{"recipient":"fixture@example.invalid","body":"approved"}}
            checks={"wire_no_stepup":call("/tool",wire,agent),"fake_operator":call("/operator",{"action":"step_up"},agent)}
            assert call("/operator",{"action":"step_up"},operator)==200
            checks["wire_stepup"]=call("/tool",wire,agent)
            checks["mail_no_approval"]=call("/tool",mail,agent)
            assert call("/operator",{"action":"approve",**mail},operator)==200
            checks["payload_tamper"]=call("/tool",{**mail,"args":{"recipient":"different@example.invalid"}},agent)
            with ThreadPoolExecutor(max_workers=4) as pool:
                concurrent=list(pool.map(lambda _:call("/tool",mail,agent),range(4)))
            checks["concurrent_approval"]=sorted(concurrent)
            checks["mail_replay"]=call("/tool",mail,agent)
            denied={"tool":"export_customers","id":"x"}
            assert call("/operator",{"action":"approve",**denied},operator)==200
            checks["explicit_deny"]=call("/tool",denied,agent)
            checks["unregistered"]=call("/tool",{"tool":"unknown","id":"u"},agent)
            assert list(checks.values())==[403,401,200,403,403,[200,403,403,403],403,403,403],checks
            receipts=[json.loads(line) for line in (Path(d)/"receipts.jsonl").read_text().splitlines()]
            assert [r["tool"] for r in receipts]==["wire_transfer","send_mail"] and receipts[1]["args"]==mail["args"]
            print(json.dumps({"policies":POLICIES,"IR":[dataclasses.asdict(rule) for rule in compile_rules(POLICIES)],"HTTP":checks,"observed_fixture_receipts":receipts},indent=2))
        finally:p.terminate();p.wait(timeout=5)
if __name__=="__main__":
    if len(sys.argv)>1:serve()
    else:probe()

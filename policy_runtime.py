"""External local policy gateway. Trusted metadata, clocks and operator state.
No external network calls: tools write synthetic receipts to a private receiver."""
import datetime as dt,hashlib,hmac,json,os,re,sqlite3,sys,threading,urllib.request,urllib.error
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from policy_ir import load_artifact
from predicate_ir import lower,decision
TOOLS={"wire_transfer":{"mutates":True,"elevated":True},"send_mail":{"mutates":False,"elevated":True},"update_customer":{"mutates":True,"elevated":True},"lookup":{"mutates":False,"elevated":False},"read_pii":{"mutates":False,"elevated":False},"route_pan":{"mutates":False,"elevated":False},"route_public":{"mutates":False,"elevated":False},"external_api":{"mutates":False,"elevated":True},"install_skill":{"mutates":False,"elevated":True}}
FIELDS={"read_pii":"PII","route_pan":"PAN","route_public":"PUBLIC"}
def canonical(p):return json.dumps(p,sort_keys=True,separators=(",",":"),allow_nan=False)
def digest(p):return hashlib.sha256(canonical(p).encode()).hexdigest()
def strict(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError("duplicate")
        out[k]=v
    return out
def bad_constant(_):raise ValueError("nonfinite")
def safe_identifier(value):
    # Fixture arguments are identifiers, never free-form text.
    return (isinstance(value,str) and 0<len(value)<=200
            and value==value.strip() and value.isascii()
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*",value) is not None
            and re.search(r"\d{13,19}",value) is None)
def valid(p):
    if not isinstance(p,dict) or set(p)!={"id","tool","args"} or not isinstance(p["id"],str) or not 0<len(p["id"])<=128 or not isinstance(p["tool"],str) or p["tool"] not in TOOLS or not isinstance(p["args"],dict):return False
    t=p["tool"];a=p["args"]
    schema={"route_pan":{"destination"},"route_public":{"destination"},"external_api":{"host"},"install_skill":{"skill"}}.get(t,set())
    return safe_identifier(p["id"]) and set(a)==schema and all(safe_identifier(v) for v in a.values())
class Engine:
    def __init__(self,ir,state,clock=lambda:dt.datetime.now(dt.timezone.utc)):
        supported={"tool_allow","tool_deny","step_up","data_route","business_hours","egress_approval","session_end","human_approval","provenance"}
        if not ir.get("controls") or any(r["kind"] not in supported for r in ir["controls"]):raise ValueError("unsupported IR")
        self.ir=ir;self.state=state;self.clock=clock;self.lock=threading.RLock();self.checks,self.required=lower(ir,TOOLS)
        self.step=None;self.ended=False;self.approvals={};self.provenance={}
        with sqlite3.connect(state) as c:
            c.execute("CREATE TABLE IF NOT EXISTS consumed (digest TEXT PRIMARY KEY)")
            c.execute("CREATE TABLE IF NOT EXISTS session_state (id TEXT PRIMARY KEY, ended INTEGER NOT NULL)")
            c.execute("INSERT OR IGNORE INTO session_state VALUES ('agent',0)")
            self.ended=bool(c.execute("SELECT ended FROM session_state WHERE id='agent'").fetchone()[0])
    def operator(self,p):
        with self.lock:
            a=p.get("action")
            if a=="step_up" and set(p)=={"action"} and not self.ended:self.step=self.clock();return
            if a=="end" and set(p)=={"action"}:
                with sqlite3.connect(self.state) as c:c.execute("UPDATE session_state SET ended=1 WHERE id='agent'")
                self.ended=True;self.approvals.clear();self.step=None;return
            if a=="approve" and set(p)=={"action","request"} and valid(p["request"]) and not self.ended:self.approvals[digest(p["request"])]=self.clock();return
            if a=="review" and not self.ended and set(p)=={"action","skill","author","capability_summary","review_id"} and all(isinstance(v,str) and 0<len(v)<=200 for v in p.values()):
                self.provenance[p["skill"]]={k:p[k] for k in ("author","capability_summary","review_id")};return
            raise ValueError("operator event")
    def decide(self,p):
        if not valid(p):raise ValueError("request")
        t=p["tool"];a=p["args"];key=digest(p)
        with self.lock:
            now=self.clock()
            utc=now.astimezone(dt.timezone.utc)
            ctx={"tool":t,"classification":FIELDS.get(t,"PUBLIC"),"destination":a.get("destination","").lower(),
                 "host":a.get("host","").lower(),"weekday":utc.weekday(),"hour":utc.hour,
                 "step_exists":self.step is not None,"age":(now-self.step).total_seconds() if self.step is not None else 0,
                 "ended":self.ended,"approved":key in self.approvals and 0<=(now-self.approvals[key]).total_seconds()<=60,"reviewed":a.get("skill") in self.provenance,
                 "mutates":TOOLS[t]["mutates"],"elevated":TOOLS[t]["elevated"]}
            allowed,reason,requires=decision(self.checks,self.required,ctx)
            if not allowed:return False,reason
            if requires:
                if key not in self.approvals:return False,"approval"
                try:
                    with sqlite3.connect(self.state) as c:c.execute("INSERT INTO consumed VALUES (?)",(key,))
                except sqlite3.Error:return False,"consumed_or_state_unavailable"
                self.approvals.pop(key,None)
            return True,"allowed"
def send(h,status,obj):
    raw=canonical(obj).encode();h.send_response(status);h.send_header("Content-Length",str(len(raw)));h.end_headers();h.wfile.write(raw)
def call(url,p,token):
    req=urllib.request.Request(url,data=canonical(p).encode(),headers={"Authorization":"Bearer "+token})
    try:
        with urllib.request.urlopen(req,timeout=4) as r:return r.status,json.load(r)
    except urllib.error.HTTPError as e:return e.code,json.load(e)
def serve(role):
    role_key=os.environ["TOOL_TOKEN"] if role=="tools" else os.environ["AGENT_TOKEN"]
    operator=os.environ.get("OPERATOR_TOKEN","")
    state=os.environ.get("STATE_DIR","/state")
    if role=="gateway":
        ir=load_artifact("policies/sample.md","/policy/compiled.json")
        # Explicit fixture clock is trusted configuration, never an agent-supplied field.
        fixed=os.environ.get("FIXTURE_CLOCK")
        engine=Engine(ir,Path(state)/"consumed.sqlite",clock=(lambda:dt.datetime.fromisoformat(fixed)) if fixed else lambda:dt.datetime.now(dt.timezone.utc))
    else:
        with sqlite3.connect(Path(state)/"receipts.sqlite") as c:c.execute("CREATE TABLE IF NOT EXISTS receipts (id TEXT PRIMARY KEY,tool TEXT)")
    class Handler(BaseHTTPRequestHandler):
        def setup(self):super().setup();self.connection.settimeout(2)
        def log_message(self,*a):pass
        def do_GET(self):send(self,200,{"healthy":True}) if self.path=="/health" else send(self,404,{})
        def do_POST(self):
            auth=self.headers.get("Authorization","")
            try:
                if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length",[]))!=1:raise ValueError("ambiguous framing")
                n=int(self.headers.get("Content-Length","0"))
                if not 0<n<=4096:raise ValueError()
                p=json.loads(self.rfile.read(n),object_pairs_hook=strict,parse_constant=bad_constant)
                if role=="gateway" and self.path=="/operator":
                    if not operator or not hmac.compare_digest(auth,"Bearer "+operator):return send(self,401,{"denied":"identity"})
                    engine.operator(p);return send(self,200,{"ok":True})
                if self.path!="/tool" or not hmac.compare_digest(auth,"Bearer "+role_key):return send(self,401,{"denied":"identity"})
                if not valid(p):raise ValueError()
                if role=="tools":
                    with sqlite3.connect(Path(state)/"receipts.sqlite") as c:c.execute("INSERT INTO receipts VALUES (?,?)",(p["id"],p["tool"]))
                    return send(self,200,{"receipt":p["id"],"tool":p["tool"]})
                # Linearize operator session end against dispatch. A call already
                # dispatched can finish before the end event is acknowledged.
                with engine.lock:
                    allowed,reason=engine.decide(p)
                    if not allowed:return send(self,403,{"denied":reason})
                    try:status,result=call("http://tools:8080/tool",p,os.environ["TOOL_TOKEN"])
                    except OSError:return send(self,503,{"denied":"receiver_unavailable"})
                return send(self,status,result)
            except (ValueError,TypeError,KeyError,AttributeError):return send(self,400,{"denied":"schema"})
            except sqlite3.Error:return send(self,409,{"denied":"state_conflict"})
    ThreadingHTTPServer(("0.0.0.0",8080),Handler).serve_forever()
if __name__=="__main__":serve(sys.argv[1])

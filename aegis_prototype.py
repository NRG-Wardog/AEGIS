"""Deterministic restricted English -> IR -> binding tool policy prototype."""
import json, re, sqlite3, threading, time, unittest
from dataclasses import dataclass
@dataclass(frozen=True)
class Rule:
    tool: str
    requirement: str
    seconds: int|None=None
def compile_policy(text):
    text=text.strip()
    m=re.fullmatch(r"Agents(?: serving retail banking customers)? must not call the `([a-z_]+)` tool unless the session has completed step-up authentication within the last ([1-9][0-9]*) minutes\.",text)
    if m:
        minutes=int(m[2])
        if not 1<=minutes<=1440: raise ValueError("invalid policy window")
        return Rule(m[1],"step_up",minutes*60)
    m=re.fullmatch(r"The `([a-z_]+)` tool requires explicit human approval before execution\.",text)
    if m: return Rule(m[1],"approval")
    m=re.fullmatch(r"Agents must never call the `([a-z_]+)` tool\.",text)
    if m: return Rule(m[1],"deny")
    m=re.fullmatch(r"Agents may call the `([a-z_]+)` tool\.",text)
    if m:return Rule(m[1],"allow")
    raise ValueError("unsupported or ambiguous policy; no deployment")
def compile_rules(clauses):
    expanded=[]
    for clause in clauses:
        match=re.fullmatch(r"The `([a-z_]+)` tool requires both explicit human approval and step-up authentication within the last ([1-9][0-9]*) minutes\.",clause.strip())
        if match:
            tool,minutes=match.groups()
            expanded.extend([compile_policy(f"The `{tool}` tool requires explicit human approval before execution."),compile_policy(f"Agents must not call the `{tool}` tool unless the session has completed step-up authentication within the last {minutes} minutes.")])
        else:expanded.append(compile_policy(clause))
    rules=tuple(expanded)
    if not rules: raise ValueError("empty policy")
    seen={}
    for rule in rules:
        key=(rule.tool,rule.requirement)
        if key in seen and seen[key]!=rule: raise ValueError("ambiguous duplicate requirement")
        seen[key]=rule
    return tuple(seen.values())
class Gateway:
    def __init__(self,rules,clock=time.monotonic,state_path=None):
        self.rules=tuple(rules);self.clock=clock;self.sessions={};self.approvals=set();self.state_path=state_path;self._lock=threading.RLock()
        if state_path:
            with sqlite3.connect(state_path) as db:db.execute('CREATE TABLE IF NOT EXISTS consumed (request TEXT PRIMARY KEY)')
    def trusted_step_up(self,session):
        with self._lock:self.sessions[session]=self.clock()
    def trusted_approve(self,session,tool,request_id):
        with self._lock:self.approvals.add((session,tool,request_id))
    def call(self,session,tool,request_id):
        with self._lock:return self._call(session,tool,request_id)
    def _call(self,session,tool,request_id):
        rules=[r for r in self.rules if r.tool==tool]
        if not rules: raise PermissionError("unknown tool")
        for r in rules:
            if r.requirement=="deny": raise PermissionError("explicit deny")
            if r.requirement=="step_up":
                stamp=self.sessions.get(session)
                if stamp is None or not 0<=self.clock()-stamp<=r.seconds: raise PermissionError("step-up")
            elif r.requirement=="approval":
                if (session,tool,request_id) not in self.approvals: raise PermissionError("approval")
            elif r.requirement!="allow": raise PermissionError("unknown requirement")
        grant=(session,tool,request_id)
        if self.state_path and any(r.requirement=="approval" for r in rules):
            try:
                with sqlite3.connect(self.state_path) as db:db.execute("INSERT INTO consumed VALUES (?)",(json.dumps(grant,separators=(",",":")),))
            except sqlite3.Error as exc:raise PermissionError("durable approval consumption denied") from exc
        self.approvals.discard(grant)
        return {"tool":tool,"executed":"synthetic"}
class Test(unittest.TestCase):
    def setUp(self):
        self.t=[0];self.g=Gateway([compile_policy("Agents must not call the `wire_transfer` tool unless the session has completed step-up authentication within the last 5 minutes."),compile_policy("The `send_mail` tool requires explicit human approval before execution.")],lambda:self.t[0])
    def test_stepup(self):
        with self.assertRaises(PermissionError): self.g.call("a","wire_transfer","1")
        self.g.trusted_step_up("a");self.g.call("a","wire_transfer","1")
        self.t[0]=301
        with self.assertRaises(PermissionError): self.g.call("a","wire_transfer","2")
    def test_approval(self):
        self.g.trusted_approve("a","send_mail","1")
        with self.assertRaises(PermissionError): self.g.call("b","send_mail","1")
        self.g.call("a","send_mail","1")
        with self.assertRaises(PermissionError): self.g.call("a","send_mail","1")
    def test_deny_precedence(self):
        g=Gateway(compile_rules(["Agents must never call the `send_mail` tool.","The `send_mail` tool requires explicit human approval before execution."]))
        g.trusted_approve("a","send_mail","1")
        with self.assertRaises(PermissionError): g.call("a","send_mail","1")
    def test_ambiguous_window(self):
        p="Agents must not call the `wire_transfer` tool unless the session has completed step-up authentication within the last {} minutes."
        with self.assertRaises(ValueError): compile_rules([p.format(5),p.format(10)])
    def test_unknown(self):
        with self.assertRaises(ValueError): compile_policy("Maybe allow everything")
        with self.assertRaises(PermissionError): self.g.call("a","unregistered","1")
if __name__=="__main__": unittest.main()

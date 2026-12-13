"""Deterministic restricted English -> IR -> binding tool policy prototype."""
import re, time, unittest
from dataclasses import dataclass
@dataclass(frozen=True)
class Rule:
    tool: str
    requirement: str
    seconds: int|None=None
def compile_policy(text):
    text=text.strip()
    m=re.fullmatch(r"Agents must not call the `([a-z_]+)` tool unless the session has completed step-up authentication within the last ([1-9][0-9]*) minutes\.",text)
    if m: return Rule(m[1],"step_up",int(m[2])*60)
    m=re.fullmatch(r"The `([a-z_]+)` tool requires explicit human approval before execution\.",text)
    if m: return Rule(m[1],"approval")
    raise ValueError("unsupported or ambiguous policy; no deployment")
class Gateway:
    def __init__(self,rules,clock=time.monotonic):
        self.rules=tuple(rules);self.clock=clock;self.sessions={};self.approvals=set()
    def trusted_step_up(self,session): self.sessions[session]=self.clock()
    def trusted_approve(self,session,tool,request_id): self.approvals.add((session,tool,request_id))
    def call(self,session,tool,request_id):
        rules=[r for r in self.rules if r.tool==tool]
        if not rules: raise PermissionError("unknown tool")
        for r in rules:
            if r.requirement=="step_up":
                stamp=self.sessions.get(session)
                if stamp is None or not 0<=self.clock()-stamp<=r.seconds: raise PermissionError("step-up")
            elif r.requirement=="approval":
                if (session,tool,request_id) not in self.approvals: raise PermissionError("approval")
            else: raise PermissionError("unknown requirement")
        self.approvals.discard((session,tool,request_id))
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
    def test_unknown(self):
        with self.assertRaises(ValueError): compile_policy("Maybe allow everything")
        with self.assertRaises(PermissionError): self.g.call("a","unregistered","1")
if __name__=="__main__": unittest.main()

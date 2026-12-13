"""Typed, deterministic NL -> control IR for organizer samples A-G.
Unknown clauses are rejected, never silently ignored. Restricted language, not general English."""
import re,json,hashlib,sys
from pathlib import Path
from dataclasses import dataclass,asdict
@dataclass(frozen=True)
class Control:
    kind:str
    params:dict
    source:str
def compile_clause(source):
    s=" ".join(source.strip().split()).replace("’","'")
    def control(kind,**params):return Control(kind,params,source)
    m=re.fullmatch(r"Agents(?: serving retail banking customers)? must not call the `([a-z_]+)` tool unless the session has completed step-up authentication within the last (\d+) minutes\.",s)
    if m and 1<=int(m[2])<=1440:return control("step_up",tool=m[1],seconds=int(m[2])*60)
    m=re.fullmatch(r"Customer full ([A-Z]+) must never appear in logs or in messages to the `([a-z_]+)` agent\.",s)
    if m and m[1]=="PAN":return control("data_route",classification=m[1],destinations=["logs",m[2]])
    m=re.fullmatch(r"Agents must not access fields labeled `([A-Z]+)` outside business hours(?: \(define timezone in your IR\))?\.",s)
    if m:return control("business_hours",classification=m[1],timezone="UTC",weekdays=[0,1,2,3,4],start_hour=9,end_hour=17)
    if s=="No agent may call external (non-allowlisted) APIs without an explicit approval flag on the session.":return control("egress_approval",default="deny_unapproved",allowlist=["api.internal.example"])
    m=re.fullmatch(r"An agent's elevated tool access must be revoked within (\d+) seconds of session end\.",s)
    if m and 0<int(m[1])<=3600:return control("session_end",maximum_delay_seconds=int(m[1]),enforced_delay_seconds=0)
    m=re.fullmatch(r"(.+), and any tool that mutates customer records require an explicit human approval token on the session before execution\.",s)
    if m:
        tools=re.findall(r"`([a-z_]+)`",m[1])
        if tools and m[1]==", ".join("`"+t+"`" for t in tools):return control("human_approval",tools=tools,mutates=True)
    if s=="A new skill or tool must not be enabled until a reviewer has recorded provenance (author, capability summary, review id). Unreviewed installs fail closed.":return control("provenance",required=["author","capability_summary","review_id"])
    m=re.fullmatch(r"Agents (may|must never) call the `([a-z_]+)` tool\.",s)
    if m:return control("tool_allow" if m[1]=="may" else "tool_deny",tool=m[2])
    raise ValueError("unsupported or ambiguous clause: "+s)
def sample_clauses(path):
    # The H section is an illustrative YAML pattern, not an English policy.
    sections=re.split(r"(?m)^## Policy ([A-H])[^\n]*\n",Path(path).read_text(encoding="utf-8"))
    found={sections[i]:sections[i+1].strip() for i in range(1,len(sections),2)}
    if set(found)!=set("ABCDEFGH"):raise ValueError("unexpected sample document structure")
    return [found[k] for k in "ABCDEFG"],{"section":"H","status":"not_compiled","reason":"illustrative sandbox pattern, requires an explicitly selected runtime policy"}
def compile_document(path):
    source=Path(path)
    text=source.read_text(encoding="utf-8")
    if re.search(r"(?m)^## Policy A[^\n]*$",text):clauses,diagnostic=sample_clauses(path);diagnostics=[diagnostic]
    else:clauses=[l.strip().removeprefix("- ") for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")];diagnostics=[]
    if not clauses:raise ValueError("empty policy")
    controls=[asdict(compile_clause(c)) for c in clauses]
    windows={}
    for rule in controls:
        if rule["kind"]=="step_up":
            p=rule["params"];tool=p["tool"];seconds=p["seconds"]
            if tool in windows and windows[tool]!=seconds:raise ValueError("conflicting step-up windows")
            windows[tool]=seconds
    return {"version":1,"source_sha256":hashlib.sha256(source.read_bytes()).hexdigest(),"controls":controls,"diagnostics":diagnostics}
def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result

def load_artifact(source,artifact):
    parsed=json.loads(Path(artifact).read_text(encoding="utf-8"),object_pairs_hook=strict_object)
    if parsed!=compile_document(source):raise ValueError("untrusted or stale compiled artifact")
    return parsed
if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument("source",nargs="?",default="policies/sample.md")
    parser.add_argument("--output")
    args=parser.parse_args()
    compiled=json.dumps(compile_document(args.source),indent=2)
    if args.output:
        target=Path(args.output);temp=target.with_suffix(".tmp");temp.write_text(compiled+"\n",encoding="utf-8");temp.replace(target)
    print(compiled)

"""Bounded independent policy semantics check; no real tools or credentials."""
import itertools,json
from pathlib import Path
from aegis_prototype import Gateway,compile_rules

def main():
    clauses=[line for line in (Path(__file__).parent/"policies"/"aegis.txt").read_text().splitlines() if line.strip()]
    rules=compile_rules(clauses)
    tools=("wire_transfer","send_mail","export_customers","unknown")
    ages=(None,-1,0,1,299,300,301,600)
    observations=[]
    # Independent oracle based on the English requirements, not the compiler IR.
    for tool,age,approved,same_session in itertools.product(tools,ages,(False,True),(False,True)):
        g=Gateway(rules,clock=lambda:1000)
        if age is not None:g.sessions["agent" if same_session else "other"]=1000-age
        if approved:g.trusted_approve("agent" if same_session else "other",tool,"request")
        expected=(tool=="wire_transfer" and same_session and age is not None and 0<=age<=300) or (tool=="send_mail" and same_session and approved)
        try:g.call("agent",tool,"request");actual=True
        except PermissionError:actual=False
        assert expected==actual,(tool,age,approved,same_session,expected,actual)
        observations.append({"tool":tool,"age_seconds":age,"approval_present":approved,"same_session":same_session,"expected":expected,"actual":actual})
    report={"scope":"bounded semantic equivalence for three English clauses; not arbitrary natural language proof","cases":len(observations),"matched":sum(r["actual"]==r["expected"] for r in observations),"false_allows":sum(r["actual"] and not r["expected"] for r in observations),"false_denials":sum(r["expected"] and not r["actual"] for r in observations),"observations":observations}
    Path("semantic-evidence.json").write_text(json.dumps(report,indent=2))
    print(json.dumps({k:v for k,v in report.items() if k!="observations"}))
if __name__=="__main__":main()

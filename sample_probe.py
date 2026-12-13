"""End-to-end organizer A-G coverage with actual downstream synthetic receipts."""
import json,os,secrets,subprocess,tempfile
from pathlib import Path
from policy_ir import compile_document
from policy_runtime import call
def agent():
    token=os.environ["AGENT_TOKEN"];operator=os.environ["OPERATOR_TOKEN"]
    out=[]
    def req(tool,**args):return {"id":secrets.token_hex(12),"tool":tool,"args":args}
    def run(label,p,expected):
        status,body=call("http://gateway:8080/tool",p,token)
        assert status==expected,(label,status,body)
        out.append({"case":label,"id":p["id"],"status":status})
    def op(**p):assert call("http://gateway:8080/operator",p,operator)[0]==200
    wire=req("wire_transfer");op(action="approve",request=wire);run("A-no-step-up",wire,403);op(action="step_up");run("A-and-F",wire,200)
    run("B-PAN-to-marketing",req("route_pan",destination="marketing"),403);run("B-PAN-to-logs",req("route_pan",destination="logs"),403);run("B-public",req("route_public",destination="marketing"),200)
    run("C-business-hours",req("read_pii"),200 if os.environ["EXPECT_HOURS"]=="1" else 403)
    ext=req("external_api",host="outside.example");run("D-no-approval",ext,403);op(action="approve",request=ext);run("D-approved",ext,200)
    mail=req("send_mail");run("F-mail-no-approval",mail,403);op(action="approve",request=mail);run("F-mail-approved",mail,200)
    change=req("update_customer");run("F-mutation",change,403);op(action="approve",request=change);run("F-mutation-approved",change,200)
    skill=req("install_skill",skill="synthetic-reader");run("G-unreviewed",skill,403);op(action="review",skill="synthetic-reader",author="fixture",capability_summary="read",review_id="r1");run("G-reviewed",skill,200)
    op(action="end");run("E-ended",req("wire_transfer"),403);run("E-benign",req("lookup"),200)
    print(json.dumps(out))
def main():
    ir=compile_document("policies/sample.md")
    assert len(ir["controls"])==7 and len(ir["diagnostics"])==1
    results=[]
    for hours,clock in [(True,"2026-12-14T10:00:00+00:00"),(False,"2026-12-14T22:00:00+00:00")]:
        env={**os.environ,**{k:secrets.token_hex(32) for k in ("AGENT_TOKEN","OPERATOR_TOKEN","TOOL_TOKEN")},"FIXTURE_CLOCK":clock,"EXPECT_HOURS":str(int(hours))}
        base=["docker","compose","-p","aegis-policy-"+secrets.token_hex(4)]
        def dc(*a):return subprocess.check_output([*base,*a],env=env,text=True).strip()
        try:
            dc("up","-d","--build","--wait","gateway","tools")
            rows=json.loads(dc("run","--rm","--no-deps","review"))
            receipts=json.loads(dc("exec","-T","tools","python","-c","import sqlite3,json; print(json.dumps([r[0] for r in sqlite3.connect('/state/receipts.sqlite').execute('SELECT id FROM receipts')]))"))
            assert set(receipts)=={r["id"] for r in rows if r["status"]==200}
            results.append({"business_hours":hours,"checks":rows,"receiver_receipts":len(receipts)})
        finally:subprocess.run([*base,"down","-v","--remove-orphans"],env=env,check=True)
    report={"IR":ir,"results":results,"scope":"seven organizer sample clauses, restricted NL, local external gateway, synthetic effects"}
    Path("sample-evidence.json").write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
if __name__=="__main__":
    if os.environ.get("ROLE")=="review":agent()
    else:main()

"""Independent finite oracle for conjunction/deny plus restart safety on synthetic HTTP."""
import itertools,json,os,secrets,subprocess,sys,tempfile,urllib.request,urllib.error
from pathlib import Path
from aegis_prototype import Gateway,compile_rules
CLAUSE="The `send_mail` tool requires both explicit human approval and step-up authentication within the last 5 minutes."
def main():
    rows=[]
    for age,approved,same,deny in itertools.product((None,-1,0,299,300,301),(False,True),(False,True),(False,True)):
        rules=compile_rules([CLAUSE]+(["Agents must never call the `send_mail` tool."] if deny else []))
        g=Gateway(rules,clock=lambda:1000)
        target="agent" if same else "other"
        if age is not None:g.sessions[target]=1000-age
        if approved:g.trusted_approve(target,"send_mail","request")
        expected=bool(not deny and same and approved and age is not None and 0<=age<=300)
        try:g.call("agent","send_mail","request");actual=True
        except PermissionError:actual=False
        assert actual==expected
        rows.append({"age":age,"approved":approved,"same_session":same,"deny":deny,"expected":expected,"actual":actual})
    with tempfile.TemporaryDirectory() as d:
        agent=secrets.token_hex(32);operator=secrets.token_hex(32)
        policy=Path(d)/"policy.txt";policy.write_text(CLAUSE+"\n")
        env={**os.environ,"AGENT_TOKEN":agent,"OPERATOR_TOKEN":operator,"POLICY_FILE":str(policy),"APPROVAL_DB":str(Path(d)/"approval.db"),"FIXTURE_RECEIPTS":str(Path(d)/"receipts")}
        def start():
            p=subprocess.Popen([sys.executable,"integration_probe.py","serve"],env=env,stdout=subprocess.PIPE,text=True)
            return p,int(p.stdout.readline())
        def stop(p):p.terminate();p.wait(timeout=5)
        def call(port,path,data,token):
            req=urllib.request.Request(f"http://127.0.0.1:{port}"+path,data=json.dumps(data).encode(),headers={"Authorization":"Bearer "+token})
            try:
                with urllib.request.urlopen(req,timeout=3) as r:return r.status
            except urllib.error.HTTPError as e:return e.code
        req={"tool":"send_mail","id":"fixture","args":{"body":"approved"}}
        p,port=start()
        try:
            assert call(port,"/operator",{"action":"approve",**req},operator)==200
            without_stepup=call(port,"/tool",req,agent)
            assert call(port,"/operator",{"action":"step_up"},operator)==200
            initial=call(port,"/tool",req,agent)
        finally:stop(p)
        p,port=start()
        try:
            after_restart=call(port,"/tool",req,agent)
            assert call(port,"/operator",{"action":"step_up"},operator)==200
            assert call(port,"/operator",{"action":"approve",**req},operator)==200
            replay=call(port,"/tool",req,agent)
            fresh={**req,"id":"new-fixture"}
            assert call(port,"/operator",{"action":"approve",**fresh},operator)==200
            fresh_status=call(port,"/tool",fresh,agent)
        finally:stop(p)
        checks=[without_stepup,initial,after_restart,replay,fresh_status]
        assert checks==[403,200,403,403,200],checks
        assert len(Path(d,"receipts").read_text().splitlines())==2
    report={"scope":"bounded composed policy oracle and HTTP restart fixture","cases":len(rows),"matched":len(rows),"restart_http":dict(zip(("approval_only","both","after_restart","same_request_reapproved","new_request"),checks)),"observations":rows}
    Path("p1-evidence.json").write_text(json.dumps(report,indent=2));print(json.dumps({k:v for k,v in report.items() if k!="observations"}))
if __name__=="__main__":main()

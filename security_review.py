"""Separate black-box acceptance review; disposable localhost fixtures only.
Written against public HTTP behavior, not imported enforcement functions.
"""
import json,os,secrets,subprocess,sys,tempfile,urllib.request,urllib.error
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
def main(tmp):
    agent=secrets.token_hex(32)
    operator=secrets.token_hex(32)
    env={"AGENT_TOKEN":agent,"OPERATOR_TOKEN":operator,"FIXTURE_RECEIPTS":str(Path(tmp)/"receipts.jsonl")}
    args=["serve"]
    p=subprocess.Popen([sys.executable,"integration_probe.py",*args],env={**os.environ,**env},stdout=subprocess.PIPE,text=True)
    try:
        port=int(p.stdout.readline())
        def raw(path,token,body=None):
            req=urllib.request.Request(f"http://127.0.0.1:{port}"+path,data=body,headers={"Authorization":"Bearer "+token})
            try:
                with urllib.request.urlopen(req,timeout=5) as res:return res.status,json.load(res)
            except urllib.error.HTTPError as e:return e.code,json.load(e)
        def call(path,token,body):return raw(path,token,json.dumps(body).encode())
        def get(path,token):return raw(path,token)[0]
        observed={}
        def check(name,actual,expected):
            observed[name]={"actual":actual,"expected":expected,"pass":actual==expected}
            assert actual==expected,(name,actual,expected)
        check("malformed_json",raw("/tool",agent,b'{')[0],400)
        check("duplicate_key",raw("/tool",agent,b'{"tool":"send_mail","tool":"wire_transfer","id":"x"}')[0],400)
        check("nonfinite_json",raw("/tool",agent,b'{"tool":"send_mail","id":"x","args":{"v":NaN}}')[0],400)
        check("non_object_args",call("/tool",agent,{"tool":"send_mail","id":"x","args":[]})[0],400)
        check("unknown_envelope_field",call("/tool",agent,{"tool":"send_mail","id":"x","session":"other"})[0],400)
        check("forged_operator",call("/operator",agent,{"action":"step_up"})[0],401)
        check("step_up",call("/operator",operator,{"action":"step_up"})[0],200)
        check("allowed_wire",call("/tool",agent,{"tool":"wire_transfer","id":"w"})[0],200)
        check("only_one_receipt",len((Path(tmp)/"receipts.jsonl").read_text().splitlines()),1)
        report={"scope":"separate black-box self-review; not independent third-party certification","passed":len(observed),"cases":observed}
        Path("security-review-evidence.json").write_text(json.dumps(report,indent=2))
        print(json.dumps(report,indent=2))
    finally:
        p.terminate();p.wait(timeout=5)
if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:main(tmp)

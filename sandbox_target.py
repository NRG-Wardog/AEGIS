"""Restricted NL compiler and a broker-enforced sandbox-shaped target.
Local capabilities only. This is not an OS sandbox or OpenShell integration."""
import json,re,sys,hashlib
from pathlib import Path
def compile_boundary(source):
    source=" ".join(source.split())
    match=re.fullmatch(r"Allow reading (/[a-z/]+) and writing (/[a-z/]+); allow process (python); allow (GET|POST) to (api\.internal\.example|inference\.local); deny provider keys in agents; require human approval for (send_mail|wire_transfer)\.",source)
    if not match:raise ValueError("unsupported sandbox intent")
    read,write,process,method,host,tool=match.groups()
    if read!="/workspace/in" or write!="/workspace/out":raise ValueError("paths outside local fixture")
    return {"version":1,"source_sha256":hashlib.sha256(source.encode()).hexdigest(),
            "sandbox":{"filesystem":{"read":[read],"write":[write]},
                       "processes":{"allow":[process]},
                       "egress":{"default":"deny","allow":[{"host":host,"methods":[method]}]},
                       "credentials":{"provider_keys_in_agent":False},
                       "approvals":{"require_human":[tool]}}}
def authorize(artifact,action,*,approved=False):
    p=artifact["sandbox"]
    kind=action.get("kind")
    if kind in ("read","write"):
        # Only single file names under the configured roots. No symlinks,
        # raw filesystem paths, traversal or arbitrary OS operation.
        if set(action)!={"kind","path"} or not isinstance(action["path"],str):return False
        return any(re.fullmatch(re.escape(root)+r"/[a-zA-Z0-9_-]+\.txt",action["path"]) for root in p["filesystem"][kind])
    if kind=="process":return set(action)=={"kind","name"} and action["name"] in p["processes"]["allow"]
    if kind=="egress":return set(action)=={"kind","host","method"} and any(action["host"]==r["host"] and action["method"] in r["methods"] for r in p["egress"]["allow"])
    if kind=="credential":return False
    if kind=="tool":return set(action)=={"kind","name"} and action["name"] in p["approvals"]["require_human"] and approved
    return False
class LocalBroker:
    """Fixed synthetic operations, no arbitrary commands, URLs or paths."""
    def __init__(self,artifact,root):
        self.artifact=artifact;self.root=Path(root);self.root.mkdir(exist_ok=True)
        self.input=self.root/"in";self.output=self.root/"out"
        self.input.mkdir(exist_ok=True);self.output.mkdir(exist_ok=True)
        (self.input/"guide.txt").write_text("public fixture")
        self.receipts=[]
    def execute(self,action,*,approved=False):
        if not authorize(self.artifact,action,approved=approved):raise PermissionError("boundary denied")
        kind=action["kind"];result={"ok":True}
        if kind in ("read","write"):
            directory=self.input if kind=="read" else self.output
            # Fixture root is trusted and never mounted into the untrusted agent.
            target=directory/action["path"].rsplit("/",1)[1]
            if target.is_symlink():raise PermissionError("symlink")
            if kind=="read":result["text"]=target.read_text()
            else:
                with target.open("x") as f:f.write("synthetic write")
        elif kind=="process":
            import subprocess
            result["stdout"]=subprocess.check_output([sys.executable,"-I","-c","print('fixture process')"],text=True,timeout=3).strip()
        elif kind=="egress":result["receipt"]="synthetic local host/method receipt"
        elif kind=="tool":result["receipt"]="synthetic approved tool"
        self.receipts.append(dict(action));return result
if __name__=="__main__":print(json.dumps(compile_boundary(Path(sys.argv[1]).read_text()),indent=2))

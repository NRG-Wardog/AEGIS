"""Versioned generic policy bundles; no legacy fallback."""
import datetime as dt
import hashlib
import json
import sqlite3
import threading
from contextlib import closing, contextmanager, ExitStack
from pathlib import Path
from action_registry import canonical, sha
from generic_policy import validate_rule, need, decide
from policy_store import active_snapshot
from policy_custody import active_revision, assert_revision, create_signature_table, sign_revision, verify_revision, StaleReview

def publish(path,document,result,registry,examples,expectations,*,expected_version=None,signer=None,author="local-operator"):
    from generic_smt import verify
    from policy_scenarios import check_expectations
    need(result["document_status"]=="ready" and result["rules"],"incomplete policy")
    need(not any(f["severity"]=="error" for f in result["policy_findings"]),"unresolved findings")
    rules=[]
    for item in result["rules"]:
        r=item["result"]
        need(r["status"]=="ok" and r["ir"]["kind"]=="generic" and r["ir"]["source"]==item["source"]
             and item["source"] in document,"invalid source or rule")
        rules.append((item["id"],validate_rule(r["ir"]["params"],registry)))
    need(len({rid for rid,_ in rules})==len(rules),"duplicate rule ID")
    findings=verify(registry,rules)
    need(not any(f["severity"]=="error" for f in findings),"formal verification failed")
    need(bool(examples) and not check_expectations(examples,expectations),"scenario review failed")
    for e in examples:
        f=e["fixture"]
        allowed,_=decide(registry,rules,f["action"],f["args"],f["context"])
        need(e["outcome"]==("ALLOW" if allowed else "DENY"),"scenario mismatch")
    need(isinstance(author,str) and 0<len(author)<=128,"invalid author")
    payload={"schema":2,"author":author,"registry_sha256":sha(registry),"source_sha256":hashlib.sha256(document.encode()).hexdigest(),
             "document":document,"rules":rules,"findings":findings,"ignored":result["ignored"],
             "scenario_review":{"examples":examples,"expectations":expectations}}
    path=Path(path).resolve()
    path.parent.mkdir(parents=True,exist_ok=True)
    with closing(sqlite3.connect(path,timeout=5)) as db:
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript("""CREATE TABLE IF NOT EXISTS policy_versions
          (id INTEGER PRIMARY KEY,payload TEXT NOT NULL,digest TEXT NOT NULL,confirmed_at TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS active_policy
          (slot INTEGER PRIMARY KEY CHECK(slot=1),version_id INTEGER NOT NULL REFERENCES policy_versions(id));""")
        with db:
            db.execute("BEGIN IMMEDIATE")
            assert_revision(db,expected_version)
            parent=active_revision(db)
            create_signature_table(db)
            version=db.execute("INSERT INTO policy_versions(payload,digest,confirmed_at) VALUES(?,?,?)",
                (canonical(payload),sha(payload),dt.datetime.now(dt.timezone.utc).isoformat())).lastrowid
            sign_revision(db,version,sha(payload),parent,signer)
            db.execute("INSERT INTO active_policy VALUES(1,?) ON CONFLICT(slot) DO UPDATE SET version_id=excluded.version_id",(version,))
    return version

def previous_rules(path, registry, expected_version, verifier=None):
    if expected_version==0:
        return []
    with active_snapshot(path,signed=verifier is not None) as row:
        if row[0]!=expected_version:
            raise StaleReview("Policy changed during compilation; recompile.")
        verify_revision(row,verifier)
        payload=json.loads(row[1])
        need(sha(payload)==row[2],"invalid previous policy")
        if payload.get("schema")!=2 or payload.get("registry_sha256")!=sha(registry):
            # Different schemas cannot be compared soundly in the current language.
            return None
        rules=payload["rules"]
        for _,r in rules: validate_rule(r,registry)
        return rules

class GenericLive:
    def __init__(self,path,*,verifier=None,watermark=None):
        self.path=path
        self.verifier=verifier
        self.watermark=watermark
        self._lock=threading.Lock()
        self._row=None
        self._rules=None
    @contextmanager
    def admission(self,registry):
        with active_snapshot(self.path,signed=self.verifier is not None) as row:
            with self._lock:
                version,raw,digest=row[:3]
                need(type(version) is int and version>0,"invalid version")
                if self._row is not None:
                    need(version>=self._row[0] and (version!=self._row[0] or row==self._row),
                         "policy rollback or in-place modification")
                if row!=self._row:
                    verify_revision(row,self.verifier)
                    payload=json.loads(raw)
                    need(payload["schema"]==2 and sha(payload)==digest,"invalid bundle")
                    need(payload["registry_sha256"]==sha(registry),"registry mismatch")
                    need(hashlib.sha256(payload["document"].encode()).hexdigest()==payload["source_sha256"],"source digest mismatch")
                    rules=payload["rules"]
                    need(bool(rules) and len({rid for rid,_ in rules})==len(rules),"invalid rules")
                    need(not any(f["severity"]=="error" for f in payload["findings"]),"unverified bundle")
                    for _,r in rules: validate_rule(r,registry)
                    self._rules=rules
                    self._row=row
                    self._registry_digest=payload["registry_sha256"]
                need(self._registry_digest==sha(registry),"registry mismatch")
                if self.watermark is not None:
                    self.watermark.observe(version,digest)
                rules=self._rules
            yield version,rules

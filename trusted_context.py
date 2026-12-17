"""Declarative trusted-context providers with explicit value types.

No request field or unverified token claim becomes a trusted context field.
State-derived counts are sampled while the Operations admission transaction
serializes authorization and audit recording.
"""
import datetime as dt
import sqlite3
import time
import os
import re
from pathlib import Path
from contextlib import closing
from action_registry import canonical
from auth_providers import CURRENT
from generic_policy import need,strict_json,validate_values
from schema_tree import OPTIONAL

TYPES={"subject":"string","request_approved":"boolean","role":"string","auth_method":"string",
       "source_ip":"string","transport":"string","utc_hour":"integer","utc_weekday":"integer",
       "epoch_seconds":"integer","argument_bytes":"integer","calls_last_60s":"integer",
       "subject_calls_last_60s":"integer","session_age_seconds":"integer",
       "utc_minute_of_day":"integer","files_clean":"boolean","file_count":"integer","file_bytes":"integer","external":"object","external_live":"object"}
WINDOW=re.compile(r"(subject_)?calls_last_([1-9][0-9]{0,5})s")

def kind(name):
    m=WINDOW.fullmatch(name)
    if m and int(m.group(2))<=86400:return "integer"
    return TYPES.get(name)

def validate_context_schema(fields):
    need(all(kind(k) is not None for k in fields),"unknown trusted context provider")
    for k,s in fields.items():
        need(s["type"]==kind(k) and not s.get("nullable"),"wrong trusted context type")
        if k in ("subject","request_approved"):need(not s.get(OPTIONAL),"identity and approval cannot be optional")
    return fields

def external(subject):
    # Operator-owned, atomic snapshot from an identity/resource service.
    # Never read agent-supplied paths, claims or arbitrary URLs.
    path=os.environ.get("AEGIS_CONTEXT_FILE")
    if not path:return None
    need(Path(path).is_absolute(),"absolute external context path required")
    with Path(path).open(encoding="utf-8") as f:raw=f.read(1024*1024+1)
    need(len(raw)<=1024*1024,"external context exceeds budget")
    doc=strict_json(raw)
    need(isinstance(doc,dict) and set(doc)=={"format","expires_at","subjects"} and doc["format"]=="aegis-context-v1","invalid external context")
    need(type(doc["expires_at"]) is int and doc["expires_at"]>time.time(),"external context expired")
    need(isinstance(doc["subjects"],dict),"invalid context subjects")
    return doc["subjects"].get(subject)

def resolve(fields,subject,action,args,audit,transport,*,measured=None):
    validate_context_schema(fields)
    ident=CURRENT.get()
    now=dt.datetime.fromtimestamp(audit.clock_seconds(),dt.timezone.utc) if hasattr(audit,"clock_seconds") else dt.datetime.now(dt.timezone.utc)
    out={}
    measured=measured or {}
    def live_facts():
        data=measured.get("external_live")
        if data is None:return None
        from action_registry import sha
        need(data["subject"]==subject and data["action"]==action and data["request_sha256"]==sha({"subject":subject,"action":action,"args":args}) and data["expires_at"]>time.time(),"stale or mismatched live context")
        return data["facts"]
    providers={
        "subject":lambda:subject,"role":lambda:ident.role if ident else None,
        "auth_method":lambda:ident.method if ident else None,"source_ip":lambda:ident.source_ip if ident else None,
        "transport":lambda:transport,"utc_hour":lambda:now.hour,"utc_weekday":lambda:now.weekday(),
        "utc_minute_of_day":lambda:now.hour*60+now.minute,"external":lambda:external(subject),"external_live":live_facts,
        "files_clean":lambda:measured.get("files_clean"),"file_count":lambda:measured.get("file_count"),"file_bytes":lambda:measured.get("file_bytes"),
        "epoch_seconds":lambda:int(now.timestamp()),"argument_bytes":lambda:len(canonical(args).encode("utf-8")),
        "session_age_seconds":lambda:int(now.timestamp())-ident.issued_at if ident and ident.issued_at is not None else None}
    def recent(per_action,seconds=60):
        need(audit is not None,"audit required for stateful policy")
        if hasattr(audit,"recent"):return audit.recent(subject,action if per_action else None,seconds)
        with closing(sqlite3.connect(audit.path,timeout=3)) as db:
            q="SELECT COUNT(*) FROM decisions WHERE subject=? AND outcome='ALLOW' AND time_ns>=?"
            vals=(subject,time.time_ns()-seconds*1_000_000_000)
            if per_action:q+=" AND action=?";vals+=(action,)
            return db.execute(q,vals).fetchone()[0]
    providers["calls_last_60s"]=lambda:recent(True)
    providers["subject_calls_last_60s"]=lambda:recent(False)
    for k,s in fields.items():
        if k=="request_approved":continue
        window=WINDOW.fullmatch(k)
        v=recent(not window.group(1),int(window.group(2))) if window else providers[k]()
        if v is None:
            need(s.get(OPTIONAL),"trusted context unavailable: "+k)
        else:out[k]=v
    return out

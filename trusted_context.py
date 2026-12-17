"""Declarative trusted-context providers with explicit value types.

No request field or unverified token claim becomes a trusted context field.
State-derived counts are sampled while the Operations admission transaction
serializes authorization and audit recording.
"""
import datetime as dt
import sqlite3
import time
from contextlib import closing
from action_registry import canonical
from auth_providers import CURRENT
from generic_policy import need
from schema_tree import OPTIONAL

TYPES={"subject":"string","request_approved":"boolean","role":"string","auth_method":"string",
       "source_ip":"string","transport":"string","utc_hour":"integer","utc_weekday":"integer",
       "epoch_seconds":"integer","argument_bytes":"integer","calls_last_60s":"integer",
       "subject_calls_last_60s":"integer","session_age_seconds":"integer"}

def validate_context_schema(fields):
    need(set(fields)<=set(TYPES),"unknown trusted context provider")
    for k,s in fields.items():
        need(s["type"]==TYPES[k] and not s.get("nullable"),"wrong trusted context type")
        if k in ("subject","request_approved"):need(not s.get(OPTIONAL),"identity and approval cannot be optional")
    return fields

def resolve(fields,subject,action,args,audit,transport):
    validate_context_schema(fields)
    ident=CURRENT.get()
    now=dt.datetime.now(dt.timezone.utc)
    out={}
    providers={
        "subject":lambda:subject,"role":lambda:ident.role if ident else None,
        "auth_method":lambda:ident.method if ident else None,"source_ip":lambda:ident.source_ip if ident else None,
        "transport":lambda:transport,"utc_hour":lambda:now.hour,"utc_weekday":lambda:now.weekday(),
        "epoch_seconds":lambda:int(now.timestamp()),"argument_bytes":lambda:len(canonical(args).encode("utf-8")),
        "session_age_seconds":lambda:int(now.timestamp())-ident.issued_at if ident and ident.issued_at is not None else None}
    def recent(per_action):
        need(audit is not None,"audit required for stateful policy")
        with closing(sqlite3.connect(audit.path,timeout=3)) as db:
            q="SELECT COUNT(*) FROM decisions WHERE subject=? AND outcome='ALLOW' AND time_ns>=?"
            vals=(subject,time.time_ns()-60_000_000_000)
            if per_action:q+=" AND action=?";vals+=(action,)
            return db.execute(q,vals).fetchone()[0]
    providers["calls_last_60s"]=lambda:recent(True)
    providers["subject_calls_last_60s"]=lambda:recent(False)
    for k,s in fields.items():
        if k=="request_approved":continue
        v=providers[k]()
        if v is None:
            need(s.get(OPTIONAL),"trusted context unavailable: "+k)
        else:out[k]=v
    return out

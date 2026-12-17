"""Canonical source partition for the generic language and publication boundary."""
import re

# A normative heading is not metadata. It must be interpreted or rewritten.
NORMATIVE=re.compile(r"\b(?:allow|deny|require|allow_only|must|may|can|cannot|shall|never|only|forbid|prohibit|permit|restrict|should|no)\b",re.I)
HEADING=re.compile(r"#{1,6}\s+(.+)")
BULLET=re.compile(r"^(?:[-*•]|\d+[.)])\s+")

def partition(document):
    if not isinstance(document,str) or not document.strip():
        raise ValueError("empty policy")
    clauses,ignored=[],[]
    for raw in document.splitlines():
        line=raw.strip()
        if not line:
            continue
        heading=HEADING.fullmatch(line)
        if heading:
            if not NORMATIVE.search(heading[1]):
                ignored.append({"text":line,"reason":"Markdown heading; review before confirming"})
                continue
            line=heading[1]
        line=BULLET.sub("",line)
        if not line.strip():
            raise ValueError("empty policy clause")
        clauses.append(line)
    return clauses,ignored

def check_coverage(document,result):
    clauses,ignored=partition(document)
    rules=result.get("rules",[])
    expected=[("r"+str(i),text) for i,text in enumerate(clauses,1)]
    actual=[(r["id"],r["source"]) for r in rules]
    if not expected or actual!=expected or result.get("ignored")!=ignored:
        raise ValueError("source coverage mismatch; every policy clause must be reviewed")

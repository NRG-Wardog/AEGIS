"""Canonical source partition for the generic language and publication boundary."""
import re

# A normative heading is not metadata. It must be interpreted or rewritten.
NORMATIVE=re.compile(r"\b(?:allow(?:ed)?|den(?:y|ied)|require[sd]?|allow_only|must|may|can|cannot|shall|never|only|forbid(?:den)?|prohibit(?:ed)?|permit(?:ted)?|restrict(?:ed)?|should|no)\b",re.I)
HEADING=re.compile(r"#{1,6}\s+(.+)")
BULLET=re.compile(r"^(?:[-*•]|\d+[.)])\s+")
# The normative lexicon is English. Text in another script is never silently
# dropped: it becomes a clause that the compiler must interpret or clarify.
NON_LATIN=re.compile(r"[\u0590-\u05FF\u0400-\u04FF\u0600-\u06FF\u4E00-\u9FFF]")
ABBREVIATIONS={"e.g.","i.e.","etc.","vs.","mr.","mrs.","ms.","dr.","no.","approx.","fig.","cf.","resp."}

def sentences(text):
    """Split prose into sentences without breaking decimals or abbreviations.

    A false split only creates an extra clause that must still be reviewed; it
    can never silently drop or merge normative text.
    """
    out=[];start=0;i=0
    while i<len(text):
        if text[i] not in ".!?": i+=1; continue
        j=i+1
        while j<len(text) and text[j] in " \t": j+=1
        # Punctuation only ends a sentence when whitespace (or the end)
        # follows: this keeps !=, decimals and e.g. intact.
        if j==i+1 and j<len(text):
            i+=1; continue
        if j<len(text):
            nxt=text[j]
            if nxt.islower() or nxt in ",;)":
                i+=1; continue
            if text[i]=="." and i>0 and text[i-1].isdigit() and nxt.isdigit():
                i+=1; continue
            token=text[start:i+1].split()[-1].lower().strip("(\"'") if text[start:i+1].split() else ""
            if token in ABBREVIATIONS:
                i+=1; continue
        piece=text[start:j].strip()
        if piece: out.append(piece)
        start=j;i=j
    tail=text[start:].strip()
    if tail: out.append(tail)
    return out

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
        # A paragraph may contain several normative sentences. Each becomes
        # its own source-bound clause; descriptive prose is recorded, never
        # silently dropped.
        for sentence in sentences(line):
            if NORMATIVE.search(sentence) or NON_LATIN.search(sentence): clauses.append(sentence)
            else: ignored.append({"text":sentence,"reason":"descriptive sentence; not a normative clause"})
    return clauses,ignored

def check_coverage(document,result):
    clauses,ignored=partition(document)
    rules=result.get("rules",[])
    expected=[("r"+str(i),text) for i,text in enumerate(clauses,1)]
    actual=[(r["id"],r["source"]) for r in rules]
    if not expected or actual!=expected or result.get("ignored")!=ignored:
        raise ValueError("source coverage mismatch; every policy clause must be reviewed")

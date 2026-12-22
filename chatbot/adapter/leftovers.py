"""Word accounting: which words of a clause no part of the typed rule explains."""

import re

from .english import operation_tokens, stem

# Words that carry no restriction. Anything else that is not consumed by the
# operation name, a typed condition or the effect must be clarified, never
# dropped: "no", "not", "or", times, roles, units and numbers are deliberately
# absent from this list.
FILLER = frozenset(
    """a an the this that these those it its is are be to of for by and
    agent agents ai call calls called calling use uses used using run runs running
    invoke invokes invoked execute executes executed perform performs performed make makes made
    operation operations action actions tool tools request requests specific exact
    each every any all""".split()
)
EFFECT_WORDS = re.compile(
    r"\b(?:under no circumstances|must not|must never|cannot|can not|may not|never|"
    r"not permitted|not allowed|prohibited|forbidden|denied|must|required|requires|only|may|can|"
    r"allowed|permitted)\b",
    re.I,
)
REGARDLESS = re.compile(r"\bregardless of\s+(?:(?:the|its|their)\s+)?[A-Za-z_]+", re.I)
RESIDUAL = re.compile(r"\d[\d,]*(?:\.\d+)?|[^\W_]+|[%$€£<>=]")


def unmapped_words(text, action, spans=(), fields=(), prose=False):
    """Words of a clause that no part of the typed rule accounts for.

    ``spans`` are the character ranges already turned into conditions and
    ``fields`` the registered fields those conditions use.
    """
    chars = list(text)
    for start, end in spans:
        chars[start:end] = " " * (end - start)
    rest = "".join(chars)
    for name in {action, action.replace("_", " ")}:
        rest = re.sub(r"(?<!\w)" + re.escape(name) + r"(?!\w)", " ", rest, flags=re.I)
    rest = re.sub(r"['’]s\b", " ", rest)
    if prose:
        rest = EFFECT_WORDS.sub(" ", REGARDLESS.sub(" ", rest))
    known = {stem(t) for t in operation_tokens(action)}
    for field in fields:
        scope, _, path = field.partition(".")
        if scope == "arg":
            known |= {stem(p) for p in re.split(r"[_.]", path) if p}
    return [
        w.rstrip(",")
        for w in RESIDUAL.findall(rest)
        if w.lower() not in FILLER and stem(w) not in known
    ]

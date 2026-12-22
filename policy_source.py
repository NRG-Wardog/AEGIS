"""Canonical source partition for the generic language and publication boundary."""

import re

# A normative heading is not metadata. It must be interpreted or rewritten.
NORMATIVE = re.compile(
    r"\b(?:allow(?:ed)?|den(?:y|ied)|require[sd]?|allow_only|must|may|can|cannot|shall|never|only|forbid(?:den)?|prohibit(?:ed)?|permit(?:ted)?|restrict(?:ed)?|should|no)\b",
    re.I,
)
HEADING = re.compile(r"#{1,6}\s+(.+)")
BULLET = re.compile(r"^(?:[-*•]|\d+[.)])\s+")
# The normative lexicon is English. Text in another script is never silently
# dropped: it becomes a clause that the compiler must interpret or clarify.
NON_LATIN = re.compile(r"[\u0590-\u05FF\u0400-\u04FF\u0600-\u06FF\u4E00-\u9FFF]")
# Imperative restrictions are normative even without a modal verb. They must
# reach the compiler, which either maps them or asks for clarification.
IMPERATIVE = re.compile(
    r"^(?:block|forbid|prevent|restrict|deny|require|limit|stop|prohibit|"
    r"disallow|reject|refuse|ban|must|shall|never|do not|don't)\b",
    re.I,
)
# Only explicit document metadata may be ignored without review.
DESCRIPTIVE = re.compile(
    r"^(?:this policy applies|this document|note:|background:|scope:|"
    r"overview:|context:|author:|date:|version:|team:)",
    re.I,
)
ABBREVIATIONS = {
    "e.g.",
    "i.e.",
    "etc.",
    "vs.",
    "mr.",
    "mrs.",
    "ms.",
    "dr.",
    "no.",
    "approx.",
    "fig.",
    "cf.",
    "resp.",
}


def _ends_sentence(text, start, i, j):
    """Whether the punctuation at ``i`` closes the sentence; ``j`` is the next non-blank."""
    if j == len(text):
        return True
    # Punctuation only ends a sentence when whitespace (or the end)
    # follows: this keeps !=, decimals and e.g. intact.
    if j == i + 1:
        return False
    following = text[j]
    if following.islower() or following in ",;)":
        return False
    if text[i] == "." and i > 0 and text[i - 1].isdigit() and following.isdigit():
        return False
    words = text[start : i + 1].split()
    last_word = words[-1].lower().strip("(\"'") if words else ""
    return last_word not in ABBREVIATIONS


def sentences(text):
    """Split prose into sentences without breaking decimals or abbreviations.

    A false split only creates an extra clause that must still be reviewed; it
    can never silently drop or merge normative text.
    """
    out = []
    start = 0
    i = 0
    while i < len(text):
        if text[i] not in ".!?":
            i += 1
            continue
        j = i + 1
        while j < len(text) and text[j] in " \t":
            j += 1
        if not _ends_sentence(text, start, i, j):
            i += 1
            continue
        piece = text[start:j].strip()
        if piece:
            out.append(piece)
        start = j
        i = j
    tail = text[start:].strip()
    if tail:
        out.append(tail)
    return out


def partition(document):
    if not isinstance(document, str) or not document.strip():
        raise ValueError("empty policy")
    clauses, ignored = [], []
    for raw in document.splitlines():
        line = raw.strip()
        if not line:
            continue
        heading = HEADING.fullmatch(line)
        if heading:
            if not NORMATIVE.search(heading[1]):
                ignored.append(
                    {"text": line, "reason": "Markdown heading; review before confirming"}
                )
                continue
            line = heading[1]
        line = BULLET.sub("", line)
        if not line.strip():
            raise ValueError("empty policy clause")
        # A paragraph may contain several normative sentences. Each becomes
        # its own source-bound clause; descriptive prose is recorded, never
        # silently dropped.
        for sentence in sentences(line):
            if (
                NORMATIVE.search(sentence)
                or NON_LATIN.search(sentence)
                or IMPERATIVE.search(sentence)
            ):
                clauses.append(sentence)
            elif DESCRIPTIVE.search(sentence):
                ignored.append(
                    {"text": sentence, "reason": "document metadata; not a normative clause"}
                )
            else:
                # Uncertain non-metadata text is NOT descriptive. It becomes a
                # clause so publication blocks until it compiles or is
                # explicitly clarified (a blanket acknowledgment cannot bypass it).
                clauses.append(sentence)
    return clauses, ignored


def check_coverage(document, result):
    clauses, ignored = partition(document)
    rules = result.get("rules", [])
    expected = [("r" + str(i), text) for i, text in enumerate(clauses, 1)]
    actual = [(r["id"], r["source"]) for r in rules]
    if not expected or actual != expected or result.get("ignored") != ignored:
        raise ValueError("source coverage mismatch; every policy clause must be reviewed")

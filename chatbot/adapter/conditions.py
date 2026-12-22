"""The explicit condition language: tokenizer, parser and English comparison synonyms."""

import json
import re

from .english import words_to_digits

TOKEN = re.compile(
    r'\s*(?:(?P<string>"(?:\\.|[^"\\])*")|(?P<number>-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)|(?P<op>==|!=|<=|>=|[<>()\[\],])|(?P<word>[A-Za-z_][A-Za-z0-9_.]*))'
)
OPS = {"==": "eq", "!=": "ne", "<": "lt", "<=": "le", ">": "gt", ">=": "ge"}
TEXT_OPS = ("contains", "starts_with", "ends_with", "matches")
AGGREGATES = ("count", "sum", "length", "min", "max", "avg")
# Predicates that take a path: the first four also take a nested condition.
PATH_PREDICATES = ("all", "any", "none", "exists", "is_null")
PATH_ONLY_PREDICATES = ("exists", "is_null")
PATH_ROOTS = ("arg.", "ctx.", "item.")
MAX_TOKENS = 512
MAX_DEPTH = 16


def _qualify(path):
    """A bare path refers to a tool argument."""
    return path if path.startswith(PATH_ROOTS) else "arg." + path


class ConditionParser:
    def __init__(self, text, types):
        self.types = types
        # "item" is the bound variable only inside all/any conditions; outside
        # that scope it may be an ordinary registered field (e.g. a path param).
        self.item_scope = 0
        self.tokens = []
        self.i = 0
        while text.strip():
            m = TOKEN.match(text)
            if not m:
                raise ValueError("unsupported condition syntax")
            self.tokens.append((m.lastgroup, m.group(m.lastgroup)))
            text = text[m.end() :]
        if len(self.tokens) > MAX_TOKENS:
            raise ValueError("condition too large")

    def peek(self):
        return self.tokens[self.i][1].lower() if self.i < len(self.tokens) else None

    def take(self):
        if self.i >= len(self.tokens):
            raise ValueError("unexpected end")
        item = self.tokens[self.i]
        self.i += 1
        return item

    def accept(self, s):
        if self.peek() == s:
            self.take()
            return True
        return False

    def expect(self, s):
        if not self.accept(s):
            raise ValueError("expected " + s)

    def take_path(self, message):
        kind, path = self.take()
        if kind != "word":
            raise ValueError(message)
        return _qualify(path)

    def term(self):
        kind, v = self.take()
        if kind in ("string", "number"):
            return {"value": json.loads(v)}
        if v.lower() in ("true", "false"):
            return {"value": v.lower() == "true"}
        if kind != "word":
            raise ValueError("invalid term")
        if v.lower() in AGGREGATES and self.accept("("):
            return self._aggregate(v.lower())
        return {"field": self._field_name(v)}

    def _aggregate(self, name):
        """The argument of count/sum/...; the opening parenthesis is already consumed."""
        if name == "length":
            result = {"length": self.term()}
        else:
            result = {name: self.take_path("collection path required")}
        self.expect(")")
        return result

    def _field_name(self, name):
        if self.item_scope and (name.startswith("item.") or name == "item"):
            return name
        if name in self.types:
            return name
        # A short name is accepted only when exactly one registered field ends with it.
        candidates = [k for k in self.types if k.split(".", 1)[1] == name]
        if len(candidates) == 1:
            return candidates[0]
        raise ValueError("unknown or ambiguous field")

    def atom(self, depth):
        if depth > MAX_DEPTH:
            raise ValueError("nested condition limit")
        if self.accept("not"):
            return {"op": "not", "arg": self.atom(depth + 1)}
        if self.accept("("):
            out = self.disjunction(depth + 1)
            self.expect(")")
            return out
        if self.peek() in PATH_PREDICATES:
            return self._path_predicate(depth)
        if self.accept("has_key"):
            return self._has_key()
        return self._comparison()

    def _path_predicate(self, depth):
        _, op = self.take()
        op = op.lower()
        self.expect("(")
        path = self.take_path("expected path")
        if op in PATH_ONLY_PREDICATES:
            self.expect(")")
            return {"op": op, "field": path}
        self.expect(",")
        self.item_scope += 1
        try:
            condition = self.disjunction(depth + 1)
        finally:
            self.item_scope -= 1
        self.expect(")")
        return {"op": op, "field": path, "condition": condition}

    def _has_key(self):
        self.expect("(")
        path = self.take_path("expected path")
        self.expect(",")
        key = self.term()
        if "value" not in key:
            raise ValueError("literal dictionary key required")
        self.expect(")")
        return {"op": "has_key", "field": path, "key": key["value"]}

    def _comparison(self):
        left = self.term()
        op = self.peek()
        if op in TEXT_OPS:
            self.take()
            return {"op": op, "left": left, "right": self.term()}
        if op == "in":
            self.take()
            return self._membership(left)
        if op in OPS:
            self.take()
            return {"op": OPS[op], "left": left, "right": self.term()}
        # No operator: only a boolean literal or boolean field stands on its own.
        if type(left.get("value")) is bool:
            return left["value"]
        if self.types.get(left.get("field")) == "boolean":
            return {"op": "eq", "left": left, "right": {"value": True}}
        raise ValueError("comparison required")

    def _membership(self, left):
        if not self.accept("["):
            return {"op": "in", "left": left, "right": self.term()}
        values = []
        while True:
            v = self.term()
            if "value" not in v:
                raise ValueError("membership literals required")
            values.append(v["value"])
            if not self.accept(","):
                break
        self.expect("]")
        return {"op": "in", "left": left, "values": values}

    def conjunction(self, depth):
        nodes = [self.atom(depth)]
        while self.accept("and"):
            nodes.append(self.atom(depth))
        return nodes[0] if len(nodes) == 1 else {"op": "and", "args": nodes}

    def disjunction(self, depth):
        nodes = [self.conjunction(depth)]
        while self.accept("or"):
            nodes.append(self.conjunction(depth))
        return nodes[0] if len(nodes) == 1 else {"op": "or", "args": nodes}

    def parse(self):
        out = self.disjunction(0)
        if self.peek() is not None:
            raise ValueError("unparsed condition")
        return out


# Controlled English comparison synonyms. Order matters: the bare "is" must be last.
COMPARISON_PHRASES = (
    (r"\bis at most\b", "<="),
    (r"\bis at least\b", ">="),
    (r"\bis less than\b", "<"),
    (r"\bis greater than\b", ">"),
    (r"\bis below\b", "<"),
    (r"\bis above\b", ">"),
    (r"\bis under\b", "<"),
    (r"\bis over\b", ">"),
    (r"\bis not\b", "!="),
    (r"\bis\b", "=="),
)


def _as_membership(match):
    values = re.split(r"\s*(?:,|\bor\b|\band\b)\s*", match.group(1))
    return "in [" + ", ".join('"' + x + '"' for x in values) + "]"


def symbolic_condition(condition):
    """Rewrite English comparisons and number words into the parser's syntax."""
    # "is one of a, b" is membership, not a comparison with a field a.
    condition = re.sub(
        r"\bis\s+one\s+of\s+([A-Za-z0-9_]+(?:\s*(?:,|or|and)\s*[A-Za-z0-9_]+)*)",
        _as_membership,
        condition,
        flags=re.I,
    )
    # Odd-numbered parts are quoted strings and are left untouched.
    parts = re.split(r'("(?:\\.|[^"\\])*")', condition)
    for i in range(0, len(parts), 2):
        for pattern, replacement in COMPARISON_PHRASES:
            parts[i] = re.sub(pattern, replacement, parts[i], flags=re.I)
        parts[i] = words_to_digits(parts[i])
    return "".join(parts)

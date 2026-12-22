"""Restricted regular-language fragment; CPython parser + regex + Z3.

Full-string match, case sensitive, ASCII literal/range alphabet. No
lookaround, backreferences, inline flags, wildcard or negated classes.
Use the standard Python parser to reject unsupported syntax. Runtime
uses the regex package with a hard timeout; a timeout never grants.
"""

import re
from functools import lru_cache
from re import _parser as parser, _constants as c

# Budgets on policy-supplied patterns: they bound both backtracking and the SMT encoding.
MAX_PATTERN_CHARS = 256
MAX_PATTERN_NODES = 256
MAX_PATTERN_DEPTH = 16
MAX_REPEAT_BOUND = 64
REGEX_TIMEOUT_SECONDS = 0.05
_FIRST_PRINTABLE, _LAST_PRINTABLE = 32, 126


class RegexBudget(ValueError):
    """The concrete regex engine exhausted its time budget."""


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


@lru_cache(maxsize=256)
def parsed(pattern):
    """Parse into the restricted fragment's node tuples, or raise ValueError."""
    need(
        isinstance(pattern, str) and 0 < len(pattern) <= MAX_PATTERN_CHARS and pattern.isascii(),
        "invalid regex pattern",
    )
    try:
        result = parser.parse(pattern, re.ASCII)
    except (re.error, OverflowError, RecursionError) as exc:
        raise ValueError("invalid regex") from exc
    need(result.state.flags == re.ASCII, "unsupported regex flags")
    return _Fragment().sequence(result, root=True)


class _Fragment:
    """Allowlisting walk over CPython's parse tree, with one node budget per pattern."""

    def __init__(self):
        self.nodes = 0

    def sequence(self, seq, depth=0, root=False):
        need(depth <= MAX_PATTERN_DEPTH, "regex nesting limit")
        out = []
        for i, (op, arg) in enumerate(seq):
            self.nodes += 1
            need(self.nodes <= MAX_PATTERN_NODES, "regex complexity limit")
            if op == c.SUBPATTERN:
                out.extend(self.group(arg, depth))
            elif (
                root
                and op == c.AT
                and ((i == 0 and arg == c.AT_BEGINNING) or (i == len(seq) - 1 and arg == c.AT_END))
            ):
                # Anchors are redundant for full-string matching.
                continue
            else:
                out.append(self.node(op, arg, depth))
        return tuple(out)

    def group(self, arg, depth):
        _, add, remove, sub = arg
        need(not add and not remove, "unsupported inline flags")
        return self.sequence(sub, depth + 1)

    def node(self, op, arg, depth):
        if op == c.LITERAL:
            need(_printable(arg), "regex literals must be printable ASCII")
            return ("literal", chr(arg))
        if op == c.IN:
            return ("class", _class_ranges(arg))
        if op == c.BRANCH:
            return ("union", tuple(self.sequence(branch, depth + 1) for branch in arg[1]))
        if op in (c.MAX_REPEAT, c.MIN_REPEAT):
            return self.repeat(arg, depth)
        raise ValueError("unsupported regular-language construct: " + str(op))

    def repeat(self, arg, depth):
        lo, hi, sub = arg
        need(
            0 <= lo <= MAX_REPEAT_BOUND and (hi == c.MAXREPEAT or lo <= hi <= MAX_REPEAT_BOUND),
            "regex repeat budget",
        )
        return ("repeat", lo, None if hi == c.MAXREPEAT else hi, self.sequence(sub, depth + 1))


def _printable(code):
    return _FIRST_PRINTABLE <= code <= _LAST_PRINTABLE


def _class_ranges(items):
    """Positive classes only: negation and categories like \\d are rejected."""
    ranges = []
    for kind, v in items:
        if kind == c.LITERAL and _printable(v):
            ranges.append((chr(v), chr(v)))
        elif kind == c.RANGE and _FIRST_PRINTABLE <= v[0] <= v[1] <= _LAST_PRINTABLE:
            ranges.append((chr(v[0]), chr(v[1])))
        else:
            raise ValueError("unsupported character class")
    need(bool(ranges), "empty regex class")
    return tuple(ranges)


def matches(value, pattern):
    import regex

    parsed(pattern)
    try:
        return (
            regex.fullmatch(
                pattern,
                value,
                flags=regex.ASCII | regex.VERSION0,
                timeout=REGEX_TIMEOUT_SECONDS,
            )
            is not None
        )
    except TimeoutError as exc:
        raise RegexBudget("regex runtime budget exhausted") from exc


def symbolic(pattern):
    """The same fragment as a Z3 regular expression."""
    return _z3_sequence(parsed(pattern))


def _z3_concat(parts):
    import z3

    return z3.Concat(*parts) if len(parts) > 1 else parts[0] if parts else z3.Re("")


def _z3_union(parts):
    import z3

    return z3.Union(*parts) if len(parts) > 1 else parts[0]


def _z3_sequence(nodes):
    return _z3_concat([_z3_node(node) for node in nodes])


def _z3_node(node):
    import z3

    kind = node[0]
    if kind == "literal":
        return z3.Re(node[1])
    if kind == "class":
        return _z3_union([z3.Range(a, b) for a, b in node[1]])
    if kind == "union":
        return _z3_union([_z3_sequence(branch) for branch in node[1]])
    _, lo, hi, sub = node
    return _z3_repeat(_z3_sequence(sub), lo, hi)


def _z3_repeat(expr, lo, hi):
    """hi is None for an unbounded repeat."""
    import z3

    if hi is None:
        return _z3_concat([expr] * lo + [z3.Star(expr)])
    if hi == 0:
        return z3.Re("")
    if lo == hi:
        return _z3_concat([expr] * lo)
    return z3.Loop(expr, lo, hi)

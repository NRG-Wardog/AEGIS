"""Restricted regular-language fragment; CPython parser + regex + Z3.

Full-string match, case sensitive, ASCII literal/range alphabet. No
lookaround, backreferences, inline flags, wildcard or negated classes.
Use the standard Python parser to reject unsupported syntax. Runtime
uses the regex package with a hard timeout; a timeout never grants.
"""

import re
from functools import lru_cache
from re import _parser as parser, _constants as c


class RegexBudget(ValueError):
    """The concrete regex engine exhausted its time budget."""


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


@lru_cache(maxsize=256)
def parsed(pattern):
    need(
        isinstance(pattern, str) and 0 < len(pattern) <= 256 and pattern.isascii(),
        "invalid regex pattern",
    )
    try:
        result = parser.parse(pattern, re.ASCII)
    except (re.error, OverflowError, RecursionError) as exc:
        raise ValueError("invalid regex") from exc
    need(result.state.flags == re.ASCII, "unsupported regex flags")
    count = [0]

    def visit(seq, depth=0, root=False):
        need(depth <= 16, "regex nesting limit")
        out = []
        for i, (op, arg) in enumerate(seq):
            count[0] += 1
            need(count[0] <= 256, "regex complexity limit")
            if op == c.LITERAL:
                need(32 <= arg <= 126, "regex literals must be printable ASCII")
                out.append(("literal", chr(arg)))
            elif op == c.IN:
                ranges = []
                for kind, v in arg:
                    if kind == c.LITERAL and 32 <= v <= 126:
                        ranges.append((chr(v), chr(v)))
                    elif kind == c.RANGE and 32 <= v[0] <= v[1] <= 126:
                        ranges.append((chr(v[0]), chr(v[1])))
                    else:
                        raise ValueError("unsupported character class")
                need(bool(ranges), "empty regex class")
                out.append(("class", tuple(ranges)))
            elif op == c.SUBPATTERN:
                _, add, remove, sub = arg
                need(not add and not remove, "unsupported inline flags")
                out.extend(visit(sub, depth + 1))
            elif op == c.BRANCH:
                out.append(("union", tuple(visit(branch, depth + 1) for branch in arg[1])))
            elif op in (c.MAX_REPEAT, c.MIN_REPEAT):
                lo, hi, sub = arg
                need(0 <= lo <= 64 and (hi == c.MAXREPEAT or lo <= hi <= 64), "regex repeat budget")
                out.append(("repeat", lo, None if hi == c.MAXREPEAT else hi, visit(sub, depth + 1)))
            elif (
                root
                and op == c.AT
                and ((i == 0 and arg == c.AT_BEGINNING) or (i == len(seq) - 1 and arg == c.AT_END))
            ):
                # Anchors are redundant for full-string matching.
                continue
            else:
                raise ValueError("unsupported regular-language construct: " + str(op))
        return tuple(out)

    return visit(result, root=True)


def matches(value, pattern):
    import regex

    parsed(pattern)
    try:
        return (
            regex.fullmatch(pattern, value, flags=regex.ASCII | regex.VERSION0, timeout=0.05)
            is not None
        )
    except TimeoutError as exc:
        raise RegexBudget("regex runtime budget exhausted") from exc


def symbolic(pattern):
    import z3

    def cat(parts):
        return z3.Concat(*parts) if len(parts) > 1 else parts[0] if parts else z3.Re("")

    def union(parts):
        return z3.Union(*parts) if len(parts) > 1 else parts[0]

    def seq(nodes):
        out = []
        for n in nodes:
            if n[0] == "literal":
                out.append(z3.Re(n[1]))
            elif n[0] == "class":
                out.append(union([z3.Range(a, b) for a, b in n[1]]))
            elif n[0] == "union":
                out.append(union([seq(branch) for branch in n[1]]))
            else:
                _, lo, hi, sub = n
                s = seq(sub)
                if hi is None:
                    out.append(cat([s] * lo + [z3.Star(s)]))
                elif hi == 0:
                    out.append(z3.Re(""))
                elif lo == hi:
                    out.append(cat([s] * lo))
                else:
                    out.append(z3.Loop(s, lo, hi))
        return cat(out)

    return seq(parsed(pattern))

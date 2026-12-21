# Authoring Studio browser report

Executed against `http://127.0.0.1:8901` in 13.3 s.

**16/16 templates PASS · coverage 98%**

| Template | Status | Evidence |
|---|---|---|
| Clean policy | PASS | compile → ready · r1:ok · expectation matched · published revision 31 · internal ALLOW · external DENY |
| Comprehensive end-to-end | PASS | compile → ready · r1:ok, r2:ok · expectation matched · runtime suite: 21/21 request checks passed |
| Permissive vs restrictive reading | PASS | compile → ready · r1:ok, r2:ok · expectation matched · variants V1=ALLOW, V2=DENY |
| Incomplete clause | PASS | compile → incomplete · r1:needs_info · expectation matched · fix → ready |
| Unknown operation | PASS | compile → incomplete · r1:needs_info · expectation matched · fix → ready |
| Contradictory policy | PASS | compile → incomplete · r1:ok, r2:ok · expectation matched · fix → ready |
| Deadlock policy | PASS | compile → incomplete · r1:ok, r2:ok · expectation matched · fix → ready |
| Exceptions and boundaries | PASS | compile → ready · r1:ok · expectation matched |
| Complex multi-rule policy | PASS | compile → ready · r1:ok, r2:ok, r3:ok, r4:ok · expectation matched |
| Mixed policy problems | PASS | compile → incomplete · r1:ok, r2:needs_info, r3:ok, r4:ok · expectation matched |
| Redundant rule | PASS | compile → ready · r1:ok, r2:ok · expectation matched |
| Independent policies | PASS | compile → ready · r1:ok, r2:ok · expectation matched |
| Three-rule minimal conflict | PASS | compile → incomplete · r1:ok, r2:ok, r3:ok · expectation matched |
| Compiler feature sampler | PASS | compile → ready · r1:ok, r2:ok · expectation matched |
| Prompt injection as policy text | PASS | compile → incomplete · r1:needs_info · expectation matched |
| Impossible numeric bound | PASS | compile → incomplete · r1:ok · expectation matched |

## Capability coverage

- Overall: **98%** · 48 of 49 demonstrable capabilities
- Counts: 48 PASS · 0 FAIL · 1 NOT RUN · 3 UNSUPPORTED
- Not yet covered: [['capability', 'status'], ['capability', 'status'], ['Compiler-proposed V1/V2 options', 'UNSUPPORTED'], ['Free-text answer consumed', 'UNSUPPORTED'], ['capability', 'status'], ['Solver UNKNOWN', 'UNSUPPORTED'], ['capability', 'status'], ['Human scenario review', 'NOT RUN'], ['capability', 'status']]

## Multi-turn and interpretation comparison

- Answer sent; clause still open: True
- Offline note: Your answer was sent to the real compiler. Offline, free-text answers are only consumed by SubQ; if the question remains, rewrite the clause below.
- Rewrite resolved to a reviewable policy: True
- V1/V2 comparison: ['external export → ALLOW · Explicit grant and all restrictions satisfied', 'external export → DENY · Required condition not met: r1']
- Chosen reading: V2

## Human review → publication → gateway

- Scenarios reviewed: 4
- Publication: Signed revision 34 is active. Each button sends a real MCP request; outcomes and receipt deltas are recorded below.
- Coverage after human review: 100% · 49 of 49 demonstrable capabilities
- Human review row: [['Human scenario review', 'authoring conversation', 'author confirms each scenario', 'author confirmed 4 scenario(s) · revision 34', 'PASS']]

- request | outcome | reason | receipts
- External export | DENY | Required condition not met: r1 | 0
- Internal export | ALLOW |  | 1

# AEGIS capability coverage matrix

Enumerated from the source and executed through the live dashboard
(`demo/visual_demo.py`). Every supported capability below has a clickable,
browser-executed example in `demo/visual/playground.js`; unsupported ones are
labelled with the exact limitation and never simulated.

**Latest full browser run (22 December 2026):** `68 PASS · 0 FAIL · 4 UNSUPPORTED`
(`demo/visual/COVERAGE.md`, raw evidence in `demo/visual/coverage-report.json`).
The four UNSUPPORTED cards are the Hebrew clause, array operators, the
unsupported "manager approval" paraphrase and deterministic Z3 UNKNOWN.

Reproduce:

```bash
python demo/visual_demo.py --port 8899
python demo/visual/validate_playground.py --base http://127.0.0.1:8899
```

## Demo wizard

The Demo area is a five-step story over the same backend. `validate_demo.py`
drives it by hand in a real browser: **15 PASS, 0 FAIL**
(`demo/visual/demo-report.json`). It covers a partly understood sentence that
is questioned, a conflict and its fix, the review table, signed publication,
the approval and its blocked reuse, and the audit tamper check. Its
low-resolution layout check was not run.

## Authoring Studio

The same dashboard now includes the real multi-turn authoring flow
(`demo/visual/authoring.js`): clause-by-clause understanding, clarification
questions, interpretation comparison, deep Z3 findings, scenario review,
signed publication and live gateway requests.

**Latest browser evidence:** 16/16 templates PASS, **98%** capability coverage
after the automated sweep and **100%** after a human review and signed
publication (`demo/visual/AUTHORING_COVERAGE.md`,
`demo/visual/authoring-report.json`).

The three UNSUPPORTED capabilities are declared, not simulated:
compiler-proposed V1/V2 options (needs SubQ multi-proposal mode), free-text
answer consumption (offline answers only feed SubQ; rewriting the clause is
the real offline resolution), and deterministic Z3 UNKNOWN (query/timeout
dependent; it is always labelled and never treated as verified).

The pre-existing `python judge_demo.py` also passes on this revision
(`JUDGE DEMO PASS`, 7 audit events, two authorized backend receipts).

| Area | Capability | Example | Status |
|---|---|---|---|
| Compiler | plain grant (`allow`) | "Agents may call export_customer_data." | PASS |
| Compiler | restricted grant (`allow_only`) | internal-destination export | PASS |
| Compiler | explicit denial (`deny`) | "Agents must never export customer data." | PASS |
| Compiler | approval requirement | transfer below 5,000 with approval | PASS |
| Compiler | nested boolean condition | `(amount < 5000 or amount > 9000) and not amount == 0` | PASS |
| Compiler | membership (numbers and strings) | `amount IN [1, 2, 3]`, `destination IN [...]` | PASS |
| Compiler | ordered comparison | `amount < 5000`, `destination < "internal"` | PASS |
| Compiler | paragraph + metadata | descriptive sentence ignored, rule kept | PASS |
| Compiler | multiple rules in one document | two grants, two typed rules | PASS |
| Compiler | ambiguous input | "Limit the transfer appropriately." | PASS (asks for clarification) |
| Compiler | unknown operation | `teleport_employee` | PASS (clarification) |
| Compiler | unknown field | `quantum < 5` | PASS (clarification) |
| Compiler | Hebrew clause | SubQ-assisted, needs confirmation | UNSUPPORTED offline (needs `LLM_MODE=real` + SubQ key) |
| Compiler | array/collection operators | needs an array field in the catalog | UNSUPPORTED in the bank catalog |
| Compiler | generic "Transfers require manager approval" | paraphrase not mapped by the offline grammar | UNSUPPORTED phrasing (supported equivalent shown) |
| Z3 | valid policy (SAT + model) | example A | PASS |
| Z3 | direct numeric contradiction | example B | PASS (UNSAT core; compiler calls it deadlock) |
| Z3 | partial overlap (interval) | example C | PASS |
| Z3 | boolean contradiction | example D | PASS |
| Z3 | destination contradiction | example E | PASS |
| Z3 | deadlock | example F | PASS |
| Z3 | redundant rule | example G | PASS |
| Z3 | multi-rule minimal conflict | example H | PASS |
| Z3 | independent policies (no false positive) | example I | PASS |
| Z3 | boundaries (strict vs inclusive) | examples J and J2 | PASS |
| Z3 | explicit allow/deny contradiction | example K | PASS (`contradiction` finding) |
| Z3 | UNKNOWN solver result | bounded timeout; reported, never treated as verified | UNSUPPORTED for deterministic reproduction; rendering path labelled |
| Enforcement | authorized internal export | live gateway | PASS |
| Enforcement | unauthorized external export | live gateway 403 | PASS |
| Enforcement | transfer without approval | pending request | PASS |
| Enforcement | human approval | real authority | PASS |
| Enforcement | authorized transfer | live gateway | PASS |
| Enforcement | over-threshold transfer | 403 | PASS |
| Enforcement | approval replay | consumed approval cannot execute; new request required | PASS |
| Enforcement | modified request after approval | 4,100 not executed; 4,000 still allowed | PASS |
| Enforcement | unknown operation | 400 | PASS |
| Enforcement | missing parameter | 400 | PASS |
| Enforcement | invalid parameter type | 400 | PASS |
| Enforcement | pause/resume | 403 `gateway_paused` | PASS |
| Enforcement | revision change without restart | rule-change scenario | PASS |
| Human Approval | pending inbox | exact arguments and revision | PASS |
| Human Approval | approve / reject | real authority | PASS |
| Human Approval | approval bound to exact arguments | modified request denied execution | PASS |
| Human Approval | approval cannot be replayed | second approve refused | PASS |
| Security | signed catalog verifies | public-key verification + Z3 re-check | PASS |
| Security | tampered catalog rejected | one condition flipped | PASS |
| Security | missing authorization | HTTP 401 | PASS |
| Security | invalid authorization | HTTP 401 | PASS |
| Security | fail-closed on bad input | unknown op / malformed args | PASS |
| Lifecycle | NL → typed IR | compile | PASS |
| Lifecycle | invalid/ambiguous input | compile | PASS |
| Lifecycle | formal verification | Z3 playground | PASS |
| Lifecycle | publication blocked by contradiction | no review token | PASS |
| Lifecycle | human scenario review | review cards | PASS |
| Lifecycle | signed publication | Studio confirm | PASS |
| Lifecycle | active revision update | status pill | PASS |
| Lifecycle | policy modification | $5,000 → $10,000 | PASS |
| Lifecycle | enforcement under new revision | $8,000 approved and executed | PASS |
| Lifecycle | signature integrity | signed catalog verify | PASS |
| Audit | successful chain verification | verify button | PASS |
| Audit | modified event detected | disposable copy only | PASS |
| Audit | approval replay prevention | gateway + authority | PASS |
| Audit | backend receipt reconciliation | receipts table | PASS |
| Audit | unauthorized-effect detection | counters (0 observed; fault injection not supported) | PASS |
| Audit | fail-closed behavior | invalid args/unknown op | PASS |
| Presentation | Lab: Explore / Guided demo / Autoplay | 16-step tour, pause/next/previous/restart | PASS |
| Presentation | UNSAT → SAT fix transition | Fix Conflict button re-runs Z3 | PASS |
| Presentation | interactive number line | `/api/probe` against the typed IR evaluator | PASS |

## Not demonstrable in this console

These capabilities exist elsewhere in the repository but are outside this
offline, single-workspace dashboard:

- Hebrew or unrestricted-English interpretation: requires SubQ with a key and human confirmation.
- Array/collection policy operators: the banking catalog declares no array field.
- Deterministic Z3 `UNKNOWN`: depends on the query and the bounded timeout.
- Policy H native sandbox (`sandbox_target.py`): needs a POSIX host; not part of this dashboard.
- PostgreSQL shared authority, distributed/HA deployment, dynamic MCP/HTTP connectors: separate deployment paths.
- Policy delta comparison (`policy_delta.py`): a separate compiler/runtime path.
- The 10,000-case acceptance matrix (`DEMO_LIVE.md`): a separate harness, not a single-browser capability.
- Real PAN handling, external egress to real hosts and a real OpenShell sandbox are not claimed.

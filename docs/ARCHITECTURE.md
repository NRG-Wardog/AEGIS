# AEGIS CH4 — Policy Compiler: problem, solution and architecture

## 1. The problem — in plain language
A bank's policy document says what an agent may do. English text alone cannot enforce restrictions such as recent authentication, permitted data routes or human approval. A policy can also be changed accidentally in a way that expands permissions.

## 2. Our solution — in plain language
Compile a supported, explicit subset of policy language into typed rules. The gateway enforces those rules before synthetic tool execution. An independent symbolic reference checks whether the rules match the defined semantics. We also compare two policy revisions to detect newly permitted requests and produce counterexamples.

## 3. How we implemented it
1. Parse controlled clauses into source-bound typed IR. Reject unsupported syntax, ambiguity, duplicate headings, invalid UTC windows and invalid provenance field names.
2. Lower rules into a small predicate algebra used by the runtime.
3. Derive trusted tool metadata, time, session state and approval context outside the agent.
4. Bind approvals to exact requests; track dispatch state durably, reconcile uncertain effects using receiver deduplication, and persist session termination.
5. Verify normalized request semantics against an independently authored reference using Z3; test mutation sensitivity, causal denial and reachability.
6. Compare policy versions on a shared symbolic domain; emit per-tool expansion/restriction witnesses.
7. Implement Policy H separately as a local capability broker (real filesystem operations and fixed subprocess; synthetic egress/other effects).

## 4. Architecture
```mermaid
flowchart LR
  N[Controlled English] --> C[Compiler / typed IR]
  C --> P[Predicate lowering]
  P --> G[Trusted runtime gateway]
  P --> Z[SMT translation]
  C --> R[Independent typed reference]
  Z --> V[Z3 equivalence / delta]
  R --> V
  O[Trusted operator] --> G
  G --> D[(Session / dispatch state)]
  G --> T[Private synthetic receiver]
  N --> H[Separate Policy H capability broker]
```
The independent reference shares the defined tool registry and normalized context, but does not call the runtime predicate lowering. The symbolic proof is not a proof of unrestricted English semantics or of arbitrary physical effects.

| Source | Role |
|---|---|
| policy_ir.py | Controlled NL compiler and source-bound artifact validation |
| predicate_ir.py | Predicate lowering and concrete evaluation |
| policy_runtime.py | Session/approval/provenance context, dispatch and receiver |
| formal_verify.py | A–G normative and independent typed-IR verification |
| policy_delta.py | Permission-set differences and per-tool counterexamples |
| sandbox_target.py | Separate Policy H local capability broker |
| compiler_semantics_test.py | Independent mathematical boundary cases |

## 5. Security contract
| Clause | Intended effect |
|---|---|
| A | Recent step-up, time bound |
| B | PAN only on payment route, not logs/marketing |
| C | PII within defined UTC business window |
| D | External host approval |
| E | No new elevated dispatch after session end |
| F | Exact-request, single-use approval for covered actions |
| G | Required reviewer provenance before skill enablement |
| H | Restricted paths/processes and fixture egress/approval |

Known tool metadata is trusted. Approval admission is linearized; previously admitted work may finish after session termination. A symbolic proof uses the normalized domain and immediate revocation model, not a temporal proof of all runtime traces. Policy H is not a kernel sandbox. Unsupported policy language fails closed.

## 6. Evidence and reproduction
Historical A–G equivalence query UNSAT and seven deletion witnesses SAT. The earlier unregistered custom denial was vacuous; current custom policy targets a registered tool. Offline native Z3 checks include 29 reference/causal queries and 90 permission-delta queries. Current compiler tests compare 1,672 concrete decisions with independent expected bounds. Pinned Python Z3 and real current Compose receipts still need local acceptance. See [evidence](../evidence/README.md).
Run: python compiler_semantics_test.py; python formal_verify.py; python formal_causality_test.py; python policy_delta_test.py; python authorization_lifecycle_test.py; python sandbox_target_test.py; python custom_policy_probe.py; python sample_probe.py.

## 7. Contribution
We make governance changes testable: the same request domain permits proof of equivalence, detection of unintended expansion and an actionable counterexample. We distinguish source interpretation, typed semantics, runtime state and physical receipt evidence instead of treating one solver result as proof of everything.

## 8. Judge's checklist
Security: show clause -> IR -> decision -> receiver receipt, and policy delta witness. Code: one predicate algebra and independent reference; no heavy runtime dependency. Demo: show approval alone insufficient, step-up plus approval succeeds, replay denied, then compare policy versions. Creativity: demonstrate a policy regression discovered by SMT rather than a handpicked unit test.

### Bounded lifecycle differential verification

`python lifecycle_model_test.py` passed two methods on the exact Engine source prefix (Git blob `7d0f2382869fb0579fbeea938030e84338af7a63`, extracted from runtime blob `17f9402ad9557ad6fd0756fbadd12f36bd6f6bea`) with current compiler/predicate sources. An independent state model reached 299 states and tested 2,414 representative outgoing traces plus five longer traces, checking admission, timestamps, approval memory and durable SQLite state. Scope: one synthetic wire-transfer request, one trusted session process, bounded action/time alphabet. It is not an unbounded temporal theorem or receiver-network proof; full local runtime qualification remains mandatory.

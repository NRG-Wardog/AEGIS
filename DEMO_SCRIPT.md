# Five-minute demo script

Candidate `79c3357`. Deck: [demo.pdf](demo.pdf) / [slides.html](slides.html).
Live command: `python judge_demo.py`. Backup evidence: [TRACE.md](TRACE.md) and
[evidence/judge/](evidence/judge/). Keep every claim to what the run prints.

## 0:00–0:30 — Hook (slide 1)

"English policy is not a security boundary. AEGIS turns ordinary-language
governance into typed controls, proves them with Z3, signs them, and enforces
them at one gateway. The application stays thin, and the runtime authorization
path contains no LLM."

## 0:30–1:15 — Policies and typed IR (slide 2)

Show the two sentences from `SCENARIO.md`:

- "Customer data may only be exported to internal destinations."
- "Wire transfers are permitted only for amounts below 5,000 and after a human
  approves the specific request."

"These compile offline to `allow_only` rules: destination must be `internal`;
amount below 5,000 **and** an exact single-use approval. The Hebrew clause is
the hybrid path: SubQ proposes a typed rule, but a confirmation bound to that
proposal is required before it can be published. The model never authorizes
anything."

## 1:15–1:50 — Z3 before publication (slide 3)

Point at the contradictory pair: "may only export to internal" plus "must never
export customer data".

"Before anyone can publish this, Z3 reports `deadlock` and `contradiction`.
There is no review token, so it cannot be activated. Unsupported semantics are
refused, never approximated."

## 1:50–3:20 — Live enforcement (slide 4) — MANDATORY BEAT 1

Run in a fresh workspace:

```bash
python judge_demo.py
```

Narrate the printed rows:

1. Internal export: ALLOW, one backend receipt.
2. External export: **403 DENY**, and the bank receipt count does not change.
   "This is the blocked dangerous call: zero downstream execution."
3. Transfer 4,000 without approval: denied with a pending request.
4. Approve that exact request, retry: ALLOW, one transfer receipt.
5. Replay the same approval: **403 DENY**, no new receipt.

Close the beat: "The script queries the bank's SQLite receipts directly: two
authorized effects, zero unauthorized, and the HMAC audit chain verifies."

## 3:20–4:20 — Qualification numbers (slide 5)

- 15,000/15,000 campaign cases pass; 19/19 acceptance lanes; zero unauthorized
  executions observed on denials.
- Coupled E2E, 300 holdout documents and 2,429 requests: 84.9% offline recall,
  92.3% hybrid-confirmed recall. Say explicitly: "the confirmed number is a
  **simulated-review upper bound**, because the harness answers YES
  automatically; it is not a live human review." Hebrew: 20/20 confirmed on the
  separate slice. 0.0% false authorizations and zero partial-compilation leaks.
- Latency on this shared host: admission 12 ms p50 / 26 ms p99; MCP round trip
  183 ms; upstream connect+call 44.7 ms.
- Stack: deterministic offline compiler, parallel hybrid LLM assist, Z3-verified
  typed IR, PostgreSQL shared authority, MCP/HTTP/WebSocket gateway. Do not
  headline spaCy; the ablation measured no difference.

## 4:20–4:50 — Honest residuals (slide 6) — MANDATORY BEAT 2

"Two things are deliberately not claimed. First, audit completeness: the HMAC
chain is tamper-evident under key custody, but proving there is no tail
truncation needs an external checkpoint - we implement a keyed checkpoint for
the PostgreSQL authority, and the local demo chain depends on operator custody.
Second, exactly-once execution: the gateway commits authorization before
dispatch, but exactly-once external effects require receiver-side idempotency;
an uncertain downstream outcome is never retried automatically. Database
failover/fencing, multi-step temporal automata, `$dynamicRef`, HTTP/3 and a live
identity provider remain open and are listed in the report."

## 4:50–5:00 — Close

"Policy, proof and enforcement from one source of truth - with the limits
stated. The repository is private and untagged; the evidence bundle is in
`evidence/judge/`."

## If the live demo fails

Do not improvise a pass. Show `TRACE.md` and `evidence/judge/banking-trace.json`
from the recorded run and say the live environment failed; the residual is part
of the story.

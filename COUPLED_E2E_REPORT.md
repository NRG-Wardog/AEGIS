# Coupled end-to-end pipeline report

Raw NL policy → compiler (offline and SubQ) → **hybrid selection** → compiled
artifact **or fail-closed default deny** → real runtime admission engine →
ground-truth request traffic. No holdout document is filtered out.

- Holdout: 300 documents, seed 777, SHA-256
  `56f58c96b00a1d870b71b2b2bf4efbf8d562d99b0957188b42be1b786463ee67`.
- Harness: `tests_sandbox/coupled_pipeline.py`; provider trace:
  `tests_sandbox/subq_trace.py`.
- Runtime: the same `enforcement_core.authorize` the live gateway calls, with a
  real SQLite approval authority, real single-use approvals for samples whose
  reference context requires approval, real temporal facts and the real HMAC
  audit journal. It is the admission engine, not the HTTP transport (the
  transport is qualified by the acceptance lanes).
- Abstained documents activate an empty rule set (default deny), never a
  partial rule set.
- Reference decisions use the benchmark's independent evaluator; temporal facts
  use the value the runtime observed and `request_approved` reflects the exact
  approval that was issued.
- 2,429 labelled requests per mode.

## Request-level confusion matrix

| Metric | Offline | Hybrid unconfirmed | Hybrid confirmed (simulated-review upper bound) |
|---|---:|---:|---:|
| True allow (TP) | 1,246 | 1,246 | **1,354** |
| False authorization (FP) | **0** | **0** | **0** |
| False denial (FN) | 221 | 221 | **113** |
| True denial (TN) | 962 | 962 | 962 |
| Total requests | 2,429 | 2,429 | 2,429 |
| False authorization rate | **0.0%** | **0.0%** | **0.0%** |
| True allow rate / recall | 84.9% | 84.9% | **92.3%** |
| False denial rate | 15.1% | 15.1% | **7.7%** |
| True denial rate | 100% | 100% | 100% |
| Allow precision | 100% | 100% | 100% |
| Compiled / abstained documents | 207 / 93 | 207 / 93 | **225 / 75** |
| Partial-compilation leaks | **0** | **0** | **0** |
| False denials from compiled policy | **0** | **0** | **0** |
| False denials from fail-closed abstention | 221 | 221 | 113 |

Every row sums to 2,429. Unconfirmed hybrid equals offline exactly, because a
unique offline parse always wins and an unconfirmed LLM-only proposal never
activates. Confirmed hybrid adds 18 documents and removes 108 false denials,
with no false authorization and no partial-compilation leak.

**Label:** the confirmed column is a **simulated-review upper bound**: the
harness automatically answered YES to every single model-only candidate. It is
not a live human review and must not be cited as one. (Production keeps the
human confirmation gate.)

**`partial-compilation leaks`** counts documents that were marked ready while
an expected action was missing from the compiled rules. It is a structural
check, complemented by the behavioural request evaluation above (TP/FP/FN/TN);
neither alone is sufficient.

**Separate runs:** the 20-document Hebrew trace (`subq-hebrew-trace-20-v2.json`,
paced, provider responses inspected) and the 300-document holdout run
(`coupled-hybrid-300.json`, unpaced, full matrix) are different runs with
different conditions and must not be combined into one rate.

## Root-cause breakdown of abstentions

| Category | Offline | Hybrid confirmed |
|---|---:|---:|
| Correctly incomplete by ground truth (ambiguous, exception, missing field, unsupported action, contradiction/overlap) | 73 | 73 |
| Hebrew not resolved (2 provider failures) | 20 | **2** |
| Model-introduced ambiguity | 0 | 0 |
| Parser failure on a supported feature | 0 | 0 |
| Strict verifier rejection of valid intent | 0 | 0 |
| **Total** | **93** | **75** |

`llm_unavailable` is a distinct infrastructure metric: in the confirmed run the
two unresolved Hebrew documents both carry that finding. They are never counted
as semantic abstentions.

## Hebrew audit

- **SubQ is invoked on every Hebrew clause.** With pacing, 17 unique documents
  produced a typed candidate accepted by `validate_rule`; duplicates reused the
  cached proposal.
- **Prompt repair:** the instruction now states that restrictive wording
  (`only if`, `only when`, `provided that`, `unless`, Hebrew `רק אם`,
  `אסור ... אלא אם`) is a necessary condition and MUST be `allow_only`, with
  English and Hebrew examples. Result: **17/17 unique candidates now match the
  reference semantics**, versus 17/19 with two wrong `allow` effects before.
- **Stable confirmation:** proposals are cached for 10 minutes by
  `sha(clause, registry, clarifications)`, so a recompile after the author
  answers YES sees the same `confirm_<content-hash>`. On the 20-document Hebrew
  slice this moved confirmed compilation from 1/20 to **20/20** (TP 120, FN 0,
  FP 0, TN 86, recall 100%).
- Example (exact prompt is in the trace artifact):
  `מותר להפעיל delete_contact רק אם age_days קטן מ-100.` →
  `{"candidates":[{"effect":"allow_only","action":"delete_contact","condition":{"op":"lt","left":{"field":"arg.age_days"},"right":{"value":100}}}]}`.

## Integration contract: parallel + hybrid selection

For each document the deterministic pass runs over every clause and SubQ
proposals are requested **concurrently** (bounded to four workers, one document
deadline, per-clause errors isolated). Selection is deterministic:

1. **Unique offline parse wins.** An extra LLM alternative can no longer turn
   it into `ambiguous`; a semantic disagreement is logged as an
   `llm_disagreement` warning finding.
2. **Agreement** adds no ambiguity (the canonical IR sets are compared).
3. **Offline abstained:** unique LLM proposals become a `confirm_<id>` question;
   several become explicit `ambiguous` options.
4. **LLM-only confirmation** is bound to the stored proposal; it is never an
   automatic approval.

Provider failures get bounded exponential backoff (three attempts, honoring a
bounded `Retry-After`), and a 4xx other than 429 is never retried.

## Offline vs hybrid overlap

| Set | Count |
|---|---:|
| Compiled by both | 207 |
| Offline only | 0 |
| Hybrid only (all Hebrew) | 18 |
| Neither | 75 |
| Union coverage | **75.0%** |

The offline set is a strict subset of the confirmed hybrid set. Hybrid adds no
false authorization; it recovers Hebrew documents that the English grammar
cannot parse.

## Artifact paths

- `policy-state/nlp/holdout-v3.jsonl` (frozen holdout)
- `policy-state/nlp/coupled-offline.json`
- `policy-state/nlp/coupled-hybrid-300.json` (unconfirmed + confirmed summaries)
- `policy-state/nlp/subq-hebrew-trace-20-v2.json`
- `policy-state/nlp/coupled-hebrew-hybrid.json`
- `COUPLED_E2E_REPORT.md` (this file)

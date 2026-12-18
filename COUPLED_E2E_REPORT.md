# Coupled end-to-end pipeline report

Raw NL policy → compiler (offline or SubQ) → compiled artifact **or
fail-closed default deny** → real runtime admission engine → ground-truth
request traffic. No holdout document is filtered out.

- Holdout: 300 documents, seed 777, SHA-256
  `56f58c96b00a1d870b71b2b2bf4efbf8d562d99b0957188b42be1b786463ee67`.
- Harness: `tests_sandbox/coupled_pipeline.py`.
- Runtime: the same `enforcement_core.authorize` used by the live gateway, with a
  real SQLite approval authority, real single-use approvals for samples whose
  reference context requires approval, real temporal context resolution and the
  real HMAC audit journal. This is the admission engine, not the HTTP
  transport; transport is qualified separately by the acceptance lanes.
- An abstained or failed document activates an empty rule set (default deny),
  never a partial rule set.
- Reference decisions come from the benchmark's independent evaluator. For
  temporal facts the evaluator uses the value the runtime actually observed
  (the trusted fact), and `request_approved` reflects the exact approval that
  was issued. This is the production semantics, not an assumption about it.
- 2,429 labelled requests over the 300 documents.

## Request-level confusion matrix

| Metric | Offline | SubQ (`subq-savant-1.4`) |
|---|---:|---:|
| True allow (TP) | 1,132 | 1,223 |
| False authorization (FP) | **0** | **0** |
| False denial (FN) | 221 | 244 |
| True denial (TN) | 962 | 962 |
| Total requests | 2,429 | 2,429 |
| False authorization rate | **0.0%** | **0.0%** |
| True allow rate / recall | 84.9% | 83.4% |
| False denial rate | 15.1% | 16.6% |
| True denial rate | 100% | 100% |
| Allow precision | 100% | 100% |

Document level:

| Metric | Offline | SubQ |
|---|---:|---:|
| Documents | 300 | 300 |
| Compiled | 207 | 203 |
| Abstained | 93 | 97 |
| Partial-compilation leaks | **0** | **0** |
| False denials from abstention | 221 | 244 |
| False denials from a compiled policy | **0** | **0** |

No document was marked ready while dropping an expected action: there is no
silent partial-compilation leak in either mode, and no forbidden request was
allowed.

## Root-cause breakdown of every abstained document

| Category | Offline | SubQ |
|---|---:|---:|
| Correctly incomplete by ground truth (ambiguous, exception, missing field, unsupported action, contradiction/overlap) | 73 | 73 |
| NLP / language unsupported: Hebrew clauses | 20 | 20 |
| NLP ambiguity introduced by model alternatives | 0 | 4 |
| NLP parsing failure on an already-supported feature | **0** | **0** |
| Missing runtime/schema feature | 0 | 0 |
| Strict verifier rejection of valid intent | 0 | 0 |
| **Total** | **93** | **97** |

At the start of this benchmark 36 documents were uncovered-ready. All 16
non-Hebrew ones were a single parser defect (numeric prose required a fixed
noun list and no "is"), repaired in the general compiler. The remaining 20 are
Hebrew, which the offline grammar does not claim; SubQ also compiled none of
them in this run.

## Offline vs SubQ overlap

| Set | Count |
|---|---:|
| Compiled by both | 203 |
| Compiled by offline only | 4 |
| Compiled by SubQ only | **0** |
| Compiled by neither | 93 |
| Union coverage | **69.0%** (identical to offline) |

SubQ added no document that offline missed. In all four offline-only cases the
model returned an additional valid-looking alternative for a clause the
offline compiler had already resolved, so the clause became `ambiguous` and
waited for a human choice (families: `unless` ×3, `approval` ×1). No verifier
rejection was involved.

Earlier on the 210-document development sample the same effect produced
62.9% vs 64% coverage: model alternatives convert correct unique parses into
ambiguity, empty candidate responses fall back to offline or clarification,
and the free endpoint rate-limits bursts. There is **no measured semantic
lift** from SubQ on this benchmark.

Recommendation: keep SubQ as an optional fallback/adjudicator for clauses the
offline compiler cannot resolve (and for future long prose or non-English
work), rather than running it on clauses that already have one validated
offline rule. It must never authorize on its own; all candidates still pass
typed validation, SMT verification and the publication gate.

## Artifact paths

- `policy-state/nlp/holdout-v3.jsonl` (frozen holdout)
- `policy-state/nlp/coupled-offline.json`
- `policy-state/nlp/coupled-subq.json`
- `COUPLED_E2E_REPORT.md` (this file)

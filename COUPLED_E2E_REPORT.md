# Coupled end-to-end pipeline report

Raw NL policy → compiler (offline or SubQ) → compiled artifact **or
fail-closed default deny** → real runtime admission engine → ground-truth
request traffic. No holdout document is filtered out.

- Holdout: 300 documents, seed 777, SHA-256
  `56f58c96b00a1d870b71b2b2bf4efbf8d562d99b0957188b42be1b786463ee67`.
- Harness: `tests_sandbox/coupled_pipeline.py`; provider trace:
  `tests_sandbox/subq_trace.py`.
- Runtime: the same `enforcement_core.authorize` used by the live gateway, with a
  real SQLite approval authority, real single-use approvals for samples whose
  reference context requires approval, real temporal context resolution and the
  real HMAC audit journal. This is the admission engine, not the HTTP
  transport; transport is qualified separately by the acceptance lanes.
- An abstained or failed document activates an empty rule set (default deny),
  never a partial rule set.
- Reference decisions come from the benchmark's independent evaluator. For
  temporal facts the evaluator uses the value the runtime actually observed,
  and `request_approved` reflects the exact approval that was issued.
- 2,429 labelled requests over the 300 documents.

## Request-level confusion matrix (corrected)

| Metric | Offline | SubQ (`subq-savant-1.4`) |
|---|---:|---:|
| True allow (TP) | 1,246 | 1,223 |
| False authorization (FP) | **0** | **0** |
| False denial (FN) | 221 | 244 |
| True denial (TN) | 962 | 962 |
| Total requests | 2,429 | 2,429 |
| False authorization rate | **0.0%** | **0.0%** |
| True allow rate / recall | 84.9% | 83.4% |
| False denial rate | 15.1% | 16.6% |
| True denial rate | 100% | 100% |
| Allow precision | 100% | 100% |

All four cells sum to 2,429 in both reports. An earlier draft quoted the offline
TP from a pre-repair run (1,132) next to post-repair FN/recall values; the table
above is recomputed from `coupled-offline.json`. Offline TP (1,246) is now
higher than SubQ TP (1,223), consistent with the offline compiled set being a
superset of SubQ's.

Document level:

| Metric | Offline | SubQ |
|---|---:|---:|
| Documents | 300 | 300 |
| Compiled | 207 | 203 |
| Abstained | 93 | 97 |
| Partial-compilation leaks | **0** | **0** |
| False denials from abstention | 221 | 244 |
| False denials from a compiled policy | **0** | **0** |

No document was marked ready while dropping an expected action, and no
forbidden request was allowed in either mode.

## Root-cause breakdown of every abstained document

| Category | Offline | SubQ |
|---|---:|---:|
| Correctly incomplete by ground truth | 73 | 73 |
| Hebrew, English-only offline grammar | 20 | 20 |
| Model-introduced ambiguity | 0 | 4 |
| Parser failure on a supported feature | **0** | **0** |
| Missing runtime/schema feature | 0 | 0 |
| Strict verifier rejection of valid intent | 0 | 0 |
| **Total** | **93** | **97** |

## Why Hebrew is 0/20 under SubQ

Traced with the exact production prompt and the raw provider response
(`policy-state/nlp/subq-hebrew-trace-20.json`):

- **SubQ was invoked on all 20.** With 1.5 s pacing: 19 returned a typed
  candidate that passed `validate_rule`, 1 returned an invalid rule
  (`ValueError: invalid generic rule`), **0 provider errors, 0 empty responses**.
- **17 of the 19 valid candidates match the reference semantics exactly.** Two
  are valid but wrong: the model emitted `allow` instead of `allow_only`
  (`nlp-000068`, `nlp-000076`), which would be under-restrictive if combined
  with other grants.
- **None of them is activated.** `compile_document` deliberately holds any
  LLM-only interpretation behind a `confirm_<candidate_id>` question that a
  human must answer YES; the automated harness supplies no answer. That is the
  proximate reason for the abstention, not model incapability.
- **In the unpaced bulk run every Hebrew row instead reports
  `llm_unavailable`**: the free endpoint rate-limited or timed out under
  back-to-back calls. Those 20 rows are provider failures, not a measure of
  Hebrew understanding.

Three exact examples (document, raw response; full prompt and registry are in
the trace JSON):

```
DOC: מותר להפעיל delete_contact רק אם age_days קטן מ-100.
RAW: {"candidates":[{"effect":"allow_only","action":"delete_contact",
     "condition":{"op":"lt","left":{"field":"arg.age_days"},"right":{"value":100}}}]}

DOC: מותר להפעיל cancel_shipment רק אם age_hours קטן מ-9000.
RAW: {"candidates":[{"effect":"allow_only","action":"cancel_shipment",
     "condition":{"op":"lt","left":{"field":"arg.age_hours"},"right":{"value":9000}}}]}

DOC: מותר להפעיל wire_transfer רק אם amount קטן מ-500.
RAW: {"candidates":[{"effect":"allow_only","action":"wire_transfer",
     "condition":{"op":"lt","left":{"field":"arg.amount"},"right":{"value":500}}}]}
```

Attempting to auto-confirm all single candidates and recompiling compiled only
1 of 20 Hebrew documents: recompilation calls the model again, the candidate
IDs are regenerated, and the stored `confirm_<id>` answers no longer match.
That instability is an integration defect independent of the model.

## Integration contract

`compile_document` currently:

1. runs the deterministic offline grammar on every clause;
2. if the provider is real, also asks SubQ for up to four candidates;
3. deduplicates both sets by canonical AST;
4. treats more than one remaining option as `ambiguous`;
5. treats a single LLM-only option as `needs_info` until a human confirms it.

The model is therefore an *equal proposer*, not a fallback. That is why the four
offline-only documents became `ambiguous`: SubQ added a second valid-looking
alternative for a clause the offline compiler had already resolved uniquely.

`LLM_ASSIST_MODE` now selects the contract: `always` keeps the historical
behavior; `fallback` calls the model only for clauses the offline grammar could
not resolve, so it can never degrade a correct unique parse. The default stays
`always` for compatibility; measured evidence favors `fallback` for production.

## Offline vs SubQ overlap

| Set | Count |
|---|---:|
| Compiled by both | 203 |
| Offline only | 4 |
| **SubQ only** | **0** |
| Neither | 93 |
| Union coverage | **69.0%** (identical to offline) |

SubQ adds no document. Earlier on the 210-document development sample the same
effects gave 62.9% vs 64%: alternatives turning unique parses ambiguous, empty
candidate responses at temperature 1, and free-tier rate limits. There is **no
measured semantic lift** from SubQ on this benchmark.

Recommendation: gate SubQ behind `LLM_ASSIST_MODE=fallback` for unresolved
clauses, keep the mandatory human confirmation for LLM-only candidates, and
make confirmation stable by binding answers to the stored proposals instead of
regenerating them. SubQ must never authorize on its own.

## Artifact paths

- `policy-state/nlp/holdout-v3.jsonl` (frozen holdout)
- `policy-state/nlp/coupled-offline.json`, `policy-state/nlp/coupled-subq.json`
- `policy-state/nlp/subq-hebrew-trace-20.json`
- `policy-state/nlp/coupled-hebrew-confirmed.json`
- `COUPLED_E2E_REPORT.md` (this file)

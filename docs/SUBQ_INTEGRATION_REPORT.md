# SubQ integration report

## Provider identity

- Provider: SubQ, OpenAI-compatible chat-completions API at
  `https://api.subq.ai/v1` (host recorded from the owner-provided local
  configuration; credentials are never printed or committed).
- Model used: **`subq-savant-1.4`**, confirmed by `GET /v1/models` and by the
  `model` field of each completion. The catalog also lists
  `subq-savant-latest`, `subq-snap-1.1` and others.
- Credentials: supplied by the owner in the local, git-ignored `chatbot/.env`.
  No key appears in source, logs or this report.

## Integration

`chatbot/config.py` accepts `SUBQ_API_KEY`, `SUBQ_BASE_URL`, `SUBQ_MODEL` as
aliases for the explicit `LLM_*` settings (explicit values win; `TF_*` remains
supported). `chatbot/llm.py` is the only network client and now:

- sends a configurable temperature (`LLM_TEMPERATURE`, default 0),
- records token usage from the response (`last_usage`),
- performs one bounded retry for transient failures, never for a non-429 4xx,
- applies a 30 s cooldown after a failure,
- never includes the key or response body in errors.

The SubQ endpoint rejects any temperature other than 1
(`{"error":{"message":"Unsupported value: 'temperature' must be 1."}}`), so
real SubQ runs set `LLM_TEMPERATURE=1`.

## Real inference evidence

- A direct chat call returned `READY` with usage `{prompt: 38, completion: 4, total: 42}`.
- `model_parse` on "delete_contact is allowed only if age_days is below five thousand."
  produced a valid typed candidate `allow_only arg.age_days < 5000`.
- Every LLM candidate still passes `validate_rule`, SMT verification, scenario
  review and the publication gate; the LLM never authorizes a request.

## Parallel execution and hybrid selection

The deterministic pass runs over every clause while SubQ proposals are requested
concurrently (bounded to four workers under one document deadline; one clause's
failure never disables another). The selector is deterministic: a unique offline
parse always wins (LLM alternatives can no longer create `ambiguous`; a
semantic disagreement is logged as an `llm_disagreement` warning), agreement
adds no ambiguity, and only an abstaining offline grammar lets SubQ propose -
still behind the `confirm_<content-hash>` human gate. Proposals are cached for
ten minutes by `sha(clause, registry, clarifications)` so a recompile after the
author answers YES sees the same candidate ID. `LLM_ASSIST_MODE=fallback`
remains available but is not the default.

On the 300-document holdout this gives: offline 207 compiled / recall 84.9%;
hybrid unconfirmed identical (no regression); hybrid confirmed **225 compiled /
recall 92.3%**, 0 false authorizations, 0 partial-compilation leaks. The union
of offline and hybrid is exactly the hybrid set (all 18 additions are Hebrew).
Two Hebrew documents remain unresolved by provider failures (`llm_unavailable`),
reported separately from semantic abstentions.

## Prompt repair (allow vs allow_only)

The instruction now states that restrictive wording - `only if`, `only when`,
`provided that`, `unless`, Hebrew `רק אם` (= only if), `אסור ... אלא אם` - is a
necessary condition and must be `allow_only`, with English and Hebrew examples.
Re-running the 20-document Hebrew trace: **17/17 unique candidates match the
reference semantics** (previously 17/19, with two `allow` effects where
`allow_only` was required), and 0 false authorizations. The 3 remaining trace
entries are duplicate clauses served from the proposal cache.

## Measured benchmark result (210 stratified documents)

| Mode | Compiled ready | Semantic errors | False authorizations | Coverage |
|---|---:|---:|---:|---:|
| Offline, comparable subset | about 64% coverage | 0 | 0 | 64.0% |
| SubQ-assisted | 132 | 0 | 0 | 62.9% |

An earlier 150-document run measured 96 offline vs 94 SubQ (62.7%); the larger
run is consistent.

SubQ did **not** improve coverage on this benchmark. Observed causes:

- The benchmark's controlled prose is already covered by the offline grammar.
- At temperature 1 the model sometimes returns no candidates; the compiler
  correctly falls back to the offline result or asks for clarification.
- When the model proposes an alternative to a correct offline parse, the
  clause becomes `ambiguous` and waits for a human choice.
- The free endpoint returned HTTP 429 under bursts; the bounded retry does not
  hide an exhausted rate limit.
- Hebrew clauses reached the compiler but compiled in 0 of 10 sampled cases.

Latency: mean 198 ms per document in the 210-document run (408 ms in the
earlier 150-document run), maximum 11.8 s; about 800 tokens per document. No
unsafe outcome was produced by either mode.

## Remaining work

The 200-policy LLM target is met by document count (210 documents, each 1-2
clauses), but the 5,000-document benchmark and a blind SubQ holdout were not
completed. Multi-turn clarification against SubQ is not implemented.

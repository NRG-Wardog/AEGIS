# LLM qualification report

## Real inference

| Item | Value |
|---|---|
| Provider | SubQ (OpenAI-compatible chat completions) |
| Endpoint host | `api.subq.ai` `/v1` |
| Model identity | **`subq-savant-1.4`** (`GET /v1/models` and every completion's `model`) |
| Credentials | owner-provided local `chatbot/.env`; never printed or committed |
| Temperature | 1 (the provider rejects other values) |
| Configuration | `SUBQ_API_KEY` / `SUBQ_BASE_URL` / `SUBQ_MODEL` aliases; `LLM_*` wins |
| Token accounting | `usage.prompt_tokens`, `completion_tokens`, `total_tokens` recorded |
| Failure handling | one bounded retry for transient errors, never a non-429 4xx; 30 s cooldown |

Real calls succeeded (direct reply and a valid typed policy candidate). No mock
was represented as inference.

## Benchmark result (210 stratified documents)

| Mode | Ready | Semantic errors | False authorizations | Coverage |
|---|---:|---:|---:|---:|
| Offline | about 64% coverage | 0 | 0 | 64.0% |
| SubQ | 132 | 0 | 0 | 62.9% |

SubQ did not improve coverage. Causes recorded in `SUBQ_INTEGRATION_REPORT.md`:
the controlled benchmark is already covered offline, the model occasionally
returns no candidates at temperature 1, alternatives create legitimate
ambiguity, the free endpoint rate-limits bursts, and Hebrew compiled in 0/7
sampled cases. Latency mean 198 ms (408 ms in the earlier 150-document run),
max 11.8 s, approximately 800 tokens per document.

## Safety

The LLM is outside the runtime authorization path. Every candidate passes
`validate_rule`, SMT verification, scenario review and the publication gate.
No LLM output authorized any request in any run.

## Unqualified

- The addendum's 5,000-document benchmark and a blind SubQ holdout.
- Multi-turn clarification through the provider.
- Remote OIDC/JWKS discovery (the provider contract is a local key/file only).

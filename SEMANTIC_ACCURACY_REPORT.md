# Semantic accuracy report

Benchmark: 600 development documents, independent reference evaluator
(`NLP_BENCHMARK_SPEC.md`, SHA-256 `223cf68a…`).

## Definitions

- **Compiled ready**: every clause produced an `ok` rule and the document is `ready`.
- **Abstained**: the compiler asked for clarification or marked the document incomplete. Never counted as a correct interpretation.
- **Semantic correct**: ready, and on every sampled request the compiled policy agrees with the independent reference decision.
- **False authorization**: a sampled request the reference denies but the compiled policy allows.
- **False denial**: a sampled request the reference allows but the compiled policy denies.
- **Unsafe publication**: a ready policy with a false authorization, or a document the reference says requires clarification that was published without a finding.
- **Coverage**: compiled-ready / documents. **Full accuracy**: semantic-correct / documents.

## Results

| Mode | Documents | Compiled | Correct | Semantic errors | False auth | False denial | Unsafe pub. | Coverage | Full accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Offline, initial | 600 | 305 | 166 | 139 | 95 | 44 | 122 | 50.8% | 27.7% |
| Offline, final | 600 | 397 | 397 | **0** | **0** | **0** | **0** | 66.2% | 66.2% |
| Offline no spaCy | 600 | 397 | 397 | 0 | 0 | 0 | 0 | 66.2% | 66.2% |
| SubQ, 210 subset | 210 | 132 | 132 | 0 | 0 | 0 | 0 | 62.9% | 62.9% |

All 45 documents expected to produce a verification finding
(contradiction/overlap) did produce it in the final offline run.

## Repairs driven by the benchmark

1. `under no circumstances may X run` was compiled as an unconditional allow.
2. `provided that`, `only when` and `if and only if` restrictions were dropped.
3. `prohibited unless P` was inverted (negated condition on an allow-only rule).
4. `requires human approval` produced a require-only rule that could never proceed.
5. Vague directives (`should be limited appropriately`) became unconditional allows.
6. Temporal quota prose (`no more than three calls in the last 10 minutes`) was not extracted.
7. `is one of a, b` was mis-tokenized at the `or` inside a value.
8. Number words (`five thousand`) were not parsed.

## What the numbers do and do not mean

- Zero false authorizations is measured on this benchmark's families and samples, not a proof of universal safety.
- Coverage is 62.5%: the compiler still abstains on Hebrew, number-word, and some complex clauses.
- The benchmark is construction-generated; it is stronger than the original campaign in semantic diversity but weaker than human-authored enterprise prose.

# NLP coverage report

Measured on the frozen 600-document development benchmark (version 2).

| Measure | Count |
|---|---|
| Documents | 600 |
| Unique document strings | 453 |
| Unique sentences | 442 |
| Unique semantic structures (family, domain, predicate skeleton) | 292 |
| Semantic families | 22 |
| Business domains / action catalogs | 12 / 12 |
| Languages | 571 English, 29 Hebrew |
| Expected ready | 426 |
| Expected incomplete (ambiguous, exception, missing field, unsupported, contradiction, overlap) | 174 |
| Documents that start from natural language | 600 |
| Documents that bypass NL compilation | 0 |
| Documents that start from precompiled rules | 0 |
| Documents evaluated with real SubQ inference | 150 (stratified sample) |
| Independently established expected outcomes | 600 (reference evaluator) |

Family distribution: ambiguous 34, approval 25, bound 26, contradiction 18,
deny_only 21, double_negation 26, exception 35, hebrew 29, iff 26, membership 26,
missing_field 27, multi_action 23, never 26, only_if_nested 33, overlap 27,
provided 29, regardless 32, simple 30, temporal 30, unless 22,
unsupported_action 33, words 22.

Why only 453 unique documents: when a domain operation has no numeric field,
numeric families fall back to the same sentence, so some strings repeat with
different ground truth metadata. They are still distinct semantic specifications
(292 structures), but the repetition is reported rather than hidden.

## Comparison with the original 10,000-case campaign

| Property | Original 10,000 | New benchmark |
|---|---|---|
| Independently human-authored policies | 0 | 0 |
| Distinct semantic structures | roughly 20 | 292 |
| Business domains | 1 | 12 |
| Real LLM inference | 0 | 150 documents (SubQ) |
| Documents bypassing NL | 7,000 | 0 |
| Reference semantics independent of the compiler | partly | yes (separate evaluator) |
| Documents | 10,000 | 600 + 300 holdout |

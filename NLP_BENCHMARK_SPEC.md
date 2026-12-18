# NLP benchmark specification (version 2)

Artifact: `tests_sandbox/nlp_benchmark.py`; frozen data
`policy-state/nlp/NLP_GROUND_TRUTH.jsonl` (SHA-256
`223cf68a0b371404d9876ecec7e7f8290fd78ca83e41e7bf59ac2cdabad671bd`).
Development set 600 documents (seed 20261218); fresh holdout 300 documents
(seed 777, SHA-256 `56f58c96…`) evaluated once after the compiler was frozen.

## What it is

A construction-generated benchmark of natural-language policies across
**12 business domains** and **22 semantic families**, with an independent
reference semantics. It was created because the existing 10,000-case campaign
is mostly parameter repetitions (see `EXISTING_10000_CASE_AUDIT.md`).

Generation composes:

- A domain catalog (banking, healthcare, HR, CRM, e-commerce, insurance,
  logistics, education, cloud, documents, procurement, administration), each
  with 3 operations and typed fields (integer, boolean, string enum).
- A semantic family that fixes the intended meaning, e.g. `simple`, `bound`,
  `iff`, `provided`, `unless`, `double_negation`, `approval`, `temporal`,
  `membership`, `never`, `deny_only`, `overlap`, `only_if_nested`,
  `multi_action`, `exception`, `ambiguous`, `missing_field`,
  `unsupported_action`, `words`, `contradiction`, `regardless`, `hebrew`.
- Random parameters (operation, field, threshold, enum values) over a fixed
  seed.

The intended meaning is expressed in a small reference predicate language and
evaluated by `evaluate_predicate` / `reference_decision`, which do **not** call
the AEGIS compiler. Catalogs are normalized by the shared schema loader, which
is the only AEGIS code used during authoring.

## Ground-truth record

Each JSONL line contains: `id`, `version`, `domain`, `family`, `language`,
`document`, `expected_status` (`ready` / `incomplete`), `expected_rules`
(`action`, `effect`, reference predicate), optional `expect_finding`,
`note`, `samples` (concrete args/context requests), and `catalog_sha256`.
Every record is validated before freezing: predicates must evaluate over all
samples and reference decisions must be total.

## Evaluation modes

| Mode | Command | What runs |
|---|---|---|
| offline | `--evaluate offline` | deterministic grammar + spaCy phrase matching |
| offline no spaCy | `--evaluate offline_nospacy` | same, with `AEGIS_SPACY=0` |
| SubQ | `--evaluate subq` | offline grammar + real SubQ model candidates |

Metrics per mode: documents, expected-ready, compiled-ready, abstained,
correct abstentions, semantic correctness on decision samples, action-binding
correctness, false authorizations, false denials, unsafe publications, expected
findings reported, accuracy among compiled, coverage, full accuracy, latency,
and per-language/domain/family breakdowns. A document that compiles but
disagrees with the reference on any sample is a semantic error; a document that
asks for clarification is an abstention, never counted as correct
interpretation.

## Honest limitations

- Documents are machine-composed from semantic families: they are **not**
  independently human-authored prose. The reference semantics is independent
  of the compiler, but the text distribution is narrower than real policies.
- 5,000 documents were not reached; 600 development + 300 holdout were.
- The holdout is a fresh random sample of the same generator, not a new
  linguistic distribution.
- Hebrew documents are included, but the offline grammar is English-only; the
  sampled SubQ run compiled none of them.

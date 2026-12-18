# Audit of the existing 10,000-case campaign

Scope: `tests_sandbox/scale_acceptance.py` + `tests_sandbox/product_cases.py` +
`tests_sandbox/product_harness.py` at the qualified candidate `2ce5b37`.
Counts below are measured from the generators (not estimated), and each claim
names the code path that establishes it.

## Verdict

The 10,000 cases are a real regression and integration suite: every case was
executed, expectations are mostly independent, and the E2E lane performs real
MCP calls with real backend receipts. They are **not** evidence of broad
natural-language comprehension. Almost all cases are numeric repetitions of a
handful of templates, and 7,000 of 10,000 never compile a policy from natural
language at all.

## Measured inventory

| Lane | Cases | Natural-language policy compiled? | Unique documents | Unique semantic structures | Real LLM |
|---|---:|---|---:|---:|---:|
| catalog | 1,000 | No (schema load/validate; one fixed 3-line doc for coverage) | 1,000 (action name varies) | 10 schema variants | 0 |
| offline | 1,000 | Yes, offline grammar | 1,000 | 6 parsed AST shapes (600 cases parse; numeric thresholds vary) | 0 |
| hybrid | 1,000 | Yes, offline + scripted model | 1,000 | 1 sentence template x 10 scripted model behaviours | 0 |
| smt | 1,000 | No (typed rule sets) | n/a | 5 rule-set shapes | 0 |
| review | 1,000 | No (typed rule sets) | n/a | 1 old/new threshold shape | 0 |
| custody | 1,000 | No (crypto/rollback) | n/a | 4 tamper variants | 0 |
| operations | 1,000 | No (approval workflow) | n/a | 5 workflow branches | 0 |
| runtime | 1,000 | No (typed rule) | n/a | 1 rule, 12 input combinations | 0 |
| audit | 1,000 | No (audit chain) | n/a | 4 tamper variants | 0 |
| e2e | 1,000 | Yes, Studio compile (offline) | 1,000 | 2 structures (`export_data` destination alternates) x salary limit | 0 |

Derived counts:

- Cases that go from natural-language text to a compiled typed rule: **3,000**
  (offline, hybrid, e2e).
- Cases that start from precompiled typed rules or non-policy state:
  **7,000** (catalog, smt, review, custody, operations, runtime, audit).
- Distinct natural-language sentence templates across the whole campaign:
  **about 16** (10 offline templates, 1 hybrid template, 2 catalog sentences,
  2-3 E2E clauses).
- Distinct normalized policy structures: **on the order of 20**, before
  numeric parameters.
- Independently authored policy documents: **0**. Every document is generated
  by `product_cases.py` / `product_harness.policy()`.
- Parameter substitutions (numeric threshold, action name, destination):
  effectively **all 10,000**.
- Business domains: **1** (a synthetic bank/asset fixture).
- Policies processed through spaCy: **3,000** (every `local_parse` call in the
  offline, hybrid and E2E lanes). spaCy is genuinely installed and executed;
  its only role is matching registered action names/phrases
  (`chatbot/adapter/generic.py`, `language()`).
- Policies processed by deterministic parsing: the same 3,000, plus the
  source partition in every catalog case.
- Policies processed by regular expressions: all input validation.
- Policies processed by actual LLM inference: **0** (the hybrid lane uses a
  scripted `Model` object; E2E runs `LLM_MODE=offline`).
- Cases testing runtime enforcement only: **1,000** (`runtime`) plus the
  enforcement half of E2E.
- Cases testing semantic interpretation: **3,000** at most, and only for the
  narrow controlled grammar.
- Cases testing ambiguity/clarification: **200** (hybrid variants 5 and 6
  assert `ambiguous` + `incomplete`). No campaign case asserts the content of a
  clarification question.
- Cases whose expected outcomes are established independently of the
  implementation under test: runtime (truth table), review (arithmetic),
  custody/operations/audit (cryptographic and state invariants), E2E
  (independent scenario oracle plus explicit MCP allow/deny and exact
  receipts). Offline and SMT expectations are independently *written* but
  evaluated through the implementation under test.

## Is spaCy actually active?

Yes. `chatbot/adapter/generic.py:language()` imports spaCy and builds a
`PhraseMatcher`; the offline, hybrid and E2E lanes call `local_parse`. The
campaign does not measure spaCy's contribution, and there is no ablation.
`SPACY_ABLATION_REPORT.md` addresses it separately.

## Circular validation found

1. `chatbot/tests/test_generic_compiler.py:44-46`: expected scenario outcome is
   computed by `decide()` (the engine under test) and compared with the
   scenario the same engine generated.
2. `chatbot/tests/test_scenarios.py:26`: the same self-comparison for legacy
   scenarios.
3. `tests_sandbox/test_generic_mcp.py:51`: review answers submitted to
   `/api/confirm` are copied from the compiler's own scenarios.
4. `tests_sandbox/product_cases.py:99-105` (offline lane): the parsed condition
   is checked by `generic_policy.evaluate`, a second evaluator inside the
   implementation under test, although the expected formulas are independent.
5. `tests_sandbox/product_cases.py:157-163` (SMT lane): independent arithmetic
   expectations are answered by the solver under test.
6. `tests_sandbox/test_formal_regex.py:14-22`: the concrete matcher is compared
   with the symbolic encoding from the same module (different code paths, same
   design).

The E2E lane is the strongest: its scenario oracle compares fixture
arguments against an independently written formula (`product_harness.py:31-34,
119-125`), and the MCP calls assert explicit allow/deny results, exact backend
receipts and an audit chain.

## What the campaign genuinely establishes

- Default deny, exact approval binding, single-use consumption, replay denial.
- Policy hot reload and rollback/corruption fail-closed behavior.
- Signature, watermark and audit-chain integrity.
- Runtime/schema/operator agreement on small finite domains.
- Real MCP/HTTP integration with receipts and no dispatch on denial.

## What it does not establish

- Understanding of free-form prose, multi-sentence policies, exceptions,
  pronouns, negation scope or temporal language.
- Any contribution from an LLM (none was used).
- Generalization to new catalogs, domains or long enterprise documents.
- A measured performance profile.

The independent benchmark in `NLP_BENCHMARK_SPEC.md` is designed to fill that
gap and is reported separately; these existing cases remain the regression
baseline and were not weakened or deleted.

# AEGIS — Challenge 4: Policy Compiler

**Start here:** [Problem → solution → architecture](ARCHITECTURE.md).

**Team:** Jensen's Angels (`@NRG-Wardog`, `@bar19072003`, `@YahavEfrati`, `@binyami8`, `@misskiki29`; final team roster and event slug pending owner sign-off)  
**Challenge:** Challenge #4 — Policy Compiler ([GUIDE.md](GUIDE.md))  
**Presentation (6 slides, current candidate):** [demo.pdf](demo.pdf) ([slides.html](slides.html)) · **Research Paper (4 pages):** [research-paper.pdf](research-paper.pdf) ([research-paper.html](research-paper.html)) · **Evidence:** [evidence/README.md](evidence/README.md)

## Judge quick start

```bash
python -m pip install -r requirements-hybrid.txt -r requirements-mcp.txt
python judge_demo.py
```

`pip install` is first-time package installation only. `judge_demo.py` itself
runs fully **offline with no API key**: it compiles plain-English policies,
shows the typed IR, shows Z3 rejecting a contradictory policy, publishes a
signed revision, executes allowed and denied requests through the real MCP
gateway, and prints backend receipts and the verified audit chain.

For the interactive browser console (compiler, Z3 playground, enforcement,
approval, audit and policy-lifecycle examples):

```bash
python demo/visual_demo.py --port 8899
python demo/visual/validate_playground.py --base http://127.0.0.1:8899
```

## Submission artifacts

- Scenario card (organization, use case, 3 policies): [SCENARIO.md](SCENARIO.md)
- Canonical executed allow/deny transcript and residual gaps: [TRACE.md](TRACE.md)
- Sanitized evidence bundle: [evidence/judge/](evidence/judge/)
- Submission checklist: [SUBMIT.md](SUBMIT.md)
- Demo: [demo.pdf](demo.pdf) ([slides.html](slides.html)); recording URL: _placeholder until added_
- Five-minute walkthrough: [DEMO_SCRIPT.md](DEMO_SCRIPT.md)
- Full qualification evidence: [QUALIFICATION_REPORT.md](QUALIFICATION_REPORT.md)

## LLM assistance (optional, never authoritative)

- `LLM_ASSIST_MODE=always` (default): when a real model is configured, SubQ is
  invoked **in parallel** for every clause. The deterministic hybrid selector
  still prefers a unique offline parse, so a model alternative can never turn it
  into `ambiguous`; disagreement is logged. Only clauses the offline grammar
  cannot resolve fall through to an LLM proposal, which needs human
  confirmation.
- `LLM_ASSIST_MODE=fallback`: the model is called only for unresolved clauses.
- `AEGIS_SPACY=0` disables the spaCy phrase matcher (measured to make no
  difference on the benchmark).

The runtime authorization path is deterministic and never calls a model.

## Protocol adapters: MCP and JSON HTTP

See [EXTENDED_GATEWAY.md](EXTENDED_GATEWAY.md) for the dynamic gateway's expanded structured policy, payload codecs, authentication, and streaming implementation, and [RESOURCE_LIMITS.md](RESOURCE_LIMITS.md) for operator resource budgets. [REST_GUIDE.md](REST_GUIDE.md) describes the legacy bounded adapter. Full transport qualification remains pending.

## Compiler output: portable control catalog

See [CONTROL_CATALOG.md](CONTROL_CATALOG.md) for signed export, independent verification and deployment of the exact approved runtime IR. Banking is an example; the compiler is registry-driven.

## Quick start (offline, no API key required)

Everything needed to compile, verify, publish and enforce policies runs
locally without a model key: the deterministic offline grammar, Z3
verification, scenario generation, the signed policy catalog, the MCP/HTTP
gateway and the Policy Studio. A SubQ key is optional and only enables
LLM-assisted interpretation of clauses the offline grammar cannot parse; the
LLM is never in the runtime authorization path.

Install Python 3.12 dependencies:
```bash
python -m pip install -r requirements-hybrid.txt -r requirements-mcp.txt
python aegis.py --workspace ./policy-state/demo init --demo
python aegis.py --workspace ./policy-state/demo studio
```

Sign in as `operator` with the generated token in `author/token`. Load
`policy/example.txt`, review and publish. Start the gateway in another terminal:
```bash
python aegis.py --workspace ./policy-state/demo doctor
python aegis.py --workspace ./policy-state/demo gateway
```

The Operations console includes historical policy drafts, a non-dispatching
simulator, request-specific approval inbox, emergency pause/resume, and
recent decisions. Use the [production guide](PRODUCTION_GUIDE.md) for exact
MCP smoke calls and deployment boundaries. No automatic permissions or
synthetic author approval are installed by the launcher.

## Live demo and 10,000-case acceptance

See [DEMO_LIVE.md](DEMO_LIVE.md) for guided or automated real local MCP demos, the 10-stage reproducible matrix, and report aggregation. Each lane has 1,000 stable case IDs; full execution must be established from measured reports, not the manifest.

## Hardened deployment candidate

[Production deployment and release gates](PRODUCTION_GUIDE.md) — signed policy custody, scoped request approval, authenticated local authoring, privilege delta review and integrity-protected audit. Current source is not yet fully runtime-qualified.

## Current hybrid/generic development path

See [HYBRID_GUIDE.md](HYBRID_GUIDE.md) for the interactive banking path and [GENERIC_GUIDE.md](GENERIC_GUIDE.md) for arbitrary supported MCP catalogs, typed conditions, offline/LLM mode and live enforcement. Run [isolated tests](tests_sandbox/README.md). This branch's new code is not covered by the historical measured results below.

## Architecture

A deterministic controlled-NL policy compiler (`policy_ir.py`) lowers banking clauses A–G, controlled paraphrases, and custom policies (`policies/aegis.txt`) into a SHA-256 source-bound typed IR and a single shared predicate algebra (`predicate_ir.py`). The gateway evaluates the lowered predicate IR; the candidate Z3 verifier additionally compares its translation with independently implemented typed-IR semantics, and retains the separate A–G source-policy reference. New proof and custom-policy receipt results require fresh execution. Policy H is compiled and enforced separately via a local capability broker (`sandbox_target.py`, documented in [SANDBOX_TARGET.md](SANDBOX_TARGET.md); native kernel/OpenShell sandboxing is not claimed).

> **Verification update:** The packaged measurements describe frozen revision `c909f335968f` only. The earlier custom `export_customers` denial was redundant because that name was not registered. The new candidate denies a registered tool and checks before/after reachability and rule-removal witnesses. Its Z3, live receipt and native Windows results are pending fresh execution. Do not present historical PDF or JSON results as measurements of this candidate.

## Historical Measured Results (Frozen Revision `c909f335968f`)

| Suite / Property | Target | Observed Result |
| --- | --- | --- |
| Symbolic equivalence `D ∧ (N ⊕ C)` | `policies/sample.md` (A–G) | **UNSAT** (0 counterexamples; 1103.05 ms Z3) |
| Single-rule deletion mutations | `policies/sample.md` (A–G) | **7 / 7 SAT** witnesses |
| Governed tool reachability & composition | `policies/sample.md` (8 tools) | **8 / 8 SAT**; non-payments PAN routing **UNSAT** |
| Generalized custom policy Z3 check | `policies/aegis.txt` (3 rules) | **Historical** (`export_customers` **UNSAT**, 193.89 ms; registry denial, not causal proof) |
| Authorization lifecycle & multi-session | `authorization_lifecycle_test.py` | **2 / 2 PASS** (expiry, concurrency, restart) |
| Isolated Compose acceptance | `sample_probe.py` (A–G + restart) | **PASS** (12/11 exact correlated receipts; post-restart end enforced) |
| Policy H local capability broker | `sandbox_target_test.py` (Linux Docker) | **23 / 23 cases PASS** (6 allowed receipts; symlinks/hardlinks/replay blocked) |

## Reproduce

Requires Python 3.12 and Docker Compose v2:

```bash
python -m pip install -r requirements-formal.txt
python formal_verify.py
python formal_causality_test.py
python custom_policy_probe.py
python authorization_lifecycle_test.py
python sandbox_target_test.py
python sample_probe.py
```

See [SCENARIO.md](SCENARIO.md), [TRACE.md](TRACE.md), [SECURITY_REVIEW.md](SECURITY_REVIEW.md), [SANDBOX_TARGET.md](SANDBOX_TARGET.md), [evidence/formal-evidence.json](evidence/formal-evidence.json), and [SUBMIT.md](SUBMIT.md).

## Research extension — semantic policy changes

`policy_delta.py` compares the old and new permissions over one shared symbolic request domain. It reports expansions, restrictions, equivalent or mixed changes, per-tool SAT witnesses, and a `--require-no-expansion` release check (exit 2 for expansion). Run `python policy_delta_test.py` with the pinned Z3 package. The exact generated SMT-LIB passed 90 native Z3 queries in six sandbox test methods (native Z3 4.13.3; pinned Python adapter remains a local gate). This compares normalized request semantics, not unrestricted English, Policy H, dispatch effects or temporal revocation.

```bash
python policy_delta.py policies/sample.md policies/aegis.txt --output policy-delta-evidence.json
```

## Parameterized controlled language

The compiler supports explicit UTC day sets and whole-hour half-open business windows and unique, bounded provenance field lists. Duplicate/unknown markdown policy headings, ambiguous fields and unsupported classifications/timezones fail closed. `python compiler_semantics_test.py` independently compares 1,672 concrete decisions against direct mathematical conditions (160 step-up + 1,512 day/hour cases). Five tests passed locally on exact source blobs; canonical SMT and Compose acceptance on the new revision remain required. No unrestricted-English theorem is claimed.

### Bounded lifecycle differential verification

`python lifecycle_model_test.py` passed two methods on the exact Engine source prefix (Git blob `7d0f2382869fb0579fbeea938030e84338af7a63`, extracted from runtime blob `17f9402ad9557ad6fd0756fbadd12f36bd6f6bea`) with current compiler/predicate sources. An independent state model reached 299 states and tested 2,414 representative outgoing traces plus five longer traces, checking admission, timestamps, approval memory and durable SQLite state. Scope: one synthetic wire-transfer request, one trusted session process, bounded action/time alphabet. It is not an unbounded temporal theorem or receiver-network proof; full local runtime qualification remains mandatory.

**Judge narrative:** [DEMO_SCRIPT.md](DEMO_SCRIPT.md). Candidate measurements require fresh qualification.

**Current research draft:** [research-paper-candidate.html](research-paper-candidate.html), rendered and visually checked as four pages. It separates historical integrated measurements from candidate component tests. The packaged historical paper PDF is unchanged. Final measurements and owner-approved authorship remain pending.

## Dynamic endpoint gateway

[Declarative adapters and atomic deployment](ADAPTERS.md) — add MCP/HTTP targets through a descriptor, discover a candidate, review and publish a signed catalog without restarting the gateway. The dynamic integration rehearsal is `python demo/dynamic_showcase.py --workspace ./policy-state/dynamic-rehearsal`. Runtime qualification is required.

For the expanded candidate, see [advanced schema and transport extensions](ADVANCED_EXTENSIONS.md) and [distributed deployment and external context](DISTRIBUTED_DEPLOYMENT.md). CI is intentionally deferred at owner request; source completion is not runtime qualification.

Optional shared PostgreSQL admission: [POSTGRES_AUTHORITY.md](POSTGRES_AUTHORITY.md). This is an unqualified source candidate; the existing local SQLite workflow remains the default. Use the shared operator CLI and signed catalog install in PostgreSQL mode.

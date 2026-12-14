# AEGIS — Challenge 4: Policy Compiler

**Team:** AEGIS (`@NRG-Wardog`, `@bar19072003`, `@YahavEfrati`, `@binyami8`, `@misskiki29`; final team roster and event slug pending owner sign-off)  
**Challenge:** Challenge #4 — Policy Compiler ([GUIDE.md](GUIDE.md))  
**Presentation:** [demo.pdf](demo.pdf) ([slides.html](slides.html)) · **Research Paper (4 pages):** [research-paper.pdf](research-paper.pdf) ([research-paper.html](research-paper.html)) · **Evidence:** [evidence/README.md](evidence/README.md)

## Architecture

A deterministic controlled-NL policy compiler (`policy_ir.py`) lowers banking clauses A–G, controlled paraphrases, and custom policies (`policies/aegis.txt`) into a SHA-256 source-bound typed IR and a single shared predicate algebra (`predicate_ir.py`). Both the containerized external gateway (`policy_runtime.py`) and the generalized Z3 verifier (`formal_verify.py`) evaluate that exact same predicate IR. Policy H is compiled and enforced separately via a local capability broker (`sandbox_target.py`, documented in [SANDBOX_TARGET.md](SANDBOX_TARGET.md); native kernel/OpenShell sandboxing is not claimed).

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
python authorization_lifecycle_test.py
python sandbox_target_test.py
python sample_probe.py
```

See [SCENARIO.md](SCENARIO.md), [TRACE.md](TRACE.md), [SECURITY_REVIEW.md](SECURITY_REVIEW.md), [SANDBOX_TARGET.md](SANDBOX_TARGET.md), [evidence/formal-evidence.json](evidence/formal-evidence.json), and [SUBMIT.md](SUBMIT.md).

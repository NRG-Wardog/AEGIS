# AEGIS — Challenge CH4
 
Development candidate. Confirmed roster and event slug pending owner sign-off.

## Current implementation
A restricted policy grammar compiles to a source-bound IR and executable predicates. The external gateway enforces typed requests, per-session authorization and receiver-bound receipt state. The A–G SMT proof covers the declared normalized metadata model, including the conservative PAN destination registry. Policy H is a separate local capability target, not a kernel sandbox. General arbitrary-language equivalence is not claimed.

## Reproduce
On Linux with Python 3.12 and Docker Compose v2:

```bash
python authorization_lifecycle_test.py
python sandbox_target_test.py
python -m pip install -r requirements-formal.txt
python formal_verify.py
python sample_probe.py

```

[Scenario](SCENARIO.md) · [Trace](TRACE.md) · [Security scope](SECURITY_REVIEW.md) · [Submission](SUBMIT.md).
The current CI workflow produces measured artifacts; no prior measurement is a claim about this revision.
Earlier PDFs and evidence are historical until refreshed from a single passing runtime revision.

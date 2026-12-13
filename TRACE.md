# Current private audit remediation

Verified `a4111e8951fbbfb9e2668790b173bd5efc2d7153` — [CI evidence](https://github.com/NRG-Wardog/AEGIS-CH4/actions/runs/49115126465). Reproduce: `python sample_probe.py` on Linux Docker Compose.

All seven sample clauses A-G compile to typed IR and run against the external Compose gateway and receipt service. H is illustrative, not compiled. Session termination persists after gateway recreation, and benign lookup remains allowed. Newer artifact-loading and separate client regression: run 49115373243, pending at the time of this record.

Earlier public-fork evidence links are historical and may not resolve.

---

# TRACE — Policy Compiler
Verified commit: 9ef6da472feecfc5627d84379472d5054c48fbfc. [CI run and JSON artifact](https://github.com/NRG-Wardog/starter-ch4-policy-compiler/actions/runs/49103747016).
Run `python -m unittest -v aegis_prototype && python integration_probe.py` with Python 3.12. No model/API key required.
English inputs: [policies/aegis.txt](policies/aegis.txt). Observed IR: wire_transfer / step_up / 300 seconds; send_mail / approval. External gateway refuses unauthorized operations before recording a synthetic tool receipt.
Observed HTTP fields from CI logs: wire_no_stepup=403; fake_operator=401; wire_stepup=200; mail_no_approval=403; payload_tamper=403; mail_replay=403. The concurrent approval assertion requires exactly one success and three denials; the receipt assertion requires exactly one wire_transfer and one send_mail receipt with approved arguments. CI passed both assertions.
Residual: restricted English grammar; trusted operator is simulated; synthetic receipts rather than real financial or email effects; official lab stub integration not claimed.

## Later verified hardening

Policy-set semantic validation rejects conflicting duplicate time windows and applies explicit deny precedence. Tests and HTTP integration passed at `ab4ef50d8841a97121fed6d7b295950b70f4d7b1` ([unit CI](https://github.com/NRG-Wardog/starter-ch4-policy-compiler/actions/runs/49105641987), [integration CI](https://github.com/NRG-Wardog/starter-ch4-policy-compiler/actions/runs/49105641983)). Two policy-file clauses remain the demonstrated end-to-end cases.

## Final third-policy acceptance

Verified commit `719de68ed82d876bb126a99838da6c10dc88621f`: [CI](https://github.com/NRG-Wardog/starter-ch4-policy-compiler/actions/runs/49106386023). Third English policy explicitly forbids export_customers; the gateway returns explicit_deny=403 even after a simulated trusted operator approval. An unregistered tool returns unregistered=403. The original two policy cases, atomic approval consumption and receipt assertions also pass. Three policy clauses are now exercised end to end.

## Competitive hardening — measured results

[CI](https://github.com/NRG-Wardog/starter-ch4-policy-compiler/actions/runs/49106856876) at `056b14f5a5a6dffe12bae884ab38018805acd3d8`: 128/128 bounded semantic comparisons matched an independent oracle; 0 false allows and 0 false denials. The independent decision table covers four tools, eight authentication ages, approval presence and session binding. Run `python semantic_check.py`; the JSON report includes all observations. This is not a proof for unrestricted English or unmodeled states.

### Judging walkthrough update

Show three clauses → IR → external gateway → observed receipts. Use the 128-case independent decision table, including exact 300/301-second boundary and wrong-session cases. Clearly distinguish the bounded oracle from arbitrary natural-language verification.

## P1 — performance and resilience

Verified revision `ec52c502c68321f9acb4d5a858239031ed534bc4`; [CI and downloadable evidence](https://github.com/NRG-Wardog/starter-ch4-policy-compiler/actions/runs/49107919131).

Added explicit conjunction syntax compiling to independent step-up and human-approval rules. A separately specified bounded oracle matched 48/48 combinations including deny precedence, freshness and session scope. The original 128-case oracle also passed. Observed HTTP restart outcomes: approval_only=403, both=200, after_restart=403, same_request_reapproved=403, new_request=200; two synthetic receipts. Reproduce: `python p1_probe.py`. Optional APPROVAL_DB durably consumes the session/tool/request digest; pending approvals and step-up state are deliberately cleared on restart. Narrow English grammar and simulated operator/tool effects remain limitations.

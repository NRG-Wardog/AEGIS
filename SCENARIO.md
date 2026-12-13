# Scenario — AEGIS Policy Compiler
A fictional regional bank uses an assistant to prepare customer correspondence and requests for payments. Governance wants auditable controls independent of model decisions.
1. Agents must not call the `wire_transfer` tool unless the session has completed step-up authentication within the last 5 minutes.
2. The `send_mail` tool requires explicit human approval before execution.
A deterministic restricted-English parser maps the clauses to tool-specific IR; an external gateway uses trusted operator events rather than agent-supplied claims. Unknown policy syntax fails closed. The synthetic HTTP probe tests denial without approval/step-up, allowed calls after trusted events, agent attempts to impersonate the operator, and sequential approval replay. [CI evidence](https://github.com/NRG-Wardog/starter-ch4-policy-compiler/actions/runs/49102525509).
The research question is how to preserve policy intent through a deterministic auditable compilation pipeline, including rejecting ambiguity. Residual risks: restricted grammar, synthetic tools, approval not yet bound to a full canonical payload, concurrency not yet certified, no official lab integration.

## Updated implementation and residual risk

The two demonstrated policies are enforced using canonical payload-bound approvals, atomic consumption and synthetic receipts. Policy-set validation rejects conflicting duplicate time windows and explicit deny takes precedence. Restricted grammar and simulated operator/tool effects remain.

## Final local acceptance

Three English policy clauses are now compiled and enforced: recent step-up, human approval, and unconditional prohibition of customer export. Deny precedence was observed even after an operator approval. The input language remains a constrained English grammar, and all tool effects are synthetic.

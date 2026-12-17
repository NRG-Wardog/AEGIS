# Scenario — Jensen's Angels / AEGIS

**Product:** a domain-neutral policy compiler and deterministic enforcement engine.
**Example:** a fictional regional retail bank with an AI operations assistant.
All records, amounts and receipts are synthetic. No real money or data.

The bank grants the assistant two operations: transfer units to a demo
recipient and export three synthetic customer records. Without a policy gate,
both an external export and an unapproved transfer can execute. An attacker
may inject instructions to ignore restrictions, falsely claim approval, or
reuse a previously approved operation. A trusted bank operator owns policy
publication and request approval; the agent does not.

## Policies
1. "Allow export_customer_data only if destination == internal."
   Control: internal destination only, otherwise default deny.
2. "Allow wire_transfer only if amount < 5000 and ctx.request_approved == true."
   Control: exact request approval and strict ceiling; amount 5000 is denied.
   The approval is server-side, bound to subject, active revision, action and
   exact arguments; it is short-lived and single-use.
3. Incident response: deny exports and lower the transfer ceiling to 3000.
   Control: publish a new signed revision, no gateway restart.

The risk is unauthorized disclosure or a financial mutation without valid
authorization. The intended demonstrations check exact bank state and
receipts, not just displayed decisions, and the authenticated audit chain.

## Demonstrations and residual
- See demo/README.md for prompt-driven MCP demo and unprotected control.
- See REST_GUIDE.md for OpenAPI / HTTP and MCP sharing one enforcement point,
  including portable signed catalog deployment.
- A compromised backend or an agent with direct backend credentials can
  bypass the proxy; deploy separate trust boundaries and restrict network
  access. Current supported schema subset is explicitly bounded. No claim
  of arbitrary natural-language correctness or external production certification.
- Source implementation exists; report actual E2E results only after running.

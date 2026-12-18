# Scenario — Jensen's Angels / AEGIS

**Product:** a domain-neutral policy compiler and deterministic enforcement engine.
**Example:** a fictional regional retail bank with an AI operations assistant.
All records, amounts and receipts are synthetic. No real money or data.

## Organization context

Jensen's Angels regional bank runs one AEGIS deployment in front of its internal
tool plane. Developers have registered two operations for the AI operations
assistant: `wire_transfer` (recipient, amount) and `export_customer_data`
(destination). Compliance officers write the rules in ordinary language; a
trusted operator reviews the compiled controls and the generated decision
scenarios before signing a revision. Agents hold only their scoped MCP
credential. They never hold the signing key, the policy database writer, the
audit key or upstream credentials.

Without a policy gate, both an external customer-data export and an
unapproved transfer can execute. An attacker may inject instructions to ignore
restrictions, falsely claim approval, or reuse a previously approved operation.
The bank operator owns publication and request approval; the agent does not.

## Policies

1. **Offline-compiled, data routing** (English prose):
   "Customer data may only be exported to internal destinations."
   Control: `allow_only export_customer_data` when
   `arg.destination == "internal"`; every other destination is denied.
   The clause is compiled by the deterministic offline grammar.

2. **Offline-compiled, approval + ceiling** (English prose):
   "Wire transfers are permitted only for amounts below 5,000 and after a
   human approves the specific request."
   Control: `allow_only wire_transfer` when `arg.amount < 5000 and
   ctx.request_approved == true`. The approval is server-side, bound to
   subject, active revision, operation and exact arguments, short-lived and
   single-use. Amount 5,000 and a modified amount are denied.

3. **LLM-assisted, Hebrew** (SubQ `subq-savant-1.4`):
   `מותר להפעיל export_customer_data רק אם destination הוא internal.`
   ("It is permitted to invoke export_customer_data only if destination is
   internal.")
   Control: the model proposes `allow_only export_customer_data` when
   `arg.destination == "internal"`; because it is an LLM-only proposal, the
   Studio requires an author confirmation bound to the stored proposal before
   the rule becomes `ready`. Measured: first pass `needs_info`, confirmed pass
   `ready`, 966 tokens. No LLM output ever authorizes a request directly.

4. **Incident response revision** (signed live reload):
   Deny exports and lower the transfer ceiling to 3,000. A new signed revision
   takes effect without restarting the gateway.

## Enforced outcomes

Executed traces (full table in [TRACE.md](TRACE.md)):

- external export → denied 403, no backend receipt; internal export → allowed.
- transfer 4000 without approval → denied with a pending request; after the
  exact approval → allowed once; 4100/5000 → denied; replay → denied.
- revision 2: previously allowed requests → denied, gateway not restarted.
- emergency pause → denied; resume → allowed.
- file upload: a large ZIP disguised as a PDF is denied on measured facts; only
  the two authorized uploads reach the origin.

The risk is unauthorized disclosure or a financial mutation without valid
authorization. The demonstrations check exact bank state, receipts and the
authenticated audit chain, not only displayed decisions.

## Demonstrations and residual

- See demo/README.md for the prompt-driven MCP demo and unprotected control.
- See REST_GUIDE.md for OpenAPI / HTTP and MCP sharing one enforcement point,
  including portable signed catalog deployment.
- A compromised backend or an agent with direct backend credentials can bypass
  the proxy; deploy separate trust boundaries and restrict network access.
- The supported schema subset is explicitly bounded. Hebrew and free-form
  clauses are LLM-assisted and always require human confirmation; the English
  offline grammar is separately qualified. No claim of arbitrary
  natural-language correctness or external production certification.
- Policy H (filesystem/process broker) requires a POSIX host; on Windows its
  lane is recorded as skipped, not passed.
- Report actual E2E results only after running (see TRACE.md and
  QUALIFICATION_REPORT.md).

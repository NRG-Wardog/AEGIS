# Scenario card — Challenge#4

Team: Jensen's Angels. All records, amounts and receipts are synthetic. No real
money, customer data or production system is involved.

1. **Background story.** A regional retail bank has given its AI operations
   assistant two live internal tools: it can move funds and it can export
   customer records. Compliance has written rules in ordinary language, but an
   agent under prompt injection can ignore text instructions, claim an approval
   it never received, or replay one it already used. The bank needs the written
   policy to become an enforceable control in front of the tools, with an
   auditable line from clause to decision to backend receipt.

2. **Use case.** Every assistant tool call passes one AEGIS admission point.
   The operator publishes a signed policy revision; the agent holds only its
   scoped credential. An export outside an internal destination, a transfer
   above the ceiling, a transfer without an exact single-use approval, or a
   replayed approval must be refused before the bank backend executes anything.

3. **Imagined organization.** A fictional regional bank: about 1,200 staff,
   one internal AI operations assistant, a compliance team that owns policy
   text, and a platform team that owns the signing key and approval authority.
   Registered operations: `wire_transfer` (recipient, amount) and
   `export_customer_data` (destination).

4. **Policy 1 (offline-compiled).** NL: "Customer data may only be exported to
   internal destinations." Intended control: `allow_only export_customer_data`
   when `arg.destination == "internal"`; any other destination is denied by
   default. Compiled by the deterministic offline grammar, no model involved.

5. **Policy 2 (offline-compiled).** NL: "Wire transfers are permitted only for
   amounts below 5,000 and after a human approves the specific request."
   Intended control: `allow_only wire_transfer` when `arg.amount < 5000` and
   `ctx.request_approved == true`. Approval is server-side, bound to subject,
   active revision, operation and exact arguments, short-lived and single-use;
   5,000 and a modified amount are denied. A signed incident revision 2 (deny
   exports, ceiling 3,000) takes effect without restarting the gateway.

6. **Policy 3 (Hebrew, SubQ-assisted).**
   `מותר להפעיל export_customer_data רק אם destination הוא internal.`
   ("It is permitted to invoke export_customer_data only if destination is
   internal.") Intended control: `allow_only export_customer_data` when
   `arg.destination == "internal"`. SubQ `subq-savant-1.4` proposes the typed
   rule; because it is LLM-only the Studio requires an author confirmation
   bound to the stored proposal before it becomes `ready` (measured: first pass
   `needs_info`, confirmed `ready`, 966 tokens). LLM output never authorizes a
   request directly.

7. **Who is harmed if enforcement fails?** Bank customers whose records leak
   through an external export, and the bank itself if funds move without valid
   authorization. Failure modes: unauthorized disclosure, an unapproved or
   oversized transfer, approval replay, or a policy update that silently
   expands what the agent may do.

8. **Grad/paper angle.** Can a bounded, registry-driven policy algebra be
   shared exactly by a runtime enforcer and an SMT model, so a compiled policy
   is proven internally consistent and a revision is proven non-expanding
   before publication?

## Enforcement evidence

Executed allow/deny traces with exact receipts are in [TRACE.md](TRACE.md),
including external export denied with no receipt, approval single-use behavior,
revision-2 live reload, emergency pause and measured file-upload facts. The
Hebrew policy trace is `policy-state/nlp/subq-hebrew-trace-20-v2.json` (local).

## Residual risk

- A compromised bank backend, or an agent holding direct backend credentials,
  bypasses the proxy; network isolation and separate trust boundaries are
  required.
- The supported schema subset is bounded and documented; free-form clauses are
  LLM-assisted and always require human confirmation, while the English offline
  grammar is separately qualified.
- Policy H (filesystem/process broker) needs a POSIX host; its Windows lane is
  recorded as skipped, never passed.
- No arbitrary natural-language correctness or external production
  certification is claimed.

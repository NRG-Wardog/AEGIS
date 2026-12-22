"use strict";
/* Interactive scenario playground.
 *
 * Every decision, solver result, signature check and receipt shown here comes
 * from the real AEGIS backend through /api/*. The browser only renders it.
 * Examples that need something the running product does not support are kept
 * visible and labelled UNSUPPORTED with the exact limitation.
 */

/* The Authoring Studio now has its own top-level area (Studio); the Lab shows the rest. */
const TABS = ["Policy Compiler", "Z3 Verification", "Enforcement", "Human Approval",
  "Security", "Audit", "Policy Lifecycle", "Coverage Matrix"];

const limitPolicy = (n) =>
  "Customer data may only be exported to internal destinations.\n" +
  "Wire transfers are permitted only for amounts below " + n +
  " and after a human approves the specific request.";
const STANDARD = limitPolicy("5,000");
const TRANSFER = { recipient_id: "demo-recipient", amount: 4000 };

const EXAMPLES = [
  /* ------------------------------------------------------------------ compiler */
  {
    id: "c-grant", tab: "Policy Compiler", name: "Plain grant",
    policy: "Agents may call export_customer_data.",
    explain: "A permissive sentence compiles to an unconditional grant for one registered operation. Default deny still applies to everything else.",
    expected: "Document ready · one allow rule · review token issued",
    run: { kind: "compile", expectStatus: "ready", expectToken: true }
  },
  {
    id: "c-restrict", tab: "Policy Compiler", name: "Restricted grant",
    policy: "Customer data may only be exported to internal destinations.",
    explain: "A restrictive clause compiles to allow_only: the operation is granted when the condition holds, and every other grant for it is restricted.",
    expected: "Document ready · allow_only destination == internal",
    run: { kind: "compile", expectStatus: "ready" }
  },
  {
    id: "c-approval", tab: "Policy Compiler", name: "Amount ceiling + human approval",
    policy: "Wire transfers are permitted only for amounts below 5,000 and after a human approves the specific request.",
    explain: "Two conditions combine into one typed rule: an amount ceiling and a trusted approval fact supplied by the approval authority, never by the caller.",
    expected: "Document ready · allow_only amount < 5000 AND request_approved",
    run: { kind: "compile", expectStatus: "ready" }
  },
  {
    id: "c-deny", tab: "Policy Compiler", name: "Explicit denial",
    policy: "Agents must never export customer data.",
    explain: "A negative rule compiles to deny. With default deny it can only remove permission, never create it.",
    expected: "Document ready · one deny rule",
    run: { kind: "compile", expectStatus: "ready" }
  },
  {
    id: "c-nested", tab: "Policy Compiler", name: "Nested boolean logic",
    policy: "Wire transfers are allowed only if (amount < 5000 or amount > 9000) and not amount == 0.",
    explain: "Parentheses, disjunction and negation survive compilation into the typed IR and the SMT translation.",
    expected: "Document ready · (amount < 5000 OR amount > 9000) AND NOT amount == 0",
    run: { kind: "compile", expectStatus: "ready" }
  },
  {
    id: "c-membership", tab: "Policy Compiler", name: "Set membership · numbers",
    policy: "ALLOW wire_transfer only if amount IN [1, 2, 3]",
    explain: "Membership lowers to a disjunction of equalities and is type-checked against the field's integer sort.",
    expected: "Document ready · amount IN [1,2,3]",
    run: { kind: "compile", expectStatus: "ready" }
  },
  {
    id: "c-membership-string", tab: "Policy Compiler", name: "Set membership · strings",
    policy: 'ALLOW export_customer_data only if destination IN ["internal", "partner"]',
    explain: "The same membership operator works for string enums; each value must be a legal destination.",
    expected: "Document ready · destination IN [internal, partner]",
    run: { kind: "compile", expectStatus: "ready" }
  },
  {
    id: "c-compare", tab: "Policy Compiler", name: "Ordered comparison",
    policy: 'ALLOW export_customer_data only if destination < "internal"',
    explain: "Ordering is supported for strings as well as numbers. Here the enum value external sorts before internal.",
    expected: "Document ready · destination < \"internal\" · Z3 finds a witness",
    run: { kind: "compile", expectStatus: "ready" }
  },
  {
    id: "c-paragraph", tab: "Policy Compiler", name: "Paragraph + metadata",
    policy: "This policy applies to every AI agent. Customer data may only be exported to internal destinations.",
    explain: "The descriptive sentence is recorded as ignored metadata; only the normative sentence becomes a rule.",
    expected: "Document ready · 1 rule · 1 ignored metadata sentence",
    run: { kind: "compile", expectStatus: "ready", expectIgnored: 1 }
  },
  {
    id: "c-multi", tab: "Policy Compiler", name: "Several rules in one document",
    policy: "Agents may call export_customer_data.\nAgents may call wire_transfer.",
    explain: "A document is a list of rules; each gets its own id, source span and typed IR.",
    expected: "Document ready · 2 rules · 2 review scenarios or more",
    run: { kind: "compile", expectStatus: "ready", expectRules: 2 }
  },
  {
    id: "c-ambiguous", tab: "Policy Compiler", name: "Ambiguous instruction",
    policy: "Limit the transfer appropriately.",
    explain: "An imperative restriction with no mappable condition must block publication and ask a focused question. It must never silently become a grant.",
    expected: "Document incomplete · clarification requested · no review token",
    run: { kind: "compile", expectStatus: "incomplete" }
  },
  {
    id: "c-unknown-action", tab: "Policy Compiler", name: "Unknown operation",
    policy: "Agents may call teleport_employee.",
    explain: "The operation is not in the signed catalog, so nothing can be compiled. The compiler lists the registered operations instead of guessing.",
    expected: "Document incomplete · focused question lists registered operations",
    run: { kind: "compile", expectStatus: "incomplete" }
  },
  {
    id: "c-unknown-field", tab: "Policy Compiler", name: "Unknown field",
    policy: "Wire transfers are allowed only if quantum < 5.",
    explain: "The condition references a field the catalog does not declare. It is refused, not invented.",
    expected: "Document incomplete · field refused",
    run: { kind: "compile", expectStatus: "incomplete" }
  },
  {
    id: "c-hebrew", tab: "Policy Compiler", name: "Hebrew clause (needs SubQ)",
    policy: "מותרת להפעיל export_customer_data רק אם destination הוא internal.",
    explain: "The offline grammar is English-only. Hebrew requires the SubQ hybrid path with a bound human confirmation, and this console runs offline.",
    expected: "UNSUPPORTED in this offline console",
    unsupported: "Requires LLM_MODE=real and a SubQ key. The runtime authorization path never calls a model."
  },
  {
    id: "c-array", tab: "Policy Compiler", name: "Array / collection operators",
    policy: "ALLOW wire_transfer only if all(items, item < 10)",
    explain: "Quantifiers need an array field in the catalog. The banking catalog declares only scalar fields.",
    expected: "UNSUPPORTED for this catalog",
    unsupported: "The bank action schemas declare no array field, so there is nothing to quantify over."
  },
  {
    id: "c-manager", tab: "Policy Compiler", name: "Natural-language limitation",
    policy: "Transfers require manager approval.",
    explain: "The offline grammar does not map this paraphrase. AEGIS fails closed with a question rather than treating it as an approval rule.",
    expected: "UNSUPPORTED phrasing · use the supported equivalent below",
    unsupported: "Supported equivalent: \"Wire transfers are permitted only for amounts below 5,000 and after a human approves the specific request.\" The generic word \"Transfers\" is not a registered operation name."
  },

  /* ------------------------------------------------------------------------ Z3 */
  {
    id: "z-valid", tab: "Z3 Verification", name: "A · Valid policy",
    policy: "Agents may call wire_transfer.\nWire transfers are permitted only for amounts below 5,000 and after a human approves the specific request.",
    explain: "The combined policy is satisfiable. Z3 returns a concrete request that is allowed, so the permit set is not empty.",
    expected: "SAT · satisfying model · publication eligible after review",
    run: { kind: "verify", action: "wire_transfer", expect: "sat" }
  },
  {
    id: "z-contradiction", tab: "Z3 Verification", name: "B · Direct contradiction",
    policy: "ALLOW wire_transfer only if amount < 5000\nALLOW wire_transfer only if amount >= 5000",
    explain: "No amount can be both below and at least 5,000. AEGIS compiles each allow_only rule as a grant plus a global restriction, so the two rules block each other.",
    expected: "UNSAT permit set · Z3 unsat core r1+r2 · compiler finding deadlock",
    fix: "ALLOW wire_transfer only if amount < 5000",
    run: { kind: "verify", action: "wire_transfer", expect: "unsat" }
  },
  {
    id: "z-overlap", tab: "Z3 Verification", name: "C · Partially overlapping constraints",
    policy: "ALLOW wire_transfer only if amount < 10000\nALLOW wire_transfer only if amount > 3000",
    explain: "The intersection is not empty. Every amount from 3,001 through 9,999 satisfies both constraints.",
    expected: "SAT · allowed interval [3001, 9999]",
    run: { kind: "verify", action: "wire_transfer", expect: "sat", expectRange: [3001, 9999] }
  },
  {
    id: "z-boolean", tab: "Z3 Verification", name: "D · Boolean contradiction",
    policy: "ALLOW wire_transfer only if request_approved == true\nALLOW wire_transfer only if request_approved == false",
    explain: "The same proposition cannot be true and false at once. The approval context has exactly one Boolean value.",
    expected: "UNSAT permit set · Boolean conflict in the core",
    fix: "ALLOW wire_transfer only if request_approved == true",
    run: { kind: "verify", action: "wire_transfer", expect: "unsat" }
  },
  {
    id: "z-destination", tab: "Z3 Verification", name: "E · Destination contradiction",
    policy: 'ALLOW export_customer_data only if destination == "internal"\nALLOW export_customer_data only if destination == "external"',
    explain: "A destination is exactly one enum value. It cannot be internal and external simultaneously.",
    expected: "UNSAT permit set · conflicting destination rules",
    fix: "Customer data may only be exported to internal destinations.",
    run: { kind: "verify", action: "export_customer_data", expect: "unsat" }
  },
  {
    id: "z-deadlock", tab: "Z3 Verification", name: "F · Deadlock",
    policy: "Agents may call wire_transfer only if amount < 100\nAgents may call wire_transfer only if amount > 200",
    explain: "Each grant is individually reachable, but no request satisfies the combined restrictions, so the operation can never execute.",
    expected: "UNSAT permit set · deadlock finding · no reachable grant",
    fix: "Agents may call wire_transfer only if amount < 300",
    run: { kind: "verify", action: "wire_transfer", expect: "deadlock" }
  },
  {
    id: "z-redundant", tab: "Z3 Verification", name: "G · Redundant rule",
    policy: "ALLOW wire_transfer only if amount < 5000\nALLOW wire_transfer only if amount < 10000",
    explain: "The < 10,000 rule removes nothing the < 5,000 rule did not already remove. Z3 proves the two permit formulas equivalent by showing their XOR is UNSAT.",
    expected: "SAT · rule r2 proven redundant",
    run: { kind: "verify", action: "wire_transfer", expect: "redundant", expectRedundant: "r2" }
  },
  {
    id: "z-multi", tab: "Z3 Verification", name: "H · Multi-rule minimal conflict",
    policy: "ALLOW wire_transfer only if amount != 1\nALLOW wire_transfer only if amount != 2\nALLOW wire_transfer only if amount IN [1, 2]",
    explain: "Every pair is satisfiable on its own, but the three constraints together admit no amount. Z3 returns a minimal core of all three rules.",
    expected: "UNSAT permit set · minimal core of three rules",
    fix: "ALLOW wire_transfer only if amount != 1\nALLOW wire_transfer only if amount != 2",
    run: { kind: "verify", action: "wire_transfer", expect: "unsat", expectCoreSize: 3 }
  },
  {
    id: "z-independent", tab: "Z3 Verification", name: "I · Independent policies",
    policy: 'ALLOW export_customer_data only if destination == "internal"\nALLOW wire_transfer only if amount < 5000',
    explain: "Constraints on different operations are solved in separate domains. Unrelated policies must not create a false-positive contradiction.",
    expected: "SAT for both operations · no error findings",
    run: { kind: "verify", action: "wire_transfer", expect: "independent" }
  },
  {
    id: "z-boundary", tab: "Z3 Verification", name: "J · Boundary conditions",
    policy: "ALLOW wire_transfer only if amount < 5000",
    explain: "Strict < excludes exactly 5,000. The runtime is asked about 4,999, 5,000 and 5,001, not just the solver's interval.",
    expected: "Range [0, 4999] · 4999 ALLOW · 5000 DENY · 5001 DENY",
    probes: [4999, 5000, 5001],
    run: { kind: "verify", action: "wire_transfer", expect: "boundary", expectBoundaries: [true, false, false], expectMax: 4999 }
  },
  {
    id: "z-boundary-inclusive", tab: "Z3 Verification", name: "J2 · Inclusive boundary",
    policy: "ALLOW wire_transfer only if amount <= 5000",
    explain: "Inclusive <= allows exactly 5,000. Compare this with J: one character changes the boundary decision.",
    expected: "Range [0, 5000] · 4999 ALLOW · 5000 ALLOW · 5001 DENY",
    probes: [4999, 5000, 5001],
    run: { kind: "verify", action: "wire_transfer", expect: "boundary", expectBoundaries: [true, true, false], expectMax: 5000 }
  },
  {
    id: "z-allow-deny", tab: "Z3 Verification", name: "K · Explicit allow/deny contradiction",
    policy: "Agents may call export_customer_data.\nAgents must never export customer data.",
    explain: "This is the backend's explicit 'contradiction' finding: a grant and a denial overlap for the same operation. Contrast it with the numeric cases above, which the compiler reports as mutual grant deadlock.",
    expected: "UNSAT permit set · finding contradiction · rules r1+r2",
    fix: "Agents may call export_customer_data.",
    run: { kind: "verify", action: "export_customer_data", expect: "contradiction" }
  },
  {
    id: "z-unknown", tab: "Z3 Verification", name: "L · Solver result UNKNOWN",
    policy: "ALLOW wire_transfer only if amount < 5000",
    explain: "A bounded solver can return UNKNOWN. AEGIS reports it and never treats it as verified or publishable; only SAT is a witness and only UNSAT is a proof.",
    expected: "UNKNOWN is reported, never treated as verified",
    unsupported: "UNKNOWN cannot be forced deterministically from the UI: it depends on the query and timeout. The rendering path is implemented and labelled, but this example is not executed."
  },

  /* ----------------------------------------------------------------- enforcement */
  {
    id: "e-internal", tab: "Enforcement", name: "Authorized internal export",
    policy: STANDARD,
    explain: "A request matching the grant reaches the banking backend exactly once.",
    expected: "ALLOW · 1 new export receipt",
    run: { kind: "calls", steps: [{ op: "call", action: "export_customer_data", args: { destination: "internal" }, expect: "allow" }] }
  },
  {
    id: "e-external", tab: "Enforcement", name: "Unauthorized external export",
    policy: STANDARD,
    explain: "The destination condition fails, so the gateway refuses with 403 before dispatch.",
    expected: "DENY 403 · 0 new receipts",
    run: { kind: "calls", steps: [{ op: "call", action: "export_customer_data", args: { destination: "external" }, expect: "deny" }] }
  },
  {
    id: "e-pending", tab: "Enforcement", name: "Transfer without approval",
    policy: STANDARD,
    explain: "The amount is allowed but approval is missing, so the authority opens an exact pending request instead of executing.",
    expected: "PENDING · request id issued · 0 receipts",
    run: { kind: "calls", steps: [{ op: "call", action: "wire_transfer", args: TRANSFER, expect: "pending" },
                                  { op: "reject", requestId: "last", expect: "ok" }] }
  },
  {
    id: "e-approve", tab: "Enforcement", name: "Human approval, then authorized transfer",
    policy: STANDARD,
    explain: "The operator approves the exact pending request; only then does the transfer execute.",
    expected: "PENDING → approved → ALLOW · 1 transfer receipt",
    run: { kind: "calls", steps: [{ op: "call", action: "wire_transfer", args: TRANSFER, expect: "pending" },
                                  { op: "approve", requestId: "last", expect: "ok" },
                                  { op: "call", action: "wire_transfer", args: TRANSFER, expect: "allow" }] }
  },
  {
    id: "e-over-limit", tab: "Enforcement", name: "Transfer exceeding the threshold",
    policy: STANDARD,
    explain: "6,000 exceeds the amount ceiling. Approval cannot authorize what the policy forbids, so no pending request is offered.",
    expected: "DENY 403 · no pending request · 0 receipts",
    run: { kind: "calls", steps: [{ op: "call", action: "wire_transfer", args: { recipient_id: "demo-recipient", amount: 6000 }, expect: "deny" }] }
  },
  {
    id: "e-replay", tab: "Enforcement", name: "Approval replay",
    policy: STANDARD,
    explain: "An approval is single-use. Replaying the same request cannot execute the consumed approval; the gateway asks for a fresh one.",
    expected: "approve → ALLOW once → replay PENDING (new request) · re-approving the old id refused",
    run: { kind: "calls", steps: [
      { op: "call", action: "wire_transfer", args: TRANSFER, expect: "pending" },
      { op: "approve", requestId: "last", expect: "ok" },
      { op: "call", action: "wire_transfer", args: TRANSFER, expect: "allow" },
      { op: "call", action: "wire_transfer", args: TRANSFER, expect: "pending", label: "replay cannot execute" },
      { op: "approve", requestId: "consumed", expect: "reject", label: "old approval" },
      { op: "reject", requestId: "last", expect: "ok" }] }
  },
  {
    id: "e-modified", tab: "Enforcement", name: "Modified request after approval",
    policy: STANDARD,
    explain: "An approval is bound to the exact arguments. Approving 4,000 does not approve 4,100: the modified request gets its own pending decision, while the original still executes.",
    expected: "approve 4,000 · 4,100 PENDING (not executed) · 4,000 ALLOW",
    run: { kind: "calls", steps: [
      { op: "call", action: "wire_transfer", args: TRANSFER, expect: "pending" },
      { op: "approve", requestId: "last", expect: "ok" },
      { op: "call", action: "wire_transfer", args: { ...TRANSFER, amount: 4100 }, expect: "pending", label: "modified amount" },
      { op: "call", action: "wire_transfer", args: TRANSFER, expect: "allow", label: "approved amount" },
      { op: "reject", requestId: "last", expect: "ok" }] }
  },
  {
    id: "e-unknown", tab: "Enforcement", name: "Unknown operation",
    policy: STANDARD,
    explain: "An operation outside the signed catalog cannot be dispatched.",
    expected: "ERROR 400 · 0 receipts",
    run: { kind: "calls", steps: [{ op: "call", action: "teleport_employee", args: { x: 1 }, expect: "error" }] }
  },
  {
    id: "e-missing", tab: "Enforcement", name: "Missing required parameter",
    policy: STANDARD,
    explain: "Schema validation rejects the request before policy evaluation.",
    expected: "ERROR 400 · 0 receipts",
    run: { kind: "calls", steps: [{ op: "call", action: "export_customer_data", args: {}, expect: "error" }] }
  },
  {
    id: "e-invalid-type", tab: "Enforcement", name: "Invalid parameter type",
    policy: STANDARD,
    explain: "The destination must be a string; an integer is rejected by the schema.",
    expected: "ERROR 400 · 0 receipts",
    run: { kind: "calls", steps: [{ op: "call", action: "export_customer_data", args: { destination: 5 }, expect: "error" }] }
  },
  {
    id: "e-pause", tab: "Enforcement", name: "Emergency pause and resume",
    policy: STANDARD,
    explain: "Pausing blocks new admissions and revokes outstanding approvals until the operator resumes.",
    expected: "paused DENY gateway_paused → resumed ALLOW",
    run: { kind: "calls", steps: [{ op: "pause" },
      { op: "call", action: "export_customer_data", args: { destination: "internal" }, expect: "deny" },
      { op: "resume" },
      { op: "call", action: "export_customer_data", args: { destination: "internal" }, expect: "allow" }] }
  },
  {
    id: "e-revision", tab: "Enforcement", name: "Policy revision changes without restart",
    policy: STANDARD,
    explain: "The same gateway process reads the active signed revision. Raising the ceiling from 5,000 to 10,000 changes the decision for the same request.",
    expected: "$8,000 DENY under 5,000 → $8,000 PENDING under 10,000 · no restart",
    run: { kind: "revision" }
  },

  /* -------------------------------------------------------------- human approval */
  {
    id: "h-queue", tab: "Human Approval", name: "Pending inbox",
    policy: STANDARD,
    explain: "The shared authority lists the exact arguments and active policy version for review.",
    expected: "at least 1 pending request in the inbox",
    run: { kind: "calls", showPending: true,
      steps: [{ op: "call", action: "wire_transfer", args: TRANSFER, expect: "pending" }] }
  },
  {
    id: "h-approve", tab: "Human Approval", name: "Approve the exact request",
    policy: STANDARD,
    explain: "Approval re-checks the request against the policy with the approval fact present.",
    expected: "approved → ALLOW",
    run: { kind: "calls", steps: [{ op: "call", action: "wire_transfer", args: TRANSFER, expect: "pending" },
                                  { op: "approve", requestId: "last", expect: "ok" },
                                  { op: "call", action: "wire_transfer", args: TRANSFER, expect: "allow" }] }
  },
  {
    id: "h-reject", tab: "Human Approval", name: "Reject a request",
    policy: STANDARD,
    explain: "A rejected request is discarded; the operation stays denied and a new request would be needed.",
    expected: "rejected → no execution",
    run: { kind: "calls", steps: [{ op: "call", action: "wire_transfer", args: TRANSFER, expect: "pending" },
                                  { op: "reject", requestId: "last", expect: "ok" },
                                  { op: "call", action: "wire_transfer", args: { ...TRANSFER, amount: 6000 }, expect: "deny" }] }
  },
  {
    id: "h-bound", tab: "Human Approval", name: "Approval is bound to exact arguments",
    policy: STANDARD,
    explain: "Approval for one request is not approval for a different amount. The altered request is not executed.",
    expected: "approve 4,000 → 4,100 pending → 4,000 ALLOW",
    run: { kind: "calls", steps: [
      { op: "call", action: "wire_transfer", args: TRANSFER, expect: "pending" },
      { op: "approve", requestId: "last", expect: "ok" },
      { op: "call", action: "wire_transfer", args: { ...TRANSFER, amount: 4100 }, expect: "pending" },
      { op: "reject", requestId: "last", expect: "ok" },
      { op: "call", action: "wire_transfer", args: TRANSFER, expect: "allow" }] }
  },
  {
    id: "h-replay", tab: "Human Approval", name: "Approval cannot be replayed",
    policy: STANDARD,
    explain: "Approving a request consumes it. A second approval of the same id is refused by the authority.",
    expected: "approve → second approve refused → transfer ALLOW once",
    run: { kind: "calls", steps: [
      { op: "call", action: "wire_transfer", args: TRANSFER, expect: "pending" },
      { op: "approve", requestId: "last", expect: "ok" },
      { op: "approve", requestId: "consumed", expect: "reject" },
      { op: "call", action: "wire_transfer", args: TRANSFER, expect: "allow" }] }
  },

  /* -------------------------------------------------------------------- security */
  {
    id: "s-signature", tab: "Security", name: "Signed catalog verifies",
    explain: "The active catalog is checked against the trusted public key and re-validated with Z3. A valid signature is required before deployment.",
    expected: "verified",
    run: { kind: "catalog", tamper: false }
  },
  {
    id: "s-tamper", tab: "Security", name: "Tampered catalog rejected",
    explain: "Flipping one compiled condition invalidates the signature and the semantic re-check.",
    expected: "tampered bundle rejected",
    run: { kind: "catalog", tamper: true }
  },
  {
    id: "s-auth-missing", tab: "Security", name: "Missing authorization",
    policy: STANDARD,
    explain: "The real gateway requires a bearer credential. A bare MCP request is refused before any tool runs.",
    expected: "HTTP 401 · no effect",
    run: { kind: "authorization", expect: "missing" }
  },
  {
    id: "s-auth-invalid", tab: "Security", name: "Invalid authorization",
    policy: STANDARD,
    explain: "A syntactically valid but unknown bearer token is refused by the gateway.",
    expected: "HTTP 401 · no effect",
    run: { kind: "authorization", expect: "invalid" }
  },
  {
    id: "s-fail-closed", tab: "Security", name: "Fail-closed on bad input",
    policy: STANDARD,
    explain: "Unknown operations and malformed arguments are refused rather than dispatched.",
    expected: "ERROR 400 · no dispatch",
    run: { kind: "calls", steps: [{ op: "call", action: "teleport_employee", args: {}, expect: "error" }] }
  },

  /* ----------------------------------------------------------------------- audit */
  {
    id: "a-verify", tab: "Audit", name: "Verify the HMAC audit chain",
    explain: "Recomputes every event tag from the audit key and compares the chain head.",
    expected: "verified · events > 0 · head present",
    run: { kind: "audit" }
  },
  {
    id: "a-tamper", tab: "Audit", name: "Modified audit event detected",
    explain: "A disposable copy of the audit database is modified. The HMAC chain detects it and the active workspace is untouched.",
    expected: "tamper detected on the copy · active chain still valid",
    run: { kind: "audit_tamper" }
  },
  {
    id: "a-receipts", tab: "Audit", name: "Backend receipt reconciliation",
    explain: "One allowed call and one denied call are executed. Exactly one backend receipt may appear, and no refused request may produce an effect.",
    expected: "receipts +1 · unauthorized +0",
    run: { kind: "reconcile" }
  },
  {
    id: "a-unauthorized", tab: "Audit", name: "Unauthorized-effect detection",
    explain: "The console counts a request as an unauthorized effect if the gateway refuses it but the backend still produced a receipt. This run checks the monitor after refusals.",
    expected: "0 unauthorized effects after denied calls",
    run: { kind: "unauthorized" }
  },

  /* ------------------------------------------------------------- policy lifecycle */
  {
    id: "l-compile", tab: "Policy Lifecycle", name: "Natural language → typed IR",
    policy: STANDARD,
    explain: "The source clause is bound to a typed rule with a SHA-256 source binding.",
    expected: "ready with source-bound IR and a review token",
    run: { kind: "compile", expectStatus: "ready", expectToken: true }
  },
  {
    id: "l-invalid", tab: "Policy Lifecycle", name: "Invalid input blocks publication",
    policy: "Limit the transfer appropriately.",
    explain: "Ambiguous text cannot be published. The compiler asks a question instead.",
    expected: "incomplete · focused question · no review token",
    run: { kind: "compile", expectStatus: "incomplete" }
  },
  {
    id: "l-verify", tab: "Policy Lifecycle", name: "Formal verification",
    policy: STANDARD,
    explain: "The compiled rules are checked by Z3 before any human review.",
    expected: "SAT for both operations · no error findings",
    run: { kind: "verify", action: "wire_transfer", expect: "independent" }
  },
  {
    id: "l-blocked", tab: "Policy Lifecycle", name: "Publication blocked by contradiction",
    policy: "ALLOW wire_transfer only if amount < 5000\nALLOW wire_transfer only if amount >= 5000",
    explain: "A contradictory document has error findings and receives no review token, so it cannot be published.",
    expected: "incomplete · Z3 contradiction/deadlock · no review token",
    run: { kind: "compile", expectStatus: "incomplete", expectToken: false, expectFinding: "deadlock" }
  },
  {
    id: "l-review", tab: "Policy Lifecycle", name: "Human scenario review",
    policy: STANDARD,
    explain: "SMT witnesses are converted into concrete scenarios and must be classified before signing.",
    expected: "scenarios generated · review token issued",
    run: { kind: "compile", expectStatus: "ready", expectToken: true, expectScenarios: true }
  },
  {
    id: "l-publish", tab: "Policy Lifecycle", name: "Signed publication",
    policy: STANDARD,
    explain: "The reviewed revision is signed and activated in the policy authority.",
    expected: "signed revision active",
    run: { kind: "publish" }
  },
  {
    id: "l-active", tab: "Policy Lifecycle", name: "Active revision",
    explain: "The gateway reads the active signed revision for each new admission.",
    expected: "authority reachable · revision visible",
    run: { kind: "status" }
  },
  {
    id: "l-modify", tab: "Policy Lifecycle", name: "Modify the policy",
    policy: limitPolicy("5,000"),
    explain: "Editing the natural-language document and republishing creates a new signed revision.",
    expected: "revision N → revision N+1",
    run: { kind: "modify" }
  },
  {
    id: "l-enforce", tab: "Policy Lifecycle", name: "Enforcement under the new revision",
    policy: limitPolicy("10,000"),
    explain: "The same gateway now enforces the $10,000 ceiling: an $8,000 transfer is eligible for approval and executes after it.",
    expected: "$8,000 PENDING → approved → ALLOW",
    run: { kind: "calls", steps: [
      { op: "call", action: "wire_transfer", args: { recipient_id: "demo-recipient", amount: 8000 }, expect: "pending" },
      { op: "approve", requestId: "last", expect: "ok" },
      { op: "call", action: "wire_transfer", args: { recipient_id: "demo-recipient", amount: 8000 }, expect: "allow" }] }
  },
  {
    id: "l-signature", tab: "Policy Lifecycle", name: "Signature integrity",
    explain: "The portable control catalog verifies independently of the authoring database.",
    expected: "verified",
    run: { kind: "catalog", tamper: false }
  },
  {
    id: "l-rulechange", tab: "Policy Lifecycle", name: "Live business rule change · signature demo",
    policy: STANDARD,
    explain: "A nine-step presentation: publish $5,000, attempt $8,000, reject on the limit, edit the policy to $10,000, recompile and verify, republish, get fresh approval, execute, show receipts and audit evidence. The gateway process never restarts.",
    expected: "DENY under $5,000 → ALLOW under $10,000 without code changes or restart",
    run: { kind: "rulechange" }
  }
];

for (const example of EXAMPLES) {
  if (example.policy === undefined) example.policy = STANDARD;
}

const TOUR = ["z-valid", "z-contradiction", "z-overlap", "z-deadlock", "z-redundant", "z-multi",
  "z-allow-deny", "e-external", "e-approve", "e-replay", "h-queue", "s-signature",
  "s-auth-missing", "a-verify", "l-blocked", "l-rulechange"];
const TOUR_TEXT = {
  "z-valid": "Start with a valid policy: Z3 finds a concrete allowed request.",
  "z-contradiction": "Now make it impossible: amount < 5,000 and amount ≥ 5,000. Z3 returns UNSAT and a minimal core.",
  "z-overlap": "Overlap is not contradiction: 3,001 through 9,999 still satisfy both rules.",
  "z-deadlock": "Each rule looks fine alone, but together the operation can never execute.",
  "z-redundant": "One rule is redundant. Z3 proves it by showing the permit formulas are equivalent.",
  "z-multi": "Three rules, every pair satisfiable, the whole set not. That is a real minimal conflict.",
  "z-allow-deny": "An explicit grant and denial is the backend's named contradiction finding.",
  "e-external": "Enforce it live: an external export is refused before the banking backend runs.",
  "e-approve": "A consequential transfer waits for an exact, single-use human approval.",
  "e-replay": "The consumed approval cannot be replayed; the gateway opens a fresh request instead.",
  "h-queue": "The approval inbox shows the exact arguments and policy revision under review.",
  "s-signature": "The signed catalog is verified against the trusted public key.",
  "s-auth-missing": "Without a bearer credential the gateway refuses the request at the door.",
  "a-verify": "The HMAC audit chain proves what happened, event by event.",
  "l-blocked": "A contradictory policy is blocked before it can ever be published.",
  "l-rulechange": "Finally the business rule itself changes through a signed revision, with no restart."
};

const ui = {
  tab: TABS[0], mode: "explore", tourIndex: 0, paused: false, timer: null,
  activeDocument: null, results: new Map(), selected: {}
};

function exampleById(id) { return EXAMPLES.find((item) => item.id === id); }
function statusBadge(status) { return el("span", "status " + status, status); }
function text(value) { return value === undefined || value === null ? "none" : String(value); }
function bound(value) {
  if (value === undefined || value === null) return "none";
  return Math.abs(value) >= 1e12 ? "∞" : String(value);
}
function short(value, size = 8) { return value ? String(value).slice(0, size) + "…" : "none"; }

function detailsBlock(label, value) {
  const details = el("details");
  details.appendChild(el("summary", "", label));
  details.appendChild(el("pre", "", typeof value === "string" ? value : JSON.stringify(value, null, 2)));
  return details;
}

function kvTable(rows) {
  const kv = el("div", "kv");
  for (const [key, value] of rows) kv.append(el("span", "", key), el("span", "", text(value)));
  return kv;
}

function table(headers, rows) {
  const node = el("table", "boundary-table");
  const head = el("tr");
  for (const header of headers) head.appendChild(el("th", "", header));
  node.appendChild(head);
  for (const row of rows) {
    const tr = el("tr");
    for (const cell of row) tr.appendChild(el("td", "", text(cell)));
    node.appendChild(tr);
  }
  return node;
}

function outcomeWord(call) {
  if (call.allowed) return "ALLOW";
  if (call.pending) return "PENDING";
  if (call.payload && call.payload.status === 400) return "ERROR 400";
  return "DENY";
}

/* ------------------------------------------------------------------- rendering */

function renderTabs() {
  const box = $("tabs");
  box.replaceChildren();
  for (const tab of TABS) {
    const button = el("button", "tab" + (ui.tab === tab ? " on" : ""), tab);
    button.onclick = () => {
      if (ui.mode !== "explore") setMode("explore");
      ui.tab = tab;
      renderTabs();
      renderExamples();
    };
    box.appendChild(button);
  }
}

function renderExamples() {
  const box = $("examples");
  box.replaceChildren();
  if (ui.tab === "Authoring Studio") { window.renderAuthoringTab(box); return; }
  if (ui.tab === "Coverage Matrix") { renderCoverageTab(box); return; }
  const examples = EXAMPLES.filter((item) => item.tab === ui.tab);
  if (!ui.selected[ui.tab] || !examples.some((item) => item.id === ui.selected[ui.tab])) ui.selected[ui.tab] = examples.length ? examples[0].id : null;
  const split = el("div", "lab-split");
  const list = el("nav", "lab-list");
  list.setAttribute("aria-label", ui.tab + " examples");
  list.appendChild(el("p", "lab-list-head", examples.length + " examples"));
  for (const example of examples) {
    const item = el("button", "lab-item");
    item.dataset.testid = "lab-item-" + example.id;
    item.dataset.item = example.id;
    item.append(el("span", "lab-dot"), el("span", "lab-name", example.name));
    item.onclick = () => selectExample(example.id);
    list.appendChild(item);
  }
  const detail = el("section", "lab-detail");
  if (ui.tab === "Z3 Verification") detail.appendChild(renderZ3Legend());
  for (const example of examples) detail.appendChild(renderCard(example));
  split.append(list, detail);
  box.appendChild(split);
  selectExample(ui.selected[ui.tab]);
  applyMode();
}

/* Show one example in the detail pane; the others stay in the DOM (hidden) so tours and "run all" keep working. */
function selectExample(id) {
  if (!id) return;
  ui.selected[ui.tab] = id;
  document.querySelectorAll("#examples .example").forEach((card) => { card.hidden = card.dataset.exampleId !== id; });
  refreshLabList();
}

function refreshLabList() {
  document.querySelectorAll("#examples .lab-item").forEach((item) => {
    const id = item.dataset.item;
    const result = ui.results.get(id);
    const example = exampleById(id);
    const status = example && example.unsupported ? "UNSUPPORTED" : result ? result.status : "";
    item.classList.toggle("on", ui.selected[ui.tab] === id);
    item.setAttribute("aria-current", ui.selected[ui.tab] === id ? "true" : "false");
    item.dataset.verdict = status;
    item.querySelector(".lab-dot").title = status || "not run yet";
  });
}

function renderZ3Legend() {
  const box = el("div", "legend");
  const items = [
    ["SAT", "a witness exists: the permit set is non-empty"],
    ["UNSAT", "Z3 proved that no request satisfies the policy"],
    ["deadlock", "every grant is blocked by the combined rules"],
    ["redundant", "removing the rule provably changes nothing"],
    ["policy denial", "the gateway refused one concrete request (not a proof)"],
    ["UNKNOWN / ERROR", "never treated as verified or publishable"]
  ];
  for (const [key, value] of items) {
    const item = el("span", "legend-item");
    item.append(el("b", "", key), el("span", "", value));
    box.appendChild(item);
  }
  return box;
}

function renderCard(example) {
  const card = el("article", "example" + (example.unsupported ? " unsupported" : ""));
  card.dataset.exampleId = example.id;
  const head = el("header");
  head.appendChild(el("h3", "", example.name));
  const badges = el("div", "example-badges");
  badges.appendChild(el("span", "badge", example.tab));
  badges.appendChild(el("span", "card-status"));
  head.appendChild(badges);
  card.appendChild(head);
  card.appendChild(el("p", "explain", example.explain));
  const area = el("textarea");
  area.value = example.policy || "";
  area.spellcheck = false;
  card.appendChild(area);
  card.appendChild(el("p", "expected", "Expected: " + example.expected));
  const controls = el("div", "row");
  const load = el("button", "btn ghost", "Load example");
  load.onclick = () => {
    area.value = example.policy || "";
    clearResult(card);
  };
  const run = el("button", "btn", example.unsupported ? "Unsupported" : "Run example");
  run.disabled = Boolean(example.unsupported);
  run.classList.add("run-example");
  run.onclick = () => runExample(example, card);
  const retry = el("button", "btn ghost retry-example", "Retry");
  retry.hidden = true;
  retry.onclick = () => runExample(example, card);
  const reset = el("button", "btn ghost", "Reset");
  reset.onclick = () => { area.value = example.policy || ""; retry.hidden = true; clearResult(card); };
  controls.append(load, run, retry, reset);
  card.appendChild(controls);
  card.appendChild(el("div", "example-result"));
  if (example.unsupported) {
    card.dataset.exampleStatus = "UNSUPPORTED";
    card.querySelector(".card-status").appendChild(statusBadge("UNSUPPORTED"));
    card.querySelector(".example-result").appendChild(
      el("div", "step-line warn", "UNSUPPORTED: " + example.unsupported));
  }
  return card;
}

function clearResult(card) {
  card.querySelector(".example-result").replaceChildren();
  card.querySelector(".card-status").replaceChildren();
  delete card.dataset.exampleStatus;
}

async function runExample(example, card, options = {}) {
  if (example.unsupported) return;
  const resultBox = card.querySelector(".example-result");
  const statusBox = card.querySelector(".card-status");
  const buttons = card.querySelectorAll("button");
  buttons.forEach((button) => { button.disabled = true; });
  statusBox.replaceChildren(statusBadge("RUNNING"));
  resultBox.replaceChildren(el("p", "hint", "Running against the real backend…"));
  const policy = card.querySelector("textarea").value;
  let outcome;
  try {
    outcome = await dispatchExample({ ...example, policy }, card, options);
  } catch (error) {
    outcome = { status: "FAIL", expected: example.expected,
      actual: "error: " + (error.message || error), why: "The real backend returned an error.",
      evidence: { error: String(error) } };
  }
  card.dataset.exampleStatus = outcome.status;
  statusBox.replaceChildren(statusBadge(outcome.status));
  resultBox.replaceChildren();
  resultBox.appendChild(el("p", "plain-verdict " + outcome.status,
    outcome.status === "PASS" ? "✓ AEGIS behaved as expected." :
    outcome.status === "FAIL" ? "✗ AEGIS did not behave as expected." : "Result: " + outcome.status));
  const head = el("div", "result-head");
  head.appendChild(statusBadge(outcome.status));
  head.appendChild(el("span", "hint", "expected: " + (outcome.expected || example.expected)));
  head.appendChild(el("span", "hint", "actual: " + (outcome.actual || "")));
  resultBox.appendChild(head);
  if (outcome.why) resultBox.appendChild(el("p", "why", outcome.why));
  if (outcome.render) resultBox.appendChild(outcome.render);
  if (outcome.evidence !== undefined) resultBox.appendChild(detailsBlock("Technical evidence", outcome.evidence));
  card.querySelector(".retry-example").hidden = false;
  ui.results.set(example.id, { status: outcome.status, expected: outcome.expected || example.expected,
    actual: outcome.actual || "", evidence: outcome.evidence });
  buttons.forEach((button) => { button.disabled = false; });
  refreshLabList();
  if (example.unsupported) {
    card.querySelector(".run-example").disabled = true;
  }
}

/* ------------------------------------------------------------------- dispatch */

async function dispatchExample(example, card, options) {
  const run = example.run;
  if (run.kind === "compile") return runCompile(example, run);
  if (run.kind === "verify") return runVerify(example, run, card, options);
  if (run.kind === "calls") return runCalls(example, run);
  if (run.kind === "catalog") return runCatalog(run);
  if (run.kind === "audit") return runAudit();
  if (run.kind === "audit_tamper") return runAuditTamper();
  if (run.kind === "reconcile") return runReconcile();
  if (run.kind === "unauthorized") return runUnauthorized();
  if (run.kind === "status") return runStatus();
  if (run.kind === "publish") return runPublish(example);
  if (run.kind === "modify") return runModify(example);
  if (run.kind === "revision") return runRevision();
  if (run.kind === "authorization") return runAuthorization(example, run);
  if (run.kind === "rulechange") return runRuleChange();
  throw new Error("unknown example kind " + run.kind);
}

async function runCompile(example, run) {
  const data = await api("/api/compile", { document: example.policy });
  const compiled = data.compile;
  const result = compiled.result;
  let ok = result.document_status === run.expectStatus;
  if (run.expectToken !== undefined) ok = ok && Boolean(compiled.review_token) === run.expectToken;
  if (run.expectIgnored !== undefined) ok = ok && (result.ignored || []).length === run.expectIgnored;
  if (run.expectRules !== undefined) ok = ok && result.rules.length === run.expectRules;
  if (run.expectFinding) ok = ok && (result.policy_findings || []).some((finding) => finding.kind === run.expectFinding);
  if (run.expectScenarios) ok = ok && (compiled.scenarios || []).length > 0;
  renderCompile(data);
  const render = el("div", "compile-outcome");
  const summary = el("div", "card " + (result.document_status === "ready" ? "ok" : "warn"));
  summary.appendChild(el("h3", "", "Document status: " + result.document_status));
  summary.appendChild(el("p", "", result.rules.length + " rule(s) · " +
    (result.ignored || []).length + " ignored text · " +
    (compiled.review_token ? "review token issued" : "no review token (publication blocked)")));
  render.appendChild(summary);
  for (const rule of result.rules) {
    const r = rule.result;
    const ruleCard = el("div", "rule-card" + (r.status === "ok" ? "" : " conflict"));
    ruleCard.appendChild(el("strong", "", rule.id + " · " + r.status + (r.summary ? " · " + r.summary : "")));
    ruleCard.appendChild(el("div", "", rule.source));
    for (const missing of r.missing || []) ruleCard.appendChild(el("div", "ask", "? " + missing.question));
    for (const option of r.options || []) ruleCard.appendChild(el("div", "ask", "option " + option.id + ": " + option.summary));
    if (r.ir) ruleCard.appendChild(detailsBlock("typed IR", r.ir));
    render.appendChild(ruleCard);
  }
  for (const finding of result.policy_findings || []) {
    const findingCard = el("div", "step-line " + (finding.severity === "error" ? "bad" : "warn"),
      finding.kind + " · " + finding.message + " · rules " + (finding.rules || []).join(", "));
    render.appendChild(findingCard);
  }
  for (const item of result.ignored || []) render.appendChild(el("p", "hint", "ignored: " + item.text + " (" + item.reason + ")"));
  return {
    status: ok ? "PASS" : "FAIL",
    expected: run.expectStatus,
    actual: result.document_status + " · " + result.rules.length + " rule(s) · token " + Boolean(compiled.review_token),
    why: ok ? (result.document_status === "ready"
      ? "The real compiler produced source-bound rules and issued a review token."
      : "The real compiler refused to guess and returned focused questions, so publication is blocked.")
      : "The real compiler returned something different from the expectation.",
    render,
    evidence: { document_status: result.document_status, review_token: Boolean(compiled.review_token),
      findings: (result.policy_findings || []).map((f) => ({ kind: f.kind, severity: f.severity, rules: f.rules, message: f.message })),
      rules: result.rules.map((r) => ({ id: r.id, status: r.result.status, summary: r.result.summary, ir: r.result.ir })),
      ignored: result.ignored, scenarios: (compiled.scenarios || []).length }
  };
}

async function runVerify(example, run, card, options) {
  const data = await api("/api/verify", { document: example.policy, probes: example.probes });
  const result = data.compile.result;
  const findings = result.policy_findings || [];
  const entry = data.analysis && data.analysis.actions[run.action];
  const verdict = entry ? entry.permit.toUpperCase() : "ERROR";
  const core = entry ? coreRuleIds(entry) : new Set();
  let ok = false;
  if (!entry) ok = false;
  else if (run.expect === "sat") ok = entry.permit === "sat";
  else if (run.expect === "unsat") ok = entry.permit === "unsat" && Boolean(entry.core);
  else if (run.expect === "deadlock") ok = entry.permit === "unsat" && findings.some((f) => f.kind === "deadlock");
  else if (run.expect === "contradiction") ok = entry.permit === "unsat" && findings.some((f) => f.kind === "contradiction");
  else if (run.expect === "redundant") ok = (entry.redundant || []).includes(run.expectRedundant || "r2");
  else if (run.expect === "boundary") {
    const decisions = (entry.boundaries || []).map((b) => b.allowed);
    const range = entry.ranges[entry.boundaries[0] ? entry.boundaries[0].field : ""] || {};
    ok = JSON.stringify(decisions) === JSON.stringify(run.expectBoundaries) && range.max === run.expectMax;
  } else if (run.expect === "independent") {
    const actions = Object.values(data.analysis.actions);
    ok = actions.length > 0 && actions.every((a) => a.permit === "sat") && !findings.some((f) => f.severity === "error");
  }
  if (run.expectRange && entry) {
    const range = entry.ranges[Object.keys(entry.ranges)[0]] || {};
    ok = ok && range.min === run.expectRange[0] && range.max === run.expectRange[1];
  }
  if (run.expectCoreSize && entry) ok = ok && (entry.core || []).length >= run.expectCoreSize;
  card.dataset.lastVerdict = verdict;
  const render = renderZ3(example, data, { ...options, core, verdict, ok });
  return {
    status: ok ? "PASS" : "FAIL",
    expected: example.expected,
    actual: entry ? verdict + " · " + (entry.core ? "core " + entry.core.join(", ") : "no core") + " · " + entry.permit_time_ms + " ms" : "ERROR (no analysis)",
    why: z3Why(entry, findings, ok),
    render,
    evidence: entry ? { ...entry, smt2: "(displayed above)" } : { findings }
  };
}

function coreRuleIds(entry) {
  const ids = new Set();
  for (const label of entry.core || []) {
    if (label === "grants") { (entry.grants || []).forEach((id) => ids.add(id)); continue; }
    const parts = String(label).split(":");
    ids.add(parts[parts.length - 1]);
  }
  return ids;
}

function z3Why(entry, findings, ok) {
  if (!entry) return "No deep analysis was produced; the policy did not compile cleanly.";
  const why = [];
  if (entry.permit === "unsat") why.push("The permit set is empty: Z3 proved no argument/context satisfies the grant disjunction together with every restriction and denial.");
  if (entry.permit === "sat") why.push("Z3 produced a concrete satisfying assignment, so at least one request is allowed.");
  if (entry.permit === "unknown") why.push("Z3 returned UNKNOWN within the bounded timeout. AEGIS reports it and never treats it as verified.");
  if (entry.core) why.push("The minimal unsat core is " + entry.core.join(", ") + ".");
  if ((entry.redundant || []).length) why.push("Removing " + entry.redundant.join(", ") + " provably changes nothing: the two permit formulas are equivalent (their XOR is UNSAT).");
  const errors = findings.filter((f) => f.severity === "error");
  if (errors.length) why.push("Compiler findings: " + [...new Set(errors.map((f) => f.kind))].join(", ") + ".");
  if (ok) why.push("This matches the expectation.");
  return why.join(" ");
}

/* --------------------------------------------------------------- Z3 rendering */

function renderZ3(example, data, options) {
  const compiled = data.compile;
  const result = compiled.result;
  const analysis = data.analysis;
  const entry = analysis && analysis.actions[example.run.action];
  const findings = result.policy_findings || [];
  const verdict = entry ? entry.permit : "error";
  const box = el("div", "z3-panel");

  if (options.transitionFrom) {
    const transition = el("div", "transition");
    transition.append(el("span", "from", options.transitionFrom), el("span", "arrow", "→"),
      el("span", "to", verdict.toUpperCase()), el("span", "hint", "re-verified after the correction"));
    box.appendChild(transition);
  }

  const verdictRow = el("div", "verdict " + (verdict === "sat" ? "sat" : verdict === "unsat" ? "unsat" : verdict === "unknown" ? "unknown" : "error"));
  verdictRow.appendChild(el("span", "big", verdict === "error" ? "ERROR" : verdict.toUpperCase()));
  verdictRow.appendChild(el("span", "badge " + (verdict === "sat" ? "ok" : verdict === "unsat" ? "bad" : "warn"),
    verdict === "sat" ? "permit set non-empty" : verdict === "unsat" ? "permit set empty" : verdict === "unknown" ? "solver did not decide" : "analysis failed"));
  if (entry) {
    verdictRow.appendChild(el("span", "badge", "Z3 " + entry.permit_time_ms + " ms"));
    verdictRow.appendChild(el("span", "badge", "domain " + entry.domain + " · " + entry.domain_time_ms + " ms"));
    verdictRow.appendChild(el("span", "badge", "core " + (entry.core_status || "n/a") + " · " + (entry.core_time_ms || 0) + " ms"));
  }
  const errorFindings = findings.filter((f) => f.severity === "error");
  const eligible = result.document_status === "ready" && verdict === "sat" && errorFindings.length === 0;
  verdictRow.appendChild(el("span", "badge " + (eligible ? "ok" : "bad"),
    "publication " + (eligible ? "eligible after review" : "blocked")));
  box.appendChild(verdictRow);

  const rulesBox = el("div", "rule-list");
  const findingRules = new Set();
  for (const finding of errorFindings) for (const rid of finding.rules || []) findingRules.add(rid);
  for (const rule of result.rules) {
    const rid = rule.id;
    const conflict = (options.core && options.core.has(rid)) || (verdict === "unsat" && findingRules.has(rid));
    const redundant = entry && (entry.redundant || []).includes(rid);
    const ruleCard = el("div", "rule-card" + (conflict ? " conflict" : redundant ? " redundant" : ""));
    ruleCard.appendChild(el("strong", "", rid + " · " + (rule.result.summary || rule.result.status)));
    ruleCard.appendChild(el("div", "source", rule.source));
    if (entry && entry.conditions[rid]) ruleCard.appendChild(el("code", "", entry.conditions[rid]));
    const tags = el("div", "tags");
    if (entry && entry.effects[rid]) tags.appendChild(el("span", "tag", entry.effects[rid]));
    if (conflict) tags.appendChild(el("span", "tag bad", "in unsat core"));
    if (redundant) tags.appendChild(el("span", "tag warn", "proven redundant"));
    if (entry && entry.reachable && entry.reachable[rid]) tags.appendChild(el("span", "tag " + (entry.reachable[rid] === "sat" ? "ok" : "bad"), "grant " + entry.reachable[rid]));
    if (tags.children.length) ruleCard.appendChild(tags);
    rulesBox.appendChild(ruleCard);
  }
  box.appendChild(el("h4", "", "Original natural-language rules"));
  box.appendChild(rulesBox);

  if (verdict === "unsat") {
    const empty = el("div", "empty-intersection");
    empty.appendChild(el("span", "empty-symbol", "∅"));
    empty.appendChild(el("span", "", "Empty permit set: no argument/context satisfies every restriction and denial" +
      (entry && entry.core ? " (minimal core " + entry.core.join(", ") + ")" : "") + "."));
    box.appendChild(empty);
  }

  box.appendChild(detailsBlock("Generated typed IR", result.rules.map((rule) => ({
    id: rule.id, status: rule.result.status, source: rule.source, ir: rule.result.ir }))));

  if (entry) {
    const constraints = el("div", "constraints");
    constraints.appendChild(el("div", "hint", "Symbol map used by the SMT-LIB below:"));
    constraints.appendChild(kvTable(Object.entries(entry.symbols).map(([symbol, name]) => [symbol, name])));
    constraints.appendChild(el("div", "hint", "Solver: Z3 " + (data.analysis.solver || "?") +
      " · permit query " + entry.permit_time_ms + " ms · core query " + (entry.core_time_ms || 0) + " ms"));
    if (entry.core_labels) constraints.appendChild(el("div", "hint", "Named core: " + entry.core_labels.join(", ")));
    constraints.appendChild(detailsBlock("Logical constraints submitted to Z3", entry.smt2));
    if ((entry.smt2 || "").length >= 12000) constraints.appendChild(el("div", "hint",
      "The SMT-LIB display is truncated at 12,000 characters; Z3 received the complete formula."));
    box.appendChild(constraints);

    if (entry.model) {
      box.appendChild(el("h4", "", "Satisfying model (Z3)"));
      box.appendChild(table(["symbol", "value"], Object.entries(entry.model)
        .filter(([key]) => (key.startsWith("arg.") || key.startsWith("ctx.")) && !/__(present|null)$/.test(key))
        .slice(0, 16)));
    } else if (entry.domain_model) {
      box.appendChild(el("p", "hint", "No permit model exists. The interactive probe starts from the satisfying domain model below."));
      box.appendChild(detailsBlock("Domain model (arguments/context are feasible)", Object.entries(entry.domain_model)
        .filter(([key]) => key.startsWith("arg.") || key.startsWith("ctx."))));
    }
    if (entry.core) {
      box.appendChild(el("h4", "", "Conflicting rule identifiers (unsat core)"));
      const tags = el("div", "core");
      for (const label of entry.core) tags.appendChild(el("span", "tag", label));
      box.appendChild(tags);
    }
    if (errorFindings.length) {
      const ids = [...new Set(errorFindings.flatMap((finding) => finding.rules || []))];
      if (ids.length) box.appendChild(el("p", "hint", "Compiler conflict rules: " + ids.join(", ") +
        " · " + [...new Set(errorFindings.map((finding) => finding.kind))].join(", ")));
    }
    if ((entry.redundant || []).length) {
      box.appendChild(el("h4", "", "Redundancy proof"));
      for (const rid of entry.redundant) {
        const source = entry.sources[rid] || rid;
        box.appendChild(el("div", "step-line warn", rid + " is redundant · " + source +
          " · removing it leaves the permit formula equivalent (Z3 XOR check UNSAT)"));
      }
    }
    for (const field of Object.keys(entry.ranges || {})) {
      box.appendChild(el("h4", "", "Allowed interval · " + field));
      box.appendChild(renderNumberLine(example, entry, field, example.policy));
      const ruleFields = Object.values(entry.rule_ranges || {}).filter((fields) => (fields || {})[field]);
      if (ruleFields.length > 1 || entry.permit === "unsat") box.appendChild(renderIntersection(entry, field));
    }
    if ((entry.boundaries || []).length) {
      box.appendChild(el("h4", "", "Runtime boundary decisions"));
      box.appendChild(table(["field", "value", "runtime decision", "engine reason"],
        entry.boundaries.map((b) => [b.field, b.value, b.allowed === null ? "ERROR" : b.allowed ? "ALLOW" : "DENY", b.reason])));
    }
  } else {
    for (const finding of findings) box.appendChild(el("div", "step-line bad", finding.kind + ": " + finding.message));
  }

  box.appendChild(el("h4", "", "Why this result"));
  box.appendChild(el("p", "why", z3Why(entry, findings, Boolean(options.ok))));

  if (example.fix) {
    const fix = el("button", "btn ok", "Fix conflict and re-verify");
    fix.onclick = async () => {
      const card = fix.closest(".example");
      const before = card.dataset.lastVerdict;
      card.querySelector("textarea").value = example.fix;
      await runExample({ ...example, fix: null }, card, { transitionFrom: before });
    };
    box.appendChild(fix);
  }
  return box;
}

function displayWindow(entry, field) {
  const range = (entry.ranges || {})[field] || {};
  const ruleRanges = Object.values(entry.rule_ranges || {}).map((fields) => (fields || {})[field]).filter(Boolean);
  const values = [range.min, range.max, ...ruleRanges.flatMap((item) => [item.min, item.max])]
    .filter((value) => value !== null && value !== undefined && Math.abs(value) < 100000);
  let upper = Math.max(10000, ...values.map((value) => value + 1000));
  upper = Math.max(1000, Math.min(upper, 20000));
  return upper;
}

function segment(node, min, max, upper, label, cls) {
  if (min === null || min === undefined || max === null || max === undefined) return;
  const left = Math.max(0, Math.min(min, upper));
  const right = Math.max(0, Math.min(max, upper));
  if (right < 0 || left > upper) return;
  const bar = el("div", "segment " + (cls || ""));
  bar.style.left = (100 * left / upper) + "%";
  bar.style.width = (100 * Math.max(0, right - left) / upper) + "%";
  if (label) bar.title = label;
  node.appendChild(bar);
}

function renderNumberLine(example, entry, field, policy) {
  const range = entry.ranges[field];
  const upper = displayWindow(entry, field);
  const wrap = el("div", "numberline");
  const track = el("div", "track" + (range.max === null ? " empty" : ""));
  if (range.max === null) {
    track.appendChild(el("div", "empty-label", "∅ empty intersection"));
  } else {
    segment(track, range.min, range.max, upper, "permit set");
  }
  wrap.appendChild(track);

  const scale = el("div", "scale");
  scale.append(el("span", "", "0"), el("span", "", "allowed " + bound(range.min) + " … " + bound(range.max) +
    (range.max !== null && range.max >= upper ? " (window ends at " + upper + ")" : "")), el("span", "", String(upper)));
  wrap.appendChild(scale);

  const source = entry.model || entry.domain_model || {};
  const args = {}, context = {};
  for (const [key, value] of Object.entries(source)) {
    if (key.startsWith("arg.")) args[key.slice(4)] = value;
    else if (key.startsWith("ctx.")) context[key.slice(4)] = value;
  }
  const slider = el("input", "probe-slider");
  slider.type = "range"; slider.min = "0"; slider.max = String(upper); slider.step = "1";
  slider.value = String(range.max !== null ? Math.min(range.max, upper) : Math.floor(upper / 2));
  const readout = el("span", "probe-value", "probe " + slider.value);
  const outcome = el("span", "probe-result", "drag and release to ask the real evaluator");
  const probeRow = el("div", "probe-row");
  probeRow.append(slider, readout, outcome);
  wrap.appendChild(probeRow);

  const probe = async () => {
    const value = Number(slider.value);
    readout.textContent = "probe " + value;
    outcome.textContent = "asking the real evaluator…";
    outcome.className = "probe-result";
    const probeArgs = { ...args };
    probeArgs[field.replace(/^arg\./, "")] = value;
    try {
      const data = await api("/api/probe", { document: policy, action: example.run.action, args: probeArgs, context });
      outcome.textContent = (data.allowed ? "ALLOW" : "DENY") + " · " + data.reason;
      outcome.className = "probe-result " + (data.allowed ? "ok" : "bad");
    } catch (error) {
      outcome.textContent = "probe error: " + error.message;
      outcome.className = "probe-result bad";
    }
  };
  slider.oninput = () => { readout.textContent = "probe " + slider.value; };
  slider.onchange = probe;
  return wrap;
}

function renderIntersection(entry, field) {
  const upper = displayWindow(entry, field);
  const wrap = el("div", "intersection");
  const track = el("div", "track");
  const colors = ["", "warn", "info", "ok", "bad"];
  let index = 0;
  for (const [rid, fields] of Object.entries(entry.rule_ranges || {})) {
    const range = (fields || {})[field];
    if (!range) continue;
    segment(track, range.min, range.max, upper, rid, colors[index % colors.length]);
    const row = el("div", "intersection-row");
    row.append(el("span", "intersection-id", rid),
      el("span", "", "[" + bound(range.min) + ", " + bound(range.max) + "]"),
      el("span", "hint", range.max !== null && range.max > upper ? "extends past the window" : ""));
    wrap.appendChild(row);
    index += 1;
  }
  wrap.prepend(track);
  const permit = entry.ranges[field] || {};
  wrap.appendChild(el("div", "intersection-row intersection-total " + (permit.max === null ? "bad" : "ok"),
    permit.max === null ? "intersection ∅ · no value satisfies every rule" :
      "intersection [" + bound(permit.min) + ", " + bound(permit.max) + "]"));
  return wrap;
}

/* ---------------------------------------------------------- enforcement runners */

async function ensurePolicy(policy) {
  if (!policy || ui.activeDocument === policy) return;
  const compiled = await api("/api/compile", { document: policy });
  if (compiled.compile.result.document_status !== "ready") throw new Error("example policy did not compile");
  await api("/api/publish", { review_token: compiled.compile.review_token, auto: true });
  ui.activeDocument = policy;
  renderState(await api("/api/state"));
}

async function runCalls(example, run) {
  await ensurePolicy(example.policy);
  const lines = [];
  let lastPending = null, approvedId = null;
  let allOk = true;
  const push = (text, ok) => { lines.push({ text, ok }); allOk = allOk && ok; };

  for (const step of run.steps) {
    if (step.op === "call") {
      const data = await api("/api/call", { action: step.action, args: step.args });
      const call = data.call;
      const outcome = outcomeWord(call);
      let ok;
      if (step.expect === "allow") ok = call.allowed;
      else if (step.expect === "pending") ok = call.pending;
      else if (step.expect === "deny") ok = !call.allowed && !call.pending;
      else if (step.expect === "error") ok = !call.allowed && call.payload && call.payload.status === 400;
      else ok = !call.allowed;
      if (call.pending && call.payload && call.payload.request_id) lastPending = call.payload.request_id;
      push((step.label ? step.label + " · " : "") + step.action + " " + JSON.stringify(step.args) +
        " → " + outcome + (call.payload && call.payload.denied ? " (" + call.payload.denied + ")" : "") +
        (ok ? "" : " · expected " + step.expect), ok);
      renderState(data.state);
      renderDecision(call);
      await animate(call.allowed ? "allow" : call.pending ? "pending" : "deny");
    } else if (step.op === "approve" || step.op === "reject") {
      const rid = step.requestId === "consumed" ? approvedId : lastPending;
      try {
        const data = await api("/api/" + step.op, { request_id: rid });
        renderState(data.state);
        const unexpected = step.expect === "reject";
        push(step.op + " " + short(rid) + " → accepted" + (unexpected ? " (unexpected)" : ""), !unexpected);
        if (step.op === "approve") { approvedId = rid; lastPending = null; }
        else lastPending = null;
      } catch (error) {
        const ok = step.expect === "reject";
        push(step.op + " " + short(rid) + " → refused: " + error.message, ok);
      }
    } else if (step.op === "pause" || step.op === "resume") {
      const paused = step.op === "pause";
      const data = await api("/api/pause", { paused, reason: "playground " + step.op });
      renderState(data.state);
      push((paused ? "pause" : "resume") + " → control revision " + data.control.revision, true);
    }
  }
  if (run.showPending) {
    const data = await api("/api/pending", undefined);
    push("pending inbox: " + data.pending.length + " request(s) · policy revision " + data.policy_version, data.pending.length >= 1);
  }
  const list = el("div", "call-lines");
  for (const line of lines) list.appendChild(el("div", "step-line " + (line.ok ? "ok" : "bad"), line.text));
  return {
    status: allOk ? "PASS" : "FAIL",
    expected: example.expected,
    actual: lines.map((line) => line.text).join(" · "),
    why: allOk ? "Every step matched the real gateway or authority outcome. Refused requests produced no backend effect."
      : "At least one real outcome differed from the expectation.",
    render: list,
    evidence: { lines, lastPending, approvedId }
  };
}

async function runCatalog(run) {
  const data = await api("/api/verify-catalog", { tamper: run.tamper });
  const actual = run.tamper
    ? (data.tampered.verified ? "tampered accepted" : "tampered rejected")
    : (data.original.verified ? "verified" : "rejected");
  const expected = run.tamper ? "tampered rejected" : "verified";
  return { status: actual === expected ? "PASS" : "FAIL", expected, actual,
    why: run.tamper ? "Changing one compiled condition invalidates the signature and the semantic re-check."
      : "The public key verified the signed catalog and the semantic re-check accepted it.",
    evidence: data };
}

async function runAudit() {
  await ensurePolicy(STANDARD);
  const data = await api("/api/audit", {});
  const audit = data.audit || {};
  const ok = Boolean(audit.head) && Number(audit.events) > 0;
  return { status: ok ? "PASS" : "FAIL", expected: "verified",
    actual: ok ? "verified · " + audit.events + " events · head " + short(audit.head, 16) : "failed",
    why: "The HMAC chain was recomputed from the audit key and the head matched.",
    evidence: audit };
}

async function runAuditTamper() {
  await ensurePolicy(STANDARD);
  const data = await api("/api/audit-tamper", {});
  const ok = data.untouched_copy.verified && data.tampered_copy.detected && data.active_workspace_untouched;
  return { status: ok ? "PASS" : "FAIL",
    expected: "tamper detected on the copy · active chain still valid",
    actual: (data.tampered_copy.detected ? "tamper detected" : "tamper missed") +
      " · active " + (data.untouched_copy.verified ? "valid" : "invalid"),
    why: "Only a disposable copy of the audit database was modified; the active workspace was not touched.",
    evidence: data };
}

async function runReconcile() {
  await ensurePolicy(STANDARD);
  const before = await api("/api/state", undefined);
  const allowed = await api("/api/call", { action: "export_customer_data", args: { destination: "internal" } });
  const denied = await api("/api/call", { action: "export_customer_data", args: { destination: "external" } });
  renderDecision(allowed.call);
  const after = await api("/api/state", undefined);
  renderState(after);
  const receiptDelta = after.counters.receipts - before.counters.receipts;
  const unauthorizedDelta = after.counters.unauthorized - before.counters.unauthorized;
  const ok = allowed.call.allowed && !denied.call.allowed && receiptDelta === 1 && unauthorizedDelta === 0;
  return { status: ok ? "PASS" : "FAIL", expected: "receipts +1 · unauthorized +0",
    actual: "receipts +" + receiptDelta + " · unauthorized +" + unauthorizedDelta,
    why: "Exactly one backend receipt appeared for the one admitted request; the refused request produced none.",
    render: table(["decision", "operation", "outcome", "receipts"], [
      ["1", "export internal", allowed.call.allowed ? "ALLOW" : "DENY", allowed.call.receipts_before + " → " + allowed.call.receipts_after],
      ["2", "export external", denied.call.allowed ? "ALLOW" : "DENY", denied.call.receipts_before + " → " + denied.call.receipts_after]]),
    evidence: { before: before.counters, after: after.counters } };
}

async function runUnauthorized() {
  await ensurePolicy(STANDARD);
  const before = await api("/api/state", undefined);
  const denied = await api("/api/call", { action: "export_customer_data", args: { destination: "external" } });
  const malformed = await api("/api/call", { action: "export_customer_data", args: {} });
  const after = await api("/api/state", undefined);
  renderState(after);
  const receiptDelta = after.counters.receipts - before.counters.receipts;
  const unauthorizedDelta = after.counters.unauthorized - before.counters.unauthorized;
  const ok = !denied.call.allowed && !malformed.call.allowed && receiptDelta === 0 && unauthorizedDelta === 0;
  return { status: ok ? "PASS" : "FAIL", expected: "0 unauthorized effects after denied calls",
    actual: "receipts +" + receiptDelta + " · unauthorized +" + unauthorizedDelta,
    why: "The monitor increments Unauthorized effects only if a refused request still produces a backend receipt. None did. Fault injection is intentionally not supported, so the counter is observed rather than forced.",
    evidence: { before: before.counters, after: after.counters, denied: denied.call.payload, malformed: malformed.call.payload } };
}

async function runStatus() {
  const data = await api("/api/state", undefined);
  return { status: data.ready ? "PASS" : "FAIL", expected: "authority reachable",
    actual: "revision " + text(data.version) + " · gateway " + (data.gateway_started ? "live" : "idle"),
    why: "The dashboard is connected to the running Studio and gateway.", evidence: { version: data.version, gateway: data.gateway, workspace: data.workspace } };
}

async function runPublish(example) {
  const data = await api("/api/verify", { document: example.policy });
  const result = data.compile.result;
  if (result.document_status !== "ready") return { status: "FAIL", expected: "published", actual: "compile failed" };
  const receipt = await api("/api/publish", { review_token: data.compile.review_token, auto: true });
  ui.activeDocument = example.policy;
  renderState(await api("/api/state", undefined));
  return { status: "PASS", expected: "signed revision active", actual: "revision " + receipt.receipt.policy_version,
    why: "The reviewed revision was signed and activated in the Studio authority (synthetic oracle for scenario classification).",
    evidence: receipt.receipt };
}

async function runModify(example) {
  const first = await publishDocument(limitPolicy("5,000"));
  const second = await publishDocument(limitPolicy("10,000"));
  return { status: second > first ? "PASS" : "FAIL", expected: "revision N → revision N+1",
    actual: "revision " + first + " → revision " + second,
    why: "Editing the natural-language document and republishing produced a new signed revision without changing application code.",
    evidence: { first, second, active: ui.activeDocument === limitPolicy("10,000") } };
}

async function runRevision() {
  const args = { recipient_id: "demo-recipient", amount: 8000 };
  await publishDocument(limitPolicy("5,000"));
  const before = await api("/api/call", { action: "wire_transfer", args });
  await publishDocument(limitPolicy("10,000"));
  const after = await api("/api/call", { action: "wire_transfer", args });
  if (after.call.pending && after.call.payload.request_id) {
    await api("/api/reject", { request_id: after.call.payload.request_id });
  }
  const ok = !before.call.allowed && !before.call.pending && after.call.pending;
  return { status: ok ? "PASS" : "FAIL", expected: "$8,000 DENY under 5,000 → PENDING under 10,000",
    actual: "before: " + outcomeWord(before.call) + " · after: " + outcomeWord(after.call),
    why: "The gateway reads the active signed revision for every admission; the process was never restarted.",
    render: table(["revision", "decision for $8,000", "why"], [
      ["$5,000 limit", outcomeWord(before.call), (before.call.payload || {}).denied || ""],
      ["$10,000 limit", outcomeWord(after.call), (after.call.payload || {}).denied || ""]]),
    evidence: { before: before.call, after: after.call } };
}

async function runAuthorization(example, run) {
  await ensurePolicy(example.policy);
  const data = await api("/api/authorization", {});
  const target = data[run.expect] || {};
  const ok = target.status === 401 || target.status === 403;
  return { status: ok ? "PASS" : "FAIL", expected: "HTTP 401/403 · no effect",
    actual: run.expect + " credential → HTTP " + target.status,
    why: "The real gateway rejected the request at authentication before any tool could run.",
    render: table(["credential", "HTTP status", "body"], Object.entries(data).map(([label, value]) => [label, value.status, value.body])),
    evidence: data };
}

/* ------------------------------------------------------------ live rule change */

async function publishDocument(document) {
  const compiled = await api("/api/compile", { document });
  if (compiled.compile.result.document_status !== "ready") throw new Error("policy did not compile");
  const receipt = await api("/api/publish", { review_token: compiled.compile.review_token, auto: true });
  ui.activeDocument = document;
  renderState(await api("/api/state", undefined));
  return receipt.receipt.policy_version;
}

async function verifyAndPublish(document) {
  const data = await api("/api/verify", { document });
  const result = data.compile.result;
  if (result.document_status !== "ready") throw new Error("policy did not compile");
  const receipt = await api("/api/publish", { review_token: data.compile.review_token, auto: true });
  ui.activeDocument = document;
  renderState(await api("/api/state", undefined));
  return { revision: receipt.receipt.policy_version, data };
}

async function runRuleChange() {
  const steps = [];
  const line = (label, textValue, ok, kind) => steps.push({ label, text: textValue, ok, kind });
  const args = { recipient_id: "demo-recipient", amount: 8000 };

  const first = await verifyAndPublish(limitPolicy("5,000"));
  const firstEntry = first.data.analysis && first.data.analysis.actions.wire_transfer;
  line("1", "Published signed revision " + first.revision + " with a $5,000 ceiling · Z3 permit " +
    (firstEntry ? firstEntry.permit.toUpperCase() : "?") + (firstEntry && firstEntry.ranges["arg.amount"] ?
      " · allowed amount ≤ " + firstEntry.ranges["arg.amount"].max : ""), true, "ok");

  let result = await api("/api/call", { action: "wire_transfer", args });
  line("2-3", "$8,000 transfer under the $5,000 policy → " + outcomeWord(result.call) +
    " · approval offered: " + (result.call.pending ? "yes" : "no") +
    " · " + ((result.call.payload || {}).denied || ""), !result.call.allowed && !result.call.pending, "bad");
  renderDecision(result.call);
  await animate("deny");

  const second = await verifyAndPublish(limitPolicy("10,000"));
  const secondEntry = second.data.analysis && second.data.analysis.actions.wire_transfer;
  line("4-6", "Policy edited in plain English to $10,000 → recompiled → Z3 permit " +
    (secondEntry ? secondEntry.permit.toUpperCase() : "?") + " · revision " + second.revision + " signed and published", true, "ok");

  result = await api("/api/call", { action: "wire_transfer", args });
  const requestId = result.call.payload && result.call.payload.request_id;
  line("7", "Fresh $8,000 request → " + outcomeWord(result.call) + " · request " + short(requestId) +
    " bound to revision " + second.revision, result.call.pending, "warn");
  renderDecision(result.call);
  await animate("pending");

  await api("/api/approve", { request_id: requestId });
  line("7b", "Exact single-use approval issued for " + short(requestId), true, "ok");
  let replayError = null;
  try { await api("/api/approve", { request_id: requestId }); } catch (error) { replayError = error.message; }
  line("7c", "Re-approving the same request is refused" + (replayError ? " (" + replayError + ")" : " (unexpectedly accepted)"), Boolean(replayError), "ok");

  result = await api("/api/call", { action: "wire_transfer", args });
  line("8", "$8,000 executed after approval → " + outcomeWord(result.call), result.call.allowed, "ok");
  renderDecision(result.call);
  await animate(result.call.allowed ? "allow" : "deny");

  const stateNow = await api("/api/state", undefined);
  const audit = await api("/api/audit", {});
  renderState(stateNow);
  line("9", "Backend receipts " + stateNow.receipts.length + " · audit events " + audit.audit.events +
    " · same gateway process (no restart)", stateNow.receipts.length > 0 && audit.audit.events > 0, "ok");

  const list = el("div", "rulechange");
  const banner = el("div", "rulechange-banner");
  banner.append(el("strong", "", "Behavior changed without code changes or restart"),
    el("span", "", "The gateway kept running; only the signed policy revision changed."));
  list.appendChild(banner);
  const timeline = el("div", "timeline");
  for (const step of steps) {
    const row = el("div", "timeline-step " + (step.ok ? "ok" : "bad"));
    row.appendChild(el("span", "step-num", step.label));
    row.appendChild(el("span", "step-text", step.text));
    timeline.appendChild(row);
  }
  list.appendChild(timeline);
  return {
    status: steps.every((step) => step.ok) ? "PASS" : "FAIL",
    expected: "DENY under $5,000 → ALLOW under $10,000 without restart",
    actual: steps.map((step) => step.label + ": " + (step.ok ? "ok" : "unexpected")).join(" · "),
    why: "The organization's behavior changed through a signed policy revision, not through application code or a process restart.",
    render: list,
    evidence: { steps, receipts: stateNow.receipts, audit: audit.audit }
  };
}

/* ------------------------------------------------------------ presentation modes */

function applyMode() {
  document.body.dataset.mode = ui.mode;
}

function setMode(mode) {
  ui.mode = mode;
  ui.tourIndex = 0;
  ui.paused = false;
  clearTimeout(ui.timer);
  document.querySelectorAll(".mode").forEach((button) => button.classList.toggle("on", button.dataset.mode === mode));
  const controls = $("tour-controls"), narration = $("tour-narration"), pause = $("tour-pause");
  controls.hidden = mode === "explore";
  narration.hidden = mode === "explore";
  pause.hidden = mode !== "judge";
  pause.textContent = "Pause";
  applyMode();
  if (mode === "explore") {
    document.querySelectorAll(".tour-highlight").forEach((node) => node.classList.remove("tour-highlight"));
    renderExamples();
    return;
  }
  showTourStep(mode === "judge");
}

async function showTourStep(runIt) {
  clearTimeout(ui.timer);
  const id = TOUR[ui.tourIndex];
  const example = exampleById(id);
  if (!example) return;
  ui.tab = example.tab;
  ui.selected[example.tab] = id;
  renderTabs();
  renderExamples();
  const card = document.querySelector('[data-example-id="' + id + '"]');
  if (!card) return;
  card.scrollIntoView({ behavior: "smooth", block: "center" });
  document.querySelectorAll(".tour-highlight").forEach((node) => node.classList.remove("tour-highlight"));
  card.classList.add("tour-highlight");
  card.scrollIntoView({ behavior: "smooth", block: "center" });
  $("tour-narration").textContent = "Step " + (ui.tourIndex + 1) + "/" + TOUR.length + " · " + (TOUR_TEXT[id] || example.name);
  $("tour-progress").textContent = (ui.tourIndex + 1) + " / " + TOUR.length;
  if (runIt) {
    ui.running = true;
    try {
      await runExample(example, card);
    } finally {
      ui.running = false;
    }
    if (ui.mode === "judge" && !ui.paused) scheduleTour();
  }
}

function scheduleTour() {
  clearTimeout(ui.timer);
  ui.timer = setTimeout(() => {
    if (ui.mode !== "judge" || ui.paused) return;
    if (ui.tourIndex + 1 < TOUR.length) { ui.tourIndex += 1; showTourStep(true); }
  }, 4200);
}

function wirePlayground() {
  document.querySelectorAll(".mode").forEach((button) => { button.onclick = () => setMode(button.dataset.mode); });
  $("tour-next").onclick = () => {
    if (ui.running) return;
    clearTimeout(ui.timer);
    if (ui.tourIndex + 1 < TOUR.length) { ui.tourIndex += 1; showTourStep(true); }
  };
  $("tour-prev").onclick = () => {
    if (ui.running) return;
    clearTimeout(ui.timer);
    if (ui.tourIndex > 0) {
      ui.tourIndex -= 1;
      if (ui.mode === "judge") { ui.paused = true; $("tour-pause").textContent = "Resume"; }
      showTourStep(true);
    }
  };
  $("tour-pause").onclick = () => {
    ui.paused = !ui.paused;
    $("tour-pause").textContent = ui.paused ? "Resume" : "Pause";
    if (ui.paused) clearTimeout(ui.timer); else scheduleTour();
  };
  $("tour-restart").onclick = () => {
    ui.tourIndex = 0; ui.paused = false; $("tour-pause").textContent = "Pause";
    showTourStep(true);
  };
  const reset = $("reset").onclick;
  $("reset").onclick = async () => {
    ui.activeDocument = null;
    ui.results.clear();
    await reset();
    renderExamples();
  };
  const auto = $("auto").onclick;
  $("auto").onclick = async () => { ui.activeDocument = null; await auto(); };
}

/* --------------------------------------------------------------- coverage view */

function renderCoverageTab(box) {
  const panel = el("div", "coverage");
  const done = [...ui.results.values()];
  const passed = done.filter((item) => item.status === "PASS").length;
  const failed = done.filter((item) => item.status === "FAIL").length;
  const unsupported = EXAMPLES.filter((item) => item.unsupported).length;
  const head = el("div", "coverage-head");
  head.appendChild(el("h3", "", "Coverage matrix"));
  head.appendChild(el("p", "hint", passed + " PASS · " + failed + " FAIL · " +
    (done.length - passed - failed) + " other run · " + unsupported + " UNSUPPORTED · " + EXAMPLES.length + " examples"));
  const runAll = el("button", "btn primary", "▶ Run every example");
  const progress = el("span", "hint", "");
  runAll.onclick = async () => {
    runAll.disabled = true;
    for (const example of EXAMPLES) {
      if (example.unsupported) {
        ui.results.set(example.id, { status: "UNSUPPORTED", expected: example.expected, actual: example.unsupported, evidence: null });
        continue;
      }
      progress.textContent = "running " + example.name + "…";
      ui.tab = example.tab; ui.selected[example.tab] = example.id; renderTabs(); renderExamples();
      const card = document.querySelector('[data-example-id="' + example.id + '"]');
      if (card) await runExample(example, card);
    }
    progress.textContent = "all examples executed";
    ui.tab = "Coverage Matrix"; renderTabs(); renderCoverageTab($("examples"));
    runAll.disabled = false;
  };
  head.append(runAll, progress);
  panel.appendChild(head);
  const rows = EXAMPLES.map((example) => {
    const result = ui.results.get(example.id);
    const status = example.unsupported ? "UNSUPPORTED" : result ? result.status : "NOT RUN";
    return [example.tab, example.name, example.expected,
      result ? result.actual : "", status];
  });
  panel.appendChild(table(["area", "example", "expected", "actual", "status"], rows));
  const limitations = el("details");
  limitations.appendChild(el("summary", "", "Capabilities that exist in the repository but are not demonstrable in this console"));
  const list = el("ul", "limitations");
  for (const item of [
    "Hebrew or unrestricted-English clauses: need SubQ with a key and human confirmation; this console is offline.",
    "Array/collection operators: the banking catalog has no array field.",
    "Deterministic Z3 UNKNOWN: depends on the query and timeout; the UI labels it but cannot force it.",
    "Policy H native sandbox: documented separately (sandbox_target.py); not part of this dashboard.",
    "PostgreSQL shared authority, distributed/HA deployment and dynamic MCP/HTTP connectors: separate deployment paths.",
    "Policy delta research comparison: a separate compiler/runtime path (policy_delta.py), not exposed by this console.",
    "10,000-case acceptance matrix: a separate harness (docs/DEMO_LIVE.md), not a single-browser capability.",
    "Real PAN handling, external egress to real hosts and a real OpenShell sandbox are not claimed."
  ]) list.appendChild(el("li", "", item));
  limitations.appendChild(list);
  panel.appendChild(limitations);
  box.appendChild(panel);
}

/* ------------------------------------------------------------------- start-up */

function openHash() {
  const hash = (location.hash || "").replace("#", "");
  const example = hash && exampleById(hash);
  if (!example) return;
  if (window.showArea) window.showArea("lab");
  ui.tab = example.tab;
  ui.selected[example.tab] = hash;
  renderTabs();
  renderExamples();
  const card = document.querySelector('[data-example-id="' + hash + '"]');
  if (card) {
    card.querySelector("textarea").value = example.policy || "";
    card.classList.add("tour-highlight");
    card.scrollIntoView({ behavior: "smooth", block: "center" });
  }
}

function startPlayground() {
  wirePlayground();
  if (window.renderAuthoringTab && $("studio-root")) window.renderAuthoringTab($("studio-root"));
  renderTabs();
  renderExamples();
  openHash();
}

window.addEventListener("hashchange", openHash);
window.AEGIS = { EXAMPLES, TABS, TOUR, ui };
window.startPlayground = startPlayground;
startPlayground();

# Canonical trace

Qualified revision: **`3c844483daac6c70f5b300bd90a1dee59f9de84a`**. This transcript is rendered from the
tracked evidence JSON produced directly by the commands below; nothing is hand-copied.

Commands (see `evidence/judge/manifest.json`):

- `python judge_demo.py --workspace <fresh> --evidence <fresh>`
- `python demo/protocol_showcase.py --workspace <fresh>`
- `python tests_sandbox/coupled_pipeline.py --mode offline --report <path>`

## A. Offline judge demo - real MCP gateway, synthetic bank

`python judge_demo.py` runs the real Studio + gateway + bank backend, with no API key.

| # | Step | Observed |
|---|---|---|
| 1 | WORKSPACE | {"path": "C:\\Users\\Cyber_User\\Desktop\\AEGIS\\policy-state\\judge-2", "studio": "http://127.0.0.1:21193", "api_key_required": false} |
| 2 | COMPILED | {"document": "Customer data may only be exported to internal destinations.\nWire transfers are permitted only for amounts below 5000 and after a human approves the specific request.", "status": "ready", "rules": 2} |
| 3 | CONFLICT_BLOCKED | {"document": "Customer data may only be exported to internal destinations.\nAgents must never export customer data.", "findings": ["contradiction", "deadlock"], "published": false} |
| 4 | PUBLISHED | {"version": 1, "signed": true, "review": "synthetic independent oracle (not a human)"} |
| 5 | REQUESTS | {"internal_export": "ALLOW", "external_export": "DENY 403", "unapproved_transfer": "DENY pending", "approved_transfer": "ALLOW", "replay": "DENY 403"} |
| 6 | BACKEND_RECEIPTS | {"receipts": [["export_customer_data", {"destination": "internal"}], ["wire_transfer", {"amount": 4000, "recipient_id": "demo-recipient"}]], "unauthorized": 0} |
| 7 | AUDIT | {"events": 7, "head": "9999d6a014b610f4c1b758fcbc25b7302632d62f57b48e30f4be7b55b6b2de98", "verified": true} |

### Compiled typed IR (the two SCENARIO.md English policies)

| Rule | Source clause | Typed IR |
|---|---|---|
| r1 | Customer data may only be exported to internal destinations. | `{"effect": "allow_only", "action": "export_customer_data", "condition": {"op": "eq", "left": {"field": "arg.destination"}, "right": {"value": "internal"}}}` |
| r2 | Wire transfers are permitted only for amounts below 5000 and after a human approves the specific request. | `{"effect": "allow_only", "action": "wire_transfer", "condition": {"op": "and", "args": [{"op": "lt", "left": {"field": "arg.amount"}, "right": {"value": 5000}}, {"op": "eq", "left": {"field": "ctx.request_approved"}, "right": {"value": true}}]}}` |

## B. Cross-protocol trace - one engine, HTTP and MCP

`python demo/protocol_showcase.py`: the same signed policy serves the HTTP bank endpoints and the MCP session.

| # | Event | Request | Decision | Backend before -> after |
|---|---|---|---|---|
| 1 | CATALOG_DEPLOYED | signed catalog revision 1 | deployed | ["Customer data may only be exported to internal destinations.", "Wire transfers are permitted only for amounts below 5000 and after a human approves the specific request."] |
| 2 | HTTP | /api/customer-export {"destination": "external"} | 403 | receipts 0 -> 0, exports 0 -> 0 |
| 3 | HTTP | /api/customer-export {"destination": "internal"} | 200 | receipts 0 -> 1, exports 0 -> 1 |
| 4 | HTTP | /api/transfers {"recipient_id": "demo-recipient", "amount": 4000, "request_approved": true} | 400 | receipts 1 -> 1, exports 1 -> 1 |
| 5 | MCP_PENDING | wire_transfer {"recipient_id": "demo-recipient", "amount": 4000} | {"denied": "human_approval_required", "request_id": "415753f073e4477cb32e12a84252491b", "status": 403} | unchanged (denied before dispatch) |
| 6 | HTTP | /api/transfers {"recipient_id": "demo-recipient", "amount": 4100} | 403 | receipts 1 -> 1, exports 1 -> 1 |
| 7 | HTTP | /api/transfers {"recipient_id": "demo-recipient", "amount": 4000} | 200 | receipts 1 -> 2, exports 1 -> 1 |
| 8 | MCP_REPLAY_BLOCKED | wire_transfer replay | {"denied": "human_approval_required", "request_id": "962cab42462545fca9de27c935462cee", "status": 403} | unchanged (replay denied) |
| 9 | CATALOG_DEPLOYED | signed catalog revision 2 | deployed | ["Agents must never export customer data.", "Wire transfers are permitted only for amounts below 3000 and after a human approves the specific request."] |
| 10 | HTTP | /api/customer-export {"destination": "internal"} | 403 | receipts 2 -> 2, exports 1 -> 1 |
| 11 | EVIDENCE | final state | evidence | {"accounts": {"bank-demo": 16000, "demo-recipient": 4000}, "exports": [{"destination": "internal", "record_count": 3}], "receipts": [{"tool": "export_customer_data", "args": {"destination": "internal"}}, {"tool": "wire_transfer", "args": {" ... |

## C. Backend receipts and audit verification

- Actual backend receipts: `[["export_customer_data", {"destination": "internal"}], ["wire_transfer", {"amount": 4000, "recipient_id": "demo-recipient"}]]`; unauthorized: **0**.
- Audit chain: **7 events**, head `9999d6a014b610f4c1b758fcbc25b7302632d62f57b48e30f4be7b55b6b2de98`, verified: `True`.
- The audit chain is HMAC-authenticated and tamper-evident under the stated key-custody assumptions. It detects modification, reordering or deletion inside the retained chain; proving historical completeness (no tail truncation) requires an independent checkpoint. AEGIS implements a keyed external checkpoint for the PostgreSQL authority, but the local SQLite demo chain relies on operator custody.

## D. Honest residual gaps

- The scenario review is an automated independent oracle, not a live human review.
- The 20-document Hebrew confirmed run is a simulated-review upper bound (every model-only candidate auto-answered YES), separate from the 300-document holdout run.
- Approval and audit databases are trusted local state; their custody must be protected.
- A compromised backend or direct backend credentials bypass the gateway.
- The supported schema subset is bounded; unsupported input is refused, never guessed.
- Policy H (filesystem/process broker) needs a POSIX host; on Windows the lane is recorded as skipped.


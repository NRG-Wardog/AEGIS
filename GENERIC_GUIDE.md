# Generic MCP policy compiler

This is a separate executable path from the original banking harness. No tool
names are hardcoded in the generic compiler, verifier or proxy.

## Setup
    python -m pip install -r requirements-hybrid.txt -r requirements-mcp.txt

Discover a trusted MCP stdio command, e.g. the synthetic CRM fixture:
    python mcp_discover.py --output registry.json -- python tests_sandbox/generic_backend.py receipts.sqlite

If the policy needs trusted context fields, an operator wraps the discovered
catalog in {"tools": <catalog>, "contextSchema": <object JSON Schema>}.
Context values must be provided by an operator-controlled file or an injected
trusted provider, never by agent arguments. The file provider is a demo
adapter; per-user identity, time, approvals and other production signals
require real trusted providers. Do not use a global boolean file as
transaction-specific human approval in production.

Set process environment ACTION_REGISTRY=registry.json, POLICY_DB to an
operator-owned database, COMPILER_MODE=real, LLM_MODE=offline (or auto).
Run python chatbot/server.py, review rules and cases, then confirm.
Example controlled English:
    ALLOW update_salary only if salary < 30000
    ALLOW export_data only if destination == "internal"

Launch the generic enforcing MCP server from a trusted MCP host:
    python generic_mcp_gateway.py --registry registry.json --db approved.sqlite -- python tests_sandbox/generic_backend.py receipts.sqlite

For context-aware policies add --context trusted-context.json before --.
Use --upstream-env VARIABLE only for explicitly approved backend credentials.
Do not give the agent direct access to that backend, command launcher,
policy DB, or trusted context. Stdio is a protocol transport, not OS isolation.
The operator must enforce the process/container boundary externally.

The approved policy is bound to the actual discovered catalog. The proxy
validates the backend catalog before each admission and performs live DB
reads; an altered catalog or invalid policy fails closed. A backend is
assumed trusted to honor its advertised semantics. Changes to catalog require
rediscovery, recompilation and a proxy restart with the new registry.
A new policy with the same catalog takes effect on the next admission.

## Supported formal fragment

Required flat primitive JSON arguments/context: string, boolean, integer,
number; enum, numeric bounds, string lengths. Unknown schema constructs,
optional/nested fields, arrays, regex, unions and references are explicitly
rejected, not silently ignored. The formal grammar supports ALLOW, DENY,
REQUIRE and ALLOW_ONLY; typed comparisons, membership and AND/OR/NOT.
Default deny, deny overrides, requirements constrain all grants. ALLOW_ONLY
both grants when true and restricts other grants. One clause per line.
Model proposals are untrusted typed ASTs. The author must review model-only
interpretations; the offline parser understands controlled English. Z3
detects overlapping explicit grants/denials and unreachable grants, and
generates bounded synthetic decision examples. This is not a proof of
natural-language intent, arbitrary dataflow or temporal behavior.

## Offline / Nebius

Set LLM_MODE=offline for no model calls; auto enables a configured model and
otherwise runs offline. TF_API_KEY, TF_BASE_URL and TF_MODEL are accepted
as aliases; explicit LLM_* values take precedence. Never commit secrets.
Timeout/provider failure leaves the deterministic compiler operational.
No LLM is used for runtime authorization.

## Test
    python tests_sandbox/run.py

The generic MCP integration lane tests real discovery of a second domain,
HTTP authoring, scenario confirmation, SQLite publication, MCP calls,
backend receipts and policy reload without an LLM. It is not a live
production external service test.

## Audit and schema identity
Pass --audit decisions.sqlite for a separate operator-owned audit database.
The proxy records authorized/denied decisions and the approved version before dispatch,
and records the backend result state afterwards. No argument plaintext is copied.
A backend error or unknown outcome is not automatically retried. Input schema identity
includes the raw schema metadata; changes require rediscovery and approval.

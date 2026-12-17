# Declarative adapters — one gateway, many systems

The operator owns adapters.json (format aegis-adapters-v1). See
adapters/schema.json and adapters/example.json. The example is illustrative:
replace origins, absolute contract paths and credential references with
trusted deployment settings. Legacy bare target mappings are also accepted.

Two reusable protocol connectors exist: MCP Streamable HTTP and a strict
OpenAPI JSON POST subset. New systems using these transports need no Python
adapter, no gateway restart and no business-specific rule code. Credentials
are references to protected files or environment variables; use file
references to provision new credentials or rotate them without a restart.
Never put credential values into the descriptor. A wholly new protocol
still needs a parser/connector; no arbitrary code or model-generated routes
are executed from configuration.

## Workflow

1. Operator updates the descriptor and provisioned API contracts/credentials.
2. Discover a candidate (does NOT activate any action):

       python dynamic_discover.py --targets adapters.json --subject demo-agent --output candidate.json

3. Start the existing signed real Policy Studio with
   AEGIS_DEPLOYMENT_MANIFEST pointing to candidate.json (instead of
   ACTION_REGISTRY), plus POLICY_DB, AEGIS_SIGNING_KEY, AEGIS_AUTHOR_TOKEN,
   AEGIS_AUTHORITY_DB, AEGIS_AUDIT_DB and COMPILER_MODE=real. Use
   LLM_MODE=offline for deterministic local rehearsal, or configure the
   existing hybrid provider for LLM assistance.
4. Compile policies against namespaced action IDs (e.g. bank__wire_transfer).
   Review additions/removals/changes and the SMT scenarios, then publish.
   Publication signs policy, schemas and bindings in one SQLite transaction.
5. Launch the dynamic gateway once, using the existing provisioned state:

       python dynamic_gateway.py --targets adapters.json --db policy.sqlite --verify-key public.pem --watermark mark.sqlite --audit audit.sqlite --audit-key audit.key --authority-db operations.sqlite --subject demo-agent

   Set AEGIS_AGENT_TOKEN in its environment. It exposes /mcp and
   /api/<target>/<operation-path> on the same loopback endpoint.
   Optional ingress_prefix overrides that prefix; for a REST target, /api
   preserves its original /api/... paths. Duplicate ingress paths are rejected. REST
   returns a gateway-owned status and an MCP-content JSON envelope, not a
   transparent generic HTTP response. New or modified bindings are not
   active until reviewed and signed. Removed or mismatched live targets
   fail closed. Requests use a pinned revision; actions already admitted
   can finish after a new publication.

## Security and limits

The descriptor and discovery candidate are operator-owned, not an agent
configuration API. Binding hashes are signed; the gateway verifies actual
MCP schemas (or the trusted REST specification) before admission and
rechecks the active revision before dispatch. The backend must honor its
declared contract. Keep direct backend access, credentials, keys, database
and rollback state out of the agent trust boundary. No arbitrary network
protocols, arbitrary OpenAPI features, automatic policy grants, or production
isolation certification are claimed. The dynamic path requires full runtime
qualification; old fixed-catalog launchers remain compatible.

## Dynamic qualification demo

Run `python demo/dynamic_showcase.py --workspace ./policy-state/dynamic-rehearsal` after installing the hybrid and MCP requirements. It exercises the original REST bank path, an exact approval across MCP/HTTP, a newly added CRM MCP origin, default deny, new grants, live schema drift and removal, with the same gateway process. It verifies backend state and the audit chain. The independent synthetic scenario oracle is not a human review. Run before claiming PASS.

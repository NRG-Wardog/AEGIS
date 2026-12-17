# Declarative adapters — one gateway, many systems

The operator owns adapters.json (format aegis-adapters-v1). See
adapters/schema.json and adapters/example.json. The example is illustrative:
replace origins, absolute contract paths and credential references with
trusted deployment settings. Legacy bare target mappings are also accepted.

Two reusable protocol connectors exist: MCP Streamable HTTP and a method-aware
OpenAPI HTTP connector. New systems using these transports need no Python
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
   uses native HTTP status/body for REST backends; calls to MCP targets via HTTP
   use a gateway-owned MCP-content JSON envelope. `/` preserves full original paths.
   Native REST responses strip unsafe headers and redirects. New or modified bindings are not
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

## Method-aware REST / HTTP

The canonical dynamic path (`dynamic_gateway.py`) uses `protocol_parser.py`, `http_contract.py`, and `http_transport.py`. `/mcp` is reserved for MCP; other registered paths use REST. Both produce a canonical action ID plus validated arguments. The signed manifest contains HTTP method, path template and argument location bindings; the dispatcher reconstructs outbound requests from that exact contract, never from agent-selected origin or raw headers.

Supported: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS; fixed and whole-segment template paths; scalar path/header parameters, scalar or repeated-array query parameters, recursive closed JSON schemas and supported form, multipart, XML and binary bodies; bodyless operations; local OpenAPI component references; quota-controlled Content-Length or chunked request bodies; native nonredirect HTTP status and streamed responses. `ingress_prefix: "/"` preserves original paths. Duplicate/ambiguous routes, encoded paths, unknown input fields, privileged routing/auth headers, malformed framing and undeclared methods fail closed. `X-AEGIS-Decision` distinguishes gateway decisions from backend status; it is never forwarded from upstream.

See [EXTENDED_GATEWAY.md](EXTENDED_GATEWAY.md) for precise supported payload contracts, authentication providers, trusted context, streaming, and residual limitations. This is not arbitrary OpenAPI/HTTP transparency: WebSocket upgrades, CONNECT/TRACE, unrestricted schema composition and external references remain unsupported. TLS termination and authentication must remain at a trusted boundary. The legacy static REST runner retains its original restricted contract. Rediscover and republish old dynamic REST bindings after upgrading; missing signed method/parameter contracts fail closed. No runtime qualification is claimed until the CI lanes and dynamic showcase pass.

For native HTTP end-to-end qualification, `python -m unittest tests_sandbox.test_http_live -v` launches an independent localhost origin, real signed Studio and real gateway. It tests all seven supported methods, native status codes, allow/deny effects, duplicate query rejection, caller authentication and backend receipts. This is separate from the MCP/REST dynamic hot-reload rehearsal.

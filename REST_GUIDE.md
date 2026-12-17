# Protocol-neutral policy, MCP and JSON HTTP enforcement

AEGIS's formal policy and signed control catalog do not depend on MCP. The
new HTTP adapter converts a deliberately restricted OpenAPI document into the
same action registry. A single Proxy instance handles either native HTTP
POST requests or MCP tools/call and executes the identical authorization path.
The HTTP upstream is private and fixed by operator configuration.

Supported: OpenAPI JSON 3.0/3.1 subset, fixed /api/... POST operations with
operationId and required closed flat JSON object schemas. No dynamic paths,
query/header parameters, references, optional fields, nested structures,
redirects, arbitrary URLs, streaming or response-level data policy. HTTP
output is an AEGIS JSON envelope, not a transparent arbitrary reverse proxy.
Server-side HTTP credentials are separate from agent bearer credentials.
The actual HTTP backend must honor the pinned contract; this adapter pins
the operator-supplied spec, it does not prove live backend schema equivalence.

1. Generate an action catalog:

    python rest_registry.py --spec demo/http_bank_openapi.json --backend http://127.0.0.1:8790 --subject demo-agent --output registry.json

2. Use the existing signed Policy Studio with that registry, review the
compiled policy, export the catalog and publish. Provision runtime state
using the production guide. Start the protected HTTP backend in a restricted
boundary; its bearer credential is available only to AEGIS.

3. Start the enforcing gateway (loopback only, explicit signed policy):

    python generic_rest_gateway.py --spec demo/http_bank_openapi.json --backend http://127.0.0.1:8790 --registry registry.json --db policy.sqlite --verify-key public.pem --watermark mark.sqlite --audit audit.sqlite --audit-key audit.key --authority-db operations.sqlite --subject demo-agent

Set AEGIS_AGENT_TOKEN before launch and, if the backend requires it,
AEGIS_HTTP_BACKEND_TOKEN. POST /api/transfers or /api/customer-export with
the agent bearer and JSON body; alternatively use the same gateway /mcp.

The backend must not be directly reachable by the agent. This local
configuration is not a production isolation guarantee. Real provider
identity, arbitrary OpenAPI operations, broader dataflow and transport
qualification remain outside this candidate.

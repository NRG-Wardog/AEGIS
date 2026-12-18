# Source-completion ledger — CI deferred

This is an implementation inventory, not a test report. Source presence
does not imply correctness, integration success or production readiness.

| Requirement | Source state | Evidence required after budget restored |
|---|---|---|
| Shared MCP/HTTP parser and dispatcher | Implemented candidate | real backend receipts and cross-transport decisions |
| Recursive typed schemas, optional/null, arrays, maps | Implemented bounded candidate | recursive schema roundtrip, rejection, differential SMT |
| Scalar/object/array composition | Implemented bounded candidate | exactly-one and overlapping branch witnesses |
| Disjoint heterogeneous alternatives | Implemented bounded candidate | branch-guard and null witnesses |
| Arbitrary overlapping unions, mixed open objects | Partial | extend exact common domain without lossy projection |
| Recursive local OpenAPI references | Implemented finite expansion | recursion cutoff and signed schema identity |
| Regex and structured operators | Implemented restricted candidate | solver/concrete differential cases, timeout rejection |
| JSON/form/multipart/binary | Implemented candidate | all codecs actual backend request and denial receipts |
| XSD/XML mappings | Implemented candidate | namespace/attribute/array extraction, XSD validation, identity |
| File arrays and scanning | Implemented candidate | scanner availability, malware rejection, exact bytes |
| External trusted context | Snapshot + HTTPS candidate | expiry, identity, credential and outage gates |
| Temporal rules | Bounded admitted-call windows | independent concurrency/time oracle |
| WebSocket | Registered action message protocol | per-message approval/revocation and malformed frame rejection |
| Arbitrary native upstream WebSocket | Partial | signed message/response semantics |
| HTTP/3 | Caddy deployment templates | actual QUIC and TLS termination test |
| OAuth/JWT/JWKS/mTLS | Provider implementations | actual IdP and certificate rejection gates |
| Resource limits, spooling, streaming | Implemented candidate | quota, disconnection, large transfer and resource measurements |
| Distributed bandwidth | Redis implementation | multiple processes, shared rate, fail closed, Redis failure |
| Distributed ingress | Caddy mTLS multi-edge template | real edges and same authority receipts |
| Shared transactional admission authority | PostgreSQL candidate | cross-host policy/approval/audit and rollback gates |
| Independent multi-primary / automatic HA | Open | database failover fencing, durability and external checkpoints |
| Shared-state authoring/operations UX | Studio bound to PostgreSQL authority | cross-host operator workflow; see POSTGRES_AUTHORITY.md |
| Full acceptance and 10,000-case campaign | Executed locally (no CI) | exact final SHA and reports in QUALIFICATION_REPORT.md |

Do not restart CI or remove [skip ci] while budget is unavailable. Continue
source changes on feature/policy-chatbot. No production-ready claim.

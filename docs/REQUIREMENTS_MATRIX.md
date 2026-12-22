# Requirements matrix

Status vocabulary: **VERIFIED_COMPLETE**, **IMPLEMENTED_NOT_QUALIFIED**,
**PARTIALLY_IMPLEMENTED**, **FAILED**, **EXTERNAL_BLOCKER**.

Qualified candidate for runtime code: `2ce5b37` plus subsequent reviewed
commits (this matrix is updated with the final session HEAD in
`ENGINEERING_CLOSURE.md`).

## Performance

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| P1 | Instrument the complete request lifecycle | PARTIALLY_IMPLEMENTED | `benchmark.py` measures admission, compile, SMT, catalog, PostgreSQL contention, live round trip and a direct-backend baseline; inbound protocol framing is not separately instrumented |
| P2 | Persistent upstream connections / session reuse | VERIFIED_COMPLETE | `upstream_pool.py`; connect+call p50 558.2 → 44.7 ms |
| P3 | Connection pooling / health / bounded capacity / idle expiry / cleanup | VERIFIED_COMPLETE | `test_upstream_pool` (11), PostgreSQL `Pool` tests |
| P4 | Backpressure and no unbounded queues | VERIFIED_COMPLETE | FIFO waiter bound, one-slot worker inbox |
| P5 | Immutable compiled policy reuse | VERIFIED_COMPLETE | existing per-version cache; pool does not cache authorization |
| P6 | No authorization bypass from caching | VERIFIED_COMPLETE | fresh catalog check and admission per request |
| P7 | MCP round-trip median < 100 ms | FAILED (target) | dynamic gateway MCP p50 183 ms; generic stdio path 396-684 ms |
| P8 | Admission median < 10 ms | FAILED (target) | 10.3-27.2 ms across contended runs |
| P9 | Measure concurrency 1/10/50/100 | PARTIALLY_IMPLEMENTED | live benchmark at 10; higher levels not run on this host |
| P10 | CPU/memory/connection/error metrics | PARTIALLY_IMPLEMENTED | latency/throughput/connection pool; memory and temp disk not measured |

## JSON Schema

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| S1 | const, enum | VERIFIED_COMPLETE | `test_schema_extensions.ConstTests` |
| S2 | tuple schemas (prefixItems, 3.0 items) | VERIFIED_COMPLETE | `TupleArrayTests` |
| S3 | uniqueItems | VERIFIED_COMPLETE | `UniqueItemsTests` |
| S4 | contains/minContains/maxContains | VERIFIED_COMPLETE | `ContainsTests` |
| S5 | if/then/else | VERIFIED_COMPLETE | `ConditionalTests` |
| S6 | dependentRequired/dependentSchemas | VERIFIED_COMPLETE | `DependentTests` |
| S7 | overlapping same-kind unions | PARTIALLY_IMPLEMENTED | disjoint heterogeneous kinds exact; same-kind overlap still rejected |
| S8 | mixed fixed/open objects, additionalProperties true | VERIFIED_COMPLETE | declared properties plus bounded typed tail; untyped open tail only with provable pattern coverage (`test_schema_advanced.MixedTailTests`) |
| S9 | patternProperties / propertyNames.pattern | VERIFIED_COMPLETE | exact pattern intersections and bounded pattern-admitted keys; `propertyNames` pattern enforced at runtime and in Z3 (`PatternPropertiesTests`, `PropertyNamesTests`) |
| S10 | unevaluatedProperties / unevaluatedItems | PARTIALLY_IMPLEMENTED | `unevaluatedProperties: false` exact over the supported finite layout across composition; `unevaluatedItems` still rejected |
| S11 | not | PARTIALLY_IMPLEMENTED | not rejected at schema level; negation exists in policy predicates |
| S12 | $ref/$dynamicRef/$anchor | PARTIALLY_IMPLEMENTED | local OpenAPI component refs with a budget; MCP schemas and dynamic refs unsupported |
| S13 | recursion with lazy evaluation and budgets | PARTIALLY_IMPLEMENTED | finite signed expansion with configurable budget; no lazy evaluator |
| S14 | official JSON Schema Test Suite + differential oracle | PARTIALLY_IMPLEMENTED | Draft202012Validator used in tests; the official suite is not wired |
| S15 | distinguish runtime/compiler/formal support | VERIFIED_COMPLETE | documented per keyword; unsupported formal obligations block publication |

## Temporal engine

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| T1 | sliding/fixed windows | VERIFIED_COMPLETE | `temporal_facts`; 60 s windows and UTC-day buckets |
| T2 | cumulative amounts, min/max/avg | VERIFIED_COMPLETE | policy-referenced numeric facts; missing facts unknown |
| T3 | subject/action/resource quotas | VERIFIED_COMPLETE | subject/action counts and `resource_<field>_calls_last_Ns` |
| T4 | denials/violations/distinct actions | VERIFIED_COMPLETE | `test_temporal_facts` |
| T5 | previous action/outcome, cooldowns | VERIFIED_COMPLETE | `seconds_since_previous_action`, `previous_action/outcome` |
| T6 | multi-step sequences/automata | PARTIALLY_IMPLEMENTED | one-step ordering facts only |
| T7 | session registry, session-scoped state | PARTIALLY_IMPLEMENTED | JWT age/expiry and global/per-ticket revocation; no session registry |
| T8 | state expiration/reset/versioned semantics | PARTIALLY_IMPLEMENTED | lazy expiry; no explicit state reset or policy-version migration |
| T9 | cross-instance correctness | VERIFIED_COMPLETE | PostgreSQL shared facts test |
| T10 | duplicate/out-of-order events, DST | PARTIALLY_IMPLEMENTED | UTC only; duplicate event IDs rejected by decisions primary key; ordering by timestamp |
| T11 | admitted/dispatched/completed/failed distinction | PARTIALLY_IMPLEMENTED | dispatch column records backend_returned/error/unknown; facts count admitted requests |

## HTTP / payload / WebSocket

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| H1 | seven HTTP methods, headers, path, query | VERIFIED_COMPLETE | `test_http_live` |
| H2 | explicitly authorized cookie parameters | VERIFIED_COMPLETE | `test_cookie_parameters_are_explicit_and_scoped` |
| H3 | optional request bodies | PARTIALLY_IMPLEMENTED | required bodies only |
| H4 | multiple media types / content negotiation | PARTIALLY_IMPLEMENTED | one canonical media type per operation |
| H5 | text/plain and text media | PARTIALLY_IMPLEMENTED | treated as binary file upload |
| H6 | structured errors | VERIFIED_COMPLETE | 4xx for caller input, 403 policy, 429/503 transport, 503 authority |
| H7 | streaming, cancellation, timeouts | PARTIALLY_IMPLEMENTED | streamed responses, disconnect cancellation, idle deadlines; no request streaming |
| H8 | large payloads and resource bounds | PARTIALLY_IMPLEMENTED | spooling, quotas, 256 MiB default; per-tenant quotas absent |
| H9 | XML/XSD integration | VERIFIED_COMPLETE | `test_xml_mapping`; XSD failure is caller error |
| W1 | declarative WS message contracts | VERIFIED_COMPLETE | `websocket_contract.py`, `test_websocket_contract` (26 total with legacy) |
| W2 | text/binary contracts, correlation, bounds, reauth, approval frames | VERIFIED_COMPLETE | same suite |
| W3 | server-originated events / subscriptions | PARTIALLY_IMPLEMENTED | event source gated by admitted subscriptions; no upstream WS event connector wired into the dynamic gateway |
| W4 | session state, reconnection, ordering | PARTIALLY_IMPLEMENTED | stateless sessions; reconnect is client-driven |
| W5 | policy changes during connection | VERIFIED_COMPLETE | per-message admission |

## Distributed HA

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| D1 | multi-instance shared revision/admission | VERIFIED_COMPLETE | `test_pg_distributed`, demo G |
| D2 | exactly-once approval consumption | VERIFIED_COMPLETE | cross-instance test |
| D3 | shared temporal/quota/audit/pause | VERIFIED_COMPLETE | 13 PostgreSQL tests |
| D4 | rollback detection and independent checkpoint | VERIFIED_COMPLETE | keyed checkpoint |
| D5 | interrupted publication/consumption recovery | VERIFIED_COMPLETE | rollback tests |
| D6 | connection pooling | VERIFIED_COMPLETE | bounded pool |
| D7 | failover / fencing / split-brain | EXTERNAL_BLOCKER | requires production replication and an external fencing mechanism |
| D8 | transactional outbox / reconciliation | PARTIALLY_IMPLEMENTED | uncertain outcomes recorded, no reconciler |
| D9 | idempotency / duplicate suppression | PARTIALLY_IMPLEMENTED | single-use approvals; backend idempotency is external |

## Authentication / identity

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| A1 | bearer/basic/api-key | VERIFIED_COMPLETE | `test_auth_providers` |
| A2 | JWT + local JWKS rotation | VERIFIED_COMPLETE | rotation test |
| A3 | introspection | IMPLEMENTED_NOT_QUALIFIED | no real IdP |
| A4 | OAuth2/OIDC discovery, remote JWKS | PARTIALLY_IMPLEMENTED | SSRF-guarded introspection exists; no discovery/remote JWKS |
| A5 | mTLS caller identity | PARTIALLY_IMPLEMENTED | transport gate only; no certificate-to-principal mapping |
| A6 | key rotation, revocation, session expiry | PARTIALLY_IMPLEMENTED | JWKS file rotation, JWT exp; no revocation list |
| A7 | tenant isolation | VERIFIED_COMPLETE | Studio tenant scoping; gateway is one principal per process |
| A8 | caller vs upstream credentials | VERIFIED_COMPLETE | separate references and validation |

## Studio / NL / evolution

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| U1 | PostgreSQL authority in the Studio | VERIFIED_COMPLETE | `test_studio_manages_the_shared_authority` |
| U2 | RBAC and tenant scoping | VERIFIED_COMPLETE | `test_roles` (7) |
| U3 | separation of duties | IMPLEMENTED_NOT_QUALIFIED | enforced in confirm; no browser E2E |
| U4 | draft/history/compare/rollback/simulation/explanation/witness export | PARTIALLY_IMPLEMENTED | history, load-as-draft, simulation; no diff view, structured explanation or witness export |
| U5 | browser-based E2E qualification | PARTIALLY_IMPLEMENTED | demo console tested in a real browser (`demo/visual/`); the Studio's own page at API level only |
| N1 | paragraph-level prose with exceptions/nesting | VERIFIED_COMPLETE | `test_paragraph_authoring`; benchmark |
| N2 | multi-turn clarification and conversation state | PARTIALLY_IMPLEMENTED | one-shot questions |
| N3 | catalog-aware uncertainty reporting | VERIFIED_COMPLETE | focused questions name matched operation and fields |
| N4 | never invent actions/fields | VERIFIED_COMPLETE | validation rejects; safe defaults |
| E1 | periodic discovery / refresh loop | PARTIALLY_IMPLEMENTED | explicit refresh; no scheduler |
| E2 | semantic diff, impact, reuse, expansion gate | VERIFIED_COMPLETE | `policy_evolution.py`, `test_policy_evolution`, Studio gate |
| E3 | operator notifications / multi-instance coordination | OPEN | none |
| L1 | real LLM inference | VERIFIED_COMPLETE | SubQ `subq-savant-1.4` |
| L2 | 200+ NL policies evaluated | PARTIALLY_IMPLEMENTED | 150 documents evaluated |
| L3 | 5,000-document independent benchmark | PARTIALLY_IMPLEMENTED | 600 development + 300 holdout; not 5,000 |
| L4 | LLM does not authorize | VERIFIED_COMPLETE | candidates pass typed validation and publication gate |

## Campaign and demonstrations

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| C1 | preserve the original 10,000 cases | VERIFIED_COMPLETE | 10,000 merged PASS on `2ce5b37`; 13-lane runner |
| C2 | 25,000-case expanded campaign | PARTIALLY_IMPLEMENTED | campaign expanded to 13,000 (three new independent lanes); 25,000 not reached |
| C3 | 5,000 live E2E executions | PARTIALLY_IMPLEMENTED | 1,000 live E2E cases per campaign run |
| C4 | zero unauthorized downstream execution | VERIFIED_COMPLETE | every live denial asserts unchanged backend receipts |
| DmA | Demo A banking agent security | VERIFIED_COMPLETE | `bank_attack_showcase` |
| DmB | human/API and agent on one engine | VERIFIED_COMPLETE | `protocol_showcase` |
| DmC | paragraph through Studio | VERIFIED_COMPLETE | paragraph tests/lane |
| DmD | revision 1 allow, revision 2 deny, no restart | VERIFIED_COMPLETE | showcase/banking/E2E |
| DmE | system evolution live | VERIFIED_COMPLETE | `dynamic_showcase` |
| DmF | file policy by measured facts | VERIFIED_COMPLETE | `test_file_upload_live` |
| DmG | distributed enforcement/approvals | VERIFIED_COMPLETE | `distributed_showcase` |
| DmH | recursive schema/collection demo | PARTIALLY_IMPLEMENTED | covered by tests, no standalone demo |
| DmI | multi-step temporal demo | PARTIALLY_IMPLEMENTED | temporal facts test, no multi-step automaton demo |
| DmJ | bidirectional WebSocket demo | PARTIALLY_IMPLEMENTED | ASGI contract tests, no live upstream |
| DmK | failover/stale-authority demo | EXTERNAL_BLOCKER | no replicated cluster |
| DmL | catalog evolution demo | VERIFIED_COMPLETE | dynamic showcase |
| DmM | browser Studio with roles and PG | EXTERNAL_BLOCKER | API-level tests only |
| DmN | real LLM-assisted compilation demo | VERIFIED_COMPLETE | real SubQ candidate generation |
| DmO | onboard a new domain without core changes | VERIFIED_COMPLETE | dynamic showcase adds CRM; 12 benchmark domains |
| DmP | consistency across human/app/service/agent | PARTIALLY_IMPLEMENTED | same engine for HTTP and MCP; distinct principal classes not demonstrated |
| DmQ | performance before/after | VERIFIED_COMPLETE | PERFORMANCE_REPORT.md |

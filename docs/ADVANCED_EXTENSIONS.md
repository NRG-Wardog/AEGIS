# Advanced candidate extensions

The dynamic gateway has expanded source capabilities. This document is a
scope contract, NOT a qualification report. The last canonical CI failed;
run the exact candidate locally and correct failures before presenting it
as a fully working product.

## Existing components, not reinventions

- jsonschema Draft202012Validator validates same-type scalar composition
  (allOf/anyOf/oneOf), including exactly-one semantics. Z3 receives the same
  branch constraints. Structured object/array composition and disjoint heterogeneous
  unions are additionally implemented (see the scope below).
- Bounded homogeneous dictionaries use typed additionalProperties, optional
  propertyNames scalar constraints, minProperties/maxProperties and sorted
  key/value projection. ALL/ANY and COUNT operate on map entries. Mixed fixed
  and open properties are unsupported.
- Recursive local OpenAPI component schemas have a configurable finite
  expansion (AEGIS_MAX_RECURSIVE_EXPANSIONS=2). Closed optional recursive
  properties can disappear at the bound; arrays with impossible items become
  empty only when minItems permits that. Required impossible branches fail
  discovery. The effective bound is signed with the catalog. This is not
  unrestricted $dynamicRef / recursive JSON Schema support.
- MATCHES supports constant full-string case-sensitive printable-ASCII
  regular-language expressions, ranges, alternation and bounded/unbounded
  repetition. CPython parses the fragment, the regex library evaluates it
  with a timeout, Z3 compiles the regular-language AST. Unsupported features
  (lookaround, backreferences, wildcard, negated classes, inline flags)
  fail compilation. IS_NULL distinguishes null from missing.
- Multipart file arrays use repeated named parts and bind exact measured
  metadata and SHA-256 to every staged payload. Files are never accepted as
  metadata-only MCP calls.
- ClamAV is an external operator-configured engine, not a homegrown antivirus.
  AEGIS_CLAMD_SOCKET identifies a local protected Unix socket. If the signed
  context includes files_clean, each recognized staged file is scanned before
  dispatch; a scanner error or size limit denies admission. A clean verdict
  means the configured scanner found no threat, not proof of harmlessness.
  file_count/file_bytes describe the actual parsed file parts, not arbitrary
  base64 strings or all request bytes. ZIP inspection does not extract files.
- External context uses AEGIS_CONTEXT_FILE, a protected atomic JSON snapshot:
  {"format":"aegis-context-v1","expires_at":UNIX_SECONDS,"subjects":{"alice":{"department":"finance"}}}.
  The signed contextSchema declares external as a typed object. Missing or
  stale required facts fail closed. The trust boundary includes the operator
  and the publisher of this file. It is not a live remote attribute service.
  calls_last_Ns and subject_calls_last_Ns support 1..86400-second admitted-call
  windows; UTC minute-of-day is also available. This is not arbitrary LTL/CTL.
- Optional --websocket exposes /ws with authenticated JSON text messages
  {"id":"1","action":"target__operation","arguments":{}}. Each complete message
  reauthenticates and passes through the same admission engine. There is no
  arbitrary native upstream WebSocket passthrough. File actions require HTTP.
- jwt_jwks reads an operator-provisioned local JWKS file on each request
  (RS256, exact kid, issuer/audience, known principal). oauth2_introspection
  validates an opaque bearer token at an explicitly configured HTTPS endpoint
  (issuer/audience, active, exp/iat, subject). No interactive OAuth grant flow
  or arbitrary IdP configuration is claimed.
- deploy/Caddyfile is a deployment template for HTTP/1.1, HTTP/2 and HTTP/3
  termination with Caddy, forwarding only to the private AEGIS listener.
  Configure AEGIS --allowed-host with the public hostname, protect loopback,
  provision the certificate and open UDP/443. AEGIS source_ip then identifies
  the trusted transport peer, not the end client. Never use it as end-client
  network policy without a separately validated proxy identity mechanism.
  This template has not been deployed or qualified.
- AEGIS_INGRESS_BYTES_PER_SECOND and AEGIS_EGRESS_BYTES_PER_SECOND are optional
  per-process pacing limits, zero disables them. These are not distributed
  rate limits or hard network bandwidth guarantees.

## Remaining integration boundaries

Native XML now also supports a signed XSD plus explicit XPath field mapping
through xml_mapping.py. Arbitrary XML without a semantic contract is not
interpreted. The legacy restricted XML grammar remains available.
Redis pacing alone is not policy coordination. The subsequent optional PostgreSQL authority uses one transactional shared writer for policy revisions, approvals, temporal counts and audit; see POSTGRES_AUTHORITY.md. Multiple independent SQLite gateways are not equivalent. Cross-host qualification and database failover remain required.

## Qualification

New focused tests are registered in tests_sandbox/run.py. The native Python
MCP and Z3 dependencies are unavailable in the authoring sandbox. The local
formal_regex.py runtime checks are separate from Z3 equivalence and E2E.
Run the full acceptance runner and live backend receipts before claiming
success. No production certification, full arbitrary protocol support,
or complete JSON Schema coverage is claimed.

## Subsequent source completion (CI deliberately deferred)

- structured_composition.py supports allOf/anyOf/oneOf for closed objects
  and bounded arrays with an explicit base layout. Branches cannot add
  unmodeled fields. Object branches must be explicitly closed. The concrete
  and symbolic checks use the same branches. It is not unrestricted
  JSON Schema composition.
- schema_union.py supports anyOf/oneOf with disjoint JSON kinds. The
  actual value selects the guarded as_string/as_integer/as_object/etc.
  projection; no caller-supplied discriminator is trusted. Integer/number
  overlap, same-kind heterogeneous alternatives without an explicit
  base layout, and arbitrary nested branch refinements are not supported.
- xml_mapping.py uses lxml XMLSchema and restricted absolute XPath.
  Signed OpenAPI media extension x-aegis-xml contains xsd, namespaces,
  and fields (each select + schema). The media schema must describe exactly
  the projected fields plus xml_sha256 and xml_size_bytes. XML is
  validated, hashed and forwarded from the same sealed spool. Attributes,
  namespaces and repeated scalar elements can be mapped. DTD, external
  schema imports, arbitrary XPath functions and ambiguous scalar matches
  are rejected. This does not infer semantics of unregistered XML.
- external_context.py adds request-bound HTTPS attribute lookup with
  expiry rechecked at admission. DISTRIBUTED_DEPLOYMENT.md describes it.
- distributed_bandwidth.py uses Redis atomic server-time reservations;
  deploy/Caddyfile.distributed defines multiple mTLS-authenticated edges
  pointing to a single logical admission authority. The optional PostgreSQL shared writer also supports multiple admission replicas. Independent multi-primary durable policy admission remains unsupported.
- Missing arrays must not satisfy universal quantification merely because
  the inner condition is constant. Missing differs from empty.
- Every added focused test is included in tests_sandbox/run.py. Do not
  trigger CI until the owner restores the execution budget. The new
  commits intentionally carry [skip ci]. No new runtime PASS is claimed.

Remaining: full arbitrary JSON Schema including overlapping heterogeneous
alternatives, mixed fixed/open object layouts, unrestricted recursive
references and arbitrary pattern constraints; unrestricted WebSocket
upstream semantics; rich temporal automata and arbitrary external data
contracts; cross-host qualification and HA/failover fencing and operator workflow integration; actual deployment and qualification of
external ClamAV, Redis, Caddy HTTP/3, identity and context providers.

## Local qualification updates

- JSON Schema: `const`, tuple arrays (`prefixItems`, 3.0 array-form `items`),
  `uniqueItems`, `contains`/`minContains`/`maxContains`, `if`/`then`/`else`,
  `dependentRequired` and `dependentSchemas` are enforced with shared
  concrete/SMT semantics (`tests_sandbox/test_schema_extensions.py`).
  `patternProperties`, mixed fixed/typed-tail objects, pattern `propertyNames`
  and `unevaluatedProperties: false` are additionally exact over the supported
  finite layout (`tests_sandbox/test_schema_advanced.py`). Still rejected:
  same-kind overlapping unions, `unevaluatedItems`, `$dynamicRef`/`$anchor` and
  general lazy recursion.
- Operators: `NONE`, `MIN`, `MAX`, `AVG`, ordered string comparisons,
  membership in a collection field and `HAS_KEY` are in the shared algebra
  (`tests_sandbox/test_operator_extensions.py`). A regex time budget is an
  unknown decision, never a grant.
- Temporal facts: policy-referenced numeric facts are recorded with the
  decision and exposed as bounded rolling-window counts, denials, violations,
  distinct actions, UTC-day windows, sum/min/max/avg, seconds since the
  previous admitted action and previous action/outcome. Missing facts are
  unknown, never zero (`tests_sandbox/test_temporal_facts.py`).
- WebSocket: an operator-owned `aegis-ws-v1` contract declares subprotocols,
  envelope fields, message-type to action mappings with payload schemas,
  binary message types, server event schemas, reauth/approval/error frames
  and connection bounds. Every request still passes per-message admission
  (`tests_sandbox/test_websocket_contract.py`).
- System evolution: canonical fingerprints, field-level semantic diffs,
  compatibility classification, affected-rule mapping, compatibility-aware
  reuse and an expansion gate are wired into Studio publication
  (`policy_evolution.py`, `tests_sandbox/test_policy_evolution.py`).
- Shared authority: the Studio can read and mutate the PostgreSQL authority;
  gateways can carry an independent keyed audit checkpoint; PostgreSQL
  connections are pooled (`tests_sandbox/test_pg_distributed.py`).
- Content inspection accepts a loopback TCP clamd endpoint as well as a Unix
  socket (`tests_sandbox/test_content_inspection.py`).
- OpenAPI 3.0 boolean exclusives, annotations and nullable unions are
  normalized; explicitly declared cookie parameters are supported.
- The dynamic gateway keeps one upstream MCP session per dedicated worker
  task, pooled by target fingerprint (`upstream_pool.py`). Each request still
  lists and checks the upstream catalog before dispatch.
- The Studio enforces roles on the server (`chatbot/roles.py`) and can manage
  the PostgreSQL authority directly; the gateway supports an independent
  keyed audit checkpoint and pooled database connections.

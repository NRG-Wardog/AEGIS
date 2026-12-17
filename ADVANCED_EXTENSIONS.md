# Advanced candidate extensions

The dynamic gateway has expanded source capabilities. This document is a
scope contract, NOT a qualification report. The last canonical CI failed;
run the exact candidate locally and correct failures before presenting it
as a fully working product.

## Existing components, not reinventions

- jsonschema Draft202012Validator validates same-type scalar composition
  (allOf/anyOf/oneOf), including exactly-one semantics. Z3 receives the same
  branch constraints. Arbitrary heterogeneous or object-composed schemas
  remain unsupported.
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

Arbitrary XML binding still needs a signed XSD/field mapping or equivalent
explicit semantic contract. XML transport is currently the restricted
body/object/array grammar in payload_codecs.py, not arbitrary XML.
Distributed enforcement is NOT completed: shared policy revisions,
single-use approvals, rate reservations, audit sequencing, clock semantics
and rollback custody must be coordinated transactionally across replicas.
A Redis token bucket alone cannot provide those guarantees. Use one trusted
AEGIS admission authority until an actual shared authority is implemented
and tested. Multiple independent SQLite gateways are not equivalent.

## Qualification

New focused tests are registered in tests_sandbox/run.py. The native Python
MCP and Z3 dependencies are unavailable in the authoring sandbox. The local
formal_regex.py runtime checks are separate from Z3 equivalence and E2E.
Run the full acceptance runner and live backend receipts before claiming
success. No production certification, full arbitrary protocol support,
or complete JSON Schema coverage is claimed.

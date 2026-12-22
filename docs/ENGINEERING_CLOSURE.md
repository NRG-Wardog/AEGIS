# Engineering closure

- Repository: `NRG-Wardog/AEGIS-CH4`, branch `feature/policy-chatbot`.
- Qualified runtime candidate: **`c673eedc208676d859ede81aab6922adaca5565c`**
  (the 15,000-case campaign was measured at `98b003f`; later compiler changes
  are covered by the revision-bound acceptance at `c673eed` and the coupled
  E2E benchmark).
- Working tree: clean at the qualified revision; the commit carrying this
  document is documentation-only.
- Remote CI: not triggered. Every commit carries `[skip ci]`.
- Main was not merged and no force-push was performed.

The detailed status of every assignment requirement is in
`REQUIREMENTS_MATRIX.md`; domain reports are listed at the end.

## Delivered and verified

### Compiler and policy language
- Paragraph segmentation into normative sentences with stable source-bound
  clauses and explicit recording of descriptive text.
- Controlled-prose extraction: `provided that`, `only when`,
  `if and only if`, `unless`, `without`, `when`, exception refusal, vague
  directives refused, enum/collection/number-word extraction, focused
  clarification questions naming the matched operation and fields.
- Operator algebra: `NONE`, `MIN`, `MAX`, `AVG`, ordered strings, membership in
  a collection field, `HAS_KEY`; regex budget exhaustion is an unknown
  decision, never a grant.
- JSON Schema: `const`, tuples, `uniqueItems`, `contains` bounds,
  `if/then/else`, dependent schemas, `patternProperties`, mixed fixed/tail
  objects, pattern `propertyNames`, `unevaluatedProperties: false`, OpenAPI
  3.0 dialect normalization, explicit cookie parameters.
- Durable temporal facts: rolling and UTC-day windows, subject/action/resource
  quotas, cumulative amounts (sum/min/max/avg), denials, violations, distinct
  actions, previous action/outcome and seconds since the previous admission.

### Enforcement, transport and identity
- Malformed caller input is 4xx, never a service outage; authority failures
  remain 503.
- WebSocket: declarative `aegis-ws-v1` contracts (subprotocols, envelope,
  message-to-action mapping, binary-declared frames, bounded in-flight,
  correlation, re-auth, gated server events, approval frames) over the
  unchanged legacy envelope; RFC 6455 negotiation.
- Authentication: case-insensitive schemes, no remote-introspection
  amplification, local JWKS rotation tested, SubQ provider with configurable
  temperature, token accounting and bounded retry.
- Content inspection: Unix socket or loopback TCP clamd, verified with a real
  INSTREAM exchange.

### Shared authority and Studio
- PostgreSQL authority qualified across two independent instances: shared
  revision, exactly-once approval, shared pause and temporal state, audit
  tamper detection, interrupted-publication rollback, connection loss,
  keyed independent checkpoint, per-ticket revocation, bounded connection
  pooling.
- Ron's Studio reads and mutates that authority (status, history, approvals,
  pause, audit, simulation, control catalog) and publishes directly into it.
- Backend RBAC: admin, author, reviewer, approver, auditor; tenant scoping;
  optional independent approval.
- Catalog evolution: canonical fingerprints, field-level semantic diff,
  compatibility classification, affected-rule mapping, compatible reuse, and
  a non-expansion gate enforced at publication.

### Performance
- Task-owned upstream MCP session pool: upstream connect+call p50
  558.2 -> 44.7 ms; dynamic gateway HTTP p50 693.5 -> 128.7 ms and MCP
  706.3 -> 183.1 ms. The <100 ms target is not met; the residual is inbound
  protocol handling, admission persistence and the mandatory per-request
  catalog check. See `PERFORMANCE_REPORT.md`.

## Final qualification (candidate `9ba2d1e`)

| Qualification | Result |
|---|---|
| Acceptance runner | 19 lanes, **19 PASS**, 0 failed, 0 omitted, revision-bound |
| Unittest methods | 377 executed, 1 recorded skip (Policy H symlinks on Windows); report `policy-state/acceptance-98b003f.json` |
| Expanded campaign | **15,000 / 15,000 PASS**, unique IDs, one revision, clean source, `full_matrix_passed: true` (`policy-state/scale-full-98b003f.json`) |
| Live end-to-end cases | 1,000 |
| PostgreSQL/Redis cross-instance tests | 13 + 1 |
| Unauthorized downstream execution on denials | 0 observed; every live denial checks backend receipts |

## Real LLM

SubQ `subq-savant-1.4` was used with the owner's free API. On 150 stratified
benchmark documents it compiled 94, against 96 offline, with zero semantic
errors or false authorizations in both. It did not improve coverage; causes and
token/latency numbers are in `SUBQ_INTEGRATION_REPORT.md`.

## Remaining limits

- Schema: overlapping same-kind unions, `$dynamicRef`/`$anchor`, general lazy
  recursion, `unevaluatedItems`, and root-level advanced object keywords.
- Temporal: multi-step automata, session registry, explicit state reset.
- Transport: optional bodies, multiple media types, text media, upstream
  WebSocket event sourcing, real HTTP/3 traffic.
- Identity: OAuth/OIDC/mTLS against a real provider; certificate-to-principal
  mapping.
- Distributed: real database failover, fencing and split-brain prevention
  (requires production replication plus an external fencing mechanism),
  transactional outbox reconciliation.
- Studio: browser automation of its own page (the demo console is covered), multi-turn clarification, witness export.
- LLM: the 5,000-document benchmark and a blind SubQ holdout; no multi-turn
  clarification through the provider.
- Campaign: 15,000 meaningful cases were executed, short of the requested
  25,000; 1,000 live E2E cases, short of 5,000.
- Demos H, I, J, K, M and P are partial or blocked as listed in the matrix.

## Reproduction

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -r requirements-hybrid.txt -r requirements-mcp.txt
python tests_sandbox/pg_local.py up        # disposable TLS PostgreSQL
python tests_sandbox/redis_local.py up     # disposable TLS Redis
$env:AEGIS_TEST_DISPOSABLE_PG_DSN="..."; $env:AEGIS_TEST_REDIS_URL="rediss://..."; $env:AEGIS_TEST_REDIS_CA="..."
.venv\Scripts\python tests_sandbox/run.py --report ./policy-state/acceptance.json
.venv\Scripts\python tests_sandbox/scale_acceptance.py --count 1000 --report ./policy-state/unit.json
.venv\Scripts\python tests_sandbox/scale_acceptance.py --lane e2e --count 1000 --report ./policy-state/e2e.json
.venv\Scripts\python tests_sandbox/merge_scale_reports.py ./policy-state/unit.json ./policy-state/e2e.json --output ./policy-state/full.json
.venv\Scripts\python tests_sandbox/benchmark.py --live --pg --report ./policy-state/perf.json
```

Results in this document come from more than one revision: the 15,000-case
campaign ran on `98b003f` and the acceptance suite on `c673eed`.

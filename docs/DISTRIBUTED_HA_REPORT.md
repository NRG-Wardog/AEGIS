# Distributed HA report

Classified by requirement. Evidence is a command that ran locally, not a design
statement. Disposable PostgreSQL 16 and Redis 7 over TLS were used; no real
deployment was touched.

| Requirement | Status | Evidence |
|---|---|---|
| Multiple gateways sharing one authority | VERIFIED_COMPLETE | `demo/distributed_showcase.py`: two gateway processes, shared revision 1 |
| Shared signed active revision | VERIFIED_COMPLETE | same demo plus `test_pg_distributed.test_publication_is_shared_and_linear` |
| Transactionally consistent authorization | VERIFIED_COMPLETE | decision, approval, audit and temporal facts in one PostgreSQL transaction; `enforcement_core.authorize` |
| Atomic single-use approval consumption | VERIFIED_COMPLETE | exactly-once race across two instances (`test_approval_is_consumed_exactly_once_across_instances`) |
| Shared temporal/quota state | VERIFIED_COMPLETE | `test_temporal_aggregates_are_shared_and_durable` |
| Consistent audit sequencing | VERIFIED_COMPLETE | HMAC chain shared; tamper detected (`test_audit_tampering_is_detected`) |
| Shared pause/revocation | VERIFIED_COMPLETE | `test_pause_is_shared_and_blocks_consumption`, `test_revocation_is_explicit_and_audited` |
| Interrupted publication rollback | VERIFIED_COMPLETE | `test_interrupted_publication_rolls_back` |
| Connection loss before commit | VERIFIED_COMPLETE | `test_connection_loss_never_persists_partial_admission` |
| Independent audit checkpoint and rollback detection | VERIFIED_COMPLETE | keyed external checkpoint (`test_independent_checkpoint_detects_rollback_and_tamper`, `--audit-checkpoint`) |
| Connection pooling | VERIFIED_COMPLETE | bounded pool with stale-connection recovery; `test_connection_pool_is_bounded_and_reused` |
| Studio on the shared authority | VERIFIED_COMPLETE | `test_studio_manages_the_shared_authority` (reads all operator views, pauses, publishes revision 2) |
| Explicit degraded mode / fail closed | VERIFIED_COMPLETE | unavailable authority returns 503 and never dispatches |
| Database failover (real replication/promotion) | EXTERNAL_BLOCKER | Requires a production-grade replicated cluster (e.g. Patroni + synchronous replication + a fencing mechanism). Not simulated and not claimed. |
| Primary fencing / split-brain prevention | EXTERNAL_BLOCKER | Needs an independent authority witness or STONITH outside the database. A cloned database with the same keys is not distinguishable by the database alone. |
| Transactional outbox / reconciliation | PARTIALLY_IMPLEMENTED | Admitted-but-not-dispatched rows are not automatically reconciled; `finish(event,"unknown")` records uncertainty only. |
| Idempotency / duplicate suppression across gateways | PARTIALLY_IMPLEMENTED | Single-use approvals are exact; downstream effect idempotency depends on the backend and is not provided by the authority. |
| Policy/database rollback protection | VERIFIED_COMPLETE | per-host policy watermark plus keyed audit checkpoint |
| Cross-host approval consumption | VERIFIED_COMPLETE | demo G consumed on the other instance |

Measured shared-writer contention (real PostgreSQL, 1/4/8 threads): p50
342.7/279.5/306.5 ms, serialized on the singleton runtime row by design.

Delivery guarantees: authorization commits before dispatch; a committed
admission may be dispatched at most once by the gateway, but external execution
is not exactly-once unless the backend is idempotent. An uncertain downstream
outcome is never retried automatically.

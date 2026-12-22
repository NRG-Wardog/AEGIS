# Shared PostgreSQL admission (candidate, CI deferred)

The dynamic gateway accepts --pg-state instead of --db, --audit and
--authority-db. Set AEGIS_STATE_DSN in a protected environment (remote
PostgreSQL requires sslmode=verify-full; local Unix socket is allowed).
All gateway hosts must use the same dedicated PostgreSQL primary, verify
key, audit key, signed target inventory and compatible schema budgets.
Each host must also have its own independently protected persistent
--watermark database initialized with HighWater; new hosts must be
provisioned against a trusted current checkpoint. Do not share it over NFS.

Provision explicitly (no automatic schema recreation):

    python pg_state.py --verify-key public.pem --audit-key audit.key init

Use the existing Studio to compile, review and sign the dynamic catalog;
export its signed control-catalog artifact and install it in the shared
authority in lineage order:

    python pg_state.py --verify-key public.pem --audit-key audit.key install approved.json

When the Studio process also receives AEGIS_STATE_DSN and AEGIS_AUDIT_KEY,
the authoritative activation is the successful shared install, not a local
authoring publish. Its status, history, approval inbox, pause/resume, audit
view, simulation and control-catalog views then read the shared authority,
and a reviewed publication is installed transactionally (no local-only
activation claim). Do not run a separate SQLite gateway with those same
protected origins. A dedicated trusted operator runs install/review.

    python dynamic_gateway.py --pg-state --targets adapters.json --verify-key public.pem --audit-key audit.key --watermark host-mark.sqlite --subject demo-agent

Configure TLS, agent authentication and firewall per ADAPTERS.md. Use
pg_state.py status, pending, review, pause, resume, revoke, history,
decisions, verify-audit, checkpoint and verify-checkpoint for the shared
operator state. A per-ticket revoke is explicit and audited; pause/resume
revokes every outstanding approval.

Publication, authorization, exact single-use approvals, pause/revoke,
durable temporal call counts and audit append use a single PostgreSQL
transaction and a locked singleton runtime row. Admission commits before
dispatch. If commit acknowledgment is uncertain, do not dispatch or retry.
An already admitted request can finish after a policy update. File bodies
stay staged locally, bound to the normalized identity.

Decision rows retain only policy-referenced numeric facts for temporal
aggregates (see EXTENDED_GATEWAY.md), never full argument values.

Each gateway can carry an independent keyed checkpoint outside the database:

    python dynamic_gateway.py --pg-state ... --audit-checkpoint /protected/audit.checkpoint

At startup an existing checkpoint is authenticated with the host-held audit
key and must not be ahead of the shared policy version or audit sequence;
after a successful audit verification it advances. A restored database alone
therefore cannot silently roll back the active policy or truncate the audit
tail. The checkpoint file must live outside the database on protected storage.

Connections are bounded by AEGIS_PG_POOL_SIZE (default 8) with stale-connection
recovery. This design is still one logical database writer, not independent
multi-primary state. PostgreSQL replication/failover durability, fencing,
split-brain prevention, backups, DB permissions and backup reconciliation
remain deployment gates that require production-grade replication and fencing
(for example a managed failover service or Patroni with STONITH). No verified
HA or throughput claim. Avoid exposing the database, signing key, audit key or
operator credentials to agents. The entire database/schema and its
administrator are trusted.

Local qualifying integration: tests_sandbox/pg_local.py starts a disposable
TLS PostgreSQL and redis_local.py a disposable TLS Redis; the shared_postgres
and shared_redis runner lanes then execute the cross-instance suites instead
of skipping.

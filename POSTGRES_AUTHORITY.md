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

The current Studio's authoring/history DB remains local. In PostgreSQL mode
the authoritative activation is the successful shared install, not the
local authoring publish. Do not run a separate SQLite gateway with those
same protected origins. A dedicated trusted operator runs install/review.

    python dynamic_gateway.py --pg-state --targets adapters.json --verify-key public.pem --audit-key audit.key --watermark host-mark.sqlite --subject demo-agent

Configure TLS, agent authentication and firewall per ADAPTERS.md. Use
pg_state.py status, pending, review, pause, resume and verify-audit for the
shared operator state (not the local Studio Operations tab).

Publication, authorization, exact single-use approvals, pause/revoke,
durable temporal call counts and audit append use a single PostgreSQL
transaction and a locked singleton runtime row. Admission commits before
dispatch. If commit acknowledgment is uncertain, do not dispatch or retry.
An already admitted request can finish after a policy update. File bodies
stay staged locally, bound to the normalized identity.

This design uses one logical database writer, not independent multi-primary
state. PostgreSQL replication/failover durability, fencing, backups,
DB permissions, audit rollback checkpoints, connection pooling and
cross-host qualification remain deployment gates. No verified HA or
throughput claim. The first implementation uses synchronous database
access and a global lock to favor correctness over throughput. Avoid
exposing the database, signing key, audit key or operator credentials to
agents. The entire database/schema and its administrator are trusted.

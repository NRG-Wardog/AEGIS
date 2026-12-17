# Distributed transport and shared admission boundary

Run any number of Caddy edges using deploy/Caddyfile.distributed. Each
terminates HTTP/1.1, HTTP/2, HTTP/3, and forwards to one private AEGIS
authority using mTLS. All edges must share the same authority; it verifies
identity, active signed revision, one-use approvals, pause state, contextual
quotas, and audit before dispatch. Backends must be reachable only from
that authority. Never add unguarded alternate origins. Configure the
authority with --client-ca, --tls-cert, --tls-key and an explicit
--allowed-host. A dedicated edge-only CA and firewall are required.
Direct agent access to the authority is prohibited.

Optional AEGIS_BANDWIDTH_REDIS_URL (rediss://, TLS verified) and
AEGIS_BANDWIDTH_NAMESPACE enable shared transport pacing. Identical
INGRESS_BYTES_PER_SECOND and EGRESS_BYTES_PER_SECOND settings must be used
by participating AEGIS processes; zero disables a direction. Redis Lua
uses server TIME and an atomic reservation. A rejected or unavailable
reservation stops transfer; no local unlimited fallback. Persistent keys
require operator-controlled migration on rate changes; failover durability
and rate-limit correctness under Redis failover need qualification.

This edge topology uses a single logical admission
authority, NOT a multi-primary/high-availability policy authority. Do not
copy SQLite files to independently writable replicas. Cross-host atomic
publication, approval consumption, audit custody, and durable temporal
state require a shared transactional authority or consensus. The supplied
edge template and shared pacing source are not evidence of a deployed
cluster.

## Live external context

Declare external_live as a typed object in the signed context schema.
AEGIS_CONTEXT_URL is a trusted HTTPS endpoint; AEGIS_CONTEXT_TOKEN is its
separate bearer credential. The service receives subject, action and
request_sha256, returns the same three fields plus expires_at (integer
epoch, max five minutes) and facts. AEGIS checks identity and freshness
again immediately before admission. The external provider cannot grant
authorization. Its data contract and correctness are operator trust
assumptions. No raw payload is sent to the provider.

## Shared policy admission option

See [POSTGRES_AUTHORITY.md](POSTGRES_AUTHORITY.md) for the subsequently added optional PostgreSQL path. Multiple gateway processes can use one transactional shared writer for admission, approval consumption, temporal counts, publication and audit. This is a source candidate, not evidence of multi-primary or HA operation. The local SQLite mode must not be run concurrently against the same protected systems.

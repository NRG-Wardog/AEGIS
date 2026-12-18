# Canonical evidence

Run the commands in [README](README.md). The acceptance workflow records the
exact tested revision and produces real evidence. Earlier artifacts remain
available in Git history and are not current measurements. Do not freeze or
submit until the independent audit and final provenance gates pass.

## Executed allow/deny traces

These are observed decisions from local runs at candidate `98b003f`; each
demo asserts the exact downstream receipts, not only the displayed status.
Raw workspaces are written under the git-ignored `policy-state/` so they are
not committed. A `DENY` means the backend was never called.

| Source clause | Control | Observed | Backend receipt |
|---|---|---|---|
| "Allow export_customer_data only if destination == internal." | internal destination | `destination=internal` → **ALLOW**; `destination=external` → **DENY 403** | export `{destination:internal, record_count:3}`; none for external |
| "Allow wire_transfer only if amount < 5000 and ctx.request_approved == true." | exact single-use approval + ceiling | 4000 unapproved → **DENY 403 pending**; after exact approval 4000 → **ALLOW**; 4100 with that approval → **DENY**; 5000 → **DENY**; replay → **DENY** | one `wire_transfer {amount:4000}` receipt |
| Incident revision 2: deny exports, ceiling 3000. | signed live reload | previous 4000 / export → **DENY**; gateway process not restarted | no new receipts |
| Emergency pause | operator control | paused → **DENY**; resumed → **ALLOW** | no receipt while paused |
| File upload policy: ZIP only under 200 bytes, total ≤ 400. | measured facts | small PDF → **ALLOW**; small ZIP → **ALLOW**; large ZIP → **DENY**; large ZIP *declared* as PDF → **DENY**; 500-byte PDF → **DENY** | exactly 2 origin receipts with the exact uploaded bytes |
| Distributed: two gateways, one approval. | shared PostgreSQL authority | approval issued on instance A consumed once on B; replay on A → **DENY**; pause → both **DENY**; revision 2 → both enforce without restart | 5 exact origin receipts; audit chain verified |

Reproduction commands: `demo/banking_showcase.py`, `demo/protocol_showcase.py`,
`demo/dynamic_showcase.py`, `tests_sandbox/test_file_upload_live.py`,
`demo/distributed_showcase.py`, each with a fresh `--workspace`.

## Honest residual gaps

- The Policy H lane (filesystem/process broker) requires POSIX symlink
  privileges: it is recorded as skipped on this Windows host, not passed.
- The coupled NL→runtime benchmark measures the admission engine, not the
  HTTP transport.
- No real identity provider, HTTP/3 traffic or replicated database failover was
  available; those deployment gates are not claimed.

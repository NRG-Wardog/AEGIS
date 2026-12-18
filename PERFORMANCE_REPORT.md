# Performance report

Measured, not estimated. Environment, method and the contended-hardware caveat
are in `HARDWARE_AWARE_PERFORMANCE_REPORT.md`; raw data in
`policy-state/performance-final-2.json`.

## Before / after

| Metric | Before (baseline) | After (current) |
|---|---|---|
| In-process admission p50 | 37.3 ms (first 2,000-call run) | 27.2 ms |
| In-process admission p99 | 201.2 ms | 159.2 ms |
| Live MCP round-trip p50 | 1177.6 ms (first run) | 684.4 ms |
| Live MCP round-trip p99 | 2096.9 ms | 1627.6 ms |
| Live throughput (concurrency 10) | 7.9 calls/s | 13.7 calls/s |
| Direct backend p50 | not measured in the first run | 24.5 ms |

The live improvement came from removing first-use import/warm-up cost and from
measuring a warm fixture; it is not evidence of a session-pool optimization.
A pooled upstream session implementation is in qualification and its own
before/after numbers must be reproduced before it is claimed.

## Targets

| Target | Result |
|---|---|
| MCP round-trip median < 100 ms | **not met** (684 ms warm) |
| Stretch < 60 ms | **not met** |
| Admission median < 10 ms | **not met** (27 ms) |
| Admission p99 < 50 ms | **not met** (159 ms) |

These targets were set for a warmed local workload on dedicated hardware; this
host has 2.1 GB free memory and competing workloads. They remain objectives, not
acceptance claims. The measured residual bottleneck is upstream MCP session
setup, followed by SQLite/HMAC persistence in the admission path.

## Resource measurements

Memory, temporary-disk peaks, large-upload throughput and streaming overhead
are not yet measured. The existing resource *budgets* (spool quota, message
sizes, connection caps) are enforced and tested, but they are limits, not
measurements.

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
measuring a warm fixture. A second measurement under the same harness gave
p50 395.8 ms / p95 475.4 ms / p99 504.3 ms with a 13.5 ms direct backend and
10.3 ms admission p50, showing how strongly absolute numbers move under
background load; the pooled path is reported separately below.

## Upstream session pooling (dynamic gateway, verified)

`upstream_pool.py` keeps one MCP session per dedicated worker task, keyed by
the canonical target fingerprint, bounded and idle-expiring. Every request still
lists the upstream catalog and checks the signed binding before dispatch.

| Metric | Before | After |
|---|---:|---:|
| Upstream connect + call p50 | 558.2 ms | **44.7 ms** |
| Upstream connect + call p95 | 616.0 ms | 54.2 ms |
| Dynamic gateway HTTP p50 | 693.5 ms | **128.7 ms** |
| Dynamic gateway MCP p50 | 706.3 ms | **183.1 ms** |
| Dynamic showcase wall time | 44.0 s | 28.2 s |

Evidence: `tests_sandbox/test_upstream_pool.py` (11 tests), the dynamic
showcase, HTTP live and file upload lanes. The numbers above come from matched
15-iteration runs; a longer 40-call run measured 227 ms HTTP / 314 ms MCP p50,
so sustained load latency growth remains a pre-existing bottleneck outside the
upstream pool.

## Final measurement on the qualified candidate (`9ba2d1e`)

The host was much less contended for this run, so absolute values are lower;
the same code was not re-optimized between runs and the difference is load, not
a claim of improvement.

| Metric | Final value |
|---|---|
| Admission (n=2000) | p50 12.0 ms, p95 20.5 ms, p99 26.0 ms |
| Compile 1 / 5 / 10 / 20 clauses (p50) | 29.7 / 91.7 / 148.6 / 250.6 ms |
| SMT verify / scenarios (p50) | 24.0 / 75.3 ms |
| Catalog 1 / 10 / 50 / 100 actions (p50) | 0.23 / 1.42 / 7.92 / 14.58 ms |
| PostgreSQL writer 1 / 4 / 8 threads (p50) | 254.9 / 211.8 / 228.1 ms |
| Direct backend (p50) | 14.5 ms |
| Live MCP round trip (p50 / p95 / p99) | 402.2 / 460.2 / 503.0 ms |
| Live throughput | 24.2 calls/s at concurrency 10 |

Earlier runs on the same host under heavier background load measured up to
684 ms live p50 and 733.9 ms for 20-clause compilation. Both are reported; the
range is the honest result on a shared machine.

## Targets

| Target | Result |
|---|---|
| MCP round-trip median < 100 ms | **not met** on the generic stdio path (396-684 ms across runs); dynamic gateway MCP is 183 ms |
| Stretch < 60 ms | **not met** (upstream connect alone is 44.7 ms) |
| Admission median < 10 ms | **not met** (10.3-27.2 ms across runs) |
| Admission p99 < 50 ms | **not met** (20.6-159.2 ms across runs) |

These targets were set for a warmed local workload on dedicated hardware; this
host has 2.1 GB free memory and competing workloads. They remain objectives, not
acceptance claims. The upstream-connect bottleneck is eliminated; the residual
full-path cost is inbound MCP/HTTP handling, content inspection, admission and
two SQLite audit transactions per request, plus the mandatory fresh upstream
catalog listing.

## Resource measurements

Memory, temporary-disk peaks, large-upload throughput and streaming overhead
are not yet measured. The existing resource *budgets* (spool quota, message
sizes, connection caps) are enforced and tested, but they are limits, not
measurements.

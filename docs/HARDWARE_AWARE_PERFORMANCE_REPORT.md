# Hardware-aware performance report

## Recorded environment

| Item | Value |
|---|---|
| Host | Windows, Docker 28.3.2 (disposable PostgreSQL 16 / Redis 7 containers) |
| CPU | 12th Gen Intel Core i5-1235U, 10 cores / 12 logical processors |
| Memory | 15.7 GB total, **2.1 GB free at measurement time** |
| Disk | 56.8 GB free on C: |
| Python | 3.12.0 (CPython) |
| Solver | z3-solver 4.13.4.0 |
| MCP SDK | 1.26.0 |
| Gateway workers | one asyncio process per gateway in each measurement |
| Background load | other unrelated workloads were active; absolute numbers are contended |

The owner's machine was not dedicated to this benchmark, so no absolute number
is presented as production-representative. Relative comparisons use the same
process, machine and workload.

## Method

`tests_sandbox/benchmark.py` measures, with wall-clock timers:

1. In-process admission: real SQLite approval authority plus HMAC audit, one
   action and one rule, 2,000 requests.
2. Compilation: 10 repetitions for documents with 1, 5, 10 and 20 clauses
   after warm-up.
3. SMT: `generic_smt.verify` and scenario generation, 10 rounds.
4. Catalog: load and layout 1/10/50/100 actions.
5. PostgreSQL writer contention on the shared runtime row at 1/4/8 threads.
6. Live MCP round trip through the full product fixture (Studio publication,
   signed catalog, HTTP MCP ingress, policy admission, stdio backend, receipt)
   at concurrency 10, 200 calls, with a direct stdio-backend baseline.

Latency percentiles use nearest-rank over sorted samples; throughput is calls
divided by the measured wall time.

## Measured results (candidate `bd6399c`)

| Metric | Result |
|---|---|
| Admission in-process | p50 27.2 ms, p95 65.9 ms, p99 159.2 ms |
| Compile 1 / 5 / 10 / 20 clauses (p50) | 56.6 / 204.9 / 346.6 / 733.9 ms |
| SMT verify / scenarios (p50) | 77.7 / 231.0 ms |
| Catalog 1 / 10 / 50 / 100 actions (p50) | 0.21 / 3.09 / 21.05 / 44.61 ms |
| PostgreSQL writer 1 / 4 / 8 threads (p50) | 342.7 / 279.5 / 306.5 ms |
| Direct stdio backend (p50) | 24.5 ms |
| Live MCP gateway round trip (p50 / p95 / p99) | 684.4 / 1289.1 / 1627.6 ms |
| Live throughput | 13.7 calls/s at concurrency 10 |

## Interpretation

The admission core is cheap (tens of ms). The live round trip is dominated by
per-request upstream MCP session establishment and Streamable HTTP framing in
`dynamic_connectors.connect`, which deliberately reconnects per request so a
changed upstream catalog cannot be bypassed. A pooled-session implementation is
being qualified separately; this report records the before state and does not
claim the target was met.

Memory, temporary-disk peaks, large-upload throughput and streaming overhead
were not measured.

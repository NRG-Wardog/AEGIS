# Isolated testing sandboxes

Run from repository root:
    python -m pip install -r requirements-hybrid.txt -r requirements-mcp.txt
    python tests_sandbox/run.py

No external LLM or banking service is needed. The MCP integration test uses
random credentials, temporary SQLite files, localhost-only processes and
synthetic requests. It checks actual MCP discovery and tool calls, HTTP
gateway decisions, private receiver receipts, replacement without restart,
and denial on corruption. Separate lanes cover policy compilation, SMT
conflicts, scenario review, authorization lifecycle and concurrency.
No execution results are claimed until the runner has actually run.

## Network-isolated container

    docker build -f Dockerfile.tests -t aegis-ch4-tests .
    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --memory 2g aegis-ch4-tests

Image build downloads pinned MCP/Z3 and the declared spaCy range. Execution
needs no network (loopback is available inside the container). No host
volumes or credentials are mounted. For local runs the subprocess sandbox
uses loopback but is not an OS-level isolation boundary.

For the container-separated real MCP HTTP demonstration, see [GENERIC_GUIDE.md](../docs/GENERIC_GUIDE.md). The test preparation script uses a synthetic oracle, not a human reviewer.


## Service-backed lanes

Two lanes skip themselves unless disposable services are provisioned:

    python tests_sandbox/pg_local.py up       # TLS PostgreSQL 16 on 55432
    python tests_sandbox/redis_local.py up    # TLS Redis 7 on 56380

Export the printed AEGIS_TEST_DISPOSABLE_PG_DSN, AEGIS_TEST_REDIS_URL and
AEGIS_TEST_REDIS_CA before running the acceptance runner. A skip is recorded in
the lane report; it is not a pass for the distributed behaviour.

`python tests_sandbox/benchmark.py --live --pg --report perf.json` measures
admission, compilation, SMT, catalog scaling, PostgreSQL writer contention and
live MCP round-trip latency (with a direct-backend baseline).

## Acceptance evidence
    python tests_sandbox/run.py --report ./policy-state/acceptance.json
    python tests_sandbox/run.py --core-only --report ./policy-state/core.json

The report records the Git revision, dirty status, Python/platform and dependency
versions, each lane's status, exit code, duration and bounded output. A core-only
or skip-MCP run is explicitly incomplete. A complete run is necessary but not
sufficient for deployment certification. No historical measurement is carried
forward as a result for this revision.

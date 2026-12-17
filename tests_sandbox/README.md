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

For the container-separated real MCP HTTP demonstration, see [GENERIC_GUIDE.md](../GENERIC_GUIDE.md). The test preparation script uses a synthetic oracle, not a human reviewer.

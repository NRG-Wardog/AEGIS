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

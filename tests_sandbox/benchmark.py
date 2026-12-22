"""Measured performance qualification for the AEGIS admission path.

Every number is measured in this process or in the live fixture; nothing is
estimated. Sections that need a live service are opt-in so a partial run is
never mistaken for a complete one.

    python tests_sandbox/benchmark.py --report perf.json
    python tests_sandbox/benchmark.py --live --report perf-live.json
    AEGIS_TEST_DISPOSABLE_PG_DSN=... python tests_sandbox/benchmark.py --pg --report perf-pg.json
"""

import argparse
import asyncio
import datetime as dt
import json
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def percentile(samples, fraction):
    ordered = sorted(samples)
    if not ordered:
        return None
    index = min(len(ordered) - 1, max(0, int(round(fraction * (len(ordered) - 1)))))
    return ordered[index]


def summarize(samples):
    return {
        "n": len(samples),
        "min": min(samples),
        "p50": percentile(samples, 0.50),
        "p95": percentile(samples, 0.95),
        "p99": percentile(samples, 0.99),
        "max": max(samples),
        "mean": statistics.fmean(samples),
    }


def registry(tools=1, extra_fields=0):
    props = {
        "amount": {"type": "integer", "minimum": 0, "maximum": 1000000},
        "destination": {"type": "string", "enum": ["internal", "external"]},
    }
    for i in range(extra_fields):
        props["field_" + str(i)] = {"type": "integer"}
    spec = {
        "type": "object",
        "properties": props,
        "required": ["amount", "destination"],
        "additionalProperties": False,
    }
    return {
        "tools": {
            "action_" + str(i): {
                "description": "Synthetic operation " + str(i),
                "inputSchema": spec,
            }
            for i in range(tools)
        },
        "contextSchema": {
            "type": "object",
            "properties": {"subject": {"type": "string"}, "request_approved": {"type": "boolean"}},
            "required": ["subject", "request_approved"],
            "additionalProperties": False,
        },
    }


def rules(action="action_0"):
    condition = {"op": "lt", "left": {"field": "arg.amount"}, "right": {"value": 5000}}
    return [("r1", {"effect": "allow_only", "action": action, "condition": condition})]


def admission_section(iterations):
    from generic_policy import load_registry
    from operations import Operations
    from audit_chain import create_key, read_key
    from generic_mcp_gateway import Audit
    from enforcement_core import authorize
    import uuid

    reg = load_registry(registry())
    with tempfile.TemporaryDirectory(prefix="aegis-bench-") as temp:
        base = Path(temp)
        key = base / "audit.key"
        create_key(key)
        operations = Operations(base / "operations.sqlite")
        audit = Audit(base / "audit.sqlite", read_key(key))
        args = {"amount": 10, "destination": "internal"}
        samples = []
        for _ in range(iterations):
            start = time.perf_counter()
            allowed, reason, pending = authorize(
                reg,
                rules(),
                0,
                "bench",
                "action_0",
                args,
                operations,
                audit,
                uuid.uuid4().hex,
                context={"request_approved": False},
            )
            samples.append((time.perf_counter() - start) * 1000)
            assert allowed and pending is None, (allowed, reason, pending)
        return {
            "unit_ms": summarize(samples),
            "iterations": iterations,
            "scope": "SQLite authority + HMAC audit, in-process, one action/rule",
        }


def compile_section(clauses):
    from chatbot.adapter.generic import compile_document
    from generic_policy import load_registry

    reg = load_registry(registry())
    compile_document("ALLOW action_0 only if amount < 100", reg)  # warm imports
    report = {}
    for count in (1, 5, 10, 20):
        document = "\n".join(
            "ALLOW action_0 only if amount < " + str(100 + i) for i in range(count)
        )
        compile_document(document, reg)  # exclude first-use cost
        samples = []
        for _ in range(clauses):
            start = time.perf_counter()
            result = compile_document(document, reg)
            samples.append((time.perf_counter() - start) * 1000)
            assert result["document_status"] == "ready", result
        report[str(count)] = summarize(samples)
    return report


def smt_section(rounds):
    from generic_policy import load_registry
    from generic_smt import verify, scenarios

    reg = load_registry(registry(extra_fields=2))
    policy = rules()
    verify_ms, scenario_ms = [], []
    for _ in range(rounds):
        start = time.perf_counter()
        findings = verify(reg, policy)
        verify_ms.append((time.perf_counter() - start) * 1000)
        assert not [f for f in findings if f["severity"] == "error"], findings
        start = time.perf_counter()
        examples = scenarios(reg, policy)
        scenario_ms.append((time.perf_counter() - start) * 1000)
        assert examples
    return {"verify_ms": summarize(verify_ms), "scenarios_ms": summarize(scenario_ms)}


def catalog_section(rounds):
    from generic_policy import load_registry
    from schema_tree import layout

    report = {}
    for tools in (1, 10, 50, 100):
        raw = registry(tools=tools, extra_fields=4)
        samples = []
        for _ in range(rounds):
            start = time.perf_counter()
            reg = load_registry(raw)
            layout(reg, next(iter(reg["tools"])))
            samples.append((time.perf_counter() - start) * 1000)
        report[str(tools)] = summarize(samples)
    return report


def pg_section(iterations):
    """Contention on the single shared-authority writer (real PostgreSQL)."""
    import hashlib
    import os
    import threading

    dsn = os.environ.get("AEGIS_TEST_DISPOSABLE_PG_DSN")
    if not dsn:
        return {"status": "SKIPPED", "reason": "AEGIS_TEST_DISPOSABLE_PG_DSN not set"}
    import psycopg
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from pg_state import PGState

    with psycopg.connect(dsn, autocommit=True) as db:
        db.execute("DROP SCHEMA IF EXISTS aegis CASCADE")
    state = PGState(
        dsn, Ed25519PrivateKey.generate().public_key(), hashlib.sha256(b"bench").digest()
    )
    state.provision()
    report = {}
    for workers in (1, 4, 8):
        samples = []
        lock = threading.Lock()

        def work(index):
            start = time.perf_counter()
            state.record(
                "bench-%d-%d" % (workers, index),
                None,
                "bench",
                {},
                "DENY",
                "benchmark",
                subject="bench",
            )
            elapsed = (time.perf_counter() - start) * 1000
            with lock:
                samples.append(elapsed)

        threads = [threading.Thread(target=work, args=(i,)) for i in range(iterations)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        report[str(workers)] = summarize(samples)
    with psycopg.connect(dsn, autocommit=True) as db:
        db.execute("DROP SCHEMA IF EXISTS aegis CASCADE")
    return report


async def live_section(calls, concurrency):
    from tests_sandbox.product_harness import Harness

    # A terminated gateway can leave its stdio child briefly holding a log
    # handle on Windows; cleanup failure must not discard measurements.
    with tempfile.TemporaryDirectory(
        prefix="aegis-bench-live-", ignore_cleanup_errors=True
    ) as temp:
        h = Harness(temp)
        try:
            await h.setup()
            await h.publish(5000)
            # Direct stdio-MCP baseline: the same upstream without the gateway,
            # so gateway overhead can be separated from upstream execution.
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client

            baseline = []
            async with stdio_client(
                StdioServerParameters(command=h.backend[0], args=h.backend[1:])
            ) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    for _ in range(min(calls, 50)):
                        start = time.perf_counter()
                        await session.call_tool("export_data", {"destination": "internal"})
                        baseline.append((time.perf_counter() - start) * 1000)
            await h.start_gateway()
            async with h.client() as session:
                # Warm up the MCP session and backend before measuring.
                await h.call(session, "export_data", {"destination": "internal"}, True)
                latencies = []
                semaphore = asyncio.Semaphore(concurrency)

                async def one():
                    async with semaphore:
                        start = time.perf_counter()
                        await h.call(session, "export_data", {"destination": "internal"}, True)
                        latencies.append((time.perf_counter() - start) * 1000)

                started = time.perf_counter()
                await asyncio.gather(*[one() for _ in range(calls)])
                elapsed = time.perf_counter() - started
                return {
                    "gateway_roundtrip_ms": summarize(latencies),
                    "direct_backend_ms": summarize(baseline),
                    "calls": calls,
                    "concurrency": concurrency,
                    "throughput_per_second": calls / elapsed,
                    "scope": (
                        "MCP streamable HTTP -> policy admission -> stdio backend -> receipt; "
                        "direct_backend_ms is the same backend over stdio without the gateway"
                    ),
                }
        finally:
            await h.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=2000)
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--calls", type=int, default=200)
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--pg", action="store_true")
    parser.add_argument(
        "--sections",
        default="admission,compile,smt,catalog",
        help="comma-separated subset of admission,compile,smt,catalog",
    )
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    report = {
        "schema": 1,
        "revision": None,
        "platform": platform.platform(),
        "python": sys.version,
        "started": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    try:
        import subprocess

        report["revision"] = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=5
        ).strip()
        report["dirty"] = bool(
            subprocess.check_output(
                ["git", "status", "--porcelain"], cwd=ROOT, text=True, timeout=5
            ).strip()
        )
    except (OSError, subprocess.SubprocessError):
        pass
    selected = {x.strip() for x in args.sections.split(",") if x.strip()}
    if "admission" in selected:
        report["admission"] = admission_section(args.iterations)
    if "compile" in selected:
        report["compile"] = compile_section(args.rounds)
    if "smt" in selected:
        report["smt"] = smt_section(args.rounds)
    if "catalog" in selected:
        report["catalog"] = catalog_section(args.rounds)

    def guarded(section, function):
        try:
            report[section] = function()
        except Exception as exc:
            report[section] = {"status": "FAILED", "error": type(exc).__name__ + ": " + str(exc)}

    if args.pg:
        guarded("shared_postgres", lambda: pg_section(args.rounds * 4))
    if args.live:
        guarded("live", lambda: asyncio.run(live_section(args.calls, args.concurrency)))
    report["finished"] = dt.datetime.now(dt.timezone.utc).isoformat()
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                k: v
                for k, v in report.items()
                if k in ("admission", "compile", "smt", "catalog", "shared_postgres", "live")
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

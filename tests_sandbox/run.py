"""Bounded, revision-bound acceptance runner; partial modes never imply release."""

import argparse
import datetime as dt
import importlib.metadata
import json
import platform
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = [
    "-m",
    "unittest",
    "tests_sandbox.test_custody",
    "tests_sandbox.test_authority",
    "tests_sandbox.test_audit_chain",
    "tests_sandbox.test_operations",
    "tests_sandbox.test_deployment_state",
    "tests_sandbox.test_source_coverage",
    "tests_sandbox.test_audit_view",
    "tests_sandbox.test_generic_runtime_core",
    "tests_sandbox.test_dynamic_adapters",
    "tests_sandbox.test_rest_registry",
    "tests_sandbox.test_http_contract",
    "tests_sandbox.test_structured_policy",
    "tests_sandbox.test_payload_codecs",
    "tests_sandbox.test_auth_providers",
    "tests_sandbox.test_formal_regex",
    "tests_sandbox.test_schema_composition",
    "tests_sandbox.test_provider_extensions",
    "tests_sandbox.test_bounded_maps",
    "tests_sandbox.test_websocket_transport",
    "tests_sandbox.test_websocket_contract",
    "tests_sandbox.test_structured_composition",
    "tests_sandbox.test_xml_mapping",
    "tests_sandbox.test_distributed_bandwidth",
    "tests_sandbox.test_schema_union",
    "tests_sandbox.test_operator_extensions",
    "tests_sandbox.test_schema_extensions",
    "tests_sandbox.test_schema_advanced",
    "tests_sandbox.test_policy_evolution",
    "tests_sandbox.test_content_inspection",
    "tests_sandbox.test_temporal_facts",
    "-v",
]
LANES = [
    ("security_core", CORE, 120),
    ("chatbot_compiler", ["-m", "unittest", "discover", "-s", "chatbot/tests", "-v"], 240),
    ("authorization_lifecycle", ["authorization_lifecycle_test.py"], 120),
    ("compiler_semantics", ["compiler_semantics_test.py"], 120),
    ("sandbox_target", ["sandbox_target_test.py"], 120),
    ("formal_causality", ["formal_causality_test.py"], 180),
    ("policy_delta", ["policy_delta_test.py"], 120),
    ("lifecycle_model", ["lifecycle_model_test.py"], 300),
    ("bank_demo", ["-m", "unittest", "demo.test_bank_demo", "-v"], 120),
    ("mcp_banking", ["-m", "unittest", "tests_sandbox.test_mcp_e2e", "-v"], 180),
    ("mcp_generic", ["-m", "unittest", "tests_sandbox.test_generic_mcp", "-v"], 180),
    ("mcp_signed_operations", ["-m", "unittest", "tests_sandbox.test_signed_mcp", "-v"], 240),
    ("mcp_http_transport", ["-m", "unittest", "tests_sandbox.test_http_transport", "-v"], 120),
    ("mcp_portable_catalog", ["-m", "unittest", "tests_sandbox.test_control_catalog", "-v"], 120),
    ("mcp_http_live", ["-m", "unittest", "tests_sandbox.test_http_live", "-v"], 240),
    ("http_file_upload", ["-m", "unittest", "tests_sandbox.test_file_upload_live", "-v"], 240),
    ("mcp_dynamic_showcase", ["-m", "unittest", "tests_sandbox.test_dynamic_showcase", "-v"], 360),
    # These skip themselves unless disposable PostgreSQL/Redis are provisioned
    # (tests_sandbox/pg_local.py, redis_local.py); a skip is recorded, not hidden.
    (
        "shared_postgres",
        [
            "-m",
            "unittest",
            "tests_sandbox.test_pg_state",
            "tests_sandbox.test_pg_distributed",
            "-v",
        ],
        300,
    ),
    ("shared_redis", ["-m", "unittest", "tests_sandbox.test_redis_live", "-v"], 120),
]


def git_info():
    def git(*args):
        result = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=5)
        return result.stdout.strip() if result.returncode == 0 else None

    try:
        revision = git("rev-parse", "HEAD")
        status = git("status", "--porcelain")
        return revision, None if status is None else bool(status)
    except (OSError, subprocess.SubprocessError):
        return None, None


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--skip-mcp", action="store_true")
    mode.add_argument("--core-only", action="store_true")
    parser.add_argument("--report", type=Path, help="write measured JSON report")
    args = parser.parse_args()
    revision, dirty = git_info()
    dependencies = {}
    for package in ("z3-solver", "mcp", "spacy", "cryptography"):
        try:
            dependencies[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            dependencies[package] = None
    report = {
        "schema": 1,
        "revision": revision,
        "dirty_at_start": dirty,
        "python": sys.version,
        "platform": platform.platform(),
        "dependencies": dependencies,
        "started_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "lanes": [],
    }
    for name, command, limit in LANES:
        if (args.core_only and name != "security_core") or (
            args.skip_mcp and name.startswith("mcp_")
        ):
            report["lanes"].append({"name": name, "status": "OMITTED", "command": command})
            continue
        print("RUN:", name, flush=True)
        start = time.monotonic()
        skipped = 0
        try:
            result = subprocess.run(
                [sys.executable, *command],
                cwd=ROOT,
                timeout=limit,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            output = result.stdout + result.stderr
            print(output, end="", flush=True)
            status = "PASS" if result.returncode == 0 else "FAIL"
            code = result.returncode
            skipped = sum(int(n) for n in __import__("re").findall(r"skipped=(\d+)", output))

        except subprocess.TimeoutExpired as exc:
            status, code, output = "TIMEOUT", None, str(exc)
        except OSError as exc:
            status, code, output = "BLOCKED", None, type(exc).__name__
        report["lanes"].append(
            {
                "name": name,
                "status": status,
                "command": command,
                "returncode": code,
                "seconds": round(time.monotonic() - start, 3),
                "skipped": skipped,
                "output_tail": output[-16000:],
            }
        )
    report["finished_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    after, dirty_after = git_info()
    report["revision_after"] = after
    report["dirty_after"] = dirty_after
    report["complete"] = all(l["status"] == "PASS" for l in report["lanes"])
    report["revision_bound"] = bool(
        revision and revision == after and dirty is False and dirty_after is False
    )
    # A passing full runner is still not a production certification.
    report["failed_lanes"] = sum(l["status"] not in ("PASS", "OMITTED") for l in report["lanes"])
    report["omitted_lanes"] = sum(l["status"] == "OMITTED" for l in report["lanes"])
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(
        "Acceptance:",
        report["failed_lanes"],
        "failed,",
        report["omitted_lanes"],
        "omitted; revision-bound:",
        report["revision_bound"],
    )
    return int(report["failed_lanes"] > 0)


if __name__ == "__main__":
    sys.exit(main())

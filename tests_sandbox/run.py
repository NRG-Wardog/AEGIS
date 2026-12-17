"""Run offline compiler, formal, lifecycle and MCP integration lanes."""
import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-mcp", action="store_true")
    args = parser.parse_args()
    groups = [
        ["-m", "unittest", "discover", "-s", "chatbot/tests", "-v"],
        ["authorization_lifecycle_test.py"],
        ["compiler_semantics_test.py"],
        ["sandbox_target_test.py"],
        ["formal_causality_test.py"],
        ["-m","unittest","tests_sandbox.test_custody","tests_sandbox.test_authority","tests_sandbox.test_audit_chain","tests_sandbox.test_operations","tests_sandbox.test_deployment_state","tests_sandbox.test_source_coverage","tests_sandbox.test_audit_view","-v"],
    ]
    if not args.skip_mcp:
        groups.append(["-m","unittest","tests_sandbox.test_mcp_e2e","tests_sandbox.test_generic_mcp","tests_sandbox.test_signed_mcp","-v"])
    failures = 0
    for group in groups:
        print("RUN:", " ".join(group), flush=True)
        failures += subprocess.run([sys.executable, *group], cwd=ROOT).returncode != 0
    print("Failed lanes:", failures, "MCP omitted:", args.skip_mcp)
    return int(failures > 0)

if __name__ == "__main__":
    sys.exit(main())

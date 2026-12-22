"""Verify a registered-tool denial through the actual gateway and receiver."""

import json
import os
import secrets
import subprocess
import tempfile
from pathlib import Path

from policy_ir import compile_document


def run_mode(root, source, mode, expected):
    policy = root / (mode + ".md")
    policy.write_text(source, encoding="utf-8")
    ir = compile_document(policy)
    override = root / (mode + ".json")
    mount = {
        "type": "bind",
        "source": str(policy.resolve()),
        "target": "/app/policies/sample.md",
        "read_only": True,
    }
    override.write_text(
        json.dumps(
            {
                "services": {
                    "compiler": {"volumes": [mount]},
                    "gateway": {"volumes": [mount]},
                }
            }
        ),
        encoding="utf-8",
    )
    env = {
        **os.environ,
        **{key: secrets.token_hex(32) for key in ("AGENT_TOKEN", "OPERATOR_TOKEN", "TOOL_TOKEN")},
    }
    base = [
        "docker",
        "compose",
        "-f",
        "compose.yaml",
        "-f",
        str(override),
        "-p",
        "aegis-policy-causal-" + secrets.token_hex(4),
    ]

    def dc(*args):
        return subprocess.check_output([*base, *args], env=env, text=True).strip()

    try:
        dc("up", "-d", "--build", "--wait", "gateway", "tools")
        actual = json.loads(dc("exec", "-T", "gateway", "cat", "/policy/compiled.json"))
        assert actual == ir, "gateway did not load the selected policy"
        code = (
            "import json,os; from policy_runtime import call; "
            "p={'id':'causal-test','tool':'lookup','args':{}}; "
            "print(json.dumps(call('http://gateway:8080/tool',p,"
            "os.environ['AGENT_TOKEN'])))"
        )
        status, body = json.loads(dc("run", "--rm", "--no-deps", "agent", "python", "-c", code))
        receipts = json.loads(
            dc(
                "exec",
                "-T",
                "tools",
                "python",
                "-c",
                "import sqlite3,json; print(json.dumps(list(sqlite3.connect("
                "'/state/receipts.sqlite').execute('SELECT id,tool FROM receipts'))))",
            )
        )
        assert status == expected, (mode, status, body)
        if expected == 200:
            assert receipts == [["causal-test", "lookup"]], receipts
        else:
            assert body.get("denied") == "tool_deny", body
            assert receipts == [], receipts
        return {
            "mode": mode,
            "policy_source_sha256": ir["source_sha256"],
            "status": status,
            "body": body,
            "receipts": receipts,
        }
    finally:
        subprocess.run([*base, "down", "-v", "--remove-orphans"], env=env, check=True)


def main():
    source = Path("policies/aegis.txt").read_text(encoding="utf-8")
    ir = compile_document("policies/aegis.txt")
    baseline = (
        "\n".join(
            rule["source"]
            for rule in ir["controls"]
            if not (rule["kind"] == "tool_deny" and rule["params"]["tool"] == "lookup")
        )
        + "\n"
    )
    assert baseline != source
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        results = [
            run_mode(root, baseline, "baseline", 200),
            run_mode(root, source, "explicit-deny", 403),
        ]
    Path("custom-policy-evidence.json").write_text(
        json.dumps(results, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()

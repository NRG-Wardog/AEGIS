"""Prepare synthetic test-only data, with explicit simulated author review."""

import argparse
import asyncio
import json
import sys
from pathlib import Path
from mcp import StdioServerParameters

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "chatbot")]
from mcp_discover import discover
from generic_policy import load_registry
from generic_smt import scenarios
from generic_store import publish
from adapter import generic
from config import Settings
from llm import LLM


async def prepare(path):
    path.mkdir(parents=True, exist_ok=False)
    raw = await discover(
        StdioServerParameters(
            command=sys.executable,
            args=[
                str(ROOT / "tests_sandbox/generic_backend.py"),
                str(path / "discovery-receipts.sqlite"),
            ],
        )
    )
    wrapped = {
        "tools": raw,
        "contextSchema": {
            "type": "object",
            "properties": {"manager_approved": {"type": "boolean"}},
            "required": ["manager_approved"],
            "additionalProperties": False,
        },
    }
    (path / "registry.json").write_text(json.dumps(wrapped, indent=2), encoding="utf-8")
    (path / "context.json").write_text('{"manager_approved":true}', encoding="utf-8")
    registry = load_registry(wrapped)
    text = 'ALLOW update_salary only if salary < 30000 and ctx.manager_approved == true\nALLOW export_data only if destination == "internal"'
    (path / "policy.txt").write_text(text + "\n", encoding="utf-8")
    result = generic.compile_document(text, registry, client=LLM(Settings(llm_mode="offline")))
    assert result["document_status"] == "ready", result
    rules = [(r["id"], r["result"]["ir"]["params"]) for r in result["rules"]]
    examples = scenarios(registry, rules)
    # Independent fixture oracle, not a real human approval or copied solver answers.
    expectations = []
    for e in examples:
        f = e["fixture"]
        expected = (
            f["args"]["salary"] < 30000 and f["context"]["manager_approved"]
            if f["action"] == "update_salary"
            else f["args"]["destination"] == "internal"
        )
        expectations.append({"id": e["id"], "outcome": "ALLOW" if expected else "DENY"})
    version = publish(path / "approved.sqlite", text, result, registry, examples, expectations)
    print("Synthetic test-only approved version:", version)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("directory", type=Path)
    asyncio.run(prepare(p.parse_args().directory))

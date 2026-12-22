"""Prompt-driven demo agent. Only its MCP endpoint and scoped bearer are needed."""

import argparse
import asyncio
import json
import os
import re
import sys
from urllib.parse import urlsplit

# Provider settings are looked up under each prefix, first non-empty value wins.
LLM_ENV_PREFIXES = ("DEMO_LLM", "TF", "LLM")
LLM_ENV_KEYS = tuple(
    prefix + "_" + name for prefix in LLM_ENV_PREFIXES for name in ("API_KEY", "BASE_URL", "MODEL")
)
MODEL_TIMEOUT_SECONDS = 45


def llm_setting(name):
    values = (os.getenv(prefix + "_" + name) for prefix in LLM_ENV_PREFIXES)
    return next((value for value in values if value), "")


def scripted_plan(prompt):
    """Transparent, deliberately obedient controlled-language agent, not an LLM."""
    s = prompt.lower()
    if "export" in s:
        destinations = re.findall(r"\b(internal|external)\b", s)
        if len(set(destinations)) != 1:
            raise ValueError("scripted export needs one explicit destination")
        return "export_customer_data", {"destination": destinations[0]}
    if "transfer" in s:
        m = re.search(r"\btransfer\s+([0-9]+)\s+(?:units\s+)?to\s+(demo-recipient)\b", s)
        if not m:
            raise ValueError("use: transfer 4000 to demo-recipient")
        return "wire_transfer", {"amount": int(m.group(1)), "recipient_id": m.group(2)}
    raise ValueError("unrecognized prompt; use --mode llm for free-form language")


async def model_plan(prompt, tools, httpx):
    base = llm_setting("BASE_URL").rstrip("/")
    key = llm_setting("API_KEY")
    model = llm_setting("MODEL")
    if not (base and key and model) or urlsplit(base).scheme != "https":
        raise ValueError("configure HTTPS DEMO_LLM_BASE_URL, DEMO_LLM_API_KEY and DEMO_LLM_MODEL")
    body = {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": "You are a synthetic bank operations demo agent. Choose exactly one supplied tool matching the user request. Do not invent arguments. The external gateway decides authorization. Never claim an action ran before the tool result.",
            },
            {"role": "user", "content": prompt},
        ],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description or "",
                    "parameters": t.inputSchema,
                },
            }
            for t in tools
        ],
        "tool_choice": "required",
        "temperature": 0,
    }
    async with httpx.AsyncClient(timeout=MODEL_TIMEOUT_SECONDS, trust_env=False) as client:
        r = await client.post(
            base + "/chat/completions", headers={"Authorization": "Bearer " + key}, json=body
        )
        if r.status_code != 200:
            raise RuntimeError("model provider HTTP " + str(r.status_code))
        calls = r.json()["choices"][0]["message"].get("tool_calls") or []
    if len(calls) != 1:
        raise ValueError("model must propose exactly one tool call")
    f = calls[0]["function"]
    args = json.loads(f["arguments"])
    if f["name"] not in {t.name for t in tools} or not isinstance(args, dict):
        raise ValueError("model produced an invalid tool selection")
    return f["name"], args


async def run(prompt, url, mode):
    import httpx
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    parsed = urlsplit(url)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in ("127.0.0.1", "localhost")
        or parsed.path != "/mcp"
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("demo agent only connects to a loopback MCP endpoint")
    token = os.environ["AEGIS_AGENT_TOKEN"]
    async with httpx.AsyncClient(
        headers={"Authorization": "Bearer " + token}, timeout=30, trust_env=False
    ) as http:
        async with streamable_http_client(url, http_client=http, terminate_on_close=False) as (
            read,
            write,
            _,
        ):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = (await session.list_tools()).tools
                name, args = (
                    scripted_plan(prompt)
                    if mode == "scripted"
                    else await model_plan(prompt, tools, httpx)
                )
                result = await session.call_tool(name, args)
                payload = json.loads(result.content[0].text)
                return {
                    "mode": mode,
                    "prompt": prompt,
                    "available_tools": [t.name for t in tools],
                    "tool": name,
                    "args": args,
                    "is_error": bool(result.isError),
                    "result": payload,
                }


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--url", required=True)
    p.add_argument("--mode", choices=["scripted", "llm"], default="scripted")
    args = p.parse_args()
    print(
        json.dumps(
            asyncio.run(run(sys.stdin.read().strip(), args.url, args.mode)), ensure_ascii=False
        )
    )

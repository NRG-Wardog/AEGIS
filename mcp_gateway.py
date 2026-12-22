"""Real MCP stdio adapter for the existing enforcing gateway."""

import asyncio
import json
import os
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import mcp.types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server
from action_registry import ARGUMENTS, TOOLS

GATEWAY_TIMEOUT_SECONDS = 8
MAX_GATEWAY_RESPONSE_BYTES = 65536


def input_schema(name):
    fields = ["request_id", *ARGUMENTS[name]]
    return {
        "type": "object",
        "properties": {
            key: {
                "type": "string",
                "minLength": 1,
                "maxLength": 128 if key == "request_id" else 200,
                "pattern": "^[A-Za-z0-9][A-Za-z0-9_.-]*$",
            }
            for key in fields
        },
        "required": fields,
        "additionalProperties": False,
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def call_gateway(url, token, name, arguments):
    if (
        name not in TOOLS
        or not isinstance(arguments, dict)
        or set(arguments) != {"request_id", *ARGUMENTS[name]}
    ):
        raise ValueError("Unknown tool or invalid arguments")
    data = {
        "id": arguments["request_id"],
        "tool": name,
        "args": {key: arguments[key] for key in ARGUMENTS[name]},
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(data).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(req, timeout=GATEWAY_TIMEOUT_SECONDS) as response:
            status, raw = response.status, response.read(MAX_GATEWAY_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as response:
        with response:
            status, raw = response.code, response.read(MAX_GATEWAY_RESPONSE_BYTES + 1)
    if len(raw) > MAX_GATEWAY_RESPONSE_BYTES:
        raise ValueError("Invalid gateway response")
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("Invalid gateway response")
    if status == 200:
        if payload.get("receipt") != data["id"] or payload.get("tool") != name:
            raise ValueError("Missing execution receipt")
        return {"status": status, "receipt": data["id"], "tool": name}
    return {"status": status, "denied": payload.get("denied", "gateway_rejected")}


def build_server(url, token):
    parsed = urlsplit(url)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.path != "/tool"
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or not token
    ):
        raise ValueError("Invalid trusted gateway configuration")
    app = Server("aegis-policy-gateway")

    @app.list_tools()
    async def list_tools():
        return [
            types.Tool(
                name=name,
                description=(
                    "Synthetic banking action. Authorization is checked by AEGIS before execution."
                ),
                inputSchema=input_schema(name),
            )
            for name in sorted(TOOLS)
        ]

    @app.call_tool()
    async def call_tool(name, arguments):
        try:
            result = await asyncio.to_thread(call_gateway, url, token, name, arguments or {})
        except (OSError, ValueError, TypeError):
            result = {"status": 503, "denied": "gateway_unavailable"}
        return types.CallToolResult(
            isError=result["status"] != 200,
            content=[types.TextContent(type="text", text=json.dumps(result, sort_keys=True))],
        )

    return app


async def main():
    app = build_server(
        os.environ.get("MCP_GATEWAY_URL", "http://gateway:8080/tool"), os.environ["AGENT_TOKEN"]
    )
    async with stdio_server() as (read, write):
        await app.run(read, write, app.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())

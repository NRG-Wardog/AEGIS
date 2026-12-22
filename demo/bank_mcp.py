"""Private MCP server exposing a minimal, stateful synthetic bank."""

import argparse
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from demo.bank_state import TOOLS, init, execute
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent, CallToolResult


async def serve(path):
    init(path)
    app = Server("synthetic-retail-bank")

    @app.list_tools()
    async def list_tools():
        return [Tool(name=k, **v) for k, v in sorted(TOOLS.items())]

    @app.call_tool()
    async def call_tool(name, arguments):
        try:
            value = execute(path, name, arguments)
            return CallToolResult(
                isError=False, content=[TextContent(type="text", text=json.dumps(value))]
            )
        except (ValueError, TypeError) as exc:
            return CallToolResult(
                isError=True,
                content=[TextContent(type="text", text=json.dumps({"backend_error": str(exc)}))],
            )

    async with stdio_server() as (read, write):
        await app.run(read, write, app.create_initialization_options())


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("db")
    asyncio.run(serve(p.parse_args().db))

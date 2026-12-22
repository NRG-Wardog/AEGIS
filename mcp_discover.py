"""Export a real MCP tools/list dictionary. Discovery never grants authority."""

import argparse
import asyncio
import json
import os
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import PaginatedRequestParams
from aegis_limits import MAX_ACTIONS, MAX_DISCOVERY_PAGES


async def discover(params):
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            catalog, seen_cursors = {}, set()
            cursor = None
            for _ in range(MAX_DISCOVERY_PAGES):
                result = (
                    await session.list_tools(params=PaginatedRequestParams(cursor=cursor))
                    if cursor
                    else await session.list_tools()
                )
                for tool in result.tools:
                    if tool.name in catalog or len(catalog) >= MAX_ACTIONS:
                        raise ValueError("Duplicate tool or catalog limit exceeded")
                    catalog[tool.name] = {
                        "description": tool.description or "",
                        "inputSchema": tool.inputSchema,
                    }
                cursor = result.nextCursor
                if not cursor:
                    return catalog
                if cursor in seen_cursors:
                    raise ValueError("Cyclic tool pagination")
                seen_cursors.add(cursor)
            raise ValueError("Catalog pagination limit exceeded")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--upstream-env",
        action="append",
        default=[],
        help="explicitly allowed environment variable for trusted upstream",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("a trusted MCP server command is required")
    keys = {"PATH", "SYSTEMROOT", "WINDIR", "HOME", "USERPROFILE", "TEMP", "TMP"}
    keys.update(args.upstream_env)
    env = {key: os.environ[key] for key in keys if key in os.environ}
    catalog = asyncio.run(
        discover(StdioServerParameters(command=command[0], args=command[1:], env=env))
    )
    args.output.write_text(json.dumps(catalog, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

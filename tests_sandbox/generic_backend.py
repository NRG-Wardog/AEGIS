"""Synthetic MCP backend for a second, non-banking domain."""

import argparse
import asyncio
import json
import sqlite3
from contextlib import closing
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent

TOOLS = {
    "update_salary": {
        "description": "Update synthetic employee salary",
        "inputSchema": {
            "type": "object",
            "properties": {
                "employee_id": {"type": "string", "minLength": 1},
                "salary": {"type": "integer", "minimum": 0},
            },
            "required": ["employee_id", "salary"],
            "additionalProperties": False,
        },
    },
    "export_data": {
        "description": "Export synthetic records",
        "inputSchema": {
            "type": "object",
            "properties": {"destination": {"type": "string", "enum": ["internal", "external"]}},
            "required": ["destination"],
            "additionalProperties": False,
        },
    },
}


async def main(path):
    app = Server("synthetic-crm")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS receipts(tool TEXT,args TEXT)")

    @app.list_tools()
    async def list_tools():
        return [Tool(name=k, **v) for k, v in sorted(TOOLS.items())]

    @app.call_tool()
    async def call_tool(name, arguments):
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(
                "INSERT INTO receipts VALUES(?,?)", (name, json.dumps(arguments, sort_keys=True))
            )
        return [TextContent(type="text", text=json.dumps({"executed": name}))]

    async with stdio_server() as (read, write):
        await app.run(read, write, app.create_initialization_options())


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("receipts")
    asyncio.run(main(p.parse_args().receipts))

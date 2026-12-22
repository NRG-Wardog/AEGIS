"""Synthetic CRM MCP HTTP origin for the dynamic gateway demonstration."""

import argparse
import asyncio
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from generic_mcp_gateway import build_server, serve_http
from generic_policy import strict_json, validate_values, object_schema
from mcp.types import Tool, CallToolResult, TextContent


class CRM:
    def __init__(self, db, schema):
        self.db, self.schema = db, schema
        with closing(sqlite3.connect(db)) as c, c:
            c.execute("CREATE TABLE IF NOT EXISTS tickets (priority TEXT NOT NULL)")

    def current(self):
        priorities = strict_json(self.schema.read_text(encoding="utf-8"))
        return {
            "type": "object",
            "properties": {"priority": {"type": "string", "enum": priorities}},
            "required": ["priority"],
            "additionalProperties": False,
        }

    async def list_tools(self):
        return [
            Tool(
                name="create_ticket",
                description="Create a synthetic CRM support ticket",
                inputSchema=self.current(),
            )
        ]

    async def call(self, name, args):
        try:
            if name != "create_ticket":
                raise ValueError("unknown action")
            validate_values(object_schema(self.current()), args)
            with closing(sqlite3.connect(self.db)) as c, c:
                c.execute("INSERT INTO tickets VALUES(?)", (args["priority"],))
            return CallToolResult(
                isError=False,
                content=[TextContent(type="text", text=json.dumps({"created": True}))],
            )
        except (ValueError, TypeError):
            return CallToolResult(
                isError=True, content=[TextContent(type="text", text='{"error":"invalid request"}')]
            )


async def run(a):
    a.http_host = "127.0.0.1"
    a.tls_cert = a.tls_key = None
    a.allowed_host = []
    proxy = CRM(a.db, a.schema)
    await serve_http(build_server(proxy), a, proxy)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--schema", type=Path, required=True)
    p.add_argument("--http-port", type=int, required=True)
    asyncio.run(run(p.parse_args()))

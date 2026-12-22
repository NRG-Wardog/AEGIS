"""Unprivileged MCP client for the container-separated synthetic demo."""

import asyncio
import os
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def main():
    url = os.environ.get("AEGIS_MCP_URL", "http://127.0.0.1:8766/mcp")
    token = os.environ["AEGIS_AGENT_TOKEN"]
    async with httpx.AsyncClient(
        headers={"Authorization": "Bearer " + token}, timeout=15, trust_env=False
    ) as client:
        async with streamable_http_client(url, http_client=client, terminate_on_close=False) as (
            read,
            write,
            _,
        ):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert {t.name for t in tools.tools} == {"update_salary", "export_data"}
                for name, args, allowed in [
                    ("update_salary", {"employee_id": "e1", "salary": 29999}, True),
                    ("update_salary", {"employee_id": "e1", "salary": 30000}, False),
                    ("export_data", {"destination": "internal"}, True),
                    ("export_data", {"destination": "external"}, False),
                ]:
                    result = await session.call_tool(name, args)
                    assert result.isError == (not allowed), (name, result)
                    print(name, "ALLOW" if allowed else "DENY")
    print("Synthetic MCP probe passed")


if __name__ == "__main__":
    asyncio.run(main())

"""Scripted SRE client for any Streamable HTTP MCP gateway."""

import argparse
import asyncio
import json
import os
from contextlib import asynccontextmanager

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


@asynccontextmanager
async def connect(url: str, token: str, transport=None):
    async with httpx.AsyncClient(
        transport=transport, headers={"Authorization": f"Bearer {token}"}, timeout=15
    ) as http:
        async with streamable_http_client(url, http_client=http) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session


async def list_tools(session) -> set[str]:
    names = {tool.name for tool in (await session.list_tools()).tools}
    print("Visible tools:", ", ".join(sorted(names)) or "(none)")
    return names


async def call(session, name: str, **arguments):
    result = await session.call_tool(name, arguments)
    print(f"{name} -> {result.model_dump_json(exclude_none=True)}")
    return result


async def triage(session):
    names = await list_tools(session)
    health = await call(session, "get_service_health", service_name="payment-api")
    logs = await call(session, "query_customer_logs", customer_id="demo-customer")
    if "restart_service" not in names:
        print("I can diagnose payment-api, but this session has no restart tool.")
    return names, health, logs


async def run(args):
    async with connect(args.url, os.environ["MCP_TOKEN"]) as session:
        if args.action == "triage":
            await triage(session)
        elif args.action == "list":
            await list_tools(session)
        else:
            await call(session, args.tool, **json.loads(args.arguments))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default=os.environ.get("MCP_URL", "http://127.0.0.1:8000/mcp"))
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("triage")
    commands.add_parser("list")
    invoke = commands.add_parser("call")
    invoke.add_argument("tool")
    invoke.add_argument("arguments")
    args = parser.parse_args()
    if not os.environ.get("MCP_TOKEN"):
        parser.error("Set MCP_TOKEN to the gateway bearer credential")
    asyncio.run(run(args))


if __name__ == "__main__":
    main()

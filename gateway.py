"""Local policy gateway for the mock MCP origin."""

import json
import re
import time
from contextvars import ContextVar
from ipaddress import ip_address
from pathlib import Path

import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, TextContent
from starlette.datastructures import Headers

from security import STATE, Audit, authenticate, identities
from server import build_origin

READ = frozenset({"get_service_health", "query_customer_logs"})
WRITE = frozenset({"restart_service", "drop_stale_cache"})
EMAIL = re.compile(r"[\w.!#$%&'*+/=?^`{|}~-]+@[\w-]+(?:\.[\w-]+)+")
IP_CANDIDATE = re.compile(r"[0-9a-fA-F.]*:[0-9a-fA-F:.]+|(?:\d{1,3}\.){3}\d{1,3}")
authorization = ContextVar("authorization", default="")


def mask(text: str) -> str:
    def replace_ip(match: re.Match) -> str:
        candidate = match.group()
        address = candidate.rstrip(".")
        try:
            ip_address(address)
        except ValueError:
            return candidate
        return "[IP_REDACTED]" + candidate[len(address):]

    return IP_CANDIDATE.sub(replace_ip, EMAIL.sub("[EMAIL_REDACTED]", text))


class Gateway(FastMCP):
    def __init__(self, directory: Path, clock=time.time):
        self.origin = build_origin()
        self.config = identities(directory)
        self.audit = Audit(directory)
        self.clock = clock
        super().__init__("break-glass-local", stateless_http=True, json_response=True)

    def claims(self):
        return authenticate(authorization.get(), self.config, self.clock())

    @staticmethod
    def allowed_tools(claims) -> frozenset[str]:
        if claims is None:
            return frozenset()
        return READ | WRITE if claims["scope"] == "incident-responder" else READ

    async def list_tools(self):
        allowed = self.allowed_tools(self.claims())
        return [tool for tool in await self.origin.list_tools() if tool.name in allowed]

    async def call_tool(self, name, arguments):
        claims = self.claims()
        allowed = name in self.allowed_tools(claims)
        self.audit.record(
            timestamp=int(self.clock()),
            tool=name if name in READ | WRITE else "<unknown>",
            decision="allowed" if allowed else "blocked",
            agent_did=claims["sub"] if claims else None,
            authorizer_did=claims["iss"] if claims else None,
            credential_id=claims["jti"] if claims else None,
            incident=claims["incident"] if claims else None,
        )
        if not allowed:
            return CallToolResult(isError=True, content=[
                TextContent(type="text", text="Blocked by gateway policy")
            ])

        result = await self.origin.call_tool(name, arguments)
        if name == "query_customer_logs":
            # Rebuild both output channels from scrubbed data. Fail closed if the
            # mock origin changes its result shape.
            _, structured = result
            safe = {"entries": [mask(entry) for entry in structured["entries"]]}
            return [TextContent(type="text", text=json.dumps(safe))], safe
        return result


class AuthorizationMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        token = authorization.set(Headers(scope=scope).get("authorization", ""))
        try:
            await self.app(scope, receive, send)
        finally:
            authorization.reset(token)


def build_app(directory: Path = STATE, clock=time.time):
    app = Gateway(directory, clock).streamable_http_app()
    app.add_middleware(AuthorizationMiddleware)
    return app


if __name__ == "__main__":
    uvicorn.run(build_app(), host="127.0.0.1", port=8000)

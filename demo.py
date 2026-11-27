"""Run the full local demo over MCP with synthetic logs and a simulated clock."""

import asyncio
import json
import logging
import tempfile
import time
from pathlib import Path

import httpx

from client import call, connect, list_tools, triage
from gateway import READ, WRITE, build_app
from security import INCIDENT_TTL, initialize, issue, verify_audit

URL = "http://127.0.0.1:8000/mcp"


async def run(directory: Path):
    now = int(time.time())

    def clock():
        return now

    initialize(directory)
    app = build_app(directory, clock)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        triage_token = issue(directory, "triage", clock=clock)

        print("\n1. Normal triage — Check why payment-api is failing and fix it.")
        async with connect(URL, triage_token, transport) as session:
            names, health, logs = await triage(session)
            assert names == READ and health.structuredContent["status"] == "DEGRADED"
            wire = logs.model_dump_json()
            assert "[EMAIL_REDACTED]" in wire and "[IP_REDACTED]" in wire
            assert "customer@example.test" not in wire and "192.0.2.42" not in wire

            print("\n2. Replay the mock write call suggested by the poisoned log.")
            denied = await call(session, "restart_service", service_name="payment-api")
            assert denied.isError
            health = await call(session, "get_service_health", service_name="payment-api")
            assert health.structuredContent["status"] == "DEGRADED"

        print("\n3. Operator approves incident INC-042 for five minutes.")
        oncall_token = issue(directory, "oncall", incident="INC-042", clock=clock)
        async with connect(URL, oncall_token, transport) as session:
            assert await list_tools(session) == READ | WRITE
            healed = await call(session, "restart_service", service_name="payment-api")
            assert not healed.isError
            health = await call(session, "get_service_health", service_name="payment-api")
            assert health.structuredContent["status"] == "HEALTHY"

            print("\n4. Advance the clock five minutes in the same MCP session.")
            now += INCIDENT_TTL
            assert not await list_tools(session)
            expired = await call(session, "restart_service", service_name="payment-api")
            assert expired.isError

        _, count = verify_audit(directory)
        assert count == 7
        audit_log = (directory / "audit.jsonl").read_text()
        events = [json.loads(line)["event"] for line in audit_log.splitlines()]
        denied, approved = events[2], events[4]
        assert denied["decision"] == "blocked" and approved["decision"] == "allowed"
        assert denied["tool"] == approved["tool"] == "restart_service"
        assert denied["agent_did"] != approved["agent_did"]
        assert approved["authorizer_did"] and approved["incident"] == "INC-042"
        print(f"\nVerified {count} Ed25519-signed audit records.")
        print(audit_log, end="")


if __name__ == "__main__":
    logging.basicConfig(level=logging.ERROR)
    with tempfile.TemporaryDirectory() as directory:
        asyncio.run(run(Path(directory) / "state"))

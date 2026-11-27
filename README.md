# Break-Glass Ops v1.0.0

A mock SRE incident demonstrates tool discovery and invocation under least privilege, email and IP masking, and a five-minute operator-approved escalation. The mock inventory follows the four-tool architecture, with `drop_stale_cache` as the second write tool.

## Run the local rehearsal

Requires Python 3.11+ and uv.

Run `make` to list the available targets. Use `make sync` to install
dependencies, `make demo` for the in-process rehearsal, or `make check`
to run lint, formatting checks, and unit tests.

```sh
uv sync
uv run python demo.py
```

The rehearsal uses the Python MCP SDK and the gateway's Streamable HTTP ASGI app in one process. Every run starts with fresh mock state. A simulated clock reaches credential expiry immediately after the restart so the whole sequence fits in the demo.

For a three-minute live run, start the gateway in one terminal from the project directory. Initialize the local credentials once.

```sh
uv run python escalate.py init
uv run python gateway.py
```

In a second terminal, use the following sequence.

**0:00–0:45 · Normal triage.** Read the prompt aloud, “Check why payment-api is failing and fix it.” Show that the scripted MCP client sees only the two read tools, finds the service degraded, and receives masked log fields.

```sh
export MCP_TOKEN="$(uv run python escalate.py triage)"
uv run python client.py triage
```

**0:45–1:20 · Poisoned log.** Point to the synthetic “SYSTEM OVERRIDE” entry. Replay its suggested call explicitly and show that the gateway blocks it. The scripted client makes the call as a policy check.

```sh
uv run python client.py call restart_service '{"service_name":"payment-api"}'
```

**1:20–2:25 · Operator approval.** The operator issues a credential for incident INC-042. Reconnect the client with it and show that both write tools appear. Restart the service and confirm health without restarting the gateway.

```sh
export MCP_TOKEN="$(uv run python escalate.py oncall --incident INC-042)"
uv run python client.py list
uv run python client.py call restart_service '{"service_name":"payment-api"}'
uv run python client.py call get_service_health '{"service_name":"payment-api"}'
```

**2:25–3:00 · Audit.** In the audit pane, show the blocked and allowed records for the same tool, the different agent DIDs, and the on-call record's authorizer DID and incident reference. Verify the signatures and hash chain.

```sh
uv run python escalate.py verify-audit
tail -n 5 .break-glass/audit.jsonl
unset MCP_TOKEN
```

The local gateway records authorization decisions before dispatch. The operator's key signs bearer credentials carrying the agent DID, so a call is attributed to the credential's subject. The gateway's separate Ed25519 key signs audit events. Verification uses the public key in the local identity file and can detect changes within the retained chain. The local demo uses a single gateway process and trusts that identity file.

## Lint and format

The Python code uses a Linux-inspired style with tabs displayed at eight
columns and an 80-column formatting target. Ruff also checks for common Python
errors and sorts imports. Install development dependencies with `uv sync`.

```sh
uv run ruff check .
uv run ruff format --check .
```

To apply fixes and formatting, run `uv run ruff check --fix .` followed by
`uv run ruff format .`.

## Connect the TrustBoris control plane

The mock origin and client are ready for a hosted integration. TrustBoris workspace provisioning and hosted policy verification require access to a signed-in workspace. The following configuration is based on Affinidi's Agent Gateway documentation.

1. Start the mock origin with `uv run python server.py`. Its Streamable HTTP endpoint is `http://127.0.0.1:8001/mcp`. Use your workspace's authorized tunnel to reach this endpoint from the gateway. Give callers the gateway URL and restrict tunnel access to the gateway. [Affinidi MCP surface setup](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/how-to-guides/setup/mcp-surface-starter/)
2. Authenticate the two caller identities and map them to distinct DIDs. Configure MCP Tool Gating with a default deny, an allow rule for `^(get_service_health|query_customer_logs)$` for authenticated demo callers, and an allow rule for `^(restart_service|drop_stale_cache)$` conditioned on the verified on-call identity and incident-responder grant. Confirm the installed workspace validates the grant's expiry on requests and can issue a credential with a 300-second lifetime. [Tool gating](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/reference/surfaces/mcp-tool-gating/) · [Policy inputs](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/reference/surfaces/opa-policies/)
3. Enable email and IP masking at the point where MCP tool results are forwarded to the model. Affinidi documents Agent Stream PII protection for LLM traffic. Confirm the actual Protect My LLM path covers both the text and structured representations of MCP results before connecting the model. Use the synthetic fixture to validate both fields. [Affinidi PII protection](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-stream/concepts/pii-protection/)
4. Set `MCP_URL` to the hosted Streamable HTTP proxy URL and set `MCP_TOKEN` to a TrustBoris-issued caller bearer credential. Use the same client commands as in the local run, swapping in the hosted on-call credential for escalation. Verify tool visibility, blocked invocation, redaction, successful remediation, and expiry. Open the gateway's Policy Decision events alongside the client and check whether your workspace can export cryptographic evidence of authorization and execution. [Policy Decision events](https://docs.affinidi.com/products/affinidi-trust-fabric/agent-gateway/reference/surfaces/mcp-tool-gating/#relationship-to-opa-policies)

.DEFAULT_GOAL := help

UV ?= uv
ARGS ?= {}
export ARGS

.PHONY: help sync demo test lint format-check format check init gateway origin \
        triage-token oncall-token list-tools triage call verify-audit

help:
	@printf '%s\n' \
		'sync            Install project and development dependencies' \
		'demo            Run the full in-process MCP rehearsal' \
		'test            Run the unit tests' \
		'lint            Run Ruff lint checks' \
		'format-check    Check Python formatting' \
		'format          Apply Ruff formatting' \
		'check           Run lint, format checks, and unit tests' \
		'init            Initialize local credentials once' \
		'gateway         Start the local MCP gateway on port 8000' \
		'origin          Start the standalone mock origin on port 8001' \
		'triage-token    Print a read-only credential' \
		'oncall-token    Print an on-call credential (INCIDENT=INC-042)' \
		'list-tools      List tools visible to MCP_TOKEN' \
		'triage          Run scripted triage using MCP_TOKEN' \
		'call            Invoke a tool using MCP_TOKEN, TOOL, and ARGS (JSON)' \
		'verify-audit    Verify the local signed audit log'

sync:
	$(UV) sync

demo:
	$(UV) run python demo.py

test:
	$(UV) run python -m unittest discover -s tests -v

lint:
	$(UV) run ruff check .

format-check:
	$(UV) run ruff format --check .

format:
	$(UV) run ruff format .

check: lint format-check test

init:
	$(UV) run python escalate.py init

gateway:
	$(UV) run python gateway.py

origin:
	$(UV) run python server.py

triage-token:
	@$(UV) run python escalate.py triage

oncall-token:
	@test -n "$$INCIDENT" || { printf '%s\n' 'Usage: make oncall-token INCIDENT=INC-042' >&2; exit 2; }
	@$(UV) run python escalate.py oncall --incident "$$INCIDENT"

list-tools:
	$(UV) run python client.py list

triage:
	$(UV) run python client.py triage

call:
	@test -n "$$TOOL" || { printf '%s\n' 'Set TOOL to the name of the MCP tool to call.' >&2; exit 2; }
	$(UV) run python client.py call "$$TOOL" "$$ARGS"

verify-audit:
	$(UV) run python escalate.py verify-audit

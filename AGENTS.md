# Dutybound

Compliance-operations agent for Indian financial regulation (RBI and SEBI) pairing a framework-free core loop and a checkpointed LangGraph 1.2.x state machine on PostgreSQL 17+, OAuth-scoped MCP v2 tools (2026-07-28), A2A v1.0 (`working` approval state), quarantined extraction, cryptographic write grants, PyRIT red-team CI with Model Armor v3, and a governance packet.

## Commands

- `uv sync --locked` — install locked runtime and dev dependencies
- `make check` — run Ruff, Pyrefly, contract schema validation, offline tests, and SSRF/security tests
- `make test` — run unit, property, receipt, lease-recovery, and core-loop tests
- `make data` — generate the seeded regulatory/synthetic-tenant corpus and frozen benchmark splits
- `make demo` — run the deterministic end-to-end compliance workflow
- `make eval SUITE=tasks` — run evaluation suites (`tasks`, `crash`, `a2a`, `audit`, `redteam`, `guards`, `tools`, `sandbox`, `context`, `quarterly`, `mcp_audit`)
- `make evidence` — regenerate `evidence.json` and update the README evidence table

## Rules

- Python `>=3.13,<3.15` managed with `uv`, formatted and linted with `ruff`, typed with `pyrefly`.
- No LiteLLM, LangChain `AgentExecutor`, Langfuse, or Llama Guard 4; LLM calls route through `dutybound.llm` by alias.
- External side-effecting writes require distinct human approval receipts (`sha256` + Ed25519) and deterministic `idempotency_key` enforcement.
- Never commit secrets, large binaries, `.eval` archives, or untracked datasets.

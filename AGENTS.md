# Dutybound

Compliance-operations agent for Indian financial regulation (RBI and SEBI) pairing a framework-free core loop and PostgreSQL 17+ persistence, CiteRight MCP retrieval, and an A2A interface.

## Commands

- `uv sync` — install runtime and dev dependencies
- `make check` — run Ruff, Pyrefly, contract schema validation, and offline tests
- `make test` — run unit, property, and core-loop tests

## Rules

- Python `>=3.13,<3.15` managed with `uv`, formatted and linted with `ruff`, typed with `pyrefly`.
- Never commit secrets, large binaries, or untracked datasets.

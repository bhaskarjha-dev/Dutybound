# Dutybound

Compliance-operations agent for Indian financial regulation (RBI and SEBI) pairing a framework-free core loop with a durable LangGraph state machine on PostgreSQL 17+, OAuth-scoped MCP v2 (2026-07-28) tools, an A2A v1.0 endpoint (`working` approval state), structural containment via a quarantined reader, cryptographic human write grants, and a PyRIT + Model Armor v4 adversarial suite.

## Architecture

1. **Detect & Retrieve:** Polls circular change feeds (`GET /v1/changes`) and runs bounded read-only retrieval.
2. **Quarantined Reader:** Extracts strictly typed regulatory obligations into `QuarantinedExtraction` (`extra="forbid"`).
3. **Map & Propose:** Maps obligations against trusted tenant control catalogues and computes canonical SHA-256 `action_hash` digests.
4. **Human Approval Gate:** Halts via LangGraph `interrupt()` and verifies distinct Ed25519 write grants before execution.

## Quickstart

```bash
uv sync
make data
make check
make demo
```

## Evidence Summary

Run `make eval SUITE=tasks EPOCHS=5` and `make evidence` to generate `evidence.json`.

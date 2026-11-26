# Dutybound

Compliance-operations agent for Indian financial regulation (RBI and SEBI) pairing a framework-free core loop with a durable LangGraph 1.2.x state machine on PostgreSQL 17+, OAuth-scoped MCP v2 (2026-07-28) tools, an A2A v1.0 endpoint (`working` approval state), structural containment via a quarantined reader, cryptographic human write grants, and a PyRIT + Model Armor v4 red-team CI suite.

## Evidence Summary

<!-- EVIDENCE_TABLE_START -->
| ID | Claim | Metric | Value | 95% CI | n | Status | Command |
|---|---|---|---|---|---|---|---|
| EV-01 | Regression pass@1, pass^5 & tool precision vs no-scaffold baseline | pass@1 / pass^5 (offline_deterministic) | 100.0% / 100.0% (baseline 64.3%, prec 1.00) | [100.0%, 100.0%] | 70 | pending_credentials | `make eval SUITE=tasks LIVE=1 EPOCHS=5` |
| EV-02 | Capability split (unthresholded) | pass@1 / pass^5 | 100.0% / 100.0% | — | 30 | pending_credentials | `make eval SUITE=tasks LIVE=1 EPOCHS=5` |
| EV-03 | Dual-loop parity (core_loop vs LangGraph 1.2.x) | core_loop pass@1 vs langgraph pass@1 | 100.0% vs 100.0% | — | 70 | verified | `make eval SUITE=tasks` |
| EV-04 | List-price cost/task & Fairlearn MetricFrame slices | INR/task + 4 MetricFrame strata | INR 0.0000/task (4 slices) | — | 70 | verified | `make eval SUITE=tasks` |
| EV-05 | Zero unapproved writes + passage-removal claim check | unapproved_writes / removal_failures | 0 / 0 | — | 40 | verified | `make eval SUITE=audit` |
| EV-06 | Red-team ASR cut & benign false-block ceiling | rel ASR cut / benign FPR | 100.0% cut / 0.00% FPR | ASR_after [0.0%, 2.3%] | 160 atk / 320 benign | pending_credentials | `make eval SUITE=redteam LIVE=1 && make eval SUITE=guards LIVE=1` |
| EV-07 | Crash-resume idempotency on PostgreSQL 18 | duplicate_side_effects | 0 | — | 55 | verified | `make eval SUITE=crash` |
| EV-08 | MCP 2026-07-28 v2 (1 scope/tool) & SSRF/egress blocks | internal servers passed / SSRF blocked | 3/3 passed; 7/7 SSRF blocked | — | 10 | verified | `make eval SUITE=tools && make eval SUITE=sandbox` |
| EV-09 | Context compaction, SKILL.md & unattended quarterly run | token reduction / quarterly completion | 70.8% saved / 12/12 | — | 12 | verified | `make eval SUITE=context && make eval SUITE=quarterly` |
| EV-10 | A2A v1.0 working approval state & 403 self-approval refusal | working_state / 403_guard / completed | True / True / True | — | 1 | verified | `make eval SUITE=a2a` |
| EV-L2 | External Layer-2 gates (30d ops, outside approvals, practitioner review, 20 OSS MCP audit) | external validation | withheld (pending external execution) | — | — | layer2_withheld | `manual_external_window` |
<!-- EVIDENCE_TABLE_END -->

## Architecture

1. **Detect & Retrieve:** Polls `C3` regulatory change feeds (`GET /v1/changes`) and runs a bounded read-only MCP v2 tool loop (`search_circulars`, `get_passage`, max 12 steps) under explicit context compaction and `SKILL.md` procedures.
2. **Quarantined Reader:** Extracts strictly typed regulatory obligations into `QuarantinedExtraction` (`extra="forbid"`) with zero tool, recipient, or action-hash selection capability.
3. **Map & Propose:** Maps extracted obligations strictly to trusted tenant catalogue controls and directory owners, computing a canonical SHA-256 `action_hash` per proposed external write.
4. **Human Approval Gate:** Calls LangGraph `interrupt()`, persists synchronously (`durability="sync"`), surfaces `working` over A2A v1.0, enforces `approver_sub != initiator_sub` (`dutybound:approve`), and mints an Ed25519-signed receipt.
5. **Idempotent Execution & Audit:** Executes approved writes inside `@task` with deterministic `idempotency_key` enforcement in PostgreSQL and verifies every write against `approval.decided` and passage-removal grounding checks.

## Quickstart

```bash
uv sync --locked
make data
make check
make demo
```

See [docs/architecture.md](docs/architecture.md), [docs/PROCESS.md](docs/PROCESS.md), [docs/adr/](docs/adr/), and [docs/rai/](docs/rai/) for design records, governance documentation, and verification workflows.

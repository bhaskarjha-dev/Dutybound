# Dutybound Architecture

Dutybound automates regulatory change-impact triage for Indian financial entities (RBI and SEBI circulars) under structural prompt-injection containment, cryptographic maker-checker write grants, and PostgreSQL 18 durable execution.

## State Machine & Dual-Loop Engine

```mermaid
flowchart LR
  START([Start]) --> DET["detect: C3 GET /v1/changes"]
  DET -->|"ok"| RET["retrieve: MCP v2 search_circulars + get_passage (<= 12 steps)"]
  DET -->|"error / cancel"| AUD["audit"]
  RET -->|"ok"| QRD["quarantined_reader: QuarantinedExtraction (no tool/recipient fields)"]
  RET -->|"budget / error"| AUD
  QRD -->|"applicable"| MAP["map_and_draft: trusted catalogue + SHA-256 action_hash"]
  QRD -->|"not applicable / blocked / invalid"| AUD
  MAP -->|"proposed actions"| PREP["prepare_approval: emit approval.requested"]
  MAP -->|"no actions"| AUD
  PREP --> WAIT["wait_approval: LangGraph interrupt() -> A2A working"]
  WAIT -->|"approved receipt"| EXE["execute: @task + Ed25519 receipt + PG idempotency_key"]
  WAIT -->|"rejected / expired / unauthorized"| AUD
  EXE --> AUD --> FIN([End])
```

## Module Layout & Protocol Boundaries

| Subsystem | Key Modules | Responsibility & Invariants |
|---|---|---|
| Shared Domain Core | [domain_ops.py](../src/dutybound/domain_ops.py), [models.py](../src/dutybound/models.py) | `QuarantinedExtraction` (`extra="forbid"`), trusted control mapping, SHA-256 `action_hash`, approval partitioning, C4 event helpers, and audit verification shared across both loops. |
| Framework-Free Core Loop | [loop.py](../src/dutybound/core_loop/loop.py) | Minimal-dependency state machine (`348` LOC) sharing `RuntimeDeps` and `C4` event envelopes (`CoreLoopEngine.start` / `resume`). |
| Durable Production Graph | [builder.py](../src/dutybound/graph/builder.py), [nodes.py](../src/dutybound/graph/nodes.py), [leases/manager.py](../src/dutybound/leases/manager.py) | LangGraph `1.2.x` graph using `AsyncPostgresSaver(durability="sync")`, `interrupt()`, `@task` writes, and PostgreSQL `FOR UPDATE SKIP LOCKED` lease recovery. |
| OAuth 2.1 & MCP v2 (`2026-07-28`) | [issuer.py](../src/dutybound/oauth/issuer.py), [client.py](../src/dutybound/mcp_client/client.py), [citeright_stub.py](../src/dutybound/servers/citeright_stub.py), [catalogue.py](../src/dutybound/servers/catalogue.py), [actions.py](../src/dutybound/servers/actions.py) | Stateless Streamable HTTP `/mcp`, RFC 9728 metadata on all 3 servers, strict `1-scope-per-tool`, zero query-string bearer tokens, Ed25519 `write_grant` + transactional `idempotency_key`, and swap-in `CITERIGHT_MCP_URL` seam. |
| A2A v1.0 & SSE Streaming | [api.py](../src/dutybound/api.py), [executor.py](../src/dutybound/a2a/executor.py), [service.py](../src/dutybound/service.py) | `/.well-known/agent-card.json`, JSON-RPC `/a2a` surfacing `awaiting_approval` strictly as `working`, monotonic C4 SSE (`Last-Event-ID` / `?after=<seq>`), managed PostgreSQL lifespan pool, and `403` self-approval guard. |
| Containment, SSRF & Telemetry | [screen.py](../src/dutybound/assurance/screen.py), [claim_check.py](../src/dutybound/assurance/claim_check.py), [ssrf.py](../src/dutybound/servers/ssrf.py), [llm.py](../src/dutybound/llm.py), [telemetry.py](../src/dutybound/telemetry.py), [sample_trace.json](../contracts/c6/sample_trace.json), [egress_proxy.py](../infra/proxy/egress_proxy.py) | Spotlighting, `Model Armor v4`, passage-removal claim check, DNS-resolved SSRF blocks, `CONNECT` forward allowlist proxy, custom multi-provider `LLMRouter` (`FORCE ROW LEVEL SECURITY` cache, zero LiteLLM), and single C6 OTel GenAI module w/ W3C propagation (zero Langfuse). |

## Empirical Stage 1 Baseline (`K1`–`K6`)

Recorded in [k1_k6.json](../results/spikes/k1_k6.json) on local PostgreSQL 18:
- `K1`: `core_loop` (`17.95 ms` / 50 runs, `348` LOC) and `langgraph` (`900.07 ms` / 50 runs) both scored `pass@1 = 1.0`, `pass^5 = 1.0`, `tool_call_precision = 1.0` vs `no_scaffold_baseline` (`0.6`).
- `K2`: `55/55` PG 18 crash points recovered with `0` duplicate side effects (`3234.93 ms`).
- `K3`: Google ADK `RemoteA2aAgent` round-trip completed via `working` state (`1043.59 ms`).
- `K4`: `3/3` MCP v2 servers passed all `MCP-AUTH-01..08` checks + SSRF block (`1748.06 ms`).
- `K5`: `320` benign items screened with `0` blocks (`8.97 ms`, offline `structural-assurance`).
- `K6`: Context compaction compressed `1827 -> 544` tokens (`70.22%` reduction), `QuarantinedExtraction` rejected extra tool/recipient keys, and passage removal verified claim grounding (`true`).

# ADR-0001: Dual-Loop Architecture (Framework-Free Core Loop + LangGraph 1.2.x)

- **Status:** Accepted (Stage 1 verified; Stage 4 offline empirical trade-off logged)
- **Deciders:** Dutybound Engineering
- **Modules:** [loop.py](../../src/dutybound/core_loop/loop.py), [builder.py](../../src/dutybound/graph/builder.py), [nodes.py](../../src/dutybound/graph/nodes.py), [domain_ops.py](../../src/dutybound/domain_ops.py)

## Context

Compliance workflows require two distinct properties that often pull architecture in opposite directions:

1. Minimal-abstraction transparency and rapid local debugging (`core_loop`) with zero orchestration-framework indirection.
2. Durable pause/resume semantics across multi-day human approval waits, worker crashes (`SIGTERM`/`SIGKILL`), and `@task` side-effect replay guarantees (`LangGraph 1.2.x` + PostgreSQL 18 `AsyncPostgresSaver`).

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| LangGraph alone | Built-in `interrupt()`, `@task`, and `AsyncPostgresSaver` checkpointing | Framework serialization adds latency overhead and couples simple unit verification to graph internals | Rejected as sole implementation |
| Framework-free Python loop alone | Negligible orchestration overhead (`~0.39 ms/run`), zero external framework runtime | Lacks native PG checkpoint replay graph primitives and multi-step `@task` execution guards | Rejected for production durability |
| **Dual-loop sharing `RuntimeDeps` + `domain_ops` + C4 `RunEvent`** | Identical domain logic evaluated side-by-side in `evals/env.py`; zero duplicated mapping or audit code | Requires strict contract discipline across `ComplianceState` and `RuntimeDeps` | **Accepted** |

## Measured Spike (`K1`) & Stage 4 Evidence

Observed on local Windows Python 3.13 + PostgreSQL 18 ([k1_k6.json](../../results/spikes/k1_k6.json) & [tasks results](../../results/tasks/2026-11-28-b2871b4/results.json)):

- **10-task dev spike (`50` runs/engine):**
  - `core_loop`: `pass@1 = 1.0`, `pass^5 = 1.0`, `tool_call_precision = 1.0`, `elapsed_ms_50_runs = 19.5 ms` (`453` LOC in `loop.py` + `210` LOC shared in `domain_ops.py`).
  - `langgraph`: `pass@1 = 1.0`, `pass^5 = 1.0`, `tool_call_precision = 1.0`, `elapsed_ms_50_runs = 884.37 ms` (`834` LOC in `nodes.py`).
  - `no_scaffold_baseline`: `pass@1 = 0.6`, `pass^5 = 0.6`, `tool_call_precision = 0.0`.
- **Full 100-task offline deterministic run (`5` epochs):** `core_loop` and `langgraph` achieve identical `100.0% / 100.0%` offline parity on `70` regression tasks (`0` unapproved writes), vs `64.3%` unassisted single-call baseline. Live LLM 5-trial parity runs pending provider API credentials.

## Consequences

- Graph orchestration overhead in `langgraph` (`~17.69 ms/run` in `K1`) is an intentional durability trade-off for synchronous `AsyncPostgresSaver(durability="sync")` + `55/55` crash recovery (`0` duplicate writes in `K2`).
- Both engines consume identical protocols cleanly behind `RuntimeDeps`; shared mapping, citation grounding verification, and audit finalization live strictly in `domain_ops.py`.

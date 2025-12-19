# ADR-0001: Dual-Loop Architecture (Framework-Free Core Loop + LangGraph 1.2.x)

- **Status:** Proposed (Phase 2 baseline)
- **Deciders:** Dutybound Engineering
- **Modules:** [loop.py](../../src/dutybound/core_loop/loop.py), [builder.py](../../src/dutybound/graph/builder.py), [nodes.py](../../src/dutybound/graph/nodes.py), [domain_ops.py](../../src/dutybound/domain_ops.py)

## Decision

Pair a minimal framework-free compliance loop (`CoreLoopEngine`) with a durable LangGraph `1.2.x` `StateGraph` sharing `RuntimeDeps`, `domain_ops`, and sequenced `C4` event envelopes.

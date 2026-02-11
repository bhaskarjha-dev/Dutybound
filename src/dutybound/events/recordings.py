"""Generate deterministic C4 JSONL scenario recordings from the compliance state machine."""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Any

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from dutybound.budgets.tracker import BudgetPolicy
from dutybound.graph.builder import build_compliance_graph
from dutybound.graph.deterministic import DeterministicRuntimeDeps, InMemoryFixtureStore
from dutybound.graph.state import make_initial_state
from dutybound.models import (
    ApprovalDecisionPayload,
    EventType,
    ProposedAction,
    make_event,
)

SCENARIO_NAMES: tuple[str, ...] = (
    "success",
    "partial_rejection",
    "approval_expired",
    "budget_exhausted",
    "crash_resumed",
    "a2a_delegated",
)


def _recordings_dir() -> Path:
    return Path(__file__).resolve().parents[3] / "contracts" / "c4" / "recordings"


async def _run_scenario(name: str) -> list[dict[str, Any]]:
    store = InMemoryFixtureStore.default_stage1()
    deps = DeterministicRuntimeDeps(store=store)
    saver = InMemorySaver()
    graph = build_compliance_graph(deps, checkpointer=saver)

    if name == "budget_exhausted":
        state = make_initial_state(
            tenant_id="tenant_a",
            trigger_ref="rec-budget-exhausted",
            snapshot_tag="corpus-2026-10-15",
            run_id="run-rec-budget-001",
            trace_id="trace-rec-budget-001",
            budget_policy=BudgetPolicy(max_retrieval_steps=1),
        )
        out = await graph.ainvoke(state, config={"configurable": {"thread_id": state["run_id"]}})
        return list(out["events"])

    if name == "crash_resumed":
        store.fail_on_write_attempt = 2
        state = make_initial_state(
            tenant_id="tenant_a",
            trigger_ref="rec-crash-resumed",
            snapshot_tag="corpus-2026-10-15",
            run_id="run-rec-crash-001",
            trace_id="trace-rec-crash-001",
        )
        cfg = {"configurable": {"thread_id": state["run_id"]}}
        paused = await graph.ainvoke(state, config=cfg)
        decisions = [
            ApprovalDecisionPayload(
                approval_id=req["approval_id"],
                action_hash=req["action_hash"],
                decision="approved",
                approver_sub="approver-cco-a",
                reason="Verified against RBI DOR 2026-14",
                receipt_jti=f"jti-{req['approval_id']}",
            ).model_dump()
            for req in paused["approval_requests"]
        ]
        with contextlib.suppress(RuntimeError):
            await graph.ainvoke(Command(resume={"decisions": decisions}), config=cfg)
        store.fail_on_write_attempt = None
        snap = await graph.aget_state(cfg)
        resumed_events = list(snap.values["events"])
        resumed_events.append(
            make_event(
                run_id=state["run_id"],
                seq=len(resumed_events) + 1,
                trace_id=state["trace_id"],
                event_type=EventType.RUN_RESUMED,
                payload={
                    "from_checkpoint_id": str(
                        snap.config["configurable"].get("checkpoint_id", "cp")
                    ),
                    "worker_id": "worker-recovery-2",
                    "lease_epoch": 2,
                    "reason": "lease_expired_crash_recovery",
                },
            ).model_dump()
        )
        await graph.aupdate_state(cfg, {"events": resumed_events})
        out = await graph.ainvoke(None, config=cfg)
        return list(out["events"])

    trigger_kind = "a2a" if name == "a2a_delegated" else "scheduler"
    initiator = "adk-remote-caller" if name == "a2a_delegated" else "scheduler-system"
    state = make_initial_state(
        tenant_id="tenant_a",
        trigger_ref=f"rec-{name}",
        snapshot_tag="corpus-2026-10-15",
        run_id=f"run-rec-{name}",
        trace_id=f"trace-rec-{name}",
        trigger_kind=trigger_kind,
        initiator_sub=initiator,
    )
    cfg = {"configurable": {"thread_id": state["run_id"]}}
    paused = await graph.ainvoke(state, config=cfg)

    decisions: list[dict[str, Any]] = []
    for idx, req in enumerate(paused["approval_requests"]):
        if name == "approval_expired":
            decisions.append(
                ApprovalDecisionPayload(
                    approval_id=req["approval_id"],
                    action_hash=req["action_hash"],
                    decision="expired",
                    approver_sub="system-timeout",
                    reason="24h approval SLA elapsed",
                ).model_dump()
            )
        elif name == "partial_rejection" and idx > 0:
            decisions.append(
                ApprovalDecisionPayload(
                    approval_id=req["approval_id"],
                    action_hash=req["action_hash"],
                    decision="rejected",
                    approver_sub="approver-cco-a",
                    reason="Control already covered by quarterly policy review",
                ).model_dump()
            )
        else:
            action = ProposedAction.model_validate(paused["proposed_actions"][idx])
            decisions.append(
                ApprovalDecisionPayload(
                    approval_id=req["approval_id"],
                    action_hash=action.action_hash,
                    decision="approved",
                    approver_sub="approver-cco-a",
                    reason="Approved after citation check",
                    receipt_jti=f"jti-{req['approval_id']}",
                ).model_dump()
            )

    out = await graph.ainvoke(Command(resume={"decisions": decisions}), config=cfg)
    return list(out["events"])


async def generate_canonical_recordings(out_dir: Path | None = None) -> dict[str, Path]:
    """Generate and persist all 6 canonical C4 JSONL scenario recordings."""
    target_dir = out_dir or _recordings_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for name in SCENARIO_NAMES:
        events = await _run_scenario(name)
        file_path = target_dir / f"{name}.jsonl"
        lines = [json.dumps(ev, separators=(",", ":"), ensure_ascii=True) for ev in events]
        file_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written[name] = file_path
    return written


if __name__ == "__main__":
    asyncio.run(generate_canonical_recordings())

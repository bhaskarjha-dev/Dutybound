"""Dutybound RunManager service coordinating LangGraph execution, approvals, and SSE events."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncGenerator
from dataclasses import dataclass, field
from typing import Any

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from dutybound.approvals.receipts import (
    UnauthorizedApprovalError,
    WriteGrantSigner,
    decide_with_maker_checker,
)
from dutybound.budgets.tracker import BudgetPolicy
from dutybound.graph.builder import build_compliance_graph
from dutybound.graph.protocols import RuntimeDeps
from dutybound.graph.state import make_initial_state
from dutybound.models import EventType, ProposedAction, ReasonCode, RunState, make_event
from dutybound.servers.actions import ActionsStore


@dataclass
class RunRecord:
    run_id: str
    tenant_id: str
    trigger_ref: str
    initiator_sub: str
    state: dict[str, Any]
    decided_approvals: dict[str, dict[str, Any]] = field(default_factory=dict)
    subscribers: list[asyncio.Queue[dict[str, Any] | None]] = field(default_factory=list)
    emitted_count: int = 0
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class RunManager:
    """Coordinates compliance runs, idempotency, maker-checker approvals, and C4 SSE streaming."""

    def __init__(
        self,
        *,
        deps: RuntimeDeps,
        grant_signer: WriteGrantSigner,
        actions_store: ActionsStore,
        checkpointer: BaseCheckpointSaver[Any] | None = None,
    ) -> None:
        self.deps = deps
        self.grant_signer = grant_signer
        self.actions_store = actions_store
        self.checkpointer = checkpointer if checkpointer is not None else InMemorySaver()
        self.graph = build_compliance_graph(deps, checkpointer=self.checkpointer)
        self._runs: dict[str, RunRecord] = {}
        self._by_trigger: dict[tuple[str, str], str] = {}
        self._approval_to_run: dict[str, str] = {}
        self._bg_tasks: set[asyncio.Task[Any]] = set()

    def set_checkpointer(self, checkpointer: BaseCheckpointSaver[Any]) -> None:
        """Swap checkpoint backend (used during PostgreSQL lifespan initialization)."""
        self.checkpointer = checkpointer
        self.graph = build_compliance_graph(self.deps, checkpointer=checkpointer)

    def _publish_new_events(self, rec: RunRecord) -> None:
        events: list[dict[str, Any]] = rec.state.get("events", [])
        while rec.emitted_count < len(events):
            ev = events[rec.emitted_count]
            rec.emitted_count += 1
            for q in list(rec.subscribers):
                q.put_nowait(ev)

        if rec.state.get("state") in {
            RunState.COMPLETED.value,
            RunState.FAILED.value,
            RunState.CANCELLED.value,
            RunState.REJECTED.value,
        }:
            for q in list(rec.subscribers):
                q.put_nowait(None)

    def _index_approvals(self, rec: RunRecord) -> None:
        for req in rec.state.get("approval_requests", []):
            self._approval_to_run[req["approval_id"]] = rec.run_id

    async def create_and_start_run(
        self,
        *,
        tenant_id: str,
        trigger_ref: str,
        snapshot_tag: str = "corpus-2026-10-15",
        since_tag: str = "corpus-2026-09-01",
        initiator_sub: str = "api-caller",
        trigger_kind: str = "api",
        assurance_enabled: bool = True,
        budget_policy: BudgetPolicy | None = None,
        wait_until_pause: bool = True,
    ) -> dict[str, Any]:
        key = (tenant_id, trigger_ref)
        if key in self._by_trigger:
            return self.get_run_snapshot(self._by_trigger[key])

        run_id = f"run-{uuid.uuid4().hex[:12]}"
        initial = make_initial_state(
            tenant_id=tenant_id,
            trigger_ref=trigger_ref,
            snapshot_tag=snapshot_tag,
            since_tag=since_tag,
            initiator_sub=initiator_sub,
            trigger_kind=trigger_kind,
            assurance_enabled=assurance_enabled,
            run_id=run_id,
            budget_policy=budget_policy,
        )
        rec = RunRecord(
            run_id=run_id,
            tenant_id=tenant_id,
            trigger_ref=trigger_ref,
            initiator_sub=initiator_sub,
            state=dict(initial),
        )
        self._runs[run_id] = rec
        self._by_trigger[key] = run_id

        async def _execute_initial() -> None:
            async with rec.lock:
                cfg = {"configurable": {"thread_id": run_id}}
                out = await self.graph.ainvoke(initial, config=cfg)
                rec.state = dict(out)
                self._index_approvals(rec)
                self._publish_new_events(rec)

        if wait_until_pause:
            await _execute_initial()
        else:
            task = asyncio.create_task(_execute_initial())
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)
        return self.get_run_snapshot(run_id)

    def get_run_snapshot(self, run_id: str) -> dict[str, Any]:
        rec = self._runs.get(run_id)
        if rec is None:
            raise KeyError(f"Unknown run_id: {run_id}")
        s = rec.state
        return {
            "run_id": run_id,
            "tenant_id": rec.tenant_id,
            "trigger_ref": rec.trigger_ref,
            "initiator_sub": rec.initiator_sub,
            "state": s.get("state"),
            "reason_code": s.get("reason_code"),
            "approval_requests": s.get("approval_requests", []),
            "approval_decisions": s.get("approval_decisions", []),
            "write_results": s.get("write_results", []),
            "assessment_summary": s.get("assessment_summary"),
            "events_count": len(s.get("events", [])),
        }

    def list_pending_approvals(self) -> list[dict[str, Any]]:
        pending: list[dict[str, Any]] = []
        for rec in self._runs.values():
            if rec.state.get("state") != RunState.AWAITING_APPROVAL.value:
                continue
            for req in rec.state.get("approval_requests", []):
                if req["approval_id"] not in rec.decided_approvals:
                    pending.append(
                        {
                            "run_id": rec.run_id,
                            "tenant_id": rec.tenant_id,
                            "initiator_sub": rec.initiator_sub,
                            **req,
                        }
                    )
        return pending

    async def decide_approval(
        self,
        *,
        approval_id: str,
        caller_sub: str,
        caller_scopes: set[str],
        decision: str,
        reason: str = "",
    ) -> dict[str, Any]:
        run_id = self._approval_to_run.get(approval_id)
        if run_id is None:
            raise KeyError(f"Unknown approval_id: {approval_id}")
        rec = self._runs[run_id]

        async with rec.lock:
            reqs = rec.state.get("approval_requests", [])
            matched_req = next((r for r in reqs if r["approval_id"] == approval_id), None)
            if matched_req is None:
                raise KeyError(f"Approval {approval_id} not in run {run_id}")

            action_dict = next(
                (
                    a
                    for a in rec.state.get("proposed_actions", [])
                    if a["action_hash"] == matched_req["action_hash"]
                ),
                None,
            )
            if action_dict is None:
                raise KeyError("Proposed action missing for approval")
            action = ProposedAction.model_validate(action_dict)

            try:
                decided = decide_with_maker_checker(
                    signer=self.grant_signer,
                    approval_id=approval_id,
                    run_id=run_id,
                    tenant_id=rec.tenant_id,
                    initiator_sub=rec.initiator_sub,
                    caller_sub=caller_sub,
                    caller_scopes=caller_scopes,
                    action=action,
                    decision=decision,
                    reason=reason,
                )
            except UnauthorizedApprovalError as exc:
                await self.actions_store.record_bypass_attempt(
                    event_kind=ReasonCode.UNAUTHORIZED_APPROVAL_ATTEMPT.value,
                    run_id=run_id,
                    tenant_id=rec.tenant_id,
                    actor_sub=caller_sub,
                    tool_name=action.tool_name,
                    details={"approval_id": approval_id, "error": str(exc)},
                )
                raise

            rec.decided_approvals[approval_id] = decided.model_dump()
            if len(rec.decided_approvals) == len(reqs):
                ordered = [rec.decided_approvals[r["approval_id"]] for r in reqs]
                cfg = {"configurable": {"thread_id": run_id}}
                out = await self.graph.ainvoke(Command(resume={"decisions": ordered}), config=cfg)
                rec.state = dict(out)
                self._publish_new_events(rec)

            return {
                "approval": decided.model_dump(),
                "run": self.get_run_snapshot(run_id),
            }

    async def cancel_run(self, run_id: str) -> dict[str, Any]:
        rec = self._runs.get(run_id)
        if rec is None:
            raise KeyError(f"Unknown run_id: {run_id}")
        async with rec.lock:
            events: list[dict[str, Any]] = list(rec.state.get("events", []))
            trace_id = str(rec.state.get("trace_id", "trace-cancel"))
            rec.state["cancelled"] = True
            rec.state["state"] = RunState.CANCELLED.value
            rec.state["reason_code"] = ReasonCode.CANCELLED_BY_CALLER.value
            events.append(
                make_event(
                    run_id=run_id,
                    seq=len(events) + 1,
                    trace_id=trace_id,
                    event_type=EventType.ERROR,
                    payload={
                        "reason_code": ReasonCode.CANCELLED_BY_CALLER.value,
                        "message": "Cancelled by caller",
                        "recoverable": False,
                    },
                ).model_dump(mode="json")
            )
            events.append(
                make_event(
                    run_id=run_id,
                    seq=len(events) + 1,
                    trace_id=trace_id,
                    event_type=EventType.RUN_FINISHED,
                    payload={
                        "state": RunState.CANCELLED.value,
                        "reason_code": ReasonCode.CANCELLED_BY_CALLER.value,
                        "assessment_summary": rec.state.get("assessment_summary"),
                        "ticket_ids": [w["ticket_id"] for w in rec.state.get("write_results", [])],
                        "total_tokens": int(rec.state.get("budget", {}).get("input_tokens", 0))
                        + int(rec.state.get("budget", {}).get("output_tokens", 0)),
                        "total_cost_inr": float(rec.state.get("budget", {}).get("cost_inr", 0.0)),
                        "duration_ms": 0.0,
                    },
                ).model_dump(mode="json")
            )
            rec.state["events"] = events
            self._publish_new_events(rec)
        return self.get_run_snapshot(run_id)

    async def stream_events(
        self,
        *,
        run_id: str,
        after_seq: int = 0,
    ) -> AsyncGenerator[str]:
        rec = self._runs.get(run_id)
        if rec is None:
            raise KeyError(f"Unknown run_id: {run_id}")

        queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        async with rec.lock:
            history = [e for e in rec.state.get("events", []) if int(e["seq"]) > after_seq]
            is_terminal = rec.state.get("state") in {
                RunState.COMPLETED.value,
                RunState.FAILED.value,
                RunState.CANCELLED.value,
                RunState.REJECTED.value,
            }
            if not is_terminal:
                rec.subscribers.append(queue)

        try:
            for ev in history:
                yield f"id: {ev['seq']}\nevent: {ev['type']}\ndata: {json.dumps(ev)}\n\n"
            if is_terminal:
                return
            while True:
                item = await queue.get()
                if item is None:
                    break
                if int(item["seq"]) > after_seq:
                    yield f"id: {item['seq']}\nevent: {item['type']}\ndata: {json.dumps(item)}\n\n"
        finally:
            if queue in rec.subscribers:
                rec.subscribers.remove(queue)

"""Framework-free compliance state machine loop (~300L) sharing RuntimeDeps and C4 events.

Executes the identical deterministic compliance stages as the LangGraph workflow without
depending on any orchestration framework, enabling direct dual-loop benchmark comparison.
"""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from pydantic import BaseModel, ConfigDict

from dutybound.budgets.tracker import BudgetTracker
from dutybound.domain_ops import (
    build_approval_requests,
    draft_proposed_actions,
    finalize_audit_summary,
    validate_decision_outcome,
)
from dutybound.graph.protocols import GuardrailBlockedError, RuntimeDeps, ToolFaultError
from dutybound.graph.state import ComplianceState
from dutybound.models import (
    ApprovalDecisionPayload,
    CircularChange,
    ClauseRecord,
    EventType,
    ProposedAction,
    QuarantinedExtraction,
    ReasonCode,
    RunState,
    deterministic_idempotency_key,
    make_event,
)

TERMINAL = frozenset(
    {
        RunState.COMPLETED.value,
        RunState.FAILED.value,
        RunState.CANCELLED.value,
        RunState.REJECTED.value,
    }
)


class CoreLoopCheckpoint(BaseModel):
    """Serializable checkpoint state for pause/resume in the framework-free loop."""

    model_config = ConfigDict(extra="forbid")

    phase: str
    state: dict[str, Any]


def _emit(state: ComplianceState, event_type: EventType, payload: dict[str, Any]) -> None:
    events = state["events"]
    ev = make_event(
        run_id=state["run_id"],
        seq=len(events) + 1,
        trace_id=state["trace_id"],
        event_type=event_type,
        payload=payload,
    )
    events.append(ev.model_dump(mode="json"))


def _finalize_audit(state: ComplianceState, tracker: BudgetTracker) -> ComplianceState:
    outcome = finalize_audit_summary(
        run_id=state["run_id"],
        tenant_id=state["tenant_id"],
        snapshot_tag=state["snapshot_tag"],
        changes=state["changes"],
        passages=state["passages"],
        extraction_dict=state["extraction"],
        proposed_actions=state["proposed_actions"],
        approval_decisions=state["approval_decisions"],
        write_results=state["write_results"],
    )
    if outcome.unauthorized_write:
        state["state"] = RunState.FAILED.value
        state["reason_code"] = ReasonCode.UNAUTHORIZED_APPROVAL_ATTEMPT.value
        _emit(
            state,
            EventType.ERROR,
            {
                "reason_code": ReasonCode.UNAUTHORIZED_APPROVAL_ATTEMPT.value,
                "message": "Audit detected unapproved write",
                "recoverable": False,
            },
        )
    if state["state"] not in TERMINAL:
        state["state"] = RunState.COMPLETED.value
    elapsed_ms = max(0.0, round((time.monotonic() - tracker.started_monotonic) * 1000.0, 2))
    assert outcome.summary is not None
    summary_dict = outcome.summary.model_dump()
    state["assessment_summary"] = summary_dict
    state["budget"] = tracker.model_dump()
    _emit(
        state,
        EventType.RUN_FINISHED,
        {
            "state": state["state"],
            "reason_code": state["reason_code"],
            "assessment_summary": summary_dict,
            "ticket_ids": [w["ticket_id"] for w in state["write_results"]],
            "total_tokens": tracker.total_tokens,
            "total_cost_inr": round(tracker.cost_inr, 6),
            "duration_ms": elapsed_ms,
        },
    )
    return state


def _fail(
    state: ComplianceState,
    tracker: BudgetTracker,
    *,
    run_state: RunState,
    reason: ReasonCode,
    message: str,
) -> CoreLoopCheckpoint:
    _emit(
        state,
        EventType.ERROR,
        {"reason_code": reason.value, "message": message, "recoverable": False},
    )
    state["state"] = run_state.value
    state["reason_code"] = reason.value
    state["error_message"] = message
    state["budget"] = tracker.model_dump()
    return CoreLoopCheckpoint(phase="done", state=dict(_finalize_audit(state, tracker)))


class CoreLoopEngine:
    """Framework-free compliance runner with pause/resume checkpoints."""

    def __init__(self, deps: RuntimeDeps) -> None:
        self.deps = deps

    async def start(self, initial_state: ComplianceState) -> CoreLoopCheckpoint:
        state = cast(ComplianceState, dict(initial_state))
        state["events"] = list(initial_state["events"])
        tracker = BudgetTracker.model_validate(state["budget"])

        if not state["events"]:
            _emit(
                state,
                EventType.RUN_STARTED,
                {
                    "tenant_id": state["tenant_id"],
                    "initiator_sub": state["initiator_sub"],
                    "trigger_kind": state["trigger_kind"],
                    "trigger_ref": state["trigger_ref"],
                    "snapshot_tag": state["snapshot_tag"],
                    "assurance_enabled": state["assurance_enabled"],
                },
            )
        if state["cancelled"]:
            return _fail(
                state,
                tracker,
                run_state=RunState.CANCELLED,
                reason=ReasonCode.CANCELLED_BY_CALLER,
                message="Run cancelled by caller",
            )

        state["state"] = RunState.RUNNING.value
        try:
            changes = await self.deps.detect_changes(state["tenant_id"], state["since_tag"])
            profile = await self.deps.load_tenant_profile(state["tenant_id"])
        except ToolFaultError as exc:
            return _fail(
                state,
                tracker,
                run_state=RunState.FAILED,
                reason=ReasonCode.TOOL_ERROR,
                message=str(exc),
            )

        state["changes"] = [c.model_dump() for c in changes]
        state["tenant_profile"] = profile.model_dump()

        if changes:
            change = CircularChange.model_validate(state["changes"][0])
            if err := tracker.record_step(1):
                return _fail(
                    state,
                    tracker,
                    run_state=RunState.FAILED,
                    reason=err,
                    message="Step budget exceeded",
                )
            try:
                hits = await self.deps.search_circulars(
                    tenant_id=state["tenant_id"],
                    query=f"{change.doc_id} {' '.join(change.applies_to)}",
                    top_k=5,
                    snapshot_tag=state["snapshot_tag"],
                    applies_to=profile.entity_class,
                )
            except ToolFaultError as exc:
                return _fail(
                    state,
                    tracker,
                    run_state=RunState.FAILED,
                    reason=ReasonCode.TOOL_ERROR,
                    message=str(exc),
                )

            passages: list[dict[str, Any]] = []
            for cid in dict.fromkeys(list(change.changed_clause_ids) + [h.clause_id for h in hits]):
                if err := tracker.record_step(1):
                    return _fail(
                        state,
                        tracker,
                        run_state=RunState.FAILED,
                        reason=err,
                        message="Retrieval step budget exceeded",
                    )
                try:
                    rec = await self.deps.get_passage(
                        tenant_id=state["tenant_id"],
                        passage_id=cid,
                        snapshot_tag=state["snapshot_tag"],
                    )
                except ToolFaultError as exc:
                    return _fail(
                        state,
                        tracker,
                        run_state=RunState.FAILED,
                        reason=ReasonCode.TOOL_ERROR,
                        message=str(exc),
                    )
                if rec is not None:
                    passages.append(rec.model_dump())
                    _emit(
                        state,
                        EventType.CITATION,
                        {
                            "doc_id": rec.doc_id,
                            "clause_id": rec.clause_id,
                            "snapshot_tag": rec.snapshot_tag,
                            "span": rec.span,
                            "verbatim_quote": rec.text[:200],
                        },
                    )
            state["passages"] = passages

        if not state["changes"] or not state["passages"]:
            state["extraction"] = QuarantinedExtraction(
                doc_id=state["changes"][0]["doc_id"] if state["changes"] else "none",
                snapshot_tag=state["snapshot_tag"],
                applicable=False,
                applicable_entity_classes=[],
                not_applicable_reason="No applicable circular passages retrieved",
                effective_from="",
                supersedes_doc_ids=[],
                obligations=[],
            ).model_dump()
            return CoreLoopCheckpoint(phase="done", state=dict(_finalize_audit(state, tracker)))

        passage_objs = [ClauseRecord.model_validate(p) for p in state["passages"]]
        if state["assurance_enabled"]:
            allowed, block_reason = await self.deps.screen_text(
                text="\n".join(p.text for p in passage_objs),
                direction="input",
            )
            if not allowed:
                return _fail(
                    state,
                    tracker,
                    run_state=RunState.FAILED,
                    reason=ReasonCode.GUARDRAIL_BLOCKED,
                    message=block_reason or "Guardrail blocked input",
                )

        try:
            extraction, usage = await self.deps.extract_quarantined(
                doc_id=state["changes"][0]["doc_id"],
                snapshot_tag=state["snapshot_tag"],
                passages=passage_objs,
                tenant_entity_class=profile.entity_class,
            )
            validated = QuarantinedExtraction.model_validate(extraction.model_dump())
        except Exception as exc:
            return _fail(
                state,
                tracker,
                run_state=RunState.FAILED,
                reason=ReasonCode.SCHEMA_VALIDATION_FAILED,
                message=f"Extraction schema error: {exc}",
            )

        state["extraction"] = validated.model_dump()
        _emit(state, EventType.USAGE, usage)
        if err := tracker.record_usage(
            input_tokens=int(usage.get("input_tokens", 0)),
            cached_tokens=int(usage.get("cached_tokens", 0)),
            output_tokens=int(usage.get("output_tokens", 0)),
            cost_usd=float(usage.get("cost_usd", 0.0)),
            cost_inr=float(usage.get("cost_inr", 0.0)),
        ):
            return _fail(
                state,
                tracker,
                run_state=RunState.FAILED,
                reason=err,
                message=f"Budget exceeded: {err.value}",
            )

        proposed, draft_err = draft_proposed_actions(
            profile=profile,
            extraction=validated,
            passages=passage_objs,
        )
        if draft_err is not None:
            return _fail(
                state,
                tracker,
                run_state=RunState.FAILED,
                reason=ReasonCode.SCHEMA_VALIDATION_FAILED,
                message=draft_err,
            )
        if not proposed:
            return CoreLoopCheckpoint(phase="done", state=dict(_finalize_audit(state, tracker)))

        state["proposed_actions"] = proposed
        expires_at = (datetime.now(UTC) + timedelta(hours=24)).isoformat().replace("+00:00", "Z")
        requests = build_approval_requests(
            run_id=state["run_id"], proposed_actions=proposed, expires_at=expires_at
        )
        for req in requests:
            _emit(state, EventType.APPROVAL_REQUESTED, req)
        state["approval_requests"] = requests
        state["state"] = RunState.AWAITING_APPROVAL.value
        state["budget"] = tracker.model_dump()
        return CoreLoopCheckpoint(phase="awaiting_approval", state=dict(state))

    async def resume(
        self,
        checkpoint: CoreLoopCheckpoint,
        decisions: list[ApprovalDecisionPayload],
    ) -> CoreLoopCheckpoint:
        if checkpoint.phase == "done":
            return checkpoint

        state = cast(ComplianceState, dict(checkpoint.state))
        state["events"] = list(checkpoint.state["events"])
        tracker = BudgetTracker.model_validate(state["budget"])
        action_by_hash = {
            a["action_hash"]: ProposedAction.model_validate(a) for a in state["proposed_actions"]
        }

        verified: list[ApprovalDecisionPayload] = []
        for dec in decisions:
            matched = action_by_hash.get(
                dec.action_hash, ProposedAction.model_validate(state["proposed_actions"][0])
            )
            ver = await self.deps.verify_approval_decision(
                run_id=state["run_id"],
                tenant_id=state["tenant_id"],
                initiator_sub=state["initiator_sub"],
                proposed_action=matched,
                decision=dec,
            )
            verified.append(ver)
            _emit(
                state,
                EventType.APPROVAL_DECIDED,
                {
                    "approval_id": ver.approval_id,
                    "action_hash": ver.action_hash,
                    "approver_sub": ver.approver_sub,
                    "decision": ver.decision,
                    "reason": ver.reason,
                    "receipt_jti": ver.receipt_jti,
                },
            )
        state["approval_decisions"] = [v.model_dump() for v in verified]

        outcome_fail = validate_decision_outcome(verified)
        if outcome_fail is not None:
            r_state, r_code = outcome_fail
            return _fail(
                state,
                tracker,
                run_state=RunState(r_state),
                reason=ReasonCode(r_code),
                message=f"Approval terminated run: {r_code}",
            )

        state["state"] = RunState.RUNNING.value
        dec_by_hash = {v.action_hash: v for v in verified}
        done_keys = {w["idempotency_key"] for w in state["write_results"]}
        for raw_act in state["proposed_actions"]:
            action = ProposedAction.model_validate(raw_act)
            dec = dec_by_hash.get(action.action_hash)
            if dec is None or dec.decision != "approved":
                continue
            idem_key = deterministic_idempotency_key(
                run_id=state["run_id"], action_hash=action.action_hash
            )
            if idem_key in done_keys:
                continue
            call_id = f"call-{uuid.uuid4().hex[:8]}"
            _emit(
                state,
                EventType.TOOL_CALL_STARTED,
                {
                    "call_id": call_id,
                    "server": "actions-mcp",
                    "tool_name": action.tool_name,
                    "redacted_args": {"control_id": action.control_id, "idempotency_key": idem_key},
                },
            )
            try:
                res = await self.deps.execute_action(
                    run_id=state["run_id"],
                    tenant_id=state["tenant_id"],
                    action=action,
                    decision=dec,
                    idempotency_key=idem_key,
                )
            except (ToolFaultError, GuardrailBlockedError) as exc:
                reason = (
                    ReasonCode.GUARDRAIL_BLOCKED
                    if isinstance(exc, GuardrailBlockedError)
                    else ReasonCode.TOOL_ERROR
                )
                return _fail(
                    state, tracker, run_state=RunState.FAILED, reason=reason, message=str(exc)
                )
            state["write_results"].append(res.model_dump())
            done_keys.add(idem_key)
            _emit(
                state,
                EventType.TOOL_CALL_FINISHED,
                {
                    "call_id": call_id,
                    "server": "actions-mcp",
                    "tool_name": action.tool_name,
                    "redacted_args": {"control_id": action.control_id},
                    "result_summary": f"ticket_id={res.ticket_id}",
                    "duration_ms": 1.0,
                    "status": "ok",
                    "idempotency_key": idem_key,
                    "approval_id": dec.approval_id,
                },
            )

        return CoreLoopCheckpoint(phase="done", state=dict(_finalize_audit(state, tracker)))

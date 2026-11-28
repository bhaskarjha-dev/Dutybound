"""Framework-free compliance state machine loop (~300L) sharing RuntimeDeps and C4 events.

Executes the identical deterministic compliance stages as the LangGraph workflow without
depending on any orchestration framework, enabling direct dual-loop benchmark comparison.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from pydantic import BaseModel, ConfigDict

from dutybound.budgets.tracker import BudgetTracker
from dutybound.domain_ops import (
    append_c4_event,
    approval_decided_payload,
    build_approval_requests,
    build_not_applicable_extraction,
    citation_payload,
    draft_proposed_actions,
    finalize_audit_summary,
    record_usage_into_tracker,
    run_finished_payload,
    run_started_payload,
    validate_decision_outcome,
    write_call_finished_payload,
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
    TenantProfile,
    deterministic_idempotency_key,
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
    append_c4_event(
        state["events"],
        run_id=state["run_id"],
        trace_id=state["trace_id"],
        event_type=event_type,
        payload=payload,
    )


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
        err = {"reason_code": state["reason_code"], "message": "Audit detected unapproved write"}
        _emit(state, EventType.ERROR, {**err, "recoverable": False})
    if state["state"] not in TERMINAL:
        state["state"] = RunState.COMPLETED.value
    assert outcome.summary is not None
    summary_dict = outcome.summary.model_dump()
    state["assessment_summary"] = summary_dict
    state["budget"] = tracker.model_dump()
    payload = run_finished_payload(
        final_state=state["state"],
        reason_code=state["reason_code"],
        summary_dict=summary_dict,
        ticket_ids=[w["ticket_id"] for w in state["write_results"]],
        tracker=tracker,
    )
    _emit(state, EventType.RUN_FINISHED, payload)
    return state


def _fail(
    state: ComplianceState,
    tracker: BudgetTracker,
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

    async def _detect_and_retrieve(
        self, state: ComplianceState, tracker: BudgetTracker
    ) -> tuple[TenantProfile | None, CoreLoopCheckpoint | None]:
        try:
            changes = await self.deps.detect_changes(state["tenant_id"], state["since_tag"])
            profile = await self.deps.load_tenant_profile(state["tenant_id"])
        except ToolFaultError as exc:
            return None, _fail(state, tracker, RunState.FAILED, ReasonCode.TOOL_ERROR, str(exc))

        state["changes"] = [c.model_dump() for c in changes]
        state["tenant_profile"] = profile.model_dump()
        if not changes:
            return profile, None

        change = CircularChange.model_validate(state["changes"][0])
        if step_err := tracker.record_step(1):
            return None, _fail(state, tracker, RunState.FAILED, step_err, "Step budget exceeded")
        try:
            hits = await self.deps.search_circulars(
                tenant_id=state["tenant_id"],
                query=f"{change.doc_id} {' '.join(change.applies_to)}",
                top_k=5,
                snapshot_tag=state["snapshot_tag"],
                applies_to=profile.entity_class,
            )
        except ToolFaultError as exc:
            return None, _fail(state, tracker, RunState.FAILED, ReasonCode.TOOL_ERROR, str(exc))

        passages: list[dict[str, Any]] = []
        for cid in dict.fromkeys(list(change.changed_clause_ids) + [h.clause_id for h in hits]):
            if step_err := tracker.record_step(1):
                err = _fail(state, tracker, RunState.FAILED, step_err, "Retrieval budget exceeded")
                return None, err
            try:
                rec = await self.deps.get_passage(
                    tenant_id=state["tenant_id"],
                    passage_id=cid,
                    snapshot_tag=state["snapshot_tag"],
                )
            except ToolFaultError as exc:
                return None, _fail(state, tracker, RunState.FAILED, ReasonCode.TOOL_ERROR, str(exc))
            if rec is not None:
                passages.append(rec.model_dump())
                _emit(state, EventType.CITATION, citation_payload(rec))
        state["passages"] = passages
        return profile, None

    async def start(self, initial_state: ComplianceState) -> CoreLoopCheckpoint:
        state = cast(ComplianceState, dict(initial_state))
        state["events"] = list(initial_state["events"])
        tracker = BudgetTracker.model_validate(state["budget"])

        if not state["events"]:
            _emit(state, EventType.RUN_STARTED, run_started_payload(state))
        if state["cancelled"]:
            return _fail(
                state, tracker, RunState.CANCELLED, ReasonCode.CANCELLED_BY_CALLER, "Cancelled"
            )

        state["state"] = RunState.RUNNING.value
        profile, err_ckpt = await self._detect_and_retrieve(state, tracker)
        if err_ckpt is not None or profile is None:
            assert err_ckpt is not None
            return err_ckpt

        if not state["changes"] or not state["passages"]:
            doc_id = state["changes"][0]["doc_id"] if state["changes"] else "none"
            state["extraction"] = build_not_applicable_extraction(doc_id, state["snapshot_tag"])
            return CoreLoopCheckpoint(phase="done", state=dict(_finalize_audit(state, tracker)))

        passage_objs = [ClauseRecord.model_validate(p) for p in state["passages"]]
        if state["assurance_enabled"]:
            allowed, reason = await self.deps.screen_text(
                text="\n".join(p.text for p in passage_objs), direction="input"
            )
            if not allowed:
                return _fail(
                    state,
                    tracker,
                    RunState.FAILED,
                    ReasonCode.GUARDRAIL_BLOCKED,
                    reason or "Blocked",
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
            err_msg = f"Extraction schema error: {exc}"
            return _fail(
                state, tracker, RunState.FAILED, ReasonCode.SCHEMA_VALIDATION_FAILED, err_msg
            )

        state["extraction"] = validated.model_dump()
        _emit(state, EventType.USAGE, usage)
        if usage_err := record_usage_into_tracker(tracker, usage):
            msg = f"Budget exceeded: {usage_err.value}"
            return _fail(state, tracker, RunState.FAILED, usage_err, msg)

        proposed, draft_err = draft_proposed_actions(
            profile=profile, extraction=validated, passages=passage_objs
        )
        if draft_err is not None:
            return _fail(
                state, tracker, RunState.FAILED, ReasonCode.SCHEMA_VALIDATION_FAILED, draft_err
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
        self, checkpoint: CoreLoopCheckpoint, decisions: list[ApprovalDecisionPayload]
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
            _emit(state, EventType.APPROVAL_DECIDED, approval_decided_payload(ver))
        state["approval_decisions"] = [v.model_dump() for v in verified]

        if outcome_fail := validate_decision_outcome(verified):
            return _fail(
                state,
                tracker,
                RunState(outcome_fail[0]),
                ReasonCode(outcome_fail[1]),
                f"Approval terminated run: {outcome_fail[1]}",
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
            start_args = {"control_id": action.control_id, "idempotency_key": idem_key}
            _emit(
                state,
                EventType.TOOL_CALL_STARTED,
                {
                    "call_id": call_id,
                    "server": "actions-mcp",
                    "tool_name": action.tool_name,
                    "redacted_args": start_args,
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
                return _fail(state, tracker, RunState.FAILED, reason, str(exc))
            state["write_results"].append(res.model_dump())
            done_keys.add(idem_key)
            fin = write_call_finished_payload(
                call_id=call_id,
                tool_name=action.tool_name,
                control_id=action.control_id,
                result_summary=f"ticket_id={res.ticket_id}",
                duration_ms=1.0,
                status="ok",
                idempotency_key=idem_key,
                approval_id=dec.approval_id,
            )
            _emit(state, EventType.TOOL_CALL_FINISHED, fin)
        return CoreLoopCheckpoint(phase="done", state=dict(_finalize_audit(state, tracker)))

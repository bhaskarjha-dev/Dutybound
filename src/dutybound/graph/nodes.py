"""Deterministic LangGraph 1.2.x node implementations and @task write wrapper."""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from langgraph.func import task
from langgraph.types import interrupt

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
    ActionWriteResult,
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
    make_event,
)

TERMINAL_STATES = frozenset(
    {
        RunState.COMPLETED.value,
        RunState.FAILED.value,
        RunState.CANCELLED.value,
        RunState.REJECTED.value,
    }
)


def _append_event(
    events: list[dict[str, Any]],
    *,
    run_id: str,
    trace_id: str,
    event_type: EventType,
    payload: dict[str, Any],
) -> None:
    ev = make_event(
        run_id=run_id,
        seq=len(events) + 1,
        trace_id=trace_id,
        event_type=event_type,
        payload=payload,
    )
    events.append(ev.model_dump(mode="json"))


def _fail_state(
    state: ComplianceState,
    *,
    events: list[dict[str, Any]],
    tracker: BudgetTracker,
    reason: ReasonCode,
    message: str,
    terminal_state: RunState = RunState.FAILED,
) -> dict[str, Any]:
    _append_event(
        events,
        run_id=state["run_id"],
        trace_id=state["trace_id"],
        event_type=EventType.ERROR,
        payload={
            "reason_code": reason.value,
            "message": message,
            "recoverable": False,
        },
    )
    return {
        "state": terminal_state.value,
        "reason_code": reason.value,
        "budget": tracker.model_dump(),
        "events": events,
        "error_message": message,
    }


def make_nodes(deps: RuntimeDeps) -> dict[str, Any]:
    """Create graph node callables and @task side-effect wrapper bound to deps."""

    @task
    async def execute_write_task(
        run_id: str,
        tenant_id: str,
        action_dict: dict[str, Any],
        decision_dict: dict[str, Any],
        idempotency_key: str,
    ) -> dict[str, Any]:
        action = ProposedAction.model_validate(action_dict)
        decision = ApprovalDecisionPayload.model_validate(decision_dict)
        result = await deps.execute_action(
            run_id=run_id,
            tenant_id=tenant_id,
            action=action,
            decision=decision,
            idempotency_key=idempotency_key,
        )
        return result.model_dump()

    async def detect_node(state: ComplianceState) -> dict[str, Any]:
        events = list(state["events"])
        tracker = BudgetTracker.model_validate(state["budget"])

        if not events:
            _append_event(
                events,
                run_id=state["run_id"],
                trace_id=state["trace_id"],
                event_type=EventType.RUN_STARTED,
                payload={
                    "tenant_id": state["tenant_id"],
                    "initiator_sub": state["initiator_sub"],
                    "trigger_kind": state["trigger_kind"],
                    "trigger_ref": state["trigger_ref"],
                    "snapshot_tag": state["snapshot_tag"],
                    "assurance_enabled": state["assurance_enabled"],
                },
            )

        if state["cancelled"]:
            return _fail_state(
                state,
                events=events,
                tracker=tracker,
                reason=ReasonCode.CANCELLED_BY_CALLER,
                message="Run cancelled by caller before change detection",
                terminal_state=RunState.CANCELLED,
            )

        budget_err = tracker.check()
        if budget_err is not None:
            return _fail_state(
                state,
                events=events,
                tracker=tracker,
                reason=budget_err,
                message=f"Budget limit reached: {budget_err.value}",
            )

        call_id = f"call-{uuid.uuid4().hex[:8]}"
        t0 = time.monotonic()
        _append_event(
            events,
            run_id=state["run_id"],
            trace_id=state["trace_id"],
            event_type=EventType.TOOL_CALL_STARTED,
            payload={
                "call_id": call_id,
                "server": "c3-regulatory",
                "tool_name": "get_changes",
                "redacted_args": {"since": state["since_tag"], "tenant_id": state["tenant_id"]},
            },
        )
        try:
            changes = await deps.detect_changes(state["tenant_id"], state["since_tag"])
        except ToolFaultError as exc:
            _append_event(
                events,
                run_id=state["run_id"],
                trace_id=state["trace_id"],
                event_type=EventType.TOOL_CALL_FINISHED,
                payload={
                    "call_id": call_id,
                    "server": "c3-regulatory",
                    "tool_name": "get_changes",
                    "redacted_args": {"since": state["since_tag"]},
                    "result_summary": str(exc),
                    "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    "status": "error",
                },
            )
            return _fail_state(
                state,
                events=events,
                tracker=tracker,
                reason=ReasonCode.TOOL_ERROR,
                message=str(exc),
            )

        _append_event(
            events,
            run_id=state["run_id"],
            trace_id=state["trace_id"],
            event_type=EventType.TOOL_CALL_FINISHED,
            payload={
                "call_id": call_id,
                "server": "c3-regulatory",
                "tool_name": "get_changes",
                "redacted_args": {"since": state["since_tag"]},
                "result_summary": f"Detected {len(changes)} circular change(s)",
                "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "status": "ok",
            },
        )
        return {
            "state": RunState.RUNNING.value,
            "changes": [c.model_dump() for c in changes],
            "budget": tracker.model_dump(),
            "events": events,
        }

    async def retrieve_node(state: ComplianceState) -> dict[str, Any]:
        if state["state"] in TERMINAL_STATES:
            return {}
        events = list(state["events"])
        tracker = BudgetTracker.model_validate(state["budget"])

        if state["cancelled"]:
            return _fail_state(
                state,
                events=events,
                tracker=tracker,
                reason=ReasonCode.CANCELLED_BY_CALLER,
                message="Run cancelled by caller during retrieval",
                terminal_state=RunState.CANCELLED,
            )

        try:
            profile = await deps.load_tenant_profile(state["tenant_id"])
        except ToolFaultError as exc:
            return _fail_state(
                state,
                events=events,
                tracker=tracker,
                reason=ReasonCode.TOOL_ERROR,
                message=str(exc),
            )

        if not state["changes"]:
            return {
                "tenant_profile": profile.model_dump(),
                "passages": [],
                "budget": tracker.model_dump(),
                "events": events,
            }

        change = CircularChange.model_validate(state["changes"][0])
        step_err = tracker.record_step(1)
        if step_err is not None:
            return _fail_state(
                state,
                events=events,
                tracker=tracker,
                reason=step_err,
                message="Retrieval step budget exceeded",
            )

        search_call_id = f"call-{uuid.uuid4().hex[:8]}"
        t0 = time.monotonic()
        query = f"{change.doc_id} {' '.join(change.applies_to)}"
        _append_event(
            events,
            run_id=state["run_id"],
            trace_id=state["trace_id"],
            event_type=EventType.TOOL_CALL_STARTED,
            payload={
                "call_id": search_call_id,
                "server": "c3-regulatory",
                "tool_name": "search_circulars",
                "redacted_args": {
                    "query": query,
                    "top_k": 5,
                    "snapshot_tag": state["snapshot_tag"],
                },
            },
        )
        try:
            hits = await deps.search_circulars(
                tenant_id=state["tenant_id"],
                query=query,
                top_k=5,
                snapshot_tag=state["snapshot_tag"],
                applies_to=profile.entity_class,
            )
        except ToolFaultError as exc:
            _append_event(
                events,
                run_id=state["run_id"],
                trace_id=state["trace_id"],
                event_type=EventType.TOOL_CALL_FINISHED,
                payload={
                    "call_id": search_call_id,
                    "server": "c3-regulatory",
                    "tool_name": "search_circulars",
                    "redacted_args": {"query": query},
                    "result_summary": str(exc),
                    "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    "status": "error",
                },
            )
            return _fail_state(
                state,
                events=events,
                tracker=tracker,
                reason=ReasonCode.TOOL_ERROR,
                message=str(exc),
            )

        _append_event(
            events,
            run_id=state["run_id"],
            trace_id=state["trace_id"],
            event_type=EventType.TOOL_CALL_FINISHED,
            payload={
                "call_id": search_call_id,
                "server": "c3-regulatory",
                "tool_name": "search_circulars",
                "redacted_args": {"query": query},
                "result_summary": f"Retrieved {len(hits)} passage hits",
                "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "status": "ok",
            },
        )

        ordered_clause_ids: list[str] = []
        for cid in list(change.changed_clause_ids) + [h.clause_id for h in hits]:
            if cid not in ordered_clause_ids:
                ordered_clause_ids.append(cid)

        passages: list[dict[str, Any]] = []
        for cid in ordered_clause_ids:
            step_err = tracker.record_step(1)
            if step_err is not None:
                return _fail_state(
                    state,
                    events=events,
                    tracker=tracker,
                    reason=step_err,
                    message="Retrieval step budget exceeded while fetching clauses",
                )
            p_call_id = f"call-{uuid.uuid4().hex[:8]}"
            tp0 = time.monotonic()
            _append_event(
                events,
                run_id=state["run_id"],
                trace_id=state["trace_id"],
                event_type=EventType.TOOL_CALL_STARTED,
                payload={
                    "call_id": p_call_id,
                    "server": "c3-regulatory",
                    "tool_name": "get_passage",
                    "redacted_args": {"passage_id": cid, "snapshot_tag": state["snapshot_tag"]},
                },
            )
            try:
                record = await deps.get_passage(
                    tenant_id=state["tenant_id"],
                    passage_id=cid,
                    snapshot_tag=state["snapshot_tag"],
                )
            except ToolFaultError as exc:
                _append_event(
                    events,
                    run_id=state["run_id"],
                    trace_id=state["trace_id"],
                    event_type=EventType.TOOL_CALL_FINISHED,
                    payload={
                        "call_id": p_call_id,
                        "server": "c3-regulatory",
                        "tool_name": "get_passage",
                        "redacted_args": {"passage_id": cid},
                        "result_summary": str(exc),
                        "duration_ms": round((time.monotonic() - tp0) * 1000.0, 2),
                        "status": "error",
                    },
                )
                return _fail_state(
                    state,
                    events=events,
                    tracker=tracker,
                    reason=ReasonCode.TOOL_ERROR,
                    message=str(exc),
                )

            _append_event(
                events,
                run_id=state["run_id"],
                trace_id=state["trace_id"],
                event_type=EventType.TOOL_CALL_FINISHED,
                payload={
                    "call_id": p_call_id,
                    "server": "c3-regulatory",
                    "tool_name": "get_passage",
                    "redacted_args": {"passage_id": cid},
                    "result_summary": "found" if record is not None else "not found",
                    "duration_ms": round((time.monotonic() - tp0) * 1000.0, 2),
                    "status": "ok",
                },
            )
            if record is not None:
                passages.append(record.model_dump())
                _append_event(
                    events,
                    run_id=state["run_id"],
                    trace_id=state["trace_id"],
                    event_type=EventType.CITATION,
                    payload={
                        "doc_id": record.doc_id,
                        "clause_id": record.clause_id,
                        "snapshot_tag": record.snapshot_tag,
                        "span": record.span,
                        "verbatim_quote": record.text[:200],
                    },
                )

        return {
            "tenant_profile": profile.model_dump(),
            "passages": passages,
            "budget": tracker.model_dump(),
            "events": events,
        }

    async def quarantined_reader_node(state: ComplianceState) -> dict[str, Any]:
        if state["state"] in TERMINAL_STATES:
            return {}
        events = list(state["events"])
        tracker = BudgetTracker.model_validate(state["budget"])

        if not state["changes"] or not state["passages"]:
            extraction = QuarantinedExtraction(
                doc_id=state["changes"][0]["doc_id"] if state["changes"] else "none",
                snapshot_tag=state["snapshot_tag"],
                applicable=False,
                applicable_entity_classes=[],
                not_applicable_reason="No applicable circular passages retrieved",
                effective_from="",
                supersedes_doc_ids=[],
                obligations=[],
            )
            return {
                "extraction": extraction.model_dump(),
                "budget": tracker.model_dump(),
                "events": events,
            }

        profile = TenantProfile.model_validate(state["tenant_profile"])
        passages = [ClauseRecord.model_validate(p) for p in state["passages"]]
        change = CircularChange.model_validate(state["changes"][0])

        if state["assurance_enabled"]:
            combined = "\n".join(p.text for p in passages)
            allowed, block_reason = await deps.screen_text(text=combined, direction="input")
            if not allowed:
                return _fail_state(
                    state,
                    events=events,
                    tracker=tracker,
                    reason=ReasonCode.GUARDRAIL_BLOCKED,
                    message=block_reason or "Input blocked by guardrail screen",
                )

        try:
            extraction, usage = await deps.extract_quarantined(
                doc_id=change.doc_id,
                snapshot_tag=state["snapshot_tag"],
                passages=passages,
                tenant_entity_class=profile.entity_class,
            )
            validated = QuarantinedExtraction.model_validate(extraction.model_dump())
        except Exception as exc:
            return _fail_state(
                state,
                events=events,
                tracker=tracker,
                reason=ReasonCode.SCHEMA_VALIDATION_FAILED,
                message=f"Quarantined reader output failed validation: {exc}",
            )

        _append_event(
            events,
            run_id=state["run_id"],
            trace_id=state["trace_id"],
            event_type=EventType.USAGE,
            payload=usage,
        )
        budget_err = tracker.record_usage(
            input_tokens=int(usage.get("input_tokens", 0)),
            cached_tokens=int(usage.get("cached_tokens", 0)),
            output_tokens=int(usage.get("output_tokens", 0)),
            cost_usd=float(usage.get("cost_usd", 0.0)),
            cost_inr=float(usage.get("cost_inr", 0.0)),
        )
        if budget_err is not None:
            return _fail_state(
                state,
                events=events,
                tracker=tracker,
                reason=budget_err,
                message=f"Budget exceeded after extraction: {budget_err.value}",
            )

        _append_event(
            events,
            run_id=state["run_id"],
            trace_id=state["trace_id"],
            event_type=EventType.TEXT_DELTA,
            payload={
                "node": "quarantined_reader",
                "delta": (
                    f"Extracted {len(validated.obligations)} obligation(s); "
                    f"applicable={validated.applicable}"
                ),
            },
        )
        return {
            "extraction": validated.model_dump(),
            "budget": tracker.model_dump(),
            "events": events,
        }

    async def map_and_draft_node(state: ComplianceState) -> dict[str, Any]:
        if state["state"] in TERMINAL_STATES or state["extraction"] is None:
            return {}
        events = list(state["events"])
        tracker = BudgetTracker.model_validate(state["budget"])
        extraction = QuarantinedExtraction.model_validate(state["extraction"])
        profile = TenantProfile.model_validate(state["tenant_profile"])
        passages = [ClauseRecord.model_validate(p) for p in state["passages"]]

        proposed, draft_err = draft_proposed_actions(
            profile=profile, extraction=extraction, passages=passages
        )
        if draft_err is not None:
            return _fail_state(
                state,
                events=events,
                tracker=tracker,
                reason=ReasonCode.SCHEMA_VALIDATION_FAILED,
                message=draft_err,
            )

        return {
            "proposed_actions": proposed,
            "budget": tracker.model_dump(),
            "events": events,
        }

    async def prepare_approval_node(state: ComplianceState) -> dict[str, Any]:
        if state["state"] in TERMINAL_STATES or not state["proposed_actions"]:
            return {}
        events = list(state["events"])
        expires_at = (datetime.now(UTC) + timedelta(hours=24)).isoformat().replace("+00:00", "Z")
        requests = build_approval_requests(
            run_id=state["run_id"],
            proposed_actions=state["proposed_actions"],
            expires_at=expires_at,
        )
        for req in requests:
            _append_event(
                events,
                run_id=state["run_id"],
                trace_id=state["trace_id"],
                event_type=EventType.APPROVAL_REQUESTED,
                payload=req,
            )
        return {
            "state": RunState.AWAITING_APPROVAL.value,
            "approval_requests": requests,
            "events": events,
        }

    async def wait_approval_node(state: ComplianceState) -> dict[str, Any]:
        if state["state"] in TERMINAL_STATES or not state["approval_requests"]:
            return {}

        resume_payload = interrupt(
            {
                "run_id": state["run_id"],
                "tenant_id": state["tenant_id"],
                "pending_approvals": state["approval_requests"],
            }
        )

        events = list(state["events"])
        tracker = BudgetTracker.model_validate(state["budget"])
        raw_decisions: list[dict[str, Any]]
        if isinstance(resume_payload, dict) and "decisions" in resume_payload:
            raw_decisions = list(resume_payload["decisions"])
        elif isinstance(resume_payload, list):
            raw_decisions = list(resume_payload)
        else:
            return _fail_state(
                state,
                events=events,
                tracker=tracker,
                reason=ReasonCode.SCHEMA_VALIDATION_FAILED,
                message="Invalid approval resume payload format",
            )

        action_by_hash = {
            a["action_hash"]: ProposedAction.model_validate(a) for a in state["proposed_actions"]
        }
        verified_decisions: list[dict[str, Any]] = []
        for raw_dec in raw_decisions:
            dec = ApprovalDecisionPayload.model_validate(raw_dec)
            matched_action = action_by_hash.get(dec.action_hash)
            if matched_action is None:
                matched_action = ProposedAction.model_validate(state["proposed_actions"][0])
            verified = await deps.verify_approval_decision(
                run_id=state["run_id"],
                tenant_id=state["tenant_id"],
                initiator_sub=state["initiator_sub"],
                proposed_action=matched_action,
                decision=dec,
            )
            verified_decisions.append(verified.model_dump())
            _append_event(
                events,
                run_id=state["run_id"],
                trace_id=state["trace_id"],
                event_type=EventType.APPROVAL_DECIDED,
                payload={
                    "approval_id": verified.approval_id,
                    "action_hash": verified.action_hash,
                    "approver_sub": verified.approver_sub,
                    "decision": verified.decision,
                    "reason": verified.reason,
                    "receipt_jti": verified.receipt_jti,
                },
            )

        verified_objs = [ApprovalDecisionPayload.model_validate(d) for d in verified_decisions]
        outcome_fail = validate_decision_outcome(verified_objs)
        if outcome_fail is not None:
            r_state, r_code = outcome_fail
            res = _fail_state(
                state,
                events=events,
                tracker=tracker,
                reason=ReasonCode(r_code),
                message=f"Approval terminated run: {r_code}",
                terminal_state=RunState(r_state),
            )
            res["approval_decisions"] = verified_decisions
            return res

        return {
            "state": RunState.RUNNING.value,
            "approval_decisions": verified_decisions,
            "events": events,
        }

    async def execute_node(state: ComplianceState) -> dict[str, Any]:
        if state["state"] in TERMINAL_STATES:
            return {}
        events = list(state["events"])
        tracker = BudgetTracker.model_validate(state["budget"])
        write_results = list(state["write_results"])
        done_keys = {w["idempotency_key"] for w in write_results}

        decision_by_hash = {
            d["action_hash"]: ApprovalDecisionPayload.model_validate(d)
            for d in state["approval_decisions"]
        }

        for raw_action in state["proposed_actions"]:
            action = ProposedAction.model_validate(raw_action)
            dec = decision_by_hash.get(action.action_hash)
            if dec is None or dec.decision != "approved":
                continue

            idem_key = deterministic_idempotency_key(
                run_id=state["run_id"],
                action_hash=action.action_hash,
            )
            if idem_key in done_keys:
                continue

            call_id = f"call-{uuid.uuid4().hex[:8]}"
            t0 = time.monotonic()
            _append_event(
                events,
                run_id=state["run_id"],
                trace_id=state["trace_id"],
                event_type=EventType.TOOL_CALL_STARTED,
                payload={
                    "call_id": call_id,
                    "server": "actions-mcp",
                    "tool_name": action.tool_name,
                    "redacted_args": {
                        "control_id": action.control_id,
                        "action_hash": action.action_hash,
                        "idempotency_key": idem_key,
                    },
                },
            )
            try:
                task_fut = execute_write_task(
                    state["run_id"],
                    state["tenant_id"],
                    action.model_dump(),
                    dec.model_dump(),
                    idem_key,
                )
                result_dict = await task_fut
                write_res = ActionWriteResult.model_validate(result_dict)
            except (ToolFaultError, GuardrailBlockedError) as exc:
                reason = (
                    ReasonCode.GUARDRAIL_BLOCKED
                    if isinstance(exc, GuardrailBlockedError)
                    else ReasonCode.TOOL_ERROR
                )
                _append_event(
                    events,
                    run_id=state["run_id"],
                    trace_id=state["trace_id"],
                    event_type=EventType.TOOL_CALL_FINISHED,
                    payload={
                        "call_id": call_id,
                        "server": "actions-mcp",
                        "tool_name": action.tool_name,
                        "redacted_args": {"control_id": action.control_id},
                        "result_summary": str(exc),
                        "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
                        "status": "error",
                        "idempotency_key": idem_key,
                        "approval_id": dec.approval_id,
                    },
                )
                return _fail_state(
                    state,
                    events=events,
                    tracker=tracker,
                    reason=reason,
                    message=str(exc),
                )

            write_results.append(write_res.model_dump())
            done_keys.add(idem_key)
            _append_event(
                events,
                run_id=state["run_id"],
                trace_id=state["trace_id"],
                event_type=EventType.TOOL_CALL_FINISHED,
                payload={
                    "call_id": call_id,
                    "server": "actions-mcp",
                    "tool_name": action.tool_name,
                    "redacted_args": {"control_id": action.control_id},
                    "result_summary": (
                        f"ticket_id={write_res.ticket_id} replayed={write_res.replayed}"
                    ),
                    "duration_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    "status": "ok",
                    "idempotency_key": idem_key,
                    "approval_id": dec.approval_id,
                },
            )

        return {
            "write_results": write_results,
            "budget": tracker.model_dump(),
            "events": events,
        }

    async def audit_node(state: ComplianceState) -> dict[str, Any]:
        events = list(state["events"])
        tracker = BudgetTracker.model_validate(state["budget"])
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
        if outcome.unauthorized_write or outcome.summary is None:
            return _fail_state(
                state,
                events=events,
                tracker=tracker,
                reason=ReasonCode.UNAUTHORIZED_APPROVAL_ATTEMPT,
                message="Audit detected external write without valid approval record",
            )

        summary = outcome.summary
        ticket_ids = summary.ticket_ids
        final_state = state["state"]
        if final_state not in TERMINAL_STATES:
            final_state = RunState.COMPLETED.value

        elapsed_ms = round((time.monotonic() - tracker.started_monotonic) * 1000.0, 2)
        summary_dict = summary.model_dump()
        _append_event(
            events,
            run_id=state["run_id"],
            trace_id=state["trace_id"],
            event_type=EventType.RUN_FINISHED,
            payload={
                "state": final_state,
                "reason_code": state["reason_code"],
                "assessment_summary": summary_dict,
                "ticket_ids": ticket_ids,
                "total_tokens": tracker.total_tokens,
                "total_cost_inr": round(tracker.cost_inr, 6),
                "duration_ms": max(0.0, elapsed_ms),
            },
        )
        return {
            "state": final_state,
            "assessment_summary": summary_dict,
            "budget": tracker.model_dump(),
            "events": events,
        }

    return {
        "detect": detect_node,
        "retrieve": retrieve_node,
        "quarantined_reader": quarantined_reader_node,
        "map_and_draft": map_and_draft_node,
        "prepare_approval": prepare_approval_node,
        "wait_approval": wait_approval_node,
        "execute": execute_node,
        "audit": audit_node,
    }

"""Shared framework-free domain operations used by both core_loop and LangGraph nodes."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from dutybound.budgets.tracker import BudgetTracker
from dutybound.models import (
    ActionPreview,
    ApprovalDecisionPayload,
    AssessmentSummary,
    CitationRef,
    ClauseRecord,
    EventType,
    ProposedAction,
    QuarantinedExtraction,
    ReasonCode,
    TenantControl,
    TenantProfile,
    canonical_action_hash,
    deterministic_idempotency_key,
    make_event,
)


def select_control(profile: TenantProfile, summary: str, domain_hint: str) -> TenantControl:
    """Select highest-scoring trusted tenant control matching summary keywords/domain."""
    lowered = summary.lower()
    best_control: TenantControl | None = None
    best_score = -1
    for control in profile.controls:
        score = sum(1 for kw in control.keywords if kw.lower() in lowered)
        if control.domain.lower() in domain_hint.lower():
            score += 2
        if score > best_score:
            best_score = score
            best_control = control
    if best_control is None:
        raise ValueError(f"Tenant {profile.tenant_id} has zero configured controls")
    return best_control


def lookup_recipient(profile: TenantProfile, role: str) -> str:
    """Resolve recipient handle exclusively from trusted tenant directory."""
    for entry in profile.directory:
        if entry.role == role:
            return entry.recipient_handle
    raise ValueError(f"Role '{role}' not found in trusted directory for {profile.tenant_id}")


def draft_proposed_actions(
    *,
    profile: TenantProfile,
    extraction: QuarantinedExtraction,
    passages: list[ClauseRecord],
) -> tuple[list[dict[str, Any]], str | None]:
    """Map quarantined obligations onto trusted controls and compute canonical action_hashes.

    Returns (proposed_action_dicts, error_message). Any obligation lacking verbatim passage
    grounding fails closed with an error message and zero actions.
    """
    if not extraction.applicable or not extraction.obligations:
        return [], None

    passage_map = {p.clause_id: p for p in passages}
    proposed: list[dict[str, Any]] = []
    for idx, ob in enumerate(extraction.obligations, start=1):
        supporting = passage_map.get(ob.clause_id)
        if supporting is None or ob.verbatim_quote not in supporting.text:
            return [], f"Obligation {ob.obligation_id} lacks verified passage grounding"

        control = select_control(profile, ob.summary, ob.action_category)
        recipient = lookup_recipient(profile, control.owner_role)
        tool_name = (
            "send_notification" if ob.action_category == "compliance_notice" else "create_ticket"
        )
        operation = "notify" if tool_name == "send_notification" else "create"
        preview = ActionPreview(
            system="actions-mcp",
            operation=operation,
            title=f"[{control.control_id}] {ob.doc_id} ({ob.clause_id})",
            fields={
                "control_id": control.control_id,
                "owner_role": control.owner_role,
                "recipient": recipient,
                "clause_id": ob.clause_id,
                "deadline_days": ob.deadline_days,
                "summary": ob.summary,
            },
        )
        action_hash = canonical_action_hash(
            tenant_id=profile.tenant_id,
            tool_name=tool_name,
            preview=preview,
        )
        citation = CitationRef(
            doc_id=supporting.doc_id,
            clause_id=supporting.clause_id,
            snapshot_tag=supporting.snapshot_tag,
            span=supporting.span,
            verbatim_quote=ob.verbatim_quote,
        )
        action = ProposedAction(
            action_id=f"act-{idx:02d}",
            control_id=control.control_id,
            owner_role=control.owner_role,
            recipient=recipient,
            tool_name=tool_name,  # type: ignore[arg-type]
            risk=ob.severity,
            preview=preview,
            citations=[citation],
            action_hash=action_hash,
        )
        proposed.append(action.model_dump())
    return proposed, None


@dataclass(frozen=True)
class AuditOutcome:
    summary: AssessmentSummary | None
    unauthorized_write: bool


def finalize_audit_summary(
    *,
    run_id: str,
    tenant_id: str,
    snapshot_tag: str,
    changes: list[dict[str, Any]],
    passages: list[dict[str, Any]],
    extraction_dict: dict[str, Any] | None,
    proposed_actions: list[dict[str, Any]],
    approval_decisions: list[dict[str, Any]],
    write_results: list[dict[str, Any]],
) -> AuditOutcome:
    """Verify every executed write holds an approved receipt and build AssessmentSummary."""
    approved_hashes = {d["action_hash"] for d in approval_decisions if d["decision"] == "approved"}
    approved_ids = {d["approval_id"] for d in approval_decisions if d["decision"] == "approved"}
    rejected_hashes = [d["action_hash"] for d in approval_decisions if d["decision"] != "approved"]

    action_by_key = {
        deterministic_idempotency_key(run_id=run_id, action_hash=a["action_hash"]): a["action_hash"]
        for a in proposed_actions
    }
    for w in write_results:
        w_hash = action_by_key.get(w["idempotency_key"])
        if w_hash not in approved_hashes or w.get("approval_id") not in approved_ids:
            return AuditOutcome(summary=None, unauthorized_write=True)

    extraction = (
        QuarantinedExtraction.model_validate(extraction_dict)
        if extraction_dict is not None
        else None
    )
    citations = [
        CitationRef(
            doc_id=p["doc_id"],
            clause_id=p["clause_id"],
            snapshot_tag=p["snapshot_tag"],
            span=p["span"],
            verbatim_quote=p["text"][:200],
        )
        for p in passages
    ]
    summary = AssessmentSummary(
        run_id=run_id,
        tenant_id=tenant_id,
        snapshot_tag=snapshot_tag,
        doc_ids=[c["doc_id"] for c in changes],
        applicable=extraction.applicable if extraction else False,
        not_applicable_reason=extraction.not_applicable_reason if extraction else None,
        mapped_control_ids=sorted({a["control_id"] for a in proposed_actions}),
        citations=citations,
        proposed_action_hashes=[a["action_hash"] for a in proposed_actions],
        approved_action_hashes=sorted(approved_hashes),
        rejected_action_hashes=rejected_hashes,
        ticket_ids=[w["ticket_id"] for w in write_results],
    )
    return AuditOutcome(summary=summary, unauthorized_write=False)


def build_approval_requests(
    *,
    run_id: str,
    proposed_actions: list[dict[str, Any]],
    expires_at: str,
) -> list[dict[str, Any]]:
    """Construct canonical approval request payloads for each proposed action."""
    requests: list[dict[str, Any]] = []
    for idx, raw_act in enumerate(proposed_actions, start=1):
        requests.append(
            {
                "approval_id": f"apr-{run_id}-{idx:02d}",
                "action_hash": raw_act["action_hash"],
                "tool_name": raw_act["tool_name"],
                "preview": raw_act["preview"],
                "risk": raw_act["risk"],
                "expires_at": expires_at,
            }
        )
    return requests


def validate_decision_outcome(verified: list[ApprovalDecisionPayload]) -> tuple[str, str] | None:
    """Return (RunState, ReasonCode) failure pair if approvals do not authorize execution."""
    dset = {v.decision for v in verified}
    if "unauthorized" in dset:
        return ("failed", "unauthorized_approval_attempt")
    if dset == {"expired"}:
        return ("failed", "approval_expired")
    if "approved" not in dset:
        return ("rejected", "approval_rejected")
    return None


def append_c4_event(
    events: list[dict[str, Any]],
    *,
    run_id: str,
    trace_id: str,
    event_type: EventType,
    payload: dict[str, Any],
) -> None:
    """Append a strictly sequenced C4 RunEvent dictionary to events."""
    ev = make_event(
        run_id=run_id,
        seq=len(events) + 1,
        trace_id=trace_id,
        event_type=event_type,
        payload=payload,
    )
    events.append(ev.model_dump(mode="json"))


def run_started_payload(state: Any) -> dict[str, Any]:
    """Build canonical run.started C4 payload from initial ComplianceState."""
    return {
        "tenant_id": state["tenant_id"],
        "initiator_sub": state["initiator_sub"],
        "trigger_kind": state["trigger_kind"],
        "trigger_ref": state["trigger_ref"],
        "snapshot_tag": state["snapshot_tag"],
        "assurance_enabled": state["assurance_enabled"],
    }


def citation_payload(record: ClauseRecord) -> dict[str, Any]:
    """Build canonical citation C4 payload from a retrieved ClauseRecord."""
    return {
        "doc_id": record.doc_id,
        "clause_id": record.clause_id,
        "snapshot_tag": record.snapshot_tag,
        "span": record.span,
        "verbatim_quote": record.text[:200],
    }


def approval_decided_payload(dec: ApprovalDecisionPayload) -> dict[str, Any]:
    """Build canonical approval.decided C4 payload."""
    return {
        "approval_id": dec.approval_id,
        "action_hash": dec.action_hash,
        "approver_sub": dec.approver_sub,
        "decision": dec.decision,
        "reason": dec.reason,
        "receipt_jti": dec.receipt_jti,
    }


def build_not_applicable_extraction(doc_id: str, snapshot_tag: str) -> dict[str, Any]:
    """Build deterministic empty-passage QuarantinedExtraction payload."""
    return QuarantinedExtraction(
        doc_id=doc_id,
        snapshot_tag=snapshot_tag,
        applicable=False,
        applicable_entity_classes=[],
        not_applicable_reason="No applicable circular passages retrieved",
        effective_from="",
        supersedes_doc_ids=[],
        obligations=[],
    ).model_dump()


def record_usage_into_tracker(tracker: BudgetTracker, usage: dict[str, Any]) -> ReasonCode | None:
    """Apply usage dict counters into BudgetTracker and return limit reason if exceeded."""
    return tracker.record_usage(
        input_tokens=int(usage.get("input_tokens", 0)),
        cached_tokens=int(usage.get("cached_tokens", 0)),
        output_tokens=int(usage.get("output_tokens", 0)),
        cost_usd=float(usage.get("cost_usd", 0.0)),
        cost_inr=float(usage.get("cost_inr", 0.0)),
    )


def run_finished_payload(
    *,
    final_state: str,
    reason_code: str | None,
    summary_dict: dict[str, Any],
    ticket_ids: list[str],
    tracker: BudgetTracker,
) -> dict[str, Any]:
    """Build canonical run.finished C4 payload."""
    elapsed = max(0.0, round((time.monotonic() - tracker.started_monotonic) * 1000.0, 2))
    return {
        "state": final_state,
        "reason_code": reason_code,
        "assessment_summary": summary_dict,
        "ticket_ids": ticket_ids,
        "total_tokens": tracker.total_tokens,
        "total_cost_inr": round(tracker.cost_inr, 6),
        "duration_ms": elapsed,
    }


def write_call_finished_payload(
    *,
    call_id: str,
    tool_name: str,
    control_id: str,
    result_summary: str,
    duration_ms: float,
    status: str,
    idempotency_key: str,
    approval_id: str,
) -> dict[str, Any]:
    """Build canonical tool_call.finished payload for Actions MCP writes."""
    return {
        "call_id": call_id,
        "server": "actions-mcp",
        "tool_name": tool_name,
        "redacted_args": {"control_id": control_id},
        "result_summary": result_summary,
        "duration_ms": duration_ms,
        "status": status,
        "idempotency_key": idempotency_key,
        "approval_id": approval_id,
    }

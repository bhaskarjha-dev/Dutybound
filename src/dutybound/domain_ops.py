"""Shared framework-free domain operations used by both core_loop and LangGraph nodes."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from dutybound.models import (
    ActionPreview,
    ApprovalDecisionPayload,
    AssessmentSummary,
    CitationRef,
    ClauseRecord,
    ProposedAction,
    QuarantinedExtraction,
    TenantControl,
    TenantProfile,
    canonical_action_hash,
    deterministic_idempotency_key,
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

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

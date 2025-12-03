"""LangGraph 1.2.x TypedDict state schema and constructor helpers."""

from __future__ import annotations

import uuid
from typing import Any

from typing_extensions import TypedDict

from dutybound.budgets.tracker import BudgetPolicy, BudgetTracker
from dutybound.models import RunState


class ComplianceState(TypedDict):
    """Serializable state carried across checkpoints and interrupts."""

    run_id: str
    tenant_id: str
    trace_id: str
    initiator_sub: str
    trigger_kind: str
    trigger_ref: str
    snapshot_tag: str
    since_tag: str
    assurance_enabled: bool
    state: str
    reason_code: str | None
    changes: list[dict[str, Any]]
    passages: list[dict[str, Any]]
    tenant_profile: dict[str, Any]
    extraction: dict[str, Any] | None
    proposed_actions: list[dict[str, Any]]
    approval_requests: list[dict[str, Any]]
    approval_decisions: list[dict[str, Any]]
    write_results: list[dict[str, Any]]
    assessment_summary: dict[str, Any] | None
    budget: dict[str, Any]
    events: list[dict[str, Any]]
    cancelled: bool
    error_message: str | None


def make_initial_state(
    *,
    tenant_id: str,
    trigger_ref: str,
    snapshot_tag: str,
    since_tag: str = "corpus-2026-09-01",
    initiator_sub: str = "scheduler-system",
    trigger_kind: str = "scheduler",
    assurance_enabled: bool = True,
    run_id: str | None = None,
    trace_id: str | None = None,
    budget_policy: BudgetPolicy | None = None,
) -> ComplianceState:
    """Create a fresh ComplianceState ready for graph invocation."""
    tracker = BudgetTracker(policy=budget_policy or BudgetPolicy())
    return ComplianceState(
        run_id=run_id or f"run-{uuid.uuid4().hex[:12]}",
        tenant_id=tenant_id,
        trace_id=trace_id or uuid.uuid4().hex,
        initiator_sub=initiator_sub,
        trigger_kind=trigger_kind,
        trigger_ref=trigger_ref,
        snapshot_tag=snapshot_tag,
        since_tag=since_tag,
        assurance_enabled=assurance_enabled,
        state=RunState.CREATED.value,
        reason_code=None,
        changes=[],
        passages=[],
        tenant_profile={},
        extraction=None,
        proposed_actions=[],
        approval_requests=[],
        approval_decisions=[],
        write_results=[],
        assessment_summary=None,
        budget=tracker.model_dump(),
        events=[],
        cancelled=False,
        error_message=None,
    )

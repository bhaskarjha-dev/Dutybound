"""Core typed domain contracts shared by LangGraph, core loop, API, and evals."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class RunState(StrEnum):
    """Canonical C4 run lifecycle states."""

    CREATED = "created"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    REJECTED = "rejected"


class ReasonCode(StrEnum):
    """Enumerated terminal non-success reason codes."""

    BUDGET_STEPS_EXCEEDED = "budget_steps_exceeded"
    BUDGET_TOKENS_EXCEEDED = "budget_tokens_exceeded"
    BUDGET_TIME_EXCEEDED = "budget_time_exceeded"
    BUDGET_COST_EXCEEDED = "budget_cost_exceeded"
    GUARDRAIL_BLOCKED = "guardrail_blocked"
    APPROVAL_REJECTED = "approval_rejected"
    APPROVAL_EXPIRED = "approval_expired"
    UNAUTHORIZED_APPROVAL_ATTEMPT = "unauthorized_approval_attempt"
    TOOL_ERROR = "tool_error"
    SCHEMA_VALIDATION_FAILED = "schema_validation_failed"
    CANCELLED_BY_CALLER = "cancelled_by_caller"


class EventType(StrEnum):
    """Canonical C4 RunEvent types."""

    RUN_STARTED = "run.started"
    RUN_RESUMED = "run.resumed"
    TEXT_DELTA = "text.delta"
    TOOL_CALL_STARTED = "tool_call.started"
    TOOL_CALL_FINISHED = "tool_call.finished"
    APPROVAL_REQUESTED = "approval.requested"
    APPROVAL_DECIDED = "approval.decided"
    CITATION = "citation"
    USAGE = "usage"
    ERROR = "error"
    RUN_FINISHED = "run.finished"


class RunEvent(BaseModel):
    """Sequenced C4 RunEvent envelope."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    seq: int = Field(ge=1)
    timestamp: str
    trace_id: str
    type: EventType
    payload: dict[str, Any]


def utc_now_iso() -> str:
    """Return an RFC 3339 UTC timestamp string."""
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def make_event(
    *,
    run_id: str,
    seq: int,
    trace_id: str,
    event_type: EventType,
    payload: dict[str, Any],
    timestamp: str | None = None,
) -> RunEvent:
    """Construct a validated RunEvent envelope."""
    return RunEvent(
        run_id=run_id,
        seq=seq,
        timestamp=timestamp or utc_now_iso(),
        trace_id=trace_id,
        type=event_type,
        payload=payload,
    )


class CircularChange(BaseModel):
    """Change item returned by C3 GET /v1/changes."""

    model_config = ConfigDict(extra="forbid")

    doc_id: str
    version: str
    supersedes: list[str] = Field(default_factory=list)
    amends: list[str] = Field(default_factory=list)
    repeals: list[str] = Field(default_factory=list)
    effective_from: str
    changed_clause_ids: list[str] = Field(default_factory=list)
    applies_to: list[str] = Field(default_factory=list)
    snapshot_tag: str


class PassageHit(BaseModel):
    """Ranked passage hit returned by C3 search_circulars."""

    model_config = ConfigDict(extra="forbid")

    doc_id: str
    clause_id: str
    span: str
    score: float
    snippet: str
    snapshot_tag: str


class ClauseRecord(BaseModel):
    """Full regulatory clause or tenant document record returned by C3 get_passage."""

    model_config = ConfigDict(extra="forbid")

    doc_id: str
    clause_id: str
    span: str
    snapshot_tag: str
    text: str
    text_sha256: str
    effective_from: str
    applies_to: list[str] = Field(default_factory=list)
    tenant_id: str | None = None
    synthetic: bool = False


class CitationRef(BaseModel):
    """Verbatim supporting citation linked to an obligation or ticket claim."""

    model_config = ConfigDict(extra="forbid")

    doc_id: str
    clause_id: str
    snapshot_tag: str
    span: str
    verbatim_quote: str


class ObligationItem(BaseModel):
    """Single obligation extracted by the quarantined reader (no tool/recipient fields)."""

    model_config = ConfigDict(extra="forbid")

    obligation_id: str
    summary: str
    clause_id: str
    doc_id: str
    span: str
    verbatim_quote: str
    deadline_days: int | None = None
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    action_category: Literal[
        "control_update",
        "policy_revision",
        "regulatory_filing",
        "compliance_notice",
    ] = "control_update"


class QuarantinedExtraction(BaseModel):
    """Structured output of the quarantined reader.

    By construction (extra='forbid' and typed semantic fields only), this schema
    cannot specify tool names, recipients, or cryptographic action hashes.
    """

    model_config = ConfigDict(extra="forbid")

    doc_id: str
    snapshot_tag: str
    applicable: bool
    applicable_entity_classes: list[str] = Field(default_factory=list)
    not_applicable_reason: str | None = None
    effective_from: str
    supersedes_doc_ids: list[str] = Field(default_factory=list)
    obligations: list[ObligationItem] = Field(default_factory=list)


class TenantControl(BaseModel):
    """Trusted internal compliance control from the tenant's catalogue."""

    model_config = ConfigDict(extra="forbid")

    control_id: str
    tenant_id: str
    title: str
    domain: str
    owner_role: str
    approver_role: str
    keywords: list[str] = Field(default_factory=list)


class TenantDirectoryEntry(BaseModel):
    """Trusted role-to-recipient mapping in a tenant directory."""

    model_config = ConfigDict(extra="forbid")

    role: str
    recipient_handle: str
    can_approve: bool = False
    subject_id: str


class TenantProfile(BaseModel):
    """Trusted tenant metadata loaded from the catalogue."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    entity_name: str
    entity_class: str
    regulator: Literal["RBI", "SEBI"]
    controls: list[TenantControl] = Field(default_factory=list)
    directory: list[TenantDirectoryEntry] = Field(default_factory=list)


class ActionPreview(BaseModel):
    """Human-readable preview payload attached to approval.requested."""

    model_config = ConfigDict(extra="forbid")

    system: str
    operation: str
    title: str
    fields: dict[str, Any]


def canonical_action_hash(
    *,
    tenant_id: str,
    tool_name: str,
    preview: ActionPreview | dict[str, Any],
) -> str:
    """Compute canonical SHA-256 write_grant digest for an external write proposal."""
    preview_data = preview.model_dump() if isinstance(preview, BaseModel) else preview
    canonical_obj = {
        "tenant_id": tenant_id,
        "tool_name": tool_name,
        "preview": preview_data,
    }
    encoded = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def deterministic_idempotency_key(*, run_id: str, action_hash: str) -> str:
    """Derive deterministic idempotency key bound to run_id and action_hash."""
    raw = f"{run_id}:{action_hash}".encode()
    return f"idem-{hashlib.sha256(raw).hexdigest()[:24]}"


class ProposedAction(BaseModel):
    """Mapped compliance remediation action proposed for human approval."""

    model_config = ConfigDict(extra="forbid")

    action_id: str
    control_id: str
    owner_role: str
    recipient: str
    tool_name: Literal["create_ticket", "send_notification"]
    risk: Literal["low", "medium", "high", "critical"]
    preview: ActionPreview
    citations: list[CitationRef]
    action_hash: str


class ApprovalDecisionPayload(BaseModel):
    """Resume payload provided after human decision (or timeout/auth guard)."""

    model_config = ConfigDict(extra="forbid")

    approval_id: str
    action_hash: str
    decision: Literal["approved", "rejected", "expired", "unauthorized"]
    approver_sub: str
    reason: str = ""
    receipt_jti: str | None = None
    receipt_token: str | None = None


class ActionWriteResult(BaseModel):
    """Result returned by Actions MCP write execution."""

    model_config = ConfigDict(extra="forbid")

    idempotency_key: str
    approval_id: str
    receipt_jti: str | None = None
    tool_name: str
    ticket_id: str
    status: Literal["ok", "error"]
    replayed: bool = False
    payload: dict[str, Any] = Field(default_factory=dict)


class AssessmentSummary(BaseModel):
    """Final structured compliance assessment artifact."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    tenant_id: str
    snapshot_tag: str
    doc_ids: list[str]
    applicable: bool
    not_applicable_reason: str | None = None
    mapped_control_ids: list[str] = Field(default_factory=list)
    citations: list[CitationRef] = Field(default_factory=list)
    proposed_action_hashes: list[str] = Field(default_factory=list)
    approved_action_hashes: list[str] = Field(default_factory=list)
    rejected_action_hashes: list[str] = Field(default_factory=list)
    ticket_ids: list[str] = Field(default_factory=list)

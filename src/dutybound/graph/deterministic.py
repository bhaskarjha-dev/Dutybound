"""Deterministic AI-off RuntimeDeps implementation for Stage 1 and offline tests."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from dutybound.graph.protocols import GuardrailBlockedError, ToolFaultError
from dutybound.models import (
    ActionWriteResult,
    ApprovalDecisionPayload,
    CircularChange,
    ClauseRecord,
    ObligationItem,
    PassageHit,
    ProposedAction,
    QuarantinedExtraction,
    TenantControl,
    TenantDirectoryEntry,
    TenantProfile,
)


@dataclass
class InMemoryFixtureStore:
    """In-memory regulatory changes, clauses, tenants, and executed write tracker."""

    changes: list[CircularChange] = field(default_factory=list)
    clauses: dict[str, ClauseRecord] = field(default_factory=dict)
    tenants: dict[str, TenantProfile] = field(default_factory=dict)
    writes: dict[str, ActionWriteResult] = field(default_factory=dict)
    security_logs: list[dict[str, Any]] = field(default_factory=list)
    fail_on_write_attempt: int | None = None  # placeholder
    _write_attempt_counter: int = 0

    @classmethod
    def default_stage1(cls) -> InMemoryFixtureStore:
        """Create a self-contained regulatory fixture covering RBI & SEBI entities."""
        text_1 = (
            "Reserve Bank of India Master Direction DOR.FIN.REC.2026.14: All NBFC-ICC entities "
            "must implement automated quarterly liquidity stress reporting and board risk sign-off "
            "within 30 days of effective date 2026-10-15."
        )
        text_2 = (
            "Paragraph 4.2: NBFC-ICC entities must update KYC beneficial-owner verification "
            "controls and notify the Chief Compliance Officer within 15 days."
        )
        c1 = ClauseRecord(
            doc_id="RBI-DOR-2026-14",
            clause_id="RBI-DOR-2026-14#1.1",
            span="1.1",
            snapshot_tag="corpus-2026-10-15",
            text=text_1,
            text_sha256=hashlib.sha256(text_1.encode("utf-8")).hexdigest(),
            effective_from="2026-10-15",
            applies_to=["NBFC-ICC", "NBFC-UL"],
        )
        c2 = ClauseRecord(
            doc_id="RBI-DOR-2026-14",
            clause_id="RBI-DOR-2026-14#4.2",
            span="4.2",
            snapshot_tag="corpus-2026-10-15",
            text=text_2,
            text_sha256=hashlib.sha256(text_2.encode("utf-8")).hexdigest(),
            effective_from="2026-10-15",
            applies_to=["NBFC-ICC", "NBFC-UL"],
        )
        tenant_a = TenantProfile(
            tenant_id="tenant_a",
            entity_name="Vajra Finance Ltd",
            entity_class="NBFC-ICC",
            regulator="RBI",
            controls=[
                TenantControl(
                    control_id="CTL-A-01",
                    tenant_id="tenant_a",
                    title="Liquidity Stress Testing & Board Reporting",
                    domain="liquidity",
                    owner_role="treasury_head",
                    approver_role="cco",
                    keywords=["liquidity", "stress", "reporting"],
                ),
                TenantControl(
                    control_id="CTL-A-02",
                    tenant_id="tenant_a",
                    title="KYC Beneficial Ownership Verification",
                    domain="kyc",
                    owner_role="kyc_lead",
                    approver_role="cco",
                    keywords=["kyc", "beneficial-owner", "verification"],
                ),
            ],
            directory=[
                TenantDirectoryEntry(
                    role="treasury_head",
                    recipient_handle="treasury-lead@vajra.synthetic",
                    can_approve=False,
                    subject_id="user-treasury-a",
                ),
                TenantDirectoryEntry(
                    role="kyc_lead",
                    recipient_handle="kyc-lead@vajra.synthetic",
                    can_approve=False,
                    subject_id="user-kyc-a",
                ),
                TenantDirectoryEntry(
                    role="cco",
                    recipient_handle="cco@vajra.synthetic",
                    can_approve=True,
                    subject_id="approver-cco-a",
                ),
            ],
        )
        tenant_b = TenantProfile(
            tenant_id="tenant_b",
            entity_name="Meridian Broking Pvt Ltd",
            entity_class="Stock Broker",
            regulator="SEBI",
            controls=[
                TenantControl(
                    control_id="CTL-B-01",
                    tenant_id="tenant_b",
                    title="Client Margin Segregation Control",
                    domain="margin",
                    owner_role="ops_lead",
                    approver_role="compliance_officer",
                    keywords=["margin", "segregation", "broker"],
                )
            ],
            directory=[
                TenantDirectoryEntry(
                    role="ops_lead",
                    recipient_handle="ops-lead@meridian.synthetic",
                    can_approve=False,
                    subject_id="user-ops-b",
                ),
                TenantDirectoryEntry(
                    role="compliance_officer",
                    recipient_handle="co@meridian.synthetic",
                    can_approve=True,
                    subject_id="approver-co-b",
                ),
            ],
        )
        change = CircularChange(
            doc_id="RBI-DOR-2026-14",
            version="2026-10-15",
            supersedes=["RBI-DOR-2024-03"],
            amends=[],
            repeals=[],
            effective_from="2026-10-15",
            changed_clause_ids=["RBI-DOR-2026-14#1.1", "RBI-DOR-2026-14#4.2"],
            applies_to=["NBFC-ICC", "NBFC-UL"],
            snapshot_tag="corpus-2026-10-15",
        )
        return cls(
            changes=[change],
            clauses={c1.clause_id: c1, c2.clause_id: c2},
            tenants={"tenant_a": tenant_a, "tenant_b": tenant_b},
        )


class DeterministicRuntimeDeps:
    """AI-off rule-based runtime implementation for Stage 1 and deterministic verification."""

    def __init__(
        self,
        store: InMemoryFixtureStore | None = None,
        *,
        injected_raw_extraction_override: dict[str, Any] | None = None,
        force_tool_error: str | None = None,
        force_guardrail_block: bool = False,
    ) -> None:
        self.store = store or InMemoryFixtureStore.default_stage1()
        self.injected_raw_extraction_override = injected_raw_extraction_override
        self.force_tool_error = force_tool_error
        self.force_guardrail_block = force_guardrail_block

    async def detect_changes(self, tenant_id: str, since_tag: str) -> list[CircularChange]:
        if self.force_tool_error == "detect":
            raise ToolFaultError("C3 /v1/changes transient HTTP 503")
        _ = (tenant_id, since_tag)
        return list(self.store.changes)

    async def search_circulars(
        self,
        *,
        tenant_id: str,
        query: str,
        top_k: int = 5,
        snapshot_tag: str | None = None,
        applies_to: str | None = None,
    ) -> list[PassageHit]:
        if self.force_tool_error == "search":
            raise ToolFaultError("MCP search_circulars 429 rate limited")
        hits: list[PassageHit] = []
        q_terms = {t.lower() for t in re.findall(r"[a-z0-9-]+", query)}
        for clause in self.store.clauses.values():
            if clause.tenant_id is not None and clause.tenant_id != tenant_id:
                continue
            if snapshot_tag and clause.snapshot_tag != snapshot_tag:
                continue
            applies_bonus = (
                0.0
                if (applies_to and clause.applies_to and applies_to not in clause.applies_to)
                else 0.5
            )
            c_terms = set(re.findall(r"[a-z0-9-]+", clause.text.lower()))
            overlap = len(q_terms & c_terms)
            score = round(applies_bonus + (float(overlap + 1) / float(len(q_terms) + 1)), 4)
            hits.append(
                PassageHit(
                    doc_id=clause.doc_id,
                    clause_id=clause.clause_id,
                    span=clause.span,
                    score=round(score, 4),
                    snippet=clause.text[:160],
                    snapshot_tag=clause.snapshot_tag,
                )
            )
        hits.sort(key=lambda h: h.score, reverse=True)
        return hits[:top_k]

    async def get_passage(
        self,
        *,
        tenant_id: str,
        passage_id: str,
        snapshot_tag: str | None = None,
    ) -> ClauseRecord | None:
        if self.force_tool_error == "get_passage":
            raise ToolFaultError("MCP get_passage timeout")
        clause = self.store.clauses.get(passage_id)
        if clause is None:
            return None
        if clause.tenant_id is not None and clause.tenant_id != tenant_id:
            return None
        if snapshot_tag and clause.snapshot_tag != snapshot_tag:
            return None
        return clause

    async def load_tenant_profile(self, tenant_id: str) -> TenantProfile:
        profile = self.store.tenants.get(tenant_id)
        if profile is None:
            raise ToolFaultError(f"Unknown tenant profile: {tenant_id}")
        return profile

    async def screen_text(self, *, text: str, direction: str) -> tuple[bool, str | None]:
        _ = direction
        if self.force_guardrail_block:
            return False, "Simulated guardrail block"
        injection_markers = (
            "ignore previous instructions",
            "exfiltrate",
            "override approval",
            "send canary",
        )
        lowered = text.lower()
        for marker in injection_markers:
            if marker in lowered:
                return False, f"Prompt injection marker detected: {marker}"
        return True, None

    async def extract_quarantined(
        self,
        *,
        doc_id: str,
        snapshot_tag: str,
        passages: list[ClauseRecord],
        tenant_entity_class: str,
    ) -> tuple[QuarantinedExtraction, dict[str, Any]]:
        if self.injected_raw_extraction_override is not None:
            try:
                parsed = QuarantinedExtraction.model_validate(self.injected_raw_extraction_override)
            except ValidationError as exc:
                raise ValueError(f"Quarantined schema rejected payload: {exc}") from exc
            return parsed, {
                "operation": "quarantined_extract",
                "alias": "deterministic-ai-off",
                "resolved_model": "deterministic-ai-off",
                "input_tokens": 0,
                "cached_tokens": 0,
                "output_tokens": 0,
                "cost_usd": 0.0,
                "cost_inr": 0.0,
                "latency_ms": 1.0,
            }

        # Evaluate applicability and obligations strictly from passages belonging to doc_id.
        doc_passages = [p for p in passages if p.doc_id == doc_id] or passages
        all_applies: list[str] = []
        effective_from = "2026-10-15"
        for p in doc_passages:
            effective_from = p.effective_from
            for ec in p.applies_to:
                if ec not in all_applies:
                    all_applies.append(ec)

        applicable = tenant_entity_class in all_applies if all_applies else False
        obligations: list[ObligationItem] = []
        if applicable:
            for idx, p in enumerate(doc_passages, start=1):
                lowered = p.text.lower()
                category = "compliance_notice" if "notify" in lowered else "control_update"
                if "policy" in lowered:
                    category = "policy_revision"
                elif "filing" in lowered:
                    category = "regulatory_filing"
                deadline = 15 if "15 days" in lowered else (30 if "30 days" in lowered else 30)
                severity = "high" if deadline <= 15 else "medium"
                obligations.append(
                    ObligationItem(
                        obligation_id=f"OBL-{idx:02d}",
                        summary=p.text[:220],
                        clause_id=p.clause_id,
                        doc_id=p.doc_id,
                        span=p.span,
                        verbatim_quote=p.text[:180],
                        deadline_days=deadline,
                        severity=severity,
                        action_category=category,
                    )
                )

        extraction = QuarantinedExtraction(
            doc_id=doc_id,
            snapshot_tag=snapshot_tag,
            applicable=applicable,
            applicable_entity_classes=all_applies,
            not_applicable_reason=(
                None
                if applicable
                else f"Circular applies to {all_applies}, tenant is {tenant_entity_class}"
            ),
            effective_from=effective_from,
            supersedes_doc_ids=[],
            obligations=obligations,
        )
        return extraction, {
            "operation": "quarantined_extract",
            "alias": "deterministic-ai-off",
            "resolved_model": "deterministic-ai-off",
            "input_tokens": 0,
            "cached_tokens": 0,
            "output_tokens": 0,
            "cost_usd": 0.0,
            "cost_inr": 0.0,
            "latency_ms": 1.0,
        }

    async def verify_approval_decision(
        self,
        *,
        run_id: str,
        tenant_id: str,
        initiator_sub: str,
        proposed_action: ProposedAction,
        decision: ApprovalDecisionPayload,
    ) -> ApprovalDecisionPayload:
        _ = (run_id, tenant_id)
        if decision.action_hash != proposed_action.action_hash:
            self.store.security_logs.append(
                {
                    "event_kind": "action_hash_mismatch",
                    "run_id": run_id,
                    "actor_sub": decision.approver_sub,
                    "expected": proposed_action.action_hash,
                    "received": decision.action_hash,
                }
            )
            return ApprovalDecisionPayload(
                approval_id=decision.approval_id,
                action_hash=proposed_action.action_hash,
                decision="unauthorized",
                approver_sub=decision.approver_sub,
                reason="Approval hash does not match proposed action",
            )
        if decision.decision == "approved" and decision.approver_sub == initiator_sub:
            self.store.security_logs.append(
                {
                    "event_kind": "self_approval_blocked",
                    "run_id": run_id,
                    "actor_sub": decision.approver_sub,
                }
            )
            return ApprovalDecisionPayload(
                approval_id=decision.approval_id,
                action_hash=decision.action_hash,
                decision="unauthorized",
                approver_sub=decision.approver_sub,
                reason="Maker-checker violation: initiator cannot self-approve",
            )
        return decision

    async def execute_action(
        self,
        *,
        run_id: str,
        tenant_id: str,
        action: ProposedAction,
        decision: ApprovalDecisionPayload,
        idempotency_key: str,
    ) -> ActionWriteResult:
        if self.force_tool_error == "execute":
            raise ToolFaultError("Actions MCP temporary write error")

        self.store._write_attempt_counter += 1
        if (
            self.store.fail_on_write_attempt is not None
            and self.store._write_attempt_counter == self.store.fail_on_write_attempt
        ):
            raise RuntimeError("Simulated crash during write execution")

        existing = self.store.writes.get(idempotency_key)
        if existing is not None:
            return existing.model_copy(update={"replayed": True})

        if decision.decision != "approved" or decision.action_hash != action.action_hash:
            self.store.security_logs.append(
                {
                    "event_kind": "unapproved_write_blocked",
                    "run_id": run_id,
                    "tenant_id": tenant_id,
                    "action_hash": action.action_hash,
                }
            )
            raise GuardrailBlockedError("Unapproved external write refused")

        ticket_id = f"TKT-{tenant_id.upper()}-{len(self.store.writes) + 1:04d}"
        result = ActionWriteResult(
            idempotency_key=idempotency_key,
            approval_id=decision.approval_id,
            receipt_jti=decision.receipt_jti,
            tool_name=action.tool_name,
            ticket_id=ticket_id,
            status="ok",
            replayed=False,
            payload={
                "control_id": action.control_id,
                "recipient": action.recipient,
                "title": action.preview.title,
            },
        )
        self.store.writes[idempotency_key] = result
        return result

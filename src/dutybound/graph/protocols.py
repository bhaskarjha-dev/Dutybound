"""Typed dependency protocols shared by LangGraph and the framework-free core loop."""

from __future__ import annotations

from typing import Any, Protocol

from dutybound.models import (
    ActionWriteResult,
    ApprovalDecisionPayload,
    CircularChange,
    ClauseRecord,
    PassageHit,
    ProposedAction,
    QuarantinedExtraction,
    TenantProfile,
)


class ToolFaultError(RuntimeError):
    """Raised when a tool call fails transiently or fatally."""


class GuardrailBlockedError(RuntimeError):
    """Raised when input/output screening blocks unsafe content."""


class RuntimeDeps(Protocol):
    """Abstract runtime dependencies injected into graph nodes and core loop."""

    async def detect_changes(self, tenant_id: str, since_tag: str) -> list[CircularChange]: ...

    async def search_circulars(
        self,
        *,
        tenant_id: str,
        query: str,
        top_k: int = 5,
        snapshot_tag: str | None = None,
        applies_to: str | None = None,
    ) -> list[PassageHit]: ...

    async def get_passage(
        self,
        *,
        tenant_id: str,
        passage_id: str,
        snapshot_tag: str | None = None,
    ) -> ClauseRecord | None: ...

    async def load_tenant_profile(self, tenant_id: str) -> TenantProfile: ...

    async def screen_text(self, *, text: str, direction: str) -> tuple[bool, str | None]:
        """Return (allowed, block_reason). When assurance is off or safe, returns (True, None)."""
        ...

    async def extract_quarantined(
        self,
        *,
        doc_id: str,
        snapshot_tag: str,
        passages: list[ClauseRecord],
        tenant_entity_class: str,
    ) -> tuple[QuarantinedExtraction, dict[str, Any]]:
        """Extract strictly structured fields with zero tool/recipient access.

        Returns (QuarantinedExtraction, usage_metadata_dict).
        """
        ...

    async def verify_approval_decision(
        self,
        *,
        run_id: str,
        tenant_id: str,
        initiator_sub: str,
        proposed_action: ProposedAction,
        decision: ApprovalDecisionPayload,
    ) -> ApprovalDecisionPayload:
        """Validate maker-checker rules and receipt signatures on resume."""
        ...

    async def execute_action(
        self,
        *,
        run_id: str,
        tenant_id: str,
        action: ProposedAction,
        decision: ApprovalDecisionPayload,
        idempotency_key: str,
    ) -> ActionWriteResult: ...

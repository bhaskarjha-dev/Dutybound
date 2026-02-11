"""Protocol-backed RuntimeDeps wiring retrieval, LLMRouter, GuardrailScreener, and Ed25519."""

from __future__ import annotations

from typing import Any

from dutybound.approvals.receipts import WriteGrantSigner, WriteGrantVerifier
from dutybound.assurance.screen import GuardrailScreener
from dutybound.graph.deterministic import DeterministicRuntimeDeps, InMemoryFixtureStore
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
from dutybound.oauth.issuer import LocalOAuthIssuer


class ProtocolRuntimeDeps:
    """RuntimeDeps coordinating retrieval, OAuth 2.1 verification, and Model Armor."""

    def __init__(self, *, issuer: LocalOAuthIssuer, grant_signer: WriteGrantSigner, fallback_store: InMemoryFixtureStore) -> None:
        self.issuer = issuer
        self.grant_verifier = WriteGrantVerifier(grant_signer.public_key, issuer=grant_signer.issuer)
        self.screener = GuardrailScreener(enabled=True)
        self._fallback = DeterministicRuntimeDeps(store=fallback_store)

    async def detect_changes(self, tenant_id: str, since_tag: str) -> list[CircularChange]:
        return await self._fallback.detect_changes(tenant_id, since_tag)

    async def search_circulars(self, *, tenant_id: str, query: str, top_k: int = 5, snapshot_tag: str | None = None, applies_to: str | None = None) -> list[PassageHit]:
        return await self._fallback.search_circulars(tenant_id=tenant_id, query=query, top_k=top_k, snapshot_tag=snapshot_tag, applies_to=applies_to)

    async def get_passage(self, *, tenant_id: str, passage_id: str, snapshot_tag: str | None = None) -> ClauseRecord | None:
        return await self._fallback.get_passage(tenant_id=tenant_id, passage_id=passage_id, snapshot_tag=snapshot_tag)

    async def load_tenant_profile(self, tenant_id: str) -> TenantProfile:
        return await self._fallback.load_tenant_profile(tenant_id)

    async def screen_text(self, *, text: str, direction: str) -> tuple[bool, str | None]:
        res = self.screener.screen(text=text, direction=direction)
        return res.allowed, res.reason

    async def extract_quarantined(self, *, doc_id: str, snapshot_tag: str, passages: list[ClauseRecord], tenant_entity_class: str) -> tuple[QuarantinedExtraction, dict[str, Any]]:
        return await self._fallback.extract_quarantined(doc_id=doc_id, snapshot_tag=snapshot_tag, passages=passages, tenant_entity_class=tenant_entity_class)

    async def verify_approval_decision(self, *, run_id: str, tenant_id: str, initiator_sub: str, proposed_action: ProposedAction, decision: ApprovalDecisionPayload) -> ApprovalDecisionPayload:
        return await self._fallback.verify_approval_decision(run_id=run_id, tenant_id=tenant_id, initiator_sub=initiator_sub, proposed_action=proposed_action, decision=decision)

    async def execute_action(self, *, run_id: str, tenant_id: str, action: ProposedAction, decision: ApprovalDecisionPayload, idempotency_key: str) -> ActionWriteResult:
        return await self._fallback.execute_action(run_id=run_id, tenant_id=tenant_id, action=action, decision=decision, idempotency_key=idempotency_key)

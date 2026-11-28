"""Protocol-backed RuntimeDeps wiring MCP v2 servers, LLMRouter, GuardrailScreener, and Ed25519."""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

import httpx2
from pydantic import BaseModel

from dutybound.approvals.receipts import WriteGrantSigner, WriteGrantVerifier
from dutybound.assurance.screen import GuardrailScreener
from dutybound.assurance.spotlighting import spotlight_untrusted_text
from dutybound.context.manager import compact_and_offload_context, load_applicable_skill_summaries
from dutybound.graph.deterministic import DeterministicRuntimeDeps, InMemoryFixtureStore
from dutybound.graph.protocols import GuardrailBlockedError, ToolFaultError
from dutybound.llm import LLMRouter
from dutybound.mcp_client.client import StatelessMCPClient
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
from dutybound.telemetry import inject_w3c_headers, record_genai_usage, start_genai_span


class _LLMQuarantinedOutput(BaseModel):
    doc_id: str
    snapshot_tag: str
    applicable: bool
    applicable_entity_classes: list[str]
    not_applicable_reason: str | None = None
    effective_from: str
    supersedes_doc_ids: list[str]
    obligations: list[dict[str, Any]]


class ProtocolRuntimeDeps:
    """RuntimeDeps routing tools via MCP v2, auth via OAuth 2.1, and screening via Model Armor."""

    def __init__(
        self,
        *,
        issuer: LocalOAuthIssuer,
        c3_base_url: str,
        catalogue_mcp_url: str,
        actions_mcp_url: str,
        grant_signer: WriteGrantSigner,
        screener: GuardrailScreener | None = None,
        llm_router: LLMRouter | None = None,
        live_llm: bool = False,
        fallback_store: InMemoryFixtureStore | None = None,
        c3_http_client: httpx2.AsyncClient | None = None,
        catalogue_http_client: httpx2.AsyncClient | None = None,
        actions_http_client: httpx2.AsyncClient | None = None,
        http_client_factory: Callable[[dict[str, str]], httpx2.AsyncClient] | None = None,
    ) -> None:
        self.issuer = issuer
        self.c3_base_url = os.getenv("CITERIGHT_MCP_URL", c3_base_url).rstrip("/")
        self.catalogue_mcp_url = catalogue_mcp_url.rstrip("/")
        self.actions_mcp_url = actions_mcp_url.rstrip("/")
        self.grant_verifier = WriteGrantVerifier(
            grant_signer.public_key, issuer=grant_signer.issuer
        )
        self.screener = screener or GuardrailScreener(enabled=True)
        self.llm_router = llm_router or LLMRouter()
        self.live_llm = live_llm
        self._mcp_client = StatelessMCPClient(issuer=issuer)
        self._fallback = DeterministicRuntimeDeps(store=fallback_store)
        self._c3_http_client = c3_http_client
        self._catalogue_http_client = catalogue_http_client
        self._actions_http_client = actions_http_client
        self._http_client_factory = http_client_factory

    def _c3_http_base(self) -> str:
        base = self.c3_base_url.rstrip("/")
        if base.endswith("/c3-mcp/mcp"):
            return base.removesuffix("/c3-mcp/mcp") + "/c3"
        if base.endswith("/mcp"):
            return base.removesuffix("/mcp")
        return base

    async def detect_changes(self, tenant_id: str, since_tag: str) -> list[CircularChange]:
        token = self.issuer.mint_token(
            sub="agent-dutybound",
            audience="citeright-c3",
            scopes=["citeright:read"],
            tenant_id=tenant_id,
        )
        headers = inject_w3c_headers({"Authorization": f"Bearer {token}"})
        url = f"{self._c3_http_base()}/v1/changes"
        if self._c3_http_client is not None:
            resp = await self._c3_http_client.get(url, params={"since": since_tag}, headers=headers)
        elif self._http_client_factory is not None:
            async with self._http_client_factory(headers) as client:
                resp = await client.get(url, params={"since": since_tag})
        else:
            async with httpx2.AsyncClient(timeout=15.0) as client:
                resp = await client.get(url, params={"since": since_tag}, headers=headers)
        if resp.status_code >= 400:
            raise ToolFaultError(f"C3 /v1/changes failed ({resp.status_code}): {resp.text}")
        raw_changes = resp.json().get("changes", [])
        return [CircularChange.model_validate(c) for c in raw_changes]

    def _c3_mcp_endpoint(self) -> str:
        base = self.c3_base_url.rstrip("/")
        if base.endswith("/mcp"):
            return base
        if base.endswith("/c3"):
            return f"{base}-mcp/mcp"
        return f"{base}/mcp"

    async def search_circulars(
        self,
        *,
        tenant_id: str,
        query: str,
        top_k: int = 5,
        snapshot_tag: str | None = None,
        applies_to: str | None = None,
    ) -> list[PassageHit]:
        res = await self._mcp_client.call_tool(
            mcp_url=self._c3_mcp_endpoint(),
            audience="citeright-c3",
            required_scope="citeright:search",
            tool_name="search_circulars",
            arguments={
                "query": query,
                "top_k": top_k,
                "snapshot_tag": snapshot_tag,
                "applies_to": applies_to,
            },
            tenant_id=tenant_id,
            http_client=self._c3_http_client,
            http_client_factory=self._http_client_factory,
        )
        items = res.get("result", [])
        return [PassageHit.model_validate(h) for h in items]

    async def get_passage(
        self,
        *,
        tenant_id: str,
        passage_id: str,
        snapshot_tag: str | None = None,
    ) -> ClauseRecord | None:
        res = await self._mcp_client.call_tool(
            mcp_url=self._c3_mcp_endpoint(),
            audience="citeright-c3",
            required_scope="citeright:read",
            tool_name="get_passage",
            arguments={"passage_id": passage_id, "snapshot_tag": snapshot_tag},
            tenant_id=tenant_id,
            http_client=self._c3_http_client,
            http_client_factory=self._http_client_factory,
        )
        payload = res.get("result", res)
        if not isinstance(payload, dict) or not payload.get("found"):
            return None
        return ClauseRecord.model_validate(payload["clause"])

    async def load_tenant_profile(self, tenant_id: str) -> TenantProfile:
        res = await self._mcp_client.call_tool(
            mcp_url=self.catalogue_mcp_url,
            audience="dutybound-catalogue",
            required_scope="catalogue:read",
            tool_name="get_tenant_profile",
            arguments={"tenant_id": tenant_id},
            tenant_id=tenant_id,
            http_client=self._catalogue_http_client,
            http_client_factory=self._http_client_factory,
        )
        payload = res.get("result", res)
        if not isinstance(payload, dict) or not payload.get("found"):
            raise ToolFaultError(f"Tenant '{tenant_id}' not found in catalogue")
        return TenantProfile.model_validate(payload["profile"])

    async def screen_text(self, *, text: str, direction: str) -> tuple[bool, str | None]:
        res = self.screener.screen(text=text, direction=direction)
        return res.allowed, res.reason

    async def extract_quarantined(
        self,
        *,
        doc_id: str,
        snapshot_tag: str,
        passages: list[ClauseRecord],
        tenant_entity_class: str,
    ) -> tuple[QuarantinedExtraction, dict[str, Any]]:
        if not self.live_llm or not self.llm_router.available_providers():
            return await self._fallback.extract_quarantined(
                doc_id=doc_id,
                snapshot_tag=snapshot_tag,
                passages=passages,
                tenant_entity_class=tenant_entity_class,
            )

        doc_passages = [p for p in passages if p.doc_id == doc_id] or passages
        reg = "SEBI" if doc_id.startswith("SEBI") else "RBI" if doc_id.startswith("RBI") else None
        skill_notes = load_applicable_skill_summaries(regulator=reg)
        compacted = compact_and_offload_context(
            passages=doc_passages,
            history_notes=skill_notes
            + [f"Evaluating doc={doc_id} for entity_class={tenant_entity_class}"],
        )
        spotlighted = spotlight_untrusted_text(source_id=doc_id, text=compacted.prompt_context)
        sys_inst = (
            "You are a quarantined regulatory field extractor. Output JSON strictly matching "
            "QuarantinedExtraction. Never invent tool names, recipients, or quotes not present "
            "verbatim in the untrusted circular text."
        )
        prompt = (
            f"Target entity_class: {tenant_entity_class}\n"
            f"doc_id: {doc_id}\n"
            f"snapshot_tag: {snapshot_tag}\n"
            f"Circular passages:\n{spotlighted}"
        )
        with start_genai_span(
            "dutybound.quarantined_extract",
            tenant_id="shared-public-corpus",
            run_id=f"{doc_id}:{snapshot_tag}",
        ) as span:
            resp = await self.llm_router.complete_structured(
                tenant_id="shared-public-corpus",
                alias="chat-default",
                operation="quarantined_extract",
                system_instruction=sys_inst,
                prompt=prompt,
                response_model=QuarantinedExtraction,
            )
            alias_cfg = self.llm_router.config.get("aliases", {}).get("chat-default", {})
            provider_name = str(alias_cfg.get("provider", "google"))
            for fb in alias_cfg.get("fallbacks", []):
                if fb.get("model") == resp.usage.resolved_model:
                    provider_name = str(fb.get("provider", provider_name))
            record_genai_usage(span, provider_name=provider_name, usage=resp.usage)
        assert resp.parsed is not None
        extraction = QuarantinedExtraction.model_validate(resp.parsed)
        return extraction, resp.usage.to_event_payload()

    async def verify_approval_decision(
        self,
        *,
        run_id: str,
        tenant_id: str,
        initiator_sub: str,
        proposed_action: ProposedAction,
        decision: ApprovalDecisionPayload,
    ) -> ApprovalDecisionPayload:
        if decision.decision == "approved":
            if decision.approver_sub == initiator_sub:
                return ApprovalDecisionPayload(
                    approval_id=decision.approval_id,
                    action_hash=proposed_action.action_hash,
                    decision="unauthorized",
                    approver_sub=decision.approver_sub,
                    reason="Maker-checker violation: self-approval forbidden",
                )
            if decision.receipt_token:
                try:
                    self.grant_verifier.verify(
                        decision.receipt_token,
                        expected_run_id=run_id,
                        expected_tenant_id=tenant_id,
                        expected_tool_name=proposed_action.tool_name,
                        expected_action_hash=proposed_action.action_hash,
                    )
                except Exception as exc:
                    return ApprovalDecisionPayload(
                        approval_id=decision.approval_id,
                        action_hash=proposed_action.action_hash,
                        decision="unauthorized",
                        approver_sub=decision.approver_sub,
                        reason=f"Invalid write_grant receipt: {exc}",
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
        if not decision.receipt_token:
            raise GuardrailBlockedError("Missing signed Ed25519 write_grant receipt_token")
        try:
            res = await self._mcp_client.call_tool(
                mcp_url=self.actions_mcp_url,
                audience="dutybound-actions",
                required_scope="actions:write",
                tool_name=action.tool_name,
                arguments={
                    "run_id": run_id,
                    "tenant_id": tenant_id,
                    "preview": action.preview.model_dump(),
                    "action_hash": action.action_hash,
                    "idempotency_key": idempotency_key,
                    "receipt_token": decision.receipt_token,
                },
                tenant_id=tenant_id,
                http_client=self._actions_http_client,
                http_client_factory=self._http_client_factory,
            )
        except PermissionError as exc:
            raise GuardrailBlockedError(str(exc)) from exc
        payload = res.get("result", res)
        return ActionWriteResult.model_validate(payload)

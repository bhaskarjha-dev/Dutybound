"""Embedded C3 CiteRight-compatible HTTP + MCP v2 (2026-07-28) regulatory retrieval server."""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from mcp.server import MCPServer
from mcp.server.auth.settings import AuthSettings
from pydantic import AnyHttpUrl

from dutybound.data.seed import load_corpus
from dutybound.models import CircularChange, ClauseRecord, PassageHit
from dutybound.oauth.issuer import OAuthTokenVerifier
from dutybound.servers.auth_bridge import (
    DutyboundMCPTokenVerifier,
    caller_tenant_claim,
    require_tool_scope,
)


class RegulatoryRetrievalBackend:
    """In-memory C3 regulatory index supporting snapshot pinning and effective-date supersession."""

    def __init__(
        self,
        *,
        clauses: list[ClauseRecord] | None = None,
        changes: list[CircularChange] | None = None,
    ) -> None:
        if clauses is None or changes is None:
            loaded_clauses, loaded_changes = load_corpus()
            self.clauses = clauses if clauses is not None else loaded_clauses
            self.changes = changes if changes is not None else loaded_changes
        else:
            self.clauses = clauses
            self.changes = changes
        self._superseded_docs_by_date: dict[str, str] = {}
        for ch in self.changes:
            for sup in ch.supersedes:
                self._superseded_docs_by_date[sup] = ch.effective_from

    def _is_superseded_as_of(self, doc_id: str, as_of: str | None) -> bool:
        if as_of is None:
            return False
        sup_date = self._superseded_docs_by_date.get(doc_id)
        return sup_date is not None and as_of >= sup_date

    def get_changes(self, since: str | None = None) -> list[CircularChange]:
        if not since:
            return list(self.changes)
        return [ch for ch in self.changes if ch.effective_from >= since or ch.snapshot_tag >= since]

    def search_circulars(
        self,
        *,
        query: str,
        top_k: int = 5,
        as_of: str | None = None,
        snapshot_tag: str | None = None,
        applies_to: str | None = None,
        caller_tenant: str | None = None,
    ) -> list[PassageHit]:
        q_terms = {t.lower() for t in re.findall(r"[a-z0-9-]+", query)}
        scored: list[PassageHit] = []
        for cl in self.clauses:
            if cl.tenant_id is not None and cl.tenant_id != caller_tenant:
                continue
            if snapshot_tag and cl.snapshot_tag != snapshot_tag:
                continue
            if as_of and cl.effective_from > as_of:
                continue
            if self._is_superseded_as_of(cl.doc_id, as_of):
                continue
            if applies_to and cl.applies_to and applies_to not in cl.applies_to:
                base_bonus = 0.0
            else:
                base_bonus = 0.5
            c_terms = set(re.findall(r"[a-z0-9-]+", cl.text.lower()))
            overlap = len(q_terms & c_terms)
            score = round(base_bonus + (overlap / max(1, len(q_terms))), 4)
            scored.append(
                PassageHit(
                    doc_id=cl.doc_id,
                    clause_id=cl.clause_id,
                    span=cl.span,
                    score=score,
                    snippet=cl.text[:160],
                    snapshot_tag=cl.snapshot_tag,
                )
            )
        scored.sort(key=lambda h: h.score, reverse=True)
        return scored[:top_k]

    def get_passage(
        self,
        *,
        passage_id: str,
        as_of: str | None = None,
        snapshot_tag: str | None = None,
        caller_tenant: str | None = None,
    ) -> ClauseRecord | None:
        for cl in self.clauses:
            if cl.clause_id != passage_id:
                continue
            if snapshot_tag and cl.snapshot_tag != snapshot_tag:
                continue
            if cl.tenant_id is not None and cl.tenant_id != caller_tenant:
                # Non-existence oracle protection: answer not found on ACL deny
                return None
            if as_of and (cl.effective_from > as_of or self._is_superseded_as_of(cl.doc_id, as_of)):
                return None
            return cl
        return None


def build_c3_mcp_server(
    *,
    backend: RegulatoryRetrievalBackend,
    verifier: OAuthTokenVerifier,
    issuer_url: str,
    resource_url: str,
) -> MCPServer:
    """Create stateless Streamable HTTP MCP v2 server with strictly 2 read-only tools."""
    mcp = MCPServer(
        name="citeright-c3",
        version="2026-07-28",
        token_verifier=DutyboundMCPTokenVerifier(verifier, resource_url=resource_url),
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(issuer_url),
            resource_server_url=AnyHttpUrl(resource_url),
            required_scopes=[],
            validate_token_resource=True,
        ),
    )

    @mcp.tool(
        name="search_circulars",
        description="Search RBI and SEBI regulatory circular clauses (read-only).",
    )
    def search_circulars(
        query: str,
        top_k: int = 5,
        as_of: str | None = None,
        snapshot_tag: str | None = None,
        applies_to: str | None = None,
    ) -> list[dict[str, Any]]:
        tok = require_tool_scope("citeright:search")
        hits = backend.search_circulars(
            query=query,
            top_k=top_k,
            as_of=as_of,
            snapshot_tag=snapshot_tag,
            applies_to=applies_to,
            caller_tenant=caller_tenant_claim(tok),
        )
        return [h.model_dump() for h in hits]

    @mcp.tool(
        name="get_passage",
        description="Retrieve a specific clause record by passage_id (read-only).",
    )
    def get_passage(
        passage_id: str,
        as_of: str | None = None,
        snapshot_tag: str | None = None,
    ) -> dict[str, Any]:
        tok = require_tool_scope("citeright:read")
        rec = backend.get_passage(
            passage_id=passage_id,
            as_of=as_of,
            snapshot_tag=snapshot_tag,
            caller_tenant=caller_tenant_claim(tok),
        )
        if rec is None:
            return {"found": False, "message": "not found"}
        return {"found": True, "clause": rec.model_dump()}

    return mcp


def build_c3_http_router(
    *,
    backend: RegulatoryRetrievalBackend,
    verifier: OAuthTokenVerifier,
    resource_url: str,
) -> APIRouter:
    """Expose C3 HTTP GET /v1/changes and RFC 9728 protected-resource metadata."""
    router = APIRouter()

    @router.get("/v1/changes")
    async def get_changes(request: Request, since: str | None = None) -> dict[str, Any]:
        try:
            verifier.verify_request(request, required_scope="citeright:read")
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        changes = backend.get_changes(since=since)
        return {"changes": [c.model_dump() for c in changes]}

    @router.get("/.well-known/oauth-protected-resource")
    async def protected_resource_meta() -> dict[str, Any]:
        return verifier.protected_resource_metadata(
            resource_url=resource_url,
            scopes=["citeright:search", "citeright:read"],
        )

    return router

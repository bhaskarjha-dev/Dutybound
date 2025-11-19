"""Embedded C3 CiteRight-compatible HTTP + MCP (2024-11-05) regulatory retrieval server."""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from dutybound.data.seed import load_corpus
from dutybound.models import CircularChange, ClauseRecord, PassageHit
from dutybound.oauth.issuer import OAuthTokenVerifier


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


def build_c3_http_router(*, backend: RegulatoryRetrievalBackend) -> APIRouter:
    """Expose C3 HTTP GET /v1/changes and search endpoints (2024-11-05 spec)."""
    router = APIRouter()

    @router.get("/v1/changes")
    async def get_changes(since: str | None = None) -> dict[str, Any]:
        return {"changes": [c.model_dump() for c in backend.get_changes(since=since)]}

    @router.get("/v1/search")
    async def search(query: str, top_k: int = 5) -> dict[str, Any]:
        return {"hits": [h.model_dump() for h in backend.search_circulars(query=query, top_k=top_k)]}

    return router

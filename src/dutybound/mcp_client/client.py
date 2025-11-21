"""CiteRight HTTP/SSE MCP retrieval client on the 2024-11-05 specification."""

from __future__ import annotations

from typing import Any

import httpx

from dutybound.models import CircularChange, ClauseRecord, PassageHit


class CiteRightMCPClient:
    """Client for CiteRight regulatory retrieval endpoints (2024-11-05)."""

    def __init__(self, *, base_url: str, timeout_s: float = 15.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s

    async def get_changes(self, since: str | None = None) -> list[CircularChange]:
        async with httpx.AsyncClient(timeout=self.timeout_s) as client:
            resp = await client.get(f"{self.base_url}/v1/changes", params={"since": since})
            resp.raise_for_status()
            return [CircularChange.model_validate(c) for c in resp.json().get("changes", [])]

    async def search_circulars(self, *, query: str, top_k: int = 5) -> list[PassageHit]:
        async with httpx.AsyncClient(timeout=self.timeout_s) as client:
            resp = await client.get(f"{self.base_url}/v1/search", params={"query": query, "top_k": top_k})
            resp.raise_for_status()
            return [PassageHit.model_validate(h) for h in resp.json().get("hits", [])]

    async def get_passage(self, *, passage_id: str) -> ClauseRecord | None:
        async with httpx.AsyncClient(timeout=self.timeout_s) as client:
            resp = await client.get(f"{self.base_url}/v1/passages/{passage_id}")
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()
            return ClauseRecord.model_validate(data["clause"]) if data.get("found") else None

"""Official MCP v2 stateless Streamable HTTP client with 1-scope-per-tool OAuth tokens."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx2
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from dutybound.oauth.issuer import LocalOAuthIssuer
from dutybound.telemetry import inject_w3c_headers


class StatelessMCPClient:
    """Stateless Streamable HTTP MCP v2 client (zero Roots/Sampling/Logging/HTTP+SSE)."""

    def __init__(
        self,
        *,
        issuer: LocalOAuthIssuer,
        subject: str = "agent-dutybound",
    ) -> None:
        self.issuer = issuer
        self.subject = subject

    async def call_tool(
        self,
        *,
        mcp_url: str,
        audience: str,
        required_scope: str,
        tool_name: str,
        arguments: dict[str, Any],
        tenant_id: str | None = None,
        http_client: httpx2.AsyncClient | None = None,
        http_client_factory: Callable[[dict[str, str]], httpx2.AsyncClient] | None = None,
    ) -> dict[str, Any]:
        """Mint an audience-bound single-scope token and execute one stateless MCP v2 tool call."""
        token = self.issuer.mint_token(
            sub=self.subject,
            audience=audience,
            scopes=[required_scope],
            tenant_id=tenant_id,
        )
        headers = inject_w3c_headers({"Authorization": f"Bearer {token}"})

        owns_client = http_client is None
        if http_client is not None:
            client = http_client
            client.headers.update(headers)
        elif http_client_factory is not None:
            client = http_client_factory(headers)
            owns_client = True
        else:
            client = httpx2.AsyncClient(headers=headers, timeout=20.0)
            owns_client = True

        err_msg: str | None = None
        parsed_result: dict[str, Any] | None = None
        try:
            async with (
                streamable_http_client(mcp_url, http_client=client) as (read_s, write_s),
                ClientSession(read_s, write_s) as session,
            ):
                await session.initialize()
                result = await session.call_tool(tool_name, arguments=arguments)
                if result.is_error:
                    msg = " ".join(getattr(c, "text", str(c)) for c in (result.content or []))
                    err_msg = msg or f"MCP tool {tool_name} failed"
                elif result.structured_content is not None:
                    sc = result.structured_content
                    if isinstance(sc, dict) and "result" in sc and len(sc) == 1:
                        parsed_result = {"result": sc["result"]}
                    else:
                        parsed_result = dict(sc)
                else:
                    texts = [getattr(c, "text", "") for c in (result.content or [])]
                    joined = "".join(texts).strip()
                    if joined.startswith("{") or joined.startswith("["):
                        parsed_result = {"result": json.loads(joined)}
                    else:
                        parsed_result = {"result": joined}
        finally:
            if owns_client:
                await client.aclose()

        if err_msg is not None:
            raise PermissionError(err_msg)
        assert parsed_result is not None
        return parsed_result

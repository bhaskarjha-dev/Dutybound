"""Read-only Catalogue MCP v2 server for trusted tenant controls, policies, and directory."""

from __future__ import annotations

from typing import Any

from mcp.server import MCPServer
from mcp.server.auth.settings import AuthSettings
from pydantic import AnyHttpUrl

from dutybound.data.seed import load_tenants
from dutybound.models import TenantProfile
from dutybound.oauth.issuer import OAuthTokenVerifier
from dutybound.servers.auth_bridge import (
    DutyboundMCPTokenVerifier,
    caller_tenant_claim,
    require_tool_scope,
)


def build_catalogue_mcp_server(
    *,
    tenants: dict[str, TenantProfile] | None = None,
    verifier: OAuthTokenVerifier,
    issuer_url: str,
    resource_url: str,
) -> MCPServer:
    """Create stateless Streamable HTTP MCP v2 server exposing trusted tenant catalogues."""
    tenant_map = tenants if tenants is not None else load_tenants()
    mcp = MCPServer(
        name="dutybound-catalogue",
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
        name="get_tenant_profile",
        description="Read trusted internal controls and directory for a regulated tenant.",
    )
    def get_tenant_profile(tenant_id: str) -> dict[str, Any]:
        tok = require_tool_scope("catalogue:read")
        claim_tid = caller_tenant_claim(tok)
        if claim_tid is not None and claim_tid != tenant_id:
            return {"found": False, "message": "not found"}
        profile = tenant_map.get(tenant_id)
        if profile is None:
            return {"found": False, "message": "not found"}
        return {"found": True, "profile": profile.model_dump()}

    return mcp

"""Bridge between Dutybound OAuth 2.1 tokens and MCP v2 SDK TokenVerifier."""

from __future__ import annotations

from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier

from dutybound.oauth.issuer import OAuthTokenVerifier


class DutyboundMCPTokenVerifier(TokenVerifier):
    """MCP v2 TokenVerifier validating issuer, signature, and RFC 8707 audience."""

    def __init__(self, verifier: OAuthTokenVerifier, resource_url: str) -> None:
        self.verifier = verifier
        self.resource_url = resource_url

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            import jwt

            claims = jwt.decode(
                token,
                self.verifier.public_key,
                algorithms=["EdDSA"],
                audience=self.verifier.expected_audience,
                issuer=self.verifier.issuer_url,
            )
        except Exception:
            return None

        scopes = [s for s in str(claims.get("scope", "")).split() if s]
        return AccessToken(
            token=token,
            client_id=str(claims.get("sub", "unknown")),
            scopes=scopes,
            expires_at=int(claims["exp"]) if "exp" in claims else None,
            resource=self.resource_url,
            subject=str(claims.get("sub", "unknown")),
            claims=dict(claims),
        )


def require_tool_scope(required_scope: str) -> AccessToken:
    """Enforce strict 1-scope-per-tool inside an @mcp.tool() handler."""
    tok = get_access_token()
    if tok is None:
        raise PermissionError(f"Unauthenticated MCP call; scope '{required_scope}' required")
    if required_scope not in tok.scopes:
        raise PermissionError(
            f"Forbidden: token lacks required tool scope '{required_scope}' (has {tok.scopes})"
        )
    return tok


def caller_tenant_claim(tok: AccessToken) -> str | None:
    claims: dict[str, Any] = tok.claims or {}
    raw = claims.get("tenant_id")
    return str(raw) if raw is not None else None

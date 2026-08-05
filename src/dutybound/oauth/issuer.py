"""Embedded OAuth 2.1 / OIDC issuer and RFC 9728 resource-server token verifier."""

from __future__ import annotations

import base64
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

VALID_SCOPES: frozenset[str] = frozenset(
    {
        "citeright:search",
        "citeright:read",
        "catalogue:read",
        "actions:write",
        "dutybound:run",
        "dutybound:approve",
    }
)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


@dataclass
class OAuthKeyMaterial:
    """Ed25519 OIDC signing keypair and public JWK."""

    kid: str
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    jwk: dict[str, str]

    @classmethod
    def generate(cls, kid: str = "dutybound-oidc-1") -> OAuthKeyMaterial:
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        raw_pub = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        jwk = {
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "use": "sig",
            "kid": kid,
            "x": _b64url(raw_pub),
        }
        return cls(kid=kid, private_key=priv, public_key=pub, jwk=jwk)


class TokenRequest(BaseModel):
    grant_type: str = "client_credentials"
    client_id: str
    client_secret: str
    audience: str
    scope: str


@dataclass
class LocalOAuthIssuer:
    """Lightweight OAuth 2.1 / OIDC issuer supporting audience-bound 1-scope-per-tool JWTs."""

    issuer_url: str = "http://127.0.0.1:8000"
    keys: OAuthKeyMaterial = field(default_factory=OAuthKeyMaterial.generate)
    clients: dict[str, dict[str, Any]] = field(
        default_factory=lambda: {
            "dutybound-agent": {
                "secret": "dutybound-agent-secret",
                "sub": "agent-dutybound",
                "allowed_scopes": [
                    "citeright:search",
                    "citeright:read",
                    "catalogue:read",
                    "actions:write",
                    "dutybound:run",
                ],
            },
            "adk-caller": {
                "secret": "adk-caller-secret",
                "sub": "adk-remote-caller",
                "allowed_scopes": ["dutybound:run"],
            },
            "approver-cco-a": {
                "secret": "approver-cco-a-secret",
                "sub": "approver-cco-a",
                "allowed_scopes": ["dutybound:approve", "dutybound:run"],
            },
            "approver-co-b": {
                "secret": "approver-co-b-secret",
                "sub": "approver-co-b",
                "allowed_scopes": ["dutybound:approve", "dutybound:run"],
            },
        }
    )

    def mint_token(
        self,
        *,
        sub: str,
        audience: str,
        scopes: list[str],
        tenant_id: str | None = None,
        ttl_seconds: int = 900,
    ) -> str:
        """Issue an audience-bound EdDSA JWT carrying explicit scopes."""
        now = int(time.time())
        payload: dict[str, Any] = {
            "iss": self.issuer_url,
            "sub": sub,
            "aud": audience,
            "scope": " ".join(scopes),
            "iat": now,
            "exp": now + ttl_seconds,
            "jti": f"tok-{uuid.uuid4().hex[:16]}",
        }
        if tenant_id is not None:
            payload["tenant_id"] = tenant_id
        return jwt.encode(
            payload,
            self.keys.private_key,
            algorithm="EdDSA",
            headers={"kid": self.keys.kid},
        )

    def exchange_client_credentials(self, req: TokenRequest) -> dict[str, Any]:
        if req.grant_type != "client_credentials":
            raise HTTPException(status_code=400, detail="unsupported_grant_type")
        client = self.clients.get(req.client_id)
        if client is None or client["secret"] != req.client_secret:
            raise HTTPException(status_code=401, detail="invalid_client")
        requested = [s for s in req.scope.split() if s]
        if not requested or any(s not in client["allowed_scopes"] for s in requested):
            raise HTTPException(status_code=403, detail="invalid_scope")
        token = self.mint_token(sub=client["sub"], audience=req.audience, scopes=requested)
        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": 900,
            "scope": " ".join(requested),
        }

    def build_router(self) -> APIRouter:
        router = APIRouter()

        @router.get("/.well-known/openid-configuration")
        async def openid_config() -> dict[str, Any]:
            return {
                "issuer": self.issuer_url,
                "token_endpoint": f"{self.issuer_url}/oauth/token",
                "jwks_uri": f"{self.issuer_url}/.well-known/jwks.json",
                "grant_types_supported": ["client_credentials"],
                "scopes_supported": sorted(VALID_SCOPES),
                "id_token_signing_alg_values_supported": ["EdDSA"],
            }

        @router.get("/.well-known/oauth-authorization-server")
        async def oauth_metadata() -> dict[str, Any]:
            return {
                "issuer": self.issuer_url,
                "token_endpoint": f"{self.issuer_url}/oauth/token",
                "jwks_uri": f"{self.issuer_url}/.well-known/jwks.json",
                "grant_types_supported": ["client_credentials"],
                "scopes_supported": sorted(VALID_SCOPES),
                "client_id_metadata_document_supported": True,
            }

        @router.get("/.well-known/jwks.json")
        async def jwks() -> dict[str, Any]:
            return {"keys": [self.keys.jwk]}

        @router.post("/oauth/token")
        async def token_endpoint(req: TokenRequest) -> dict[str, Any]:
            return self.exchange_client_credentials(req)

        return router


class OAuthTokenVerifier:
    """Resource-server JWT verifier enforcing exact audience and per-tool scope."""

    def __init__(
        self,
        *,
        expected_audience: str,
        public_key: Ed25519PublicKey,
        issuer_url: str = "http://127.0.0.1:8000",
    ) -> None:
        self.expected_audience = expected_audience
        self.public_key = public_key
        self.issuer_url = issuer_url

    def verify_bearer(
        self,
        authorization_header: str | None,
        *,
        required_scope: str,
    ) -> dict[str, Any]:
        if not authorization_header or not authorization_header.startswith("Bearer "):
            raise PermissionError("Missing Bearer authorization header")
        token = authorization_header.removeprefix("Bearer ").strip()
        try:
            claims = jwt.decode(
                token,
                self.public_key,
                algorithms=["EdDSA"],
                audience=self.expected_audience,
                issuer=self.issuer_url,
            )
        except jwt.PyJWTError as exc:
            raise PermissionError(f"Invalid OAuth token: {exc}") from exc

        scopes = set(str(claims.get("scope", "")).split())
        if required_scope not in scopes:
            raise PermissionError(f"Missing required scope '{required_scope}'")
        return dict(claims)

    def protected_resource_metadata(self, resource_url: str, scopes: list[str]) -> dict[str, Any]:
        """RFC 9728 OAuth 2.0 Protected Resource Metadata document."""
        return {
            "resource": resource_url,
            "authorization_servers": [self.issuer_url],
            "scopes_supported": scopes,
            "bearer_methods_supported": ["header"],
        }

    def verify_request(self, request: Request, *, required_scope: str) -> dict[str, Any]:
        if "token" in request.query_params or "access_token" in request.query_params:
            raise PermissionError("Bearer tokens in URL query parameters are forbidden")
        return self.verify_bearer(
            request.headers.get("authorization"),
            required_scope=required_scope,
        )

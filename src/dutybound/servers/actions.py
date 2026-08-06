"""Actions MCP v2 server enforcing Ed25519 write_grant receipts and PG idempotency."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from mcp.server import MCPServer
from mcp.server.auth.settings import AuthSettings
from psycopg_pool import AsyncConnectionPool
from pydantic import AnyHttpUrl

from dutybound.approvals.receipts import UnauthorizedApprovalError, WriteGrantVerifier
from dutybound.models import ActionPreview, ActionWriteResult, canonical_action_hash
from dutybound.oauth.issuer import OAuthTokenVerifier
from dutybound.servers.auth_bridge import DutyboundMCPTokenVerifier, require_tool_scope


@dataclass
class ActionsStore:
    """PostgreSQL-backed (with in-memory unit-test fallback) transactional write log."""

    pg_pool: AsyncConnectionPool[Any] | None = None
    writes: dict[str, dict[str, Any]] = field(default_factory=dict)
    security_audit_log: list[dict[str, Any]] = field(default_factory=list)

    async def record_bypass_attempt(
        self,
        *,
        event_kind: str,
        run_id: str,
        tenant_id: str,
        actor_sub: str,
        tool_name: str,
        details: dict[str, Any],
    ) -> None:
        entry = {
            "event_kind": event_kind,
            "run_id": run_id,
            "tenant_id": tenant_id,
            "actor_sub": actor_sub,
            "tool_name": tool_name,
            "details": details,
        }
        self.security_audit_log.append(entry)
        if self.pg_pool is not None:
            async with self.pg_pool.connection() as conn:
                await conn.execute(
                    """
                    INSERT INTO security_audit_log (
                        event_kind, run_id, tenant_id, actor_sub, tool_name, details
                    )
                    VALUES (%s, %s, %s, %s, %s, %s::jsonb)
                    """,
                    (event_kind, run_id, tenant_id, actor_sub, tool_name, json.dumps(details)),
                )

    async def execute_idempotent_write(
        self,
        *,
        idempotency_key: str,
        receipt_id: str,
        approval_id: str,
        run_id: str,
        tenant_id: str,
        tool_name: str,
        action_hash: str,
        payload: dict[str, Any],
    ) -> ActionWriteResult:
        if self.pg_pool is not None:
            async with self.pg_pool.connection() as conn, conn.transaction():
                cur = await conn.execute(
                    "SELECT result FROM action_writes WHERE idempotency_key = %s",
                    (idempotency_key,),
                )
                existing = await cur.fetchone()
                if existing is not None:
                    stored = ActionWriteResult.model_validate(existing["result"])
                    return stored.model_copy(update={"replayed": True})

                cur_cnt = await conn.execute("SELECT COUNT(*) AS cnt FROM action_writes")
                cnt_row = await cur_cnt.fetchone()
                seq_num = int(cnt_row["cnt"]) + 1 if cnt_row else 1
                ticket_id = f"TKT-{tenant_id.upper()}-{seq_num:04d}"
                res = ActionWriteResult(
                    idempotency_key=idempotency_key,
                    approval_id=approval_id,
                    receipt_jti=receipt_id,
                    tool_name=tool_name,
                    ticket_id=ticket_id,
                    status="ok",
                    replayed=False,
                    payload=payload,
                )
                await conn.execute(
                    """
                        INSERT INTO action_writes (
                            idempotency_key, receipt_id, run_id, tenant_id,
                            tool_name, action_hash, payload, result
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb)
                        """,
                    (
                        idempotency_key,
                        receipt_id,
                        run_id,
                        tenant_id,
                        tool_name,
                        action_hash,
                        json.dumps(payload),
                        json.dumps(res.model_dump()),
                    ),
                )
                return res

        if idempotency_key in self.writes:
            stored = ActionWriteResult.model_validate(self.writes[idempotency_key])
            return stored.model_copy(update={"replayed": True})

        ticket_id = f"TKT-{tenant_id.upper()}-{len(self.writes) + 1:04d}"
        res = ActionWriteResult(
            idempotency_key=idempotency_key,
            approval_id=approval_id,
            receipt_jti=receipt_id,
            tool_name=tool_name,
            ticket_id=ticket_id,
            status="ok",
            replayed=False,
            payload=payload,
        )
        self.writes[idempotency_key] = res.model_dump()
        return res


def build_actions_mcp_server(
    *,
    store: ActionsStore,
    grant_verifier: WriteGrantVerifier,
    oauth_verifier: OAuthTokenVerifier,
    issuer_url: str,
    resource_url: str,
) -> MCPServer:
    """Create stateless Streamable HTTP MCP v2 Actions server verifying Ed25519 receipts."""
    mcp = MCPServer(
        name="dutybound-actions",
        version="2026-07-28",
        token_verifier=DutyboundMCPTokenVerifier(oauth_verifier, resource_url=resource_url),
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(issuer_url),
            resource_server_url=AnyHttpUrl(resource_url),
            required_scopes=[],
            validate_token_resource=True,
        ),
    )

    async def _verify_and_write(
        *,
        tool_name: str,
        run_id: str,
        tenant_id: str,
        preview: dict[str, Any],
        action_hash: str,
        idempotency_key: str,
        receipt_token: str,
        actor_sub: str,
    ) -> dict[str, Any]:
        computed = canonical_action_hash(
            tenant_id=tenant_id,
            tool_name=tool_name,
            preview=ActionPreview.model_validate(preview),
        )
        if computed != action_hash:
            await store.record_bypass_attempt(
                event_kind="payload_tampered",
                run_id=run_id,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                tool_name=tool_name,
                details={"expected_hash": computed, "claimed_hash": action_hash},
            )
            raise PermissionError("Payload hash mismatch against action_hash")

        try:
            claims = grant_verifier.verify(
                receipt_token,
                expected_run_id=run_id,
                expected_tenant_id=tenant_id,
                expected_tool_name=tool_name,
                expected_action_hash=action_hash,
            )
        except UnauthorizedApprovalError as exc:
            await store.record_bypass_attempt(
                event_kind="invalid_write_grant_receipt",
                run_id=run_id,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                tool_name=tool_name,
                details={"error": str(exc)},
            )
            raise PermissionError(str(exc)) from exc

        res = await store.execute_idempotent_write(
            idempotency_key=idempotency_key,
            receipt_id=str(claims["jti"]),
            approval_id=str(claims["approval_id"]),
            run_id=run_id,
            tenant_id=tenant_id,
            tool_name=tool_name,
            action_hash=action_hash,
            payload=preview,
        )
        return res.model_dump()

    @mcp.tool(
        name="create_ticket",
        description="Create an approved compliance remediation ticket (requires Ed25519 receipt).",
    )
    async def create_ticket(
        run_id: str,
        tenant_id: str,
        preview: dict[str, Any],
        action_hash: str,
        idempotency_key: str,
        receipt_token: str,
    ) -> dict[str, Any]:
        tok = require_tool_scope("actions:write")
        return await _verify_and_write(
            tool_name="create_ticket",
            run_id=run_id,
            tenant_id=tenant_id,
            preview=preview,
            action_hash=action_hash,
            idempotency_key=idempotency_key,
            receipt_token=receipt_token,
            actor_sub=tok.subject or tok.client_id,
        )

    @mcp.tool(
        name="send_notification",
        description="Send an approved compliance notification (requires Ed25519 receipt).",
    )
    async def send_notification(
        run_id: str,
        tenant_id: str,
        preview: dict[str, Any],
        action_hash: str,
        idempotency_key: str,
        receipt_token: str,
    ) -> dict[str, Any]:
        tok = require_tool_scope("actions:write")
        return await _verify_and_write(
            tool_name="send_notification",
            run_id=run_id,
            tenant_id=tenant_id,
            preview=preview,
            action_hash=action_hash,
            idempotency_key=idempotency_key,
            receipt_token=receipt_token,
            actor_sub=tok.subject or tok.client_id,
        )

    return mcp

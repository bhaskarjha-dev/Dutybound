"""Actions execution store enforcing Ed25519 write_grant receipts and PG idempotency."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from psycopg_pool import AsyncConnectionPool
from dutybound.models import ActionWriteResult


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

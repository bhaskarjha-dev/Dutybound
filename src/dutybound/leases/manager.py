"""PostgreSQL 17+/18 worker leases using FOR UPDATE SKIP LOCKED and heartbeat recovery."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from psycopg_pool import AsyncConnectionPool


@dataclass(frozen=True)
class LeaseRecord:
    run_id: str
    worker_id: str
    lease_epoch: int
    expires_at: datetime


class PostgresLeaseManager:
    """Manages exclusive worker leases and expired crash-lease takeover in PostgreSQL."""

    def __init__(self, pool: AsyncConnectionPool[psycopg.AsyncConnection[dict[str, Any]]]) -> None:
        self.pool = pool

    async def acquire(
        self,
        *,
        run_id: str,
        worker_id: str,
        ttl_seconds: float = 15.0,
    ) -> LeaseRecord | None:
        """Acquire or take over an expired lease atomically."""
        now = datetime.now(UTC)
        expires_at = now + timedelta(seconds=ttl_seconds)
        async with self.pool.connection() as conn, conn.transaction():
            cur = await conn.execute(
                """
                SELECT run_id, worker_id, lease_epoch, expires_at
                FROM worker_leases
                WHERE run_id = %s
                FOR UPDATE SKIP LOCKED
                """,
                (run_id,),
            )
            row = await cur.fetchone()
            if row is None:
                cur_check = await conn.execute(
                    "SELECT 1 FROM worker_leases WHERE run_id = %s",
                    (run_id,),
                )
                if await cur_check.fetchone() is not None:
                    return None
                await conn.execute(
                    """
                    INSERT INTO worker_leases (
                        run_id, worker_id, lease_epoch, expires_at, heartbeat_at
                    )
                    VALUES (%s, %s, 1, %s, %s)
                    """,
                    (run_id, worker_id, expires_at, now),
                )
                return LeaseRecord(
                    run_id=run_id,
                    worker_id=worker_id,
                    lease_epoch=1,
                    expires_at=expires_at,
                )

            existing_exp = row["expires_at"]
            assert isinstance(existing_exp, datetime)
            if existing_exp > now and row["worker_id"] != worker_id:
                return None

            next_epoch = int(str(row["lease_epoch"])) + 1
            await conn.execute(
                """
                UPDATE worker_leases
                SET worker_id = %s, lease_epoch = %s, expires_at = %s, heartbeat_at = %s
                WHERE run_id = %s
                """,
                (worker_id, next_epoch, expires_at, now, run_id),
            )
            return LeaseRecord(
                run_id=run_id,
                worker_id=worker_id,
                lease_epoch=next_epoch,
                expires_at=expires_at,
            )

    async def heartbeat(
        self,
        *,
        run_id: str,
        worker_id: str,
        lease_epoch: int,
        ttl_seconds: float = 15.0,
    ) -> bool:
        now = datetime.now(UTC)
        expires_at = now + timedelta(seconds=ttl_seconds)
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                """
                UPDATE worker_leases
                SET expires_at = %s, heartbeat_at = %s
                WHERE run_id = %s AND worker_id = %s AND lease_epoch = %s
                """,
                (expires_at, now, run_id, worker_id, lease_epoch),
            )
            return cur.rowcount == 1

    async def find_expired_runs(self) -> list[str]:
        now = datetime.now(UTC)
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                """
                SELECT wl.run_id
                FROM worker_leases wl
                JOIN runs r ON r.run_id = wl.run_id
                WHERE wl.expires_at <= %s
                  AND r.state IN ('created', 'running')
                ORDER BY wl.expires_at ASC
                """,
                (now,),
            )
            rows = await cur.fetchall()
            return [str(r["run_id"]) for r in rows]

    async def release(self, *, run_id: str, worker_id: str) -> None:
        async with self.pool.connection() as conn:
            await conn.execute(
                "DELETE FROM worker_leases WHERE run_id = %s AND worker_id = %s",
                (run_id, worker_id),
            )

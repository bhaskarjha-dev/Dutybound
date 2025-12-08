"""PostgreSQL 17+/18 connection pool, migration runner, and checkpointer helpers."""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool


def ensure_windows_selector_event_loop() -> None:
    """Configure SelectorEventLoop on Windows for psycopg 3 async compatibility."""
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())


DEFAULT_DATABASE_URL = "postgresql://dutybound@127.0.0.1:55432/dutybound"
DEFAULT_TEST_DATABASE_URL = "postgresql://dutybound@127.0.0.1:55432/dutybound_test"


def get_database_url(*, for_tests: bool = False) -> str:
    """Resolve PostgreSQL connection URI from environment or local PG 18 cluster."""
    if for_tests:
        return os.getenv("TEST_DATABASE_URL", os.getenv("DATABASE_URL", DEFAULT_TEST_DATABASE_URL))
    return os.getenv("DATABASE_URL", DEFAULT_DATABASE_URL)


def migrations_dir() -> Path:
    """Locate repository db/migrations directory."""
    return Path(__file__).resolve().parents[2] / "db" / "migrations"


async def apply_migrations(dsn: str) -> list[str]:
    """Apply all SQL migrations idempotently."""
    applied: list[str] = []
    mig_dir = migrations_dir()
    sql_files = sorted(mig_dir.glob("*.sql"))
    async with await psycopg.AsyncConnection.connect(dsn, autocommit=True) as conn:
        for path in sql_files:
            sql_text = path.read_text(encoding="utf-8")
            await conn.execute(sql_text)  # type: ignore[arg-type]
            applied.append(path.name)
    return applied


def create_async_pool(dsn: str, *, max_size: int = 10) -> AsyncConnectionPool[Any]:
    """Create AsyncConnectionPool configured for AsyncPostgresSaver and app queries."""
    return AsyncConnectionPool(
        conninfo=dsn,
        max_size=max_size,
        open=False,
        kwargs={"autocommit": True, "row_factory": dict_row, "prepare_threshold": None},
    )

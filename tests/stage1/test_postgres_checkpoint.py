"""Stage 1 PostgreSQL 18 durability, AsyncPostgresSaver interrupt/resume, and RLS tests."""

from __future__ import annotations

import uuid
from urllib.parse import urlparse, urlunparse

import psycopg
import pytest
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.types import Command

from dutybound.db import apply_migrations, create_async_pool, get_database_url
from dutybound.graph.builder import build_compliance_graph
from dutybound.graph.deterministic import DeterministicRuntimeDeps, InMemoryFixtureStore
from dutybound.graph.state import make_initial_state
from dutybound.models import ApprovalDecisionPayload, RunState


async def _postgres_reachable(dsn: str) -> bool:
    try:
        async with await psycopg.AsyncConnection.connect(dsn, connect_timeout=2):
            return True
    except psycopg.OperationalError:
        return False


@pytest.mark.anyio
async def test_postgres_async_saver_durability_sync_interrupt_and_crash_resume() -> None:
    dsn = get_database_url(for_tests=True)
    if not await _postgres_reachable(dsn):
        pytest.skip("PostgreSQL 18 test instance not reachable")

    await apply_migrations(dsn)
    pool = create_async_pool(dsn)
    async with pool:
        saver = AsyncPostgresSaver(pool)
        await saver.setup()

        store = InMemoryFixtureStore.default_stage1()
        store.fail_on_write_attempt = 2
        deps = DeterministicRuntimeDeps(store=store)
        graph = build_compliance_graph(deps, checkpointer=saver)

        run_id = f"run-pg-{uuid.uuid4().hex[:10]}"
        state = make_initial_state(
            tenant_id="tenant_a",
            trigger_ref=f"pg-trig-{run_id}",
            snapshot_tag="corpus-2026-10-15",
            run_id=run_id,
        )
        cfg = {"configurable": {"thread_id": run_id}}

        paused = await graph.ainvoke(state, config=cfg, durability="sync")
        assert paused["state"] == RunState.AWAITING_APPROVAL.value
        assert len(store.writes) == 0

        decisions = [
            ApprovalDecisionPayload(
                approval_id=req["approval_id"],
                action_hash=req["action_hash"],
                decision="approved",
                approver_sub="approver-cco-a",
                reason="PG durability test",
                receipt_jti=f"jti-{idx}",
            ).model_dump()
            for idx, req in enumerate(paused["approval_requests"], start=1)
        ]

        with pytest.raises(RuntimeError, match="Simulated crash"):
            await graph.ainvoke(
                Command(resume={"decisions": decisions}),
                config=cfg,
                durability="sync",
            )

        # First write executed before crash on second write attempt
        assert len(store.writes) == 1

        # Simulate brand-new worker instance reconnecting to PostgreSQL checkpoint
        store.fail_on_write_attempt = None
        graph2 = build_compliance_graph(DeterministicRuntimeDeps(store=store), checkpointer=saver)
        final = await graph2.ainvoke(None, config=cfg, durability="sync")
        assert final["state"] == RunState.COMPLETED.value
        assert len(final["write_results"]) == 2
        assert len(store.writes) == 2


@pytest.mark.anyio
async def test_postgres_force_rls_isolates_llm_exact_cache() -> None:
    dsn = get_database_url(for_tests=True)
    if not await _postgres_reachable(dsn):
        pytest.skip("PostgreSQL 18 test instance not reachable")

    await apply_migrations(dsn)
    async with await psycopg.AsyncConnection.connect(dsn, autocommit=True) as admin_conn:
        await admin_conn.execute(
            """
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dutybound_app') THEN
                    CREATE ROLE dutybound_app LOGIN PASSWORD 'dutybound_app'
                        NOSUPERUSER NOCREATEDB NOCREATEROLE;
                END IF;
            END
            $$;
            """
        )
        await admin_conn.execute("GRANT USAGE ON SCHEMA public TO dutybound_app")
        await admin_conn.execute("GRANT SELECT, INSERT, UPDATE ON llm_exact_cache TO dutybound_app")

    parsed = urlparse(dsn)
    host_port = f"{parsed.hostname or '127.0.0.1'}:{parsed.port or 5432}"
    app_dsn = urlunparse(
        (
            parsed.scheme or "postgresql",
            f"dutybound_app:dutybound_app@{host_port}",
            parsed.path or "/dutybound_test",
            "",
            parsed.query,
            "",
        )
    )
    async with await psycopg.AsyncConnection.connect(app_dsn, autocommit=True) as conn:
        await conn.execute("SELECT set_config('app.tenant_id', 'tenant_a', false)")
        await conn.execute(
            """
            INSERT INTO llm_exact_cache (
                tenant_id, cache_key, alias, resolved_model, response_json, usage_json
            )
            VALUES (
                'tenant_a', 'k-rls-1', 'chat-default', 'gemini-4-hydrogen',
                '{"ok":true}'::jsonb, '{}'::jsonb
            )
            ON CONFLICT (tenant_id, cache_key) DO NOTHING
            """
        )
        cur_a = await conn.execute(
            "SELECT tenant_id FROM llm_exact_cache WHERE cache_key = 'k-rls-1'"
        )
        rows_a = await cur_a.fetchall()
        assert len(rows_a) == 1

        await conn.execute("SELECT set_config('app.tenant_id', 'tenant_b', false)")
        cur_b = await conn.execute(
            "SELECT tenant_id FROM llm_exact_cache WHERE cache_key = 'k-rls-1'"
        )
        rows_b = await cur_b.fetchall()
        assert len(rows_b) == 0

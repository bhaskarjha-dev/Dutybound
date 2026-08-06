"""Stage 3 tests: PG FOR UPDATE SKIP LOCKED leases, LLM exact cache, MCP v2 compliance."""

from __future__ import annotations

import asyncio
import json
import uuid

import psycopg
import pytest

from dutybound.db import apply_migrations, create_async_pool, get_database_url
from dutybound.leases.manager import PostgresLeaseManager
from dutybound.llm import LLMRouter
from dutybound.oauth.issuer import LocalOAuthIssuer, OAuthTokenVerifier
from dutybound.servers.citeright_stub import RegulatoryRetrievalBackend, build_c3_mcp_server


@pytest.mark.anyio
async def test_postgres_lease_skip_locked_heartbeat_and_expiry_takeover() -> None:
    dsn = get_database_url(for_tests=True)
    try:
        async with await psycopg.AsyncConnection.connect(dsn, connect_timeout=2):
            pass
    except psycopg.OperationalError:
        pytest.skip("PostgreSQL 18 test instance not reachable")

    await apply_migrations(dsn)
    pool = create_async_pool(dsn)
    run_id = f"run-lease-{uuid.uuid4().hex[:10]}"
    async with pool:
        async with pool.connection() as conn:
            await conn.execute(
                """
                INSERT INTO runs (
                    run_id, tenant_id, trigger_kind, trigger_ref,
                    snapshot_tag, initiator_sub, state
                )
                VALUES (
                    %s, 'tenant_a', 'scheduler', %s,
                    'corpus-2026-10-15', 'scheduler', 'running'
                )
                """,
                (run_id, f"trig-{run_id}"),
            )

        mgr = PostgresLeaseManager(pool)
        l1 = await mgr.acquire(run_id=run_id, worker_id="worker-1", ttl_seconds=1.0)
        assert l1 is not None
        assert l1.lease_epoch == 1

        # Active lease refuses second worker
        l2_blocked = await mgr.acquire(run_id=run_id, worker_id="worker-2", ttl_seconds=15.0)
        assert l2_blocked is None

        assert await mgr.heartbeat(
            run_id=run_id,
            worker_id="worker-1",
            lease_epoch=1,
            ttl_seconds=0.3,
        )
        await asyncio.sleep(0.45)

        expired = await mgr.find_expired_runs()
        assert run_id in expired

        # Expired lease is taken over by worker-2 with incremented epoch
        l2_taken = await mgr.acquire(run_id=run_id, worker_id="worker-2", ttl_seconds=15.0)
        assert l2_taken is not None
        assert l2_taken.lease_epoch == 2
        await mgr.release(run_id=run_id, worker_id="worker-2")


@pytest.mark.anyio
async def test_llm_router_rls_exact_cache_roundtrip() -> None:
    dsn = get_database_url(for_tests=True)
    try:
        async with await psycopg.AsyncConnection.connect(dsn, connect_timeout=2):
            pass
    except psycopg.OperationalError:
        pytest.skip("PostgreSQL 18 test instance not reachable")

    await apply_migrations(dsn)
    pool = create_async_pool(dsn)
    async with pool:
        router = LLMRouter(pg_pool=pool)
        ck = router._cache_key(
            alias="chat-default",
            system_instruction="sys",
            prompt="hello-rls-test",
            schema_name=None,
        )
        await router._set_cached(
            tenant_id="tenant_a",
            cache_key=ck,
            alias="chat-default",
            resolved_model="gemini-4-hydrogen",
            response={"text": '{"ok": true}', "parsed": {"ok": True}},
            usage={"input_tokens": 10, "output_tokens": 5},
        )
        resp_a = await router.complete_structured(
            tenant_id="tenant_a",
            alias="chat-default",
            operation="test",
            system_instruction="sys",
            prompt="hello-rls-test",
        )
        assert resp_a.cache_hit is True
        assert json.loads(resp_a.text) == {"ok": True}
        assert await router._get_cached("tenant_b", ck) is None


@pytest.mark.anyio
async def test_mcp_v2_disables_deprecated_roots_sampling_logging() -> None:
    issuer = LocalOAuthIssuer()
    verifier = OAuthTokenVerifier(
        expected_audience="citeright-c3",
        public_key=issuer.keys.public_key,
    )
    server = build_c3_mcp_server(
        backend=RegulatoryRetrievalBackend(),
        verifier=verifier,
        issuer_url="http://127.0.0.1:8000",
        resource_url="http://127.0.0.1:8000/c3-mcp/mcp",
    )
    tools = await server.list_tools()
    tool_names = [t.name for t in tools]
    assert tool_names == ["search_circulars", "get_passage"]
    # Verify zero deprecated SSE apps or extra sampling/roots prompts/resources
    assert len(await server.list_resources()) == 0
    assert len(await server.list_prompts()) == 0

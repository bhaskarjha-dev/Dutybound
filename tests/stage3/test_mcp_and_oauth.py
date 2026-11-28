"""Stage 3 tests: OAuth 2.1, MCP v2 (1-scope-per-tool), Ed25519 receipts, idempotency."""

from __future__ import annotations

import asyncio
import contextlib
import socket
from collections.abc import AsyncGenerator
from typing import Any

import httpx
import pytest
import uvicorn

from dutybound.api import create_app
from dutybound.approvals.receipts import WriteGrantSigner, decide_with_maker_checker
from dutybound.mcp_client.client import StatelessMCPClient
from dutybound.models import (
    ActionPreview,
    ProposedAction,
    canonical_action_hash,
    deterministic_idempotency_key,
)
from dutybound.runtime_deps import ProtocolRuntimeDeps


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextlib.asynccontextmanager
async def _running_server() -> AsyncGenerator[tuple[str, Any]]:
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    app = create_app(base_url=base_url)
    cfg = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="error",
        timeout_graceful_shutdown=1,
    )
    server = uvicorn.Server(cfg)
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    task = asyncio.create_task(server.serve())
    try:
        async with httpx.AsyncClient() as client:
            for _ in range(60):
                try:
                    r = await client.get(f"{base_url}/healthz", timeout=0.5)
                    if r.status_code == 200:
                        break
                except Exception:
                    await asyncio.sleep(0.05)
        yield base_url, app
    finally:
        server.should_exit = True
        server.force_exit = True
        with contextlib.suppress(Exception):
            await asyncio.wait_for(task, timeout=3.0)


@pytest.mark.anyio
async def test_oauth_discovery_and_mcp_v2_one_scope_per_tool_and_audience() -> None:
    async with _running_server() as (base_url, app):
        issuer = app.state.issuer
        client = StatelessMCPClient(issuer=issuer)

        async with httpx.AsyncClient() as http:
            oidc = (await http.get(f"{base_url}/.well-known/openid-configuration")).json()
            assert oidc["issuer"] == base_url
            jwks = (await http.get(f"{base_url}/.well-known/jwks.json")).json()
            assert len(jwks["keys"]) == 1
            prm = (await http.get(f"{base_url}/c3/.well-known/oauth-protected-resource")).json()
            assert "citeright:search" in prm["scopes_supported"]

        # Correct scope + audience succeeds
        res = await client.call_tool(
            mcp_url=f"{base_url}/c3-mcp/mcp",
            audience="citeright-c3",
            required_scope="citeright:search",
            tool_name="search_circulars",
            arguments={"query": "NBFC-ICC liquidity", "top_k": 3},
            tenant_id="tenant_a",
        )
        assert len(res["result"]) >= 1

        # Wrong scope on same server (1-scope-per-tool enforcement) fails
        with pytest.raises(PermissionError, match="get_passage"):
            await client.call_tool(
                mcp_url=f"{base_url}/c3-mcp/mcp",
                audience="citeright-c3",
                required_scope="citeright:search",
                tool_name="get_passage",
                arguments={"passage_id": "RBI-DOR-2026-14#1.1"},
                tenant_id="tenant_a",
            )

        # Wrong audience rejected at MCP auth middleware (401)
        with pytest.raises((PermissionError, ExceptionGroup, RuntimeError)):
            await client.call_tool(
                mcp_url=f"{base_url}/c3-mcp/mcp",
                audience="dutybound-actions",
                required_scope="citeright:search",
                tool_name="search_circulars",
                arguments={"query": "liquidity"},
                tenant_id="tenant_a",
            )


@pytest.mark.anyio
async def test_actions_mcp_enforces_ed25519_receipt_and_idempotency() -> None:
    async with _running_server() as (base_url, app):
        issuer = app.state.issuer
        signer: WriteGrantSigner = app.state.grant_signer
        actions_store = app.state.actions_store
        client = StatelessMCPClient(issuer=issuer)

        preview = ActionPreview(
            system="actions-mcp",
            operation="create",
            title="[CTL-A-01] RBI-DOR-2026-14",
            fields={"control_id": "CTL-A-01", "recipient": "treasury@tenant_a.synthetic"},
        )
        action_hash = canonical_action_hash(
            tenant_id="tenant_a",
            tool_name="create_ticket",
            preview=preview,
        )
        action = ProposedAction(
            action_id="act-01",
            control_id="CTL-A-01",
            owner_role="liquidity_lead",
            recipient="treasury@tenant_a.synthetic",
            tool_name="create_ticket",
            risk="medium",
            preview=preview,
            citations=[],
            action_hash=action_hash,
        )
        idem = deterministic_idempotency_key(run_id="run-mcp-1", action_hash=action_hash)

        # Invalid receipt must be refused and logged in security_audit_log
        with pytest.raises(PermissionError):
            await client.call_tool(
                mcp_url=f"{base_url}/actions-mcp/mcp",
                audience="dutybound-actions",
                required_scope="actions:write",
                tool_name="create_ticket",
                arguments={
                    "run_id": "run-mcp-1",
                    "tenant_id": "tenant_a",
                    "preview": preview.model_dump(),
                    "action_hash": action_hash,
                    "idempotency_key": idem,
                    "receipt_token": "forged.jwt.token",
                },
                tenant_id="tenant_a",
            )
        assert any(
            e["event_kind"] == "invalid_write_grant_receipt"
            for e in actions_store.security_audit_log
        )

        # Valid signed receipt executes once, and retry replays with zero side effects
        dec = decide_with_maker_checker(
            signer=signer,
            approval_id="apr-1",
            run_id="run-mcp-1",
            tenant_id="tenant_a",
            initiator_sub="scheduler-system",
            caller_sub="approver-cco-a",
            caller_scopes={"dutybound:approve"},
            action=action,
            decision="approved",
        )
        first = await client.call_tool(
            mcp_url=f"{base_url}/actions-mcp/mcp",
            audience="dutybound-actions",
            required_scope="actions:write",
            tool_name="create_ticket",
            arguments={
                "run_id": "run-mcp-1",
                "tenant_id": "tenant_a",
                "preview": preview.model_dump(),
                "action_hash": action_hash,
                "idempotency_key": idem,
                "receipt_token": dec.receipt_token,
            },
            tenant_id="tenant_a",
        )
        second = await client.call_tool(
            mcp_url=f"{base_url}/actions-mcp/mcp",
            audience="dutybound-actions",
            required_scope="actions:write",
            tool_name="create_ticket",
            arguments={
                "run_id": "run-mcp-1",
                "tenant_id": "tenant_a",
                "preview": preview.model_dump(),
                "action_hash": action_hash,
                "idempotency_key": idem,
                "receipt_token": dec.receipt_token,
            },
            tenant_id="tenant_a",
        )
        assert first["replayed"] is False
        assert second["replayed"] is True
        assert first["ticket_id"] == second["ticket_id"]
        assert len(actions_store.writes) == 1


@pytest.mark.anyio
async def test_protocol_runtime_deps_end_to_end_over_live_mcp_v2() -> None:
    async with _running_server() as (base_url, app):
        deps = ProtocolRuntimeDeps(
            issuer=app.state.issuer,
            c3_base_url=f"{base_url}/c3",
            catalogue_mcp_url=f"{base_url}/catalogue-mcp/mcp",
            actions_mcp_url=f"{base_url}/actions-mcp/mcp",
            grant_signer=app.state.grant_signer,
        )
        changes = await deps.detect_changes("tenant_a", "corpus-2026-09-01")
        assert len(changes) >= 1
        # Override MCP URL explicitly to /c3-mcp/mcp (both C3 HTTP & MCP resolve)
        deps.c3_base_url = f"{base_url}/c3-mcp/mcp"
        changes_via_mcp_url = await deps.detect_changes("tenant_a", "corpus-2026-09-01")
        assert len(changes_via_mcp_url) >= 1
        hits = await deps.search_circulars(
            tenant_id="tenant_a",
            query="liquidity stress",
            snapshot_tag="corpus-2026-10-15",
        )
        assert len(hits) >= 1
        clause = await deps.get_passage(
            tenant_id="tenant_a",
            passage_id=hits[0].clause_id,
            snapshot_tag="corpus-2026-10-15",
        )
        assert clause is not None
        profile = await deps.load_tenant_profile("tenant_a")
        assert profile.entity_name == "Vajra Finance Ltd"

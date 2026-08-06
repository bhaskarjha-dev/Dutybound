"""FastAPI HTTP service exposing C4 Runs, SSE events, Approvals, OAuth 2.1, MCP v2, and A2A v1.0."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

import httpx2
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes.agent_card_routes import create_agent_card_routes
from a2a.server.routes.fastapi_routes import add_a2a_routes_to_fastapi
from a2a.server.routes.jsonrpc_routes import create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore
from a2a.utils.constants import AGENT_CARD_WELL_KNOWN_PATH
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from dutybound.a2a.executor import DutyboundAgentExecutor, build_a2a_agent_card
from dutybound.approvals.receipts import (
    UnauthorizedApprovalError,
    WriteGrantSigner,
    WriteGrantVerifier,
)
from dutybound.data.seed import load_corpus, load_tenants
from dutybound.graph.deterministic import InMemoryFixtureStore
from dutybound.graph.protocols import RuntimeDeps
from dutybound.models import ReasonCode
from dutybound.oauth.issuer import LocalOAuthIssuer, OAuthTokenVerifier
from dutybound.runtime_deps import ProtocolRuntimeDeps
from dutybound.servers.actions import ActionsStore, build_actions_mcp_server
from dutybound.servers.catalogue import build_catalogue_mcp_server
from dutybound.servers.citeright_stub import (
    RegulatoryRetrievalBackend,
    build_c3_http_router,
    build_c3_mcp_server,
)
from dutybound.service import RunManager


class CreateRunRequest(BaseModel):
    tenant_id: str
    trigger_ref: str
    snapshot_tag: str = "corpus-2026-10-15"
    since_tag: str = "corpus-2026-09-01"
    assurance_enabled: bool = True
    wait_until_pause: bool = True


class DecideApprovalRequest(BaseModel):
    decision: str = Field(pattern="^(approved|rejected|expired)$")
    reason: str = ""


def create_app(
    *,
    base_url: str = "http://127.0.0.1:8000",
    pg_pool: Any | None = None,
    deps_override: RuntimeDeps | None = None,
) -> FastAPI:
    """Create the complete standalone Dutybound FastAPI application."""
    issuer = LocalOAuthIssuer(issuer_url=base_url)
    grant_signer = WriteGrantSigner()
    grant_verifier = WriteGrantVerifier(grant_signer.public_key, issuer=grant_signer.issuer)
    actions_store = ActionsStore(pg_pool=pg_pool)

    c3_verifier = OAuthTokenVerifier(
        expected_audience="citeright-c3",
        public_key=issuer.keys.public_key,
        issuer_url=base_url,
    )
    cat_verifier = OAuthTokenVerifier(
        expected_audience="dutybound-catalogue",
        public_key=issuer.keys.public_key,
        issuer_url=base_url,
    )
    act_verifier = OAuthTokenVerifier(
        expected_audience="dutybound-actions",
        public_key=issuer.keys.public_key,
        issuer_url=base_url,
    )
    api_verifier = OAuthTokenVerifier(
        expected_audience="dutybound-api",
        public_key=issuer.keys.public_key,
        issuer_url=base_url,
    )

    clauses, changes = load_corpus()
    tenants = load_tenants()
    c3_backend = RegulatoryRetrievalBackend(clauses=clauses, changes=changes)

    c3_mcp = build_c3_mcp_server(
        backend=c3_backend,
        verifier=c3_verifier,
        issuer_url=base_url,
        resource_url=f"{base_url}/c3-mcp/mcp",
    )
    cat_mcp = build_catalogue_mcp_server(
        tenants=tenants,
        verifier=cat_verifier,
        issuer_url=base_url,
        resource_url=f"{base_url}/catalogue-mcp/mcp",
    )
    act_mcp = build_actions_mcp_server(
        store=actions_store,
        grant_verifier=grant_verifier,
        oauth_verifier=act_verifier,
        issuer_url=base_url,
        resource_url=f"{base_url}/actions-mcp/mcp",
    )

    c3_subapp = c3_mcp.streamable_http_app(stateless_http=True, json_response=True)
    cat_subapp = cat_mcp.streamable_http_app(stateless_http=True, json_response=True)
    act_subapp = act_mcp.streamable_http_app(stateless_http=True, json_response=True)

    fixture_store = InMemoryFixtureStore(
        changes=changes,
        clauses={c.clause_id: c for c in clauses},
        tenants=tenants,
    )
    app_ref: list[FastAPI] = []

    def _asgi_client_factory(headers: dict[str, str]) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app_ref[0]),
            base_url=base_url,
            headers=headers,
            timeout=20.0,
        )

    runtime_deps: RuntimeDeps = deps_override or ProtocolRuntimeDeps(
        issuer=issuer,
        c3_base_url=f"{base_url}/c3",
        catalogue_mcp_url=f"{base_url}/catalogue-mcp/mcp",
        actions_mcp_url=f"{base_url}/actions-mcp/mcp",
        grant_signer=grant_signer,
        fallback_store=fixture_store,
        http_client_factory=_asgi_client_factory,
    )
    run_manager = RunManager(
        deps=runtime_deps,
        grant_signer=grant_signer,
        actions_store=actions_store,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncGenerator[None]:
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(c3_mcp.session_manager.run())
            await stack.enter_async_context(cat_mcp.session_manager.run())
            await stack.enter_async_context(act_mcp.session_manager.run())
            yield

    app = FastAPI(title="Dutybound Compliance Agent", version="0.1.0", lifespan=lifespan)
    app_ref.append(app)

    @app.middleware("http")
    async def _reject_query_tokens(request: Request, call_next: Any) -> Any:
        if "token" in request.query_params or "access_token" in request.query_params:
            return JSONResponse(
                status_code=401,
                content={"error": "Bearer tokens in URL query parameters are forbidden"},
            )
        return await call_next(request)

    app.state.issuer = issuer
    app.state.grant_signer = grant_signer
    app.state.actions_store = actions_store
    app.state.run_manager = run_manager
    app.state.c3_mcp = c3_mcp
    app.state.cat_mcp = cat_mcp
    app.state.act_mcp = act_mcp

    app.include_router(issuer.build_router())
    app.include_router(
        build_c3_http_router(
            backend=c3_backend,
            verifier=c3_verifier,
            resource_url=f"{base_url}/c3-mcp/mcp",
        ),
        prefix="/c3",
    )

    @app.get("/catalogue/.well-known/oauth-protected-resource")
    async def catalogue_protected_resource_meta() -> dict[str, Any]:
        return cat_verifier.protected_resource_metadata(
            resource_url=f"{base_url}/catalogue-mcp/mcp",
            scopes=["catalogue:read"],
        )

    @app.get("/actions/.well-known/oauth-protected-resource")
    async def actions_protected_resource_meta() -> dict[str, Any]:
        return act_verifier.protected_resource_metadata(
            resource_url=f"{base_url}/actions-mcp/mcp",
            scopes=["actions:write"],
        )

    app.mount("/c3-mcp", c3_subapp)
    app.mount("/catalogue-mcp", cat_subapp)
    app.mount("/actions-mcp", act_subapp)

    agent_card = build_a2a_agent_card(base_url=base_url)
    executor = DutyboundAgentExecutor(run_manager)
    request_handler = DefaultRequestHandler(
        agent_executor=executor,
        task_store=InMemoryTaskStore(),
        agent_card=agent_card,
    )
    add_a2a_routes_to_fastapi(
        app,
        agent_card_routes=create_agent_card_routes(
            agent_card=agent_card,
            card_url=AGENT_CARD_WELL_KNOWN_PATH,
        ),
        jsonrpc_routes=create_jsonrpc_routes(
            request_handler=request_handler,
            rpc_url="/a2a",
            enable_v0_3_compat=False,
        ),
    )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> JSONResponse:
        if pg_pool is not None:
            try:
                async with pg_pool.connection() as conn:
                    await conn.execute("SELECT 1")
            except Exception as exc:
                return JSONResponse(
                    status_code=503,
                    content={"status": "unavailable", "detail": str(exc)},
                )
        return JSONResponse(status_code=200, content={"status": "ready"})

    def _require_scope(request: Request, scope: str) -> dict[str, Any]:
        try:
            return api_verifier.verify_request(request, required_scope=scope)
        except PermissionError as exc:
            raise HTTPException(
                status_code=403,
                detail={
                    "reason_code": ReasonCode.UNAUTHORIZED_APPROVAL_ATTEMPT.value,
                    "error": str(exc),
                },
            ) from exc

    @app.post("/v1/runs")
    async def create_run(body: CreateRunRequest, request: Request) -> dict[str, Any]:
        claims = _require_scope(request, "dutybound:run")
        return await run_manager.create_and_start_run(
            tenant_id=body.tenant_id,
            trigger_ref=body.trigger_ref,
            snapshot_tag=body.snapshot_tag,
            since_tag=body.since_tag,
            initiator_sub=str(claims.get("sub", "api-caller")),
            trigger_kind="api",
            assurance_enabled=body.assurance_enabled,
            wait_until_pause=body.wait_until_pause,
        )

    @app.get("/v1/runs/{run_id}")
    async def get_run(run_id: str, request: Request) -> dict[str, Any]:
        _require_scope(request, "dutybound:run")
        try:
            return run_manager.get_run_snapshot(run_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/v1/runs/{run_id}/events")
    async def stream_run_events(
        run_id: str,
        request: Request,
        after: int = 0,
    ) -> StreamingResponse:
        _require_scope(request, "dutybound:run")
        last_event_hdr = request.headers.get("last-event-id")
        after_seq = (
            max(after, int(last_event_hdr))
            if last_event_hdr and last_event_hdr.isdigit()
            else after
        )
        try:
            gen = run_manager.stream_events(run_id=run_id, after_seq=after_seq)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return StreamingResponse(gen, media_type="text/event-stream")

    @app.post("/v1/runs/{run_id}/cancel")
    async def cancel_run(run_id: str, request: Request) -> dict[str, Any]:
        _require_scope(request, "dutybound:run")
        try:
            return await run_manager.cancel_run(run_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/v1/approvals")
    async def list_approvals(request: Request, status: str = "pending") -> dict[str, Any]:
        _require_scope(request, "dutybound:approve")
        if status != "pending":
            return {"approvals": []}
        return {"approvals": run_manager.list_pending_approvals()}

    @app.post("/v1/approvals/{approval_id}/decide")
    async def decide_approval(
        approval_id: str,
        body: DecideApprovalRequest,
        request: Request,
    ) -> dict[str, Any]:
        claims = _require_scope(request, "dutybound:approve")
        caller_sub = str(claims.get("sub", ""))
        scopes = set(str(claims.get("scope", "")).split())
        try:
            return await run_manager.decide_approval(
                approval_id=approval_id,
                caller_sub=caller_sub,
                caller_scopes=scopes,
                decision=body.decision,
                reason=body.reason,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except UnauthorizedApprovalError as exc:
            raise HTTPException(
                status_code=403,
                detail={
                    "reason_code": ReasonCode.UNAUTHORIZED_APPROVAL_ATTEMPT.value,
                    "error": str(exc),
                },
            ) from exc

    return app

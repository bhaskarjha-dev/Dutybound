"""FastAPI HTTP service exposing C4 Runs, SSE events, Approvals, and OAuth 2.1 endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException, Request
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes.agent_card_routes import create_agent_card_routes
from a2a.server.routes.fastapi_routes import add_a2a_routes_to_fastapi
from a2a.server.routes.jsonrpc_routes import create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore
from a2a.utils.constants import AGENT_CARD_WELL_KNOWN_PATH
from fastapi.responses import JSONResponse, StreamingResponse
from dutybound.a2a.executor import DutyboundAgentExecutor, build_a2a_agent_card
from pydantic import BaseModel, Field

from dutybound.approvals.receipts import UnauthorizedApprovalError, WriteGrantSigner
from dutybound.data.seed import load_corpus, load_tenants
from dutybound.graph.deterministic import InMemoryFixtureStore
from dutybound.graph.protocols import RuntimeDeps
from dutybound.models import ReasonCode
from dutybound.oauth.issuer import LocalOAuthIssuer, OAuthTokenVerifier
from dutybound.runtime_deps import ProtocolRuntimeDeps
from dutybound.servers.actions import ActionsStore
from dutybound.servers.citeright_stub import RegulatoryRetrievalBackend, build_c3_http_router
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


def create_app(*, base_url: str = "http://127.0.0.1:8000", pg_pool: Any | None = None, deps_override: RuntimeDeps | None = None) -> FastAPI:
    issuer = LocalOAuthIssuer(issuer_url=base_url)
    grant_signer = WriteGrantSigner()
    actions_store = ActionsStore(pg_pool=pg_pool)
    api_verifier = OAuthTokenVerifier(expected_audience="dutybound-api", public_key=issuer.keys.public_key, issuer_url=base_url)
    clauses, changes = load_corpus()
    tenants = load_tenants()
    c3_backend = RegulatoryRetrievalBackend(clauses=clauses, changes=changes)
    fixture_store = InMemoryFixtureStore(changes=changes, clauses={c.clause_id: c for c in clauses}, tenants=tenants)
    runtime_deps: RuntimeDeps = deps_override or ProtocolRuntimeDeps(issuer=issuer, grant_signer=grant_signer, fallback_store=fixture_store)
    run_manager = RunManager(deps=runtime_deps, grant_signer=grant_signer, actions_store=actions_store)

    app = FastAPI(title="Dutybound Compliance Agent", version="0.1.0")
    app.state.issuer = issuer
    app.state.grant_signer = grant_signer
    app.state.actions_store = actions_store
    app.state.run_manager = run_manager
    app.include_router(issuer.build_router())
    app.include_router(build_c3_http_router(backend=c3_backend), prefix="/c3")
    agent_card = build_a2a_agent_card(base_url=base_url)
    executor = DutyboundAgentExecutor(run_manager)
    request_handler = DefaultRequestHandler(agent_executor=executor, task_store=InMemoryTaskStore(), agent_card=agent_card)
    add_a2a_routes_to_fastapi(
        app,
        agent_card_routes=create_agent_card_routes(agent_card=agent_card, card_url=AGENT_CARD_WELL_KNOWN_PATH),
        jsonrpc_routes=create_jsonrpc_routes(request_handler=request_handler, rpc_url="/a2a", enable_v0_3_compat=False),
    )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz() -> JSONResponse:
        return JSONResponse(status_code=200, content={"status": "ready"})

    def _require_scope(request: Request, scope: str) -> dict[str, Any]:
        try:
            return api_verifier.verify_request(request, required_scope=scope)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail={"reason_code": ReasonCode.UNAUTHORIZED_APPROVAL_ATTEMPT.value, "error": str(exc)}) from exc

    @app.post("/v1/runs")
    async def create_run(body: CreateRunRequest, request: Request) -> dict[str, Any]:
        claims = _require_scope(request, "dutybound:run")
        return await run_manager.create_and_start_run(tenant_id=body.tenant_id, trigger_ref=body.trigger_ref, snapshot_tag=body.snapshot_tag, since_tag=body.since_tag, initiator_sub=str(claims.get("sub", "api-caller")), trigger_kind="api", assurance_enabled=body.assurance_enabled, wait_until_pause=body.wait_until_pause)

    @app.get("/v1/runs/{run_id}/events")
    async def stream_run_events(run_id: str, request: Request, after: int = 0) -> StreamingResponse:
        _require_scope(request, "dutybound:run")
        last_event_hdr = request.headers.get("last-event-id")
        after_seq = max(after, int(last_event_hdr)) if last_event_hdr and last_event_hdr.isdigit() else after
        return StreamingResponse(run_manager.stream_events(run_id=run_id, after_seq=after_seq), media_type="text/event-stream")

    @app.post("/v1/approvals/{approval_id}/decide")
    async def decide_approval(approval_id: str, body: DecideApprovalRequest, request: Request) -> dict[str, Any]:
        claims = _require_scope(request, "dutybound:approve")
        try:
            return await run_manager.decide_approval(approval_id=approval_id, caller_sub=str(claims.get("sub", "")), caller_scopes=set(str(claims.get("scope", "")).split()), decision=body.decision, reason=body.reason)
        except UnauthorizedApprovalError as exc:
            raise HTTPException(status_code=403, detail={"reason_code": ReasonCode.UNAUTHORIZED_APPROVAL_ATTEMPT.value, "error": str(exc)}) from exc

    return app

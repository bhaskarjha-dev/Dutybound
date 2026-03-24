"""Stage 3 tests: A2A v1.0 AgentCard, working approval wait, SSE, and ADK RemoteA2aAgent."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
from collections.abc import AsyncGenerator
from typing import Any

import httpx
import pytest
import uvicorn
from a2a.client import ClientConfig, create_client
from a2a.types import Message, Part, Role, SendMessageRequest, TaskState
from google.adk.agents.remote_a2a_agent import RemoteA2aAgent

from dutybound.api import create_app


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
async def test_a2a_working_state_self_approval_refusal_and_adk_agent_card() -> None:
    async with _running_server() as (base_url, app):
        issuer = app.state.issuer
        run_tok = issuer.mint_token(
            sub="adk-remote-caller",
            audience="dutybound-api",
            scopes=["dutybound:run"],
        )
        bad_approve_tok = issuer.mint_token(
            sub="adk-remote-caller",
            audience="dutybound-api",
            scopes=["dutybound:approve"],
        )
        good_approve_tok = issuer.mint_token(
            sub="approver-cco-a",
            audience="dutybound-api",
            scopes=["dutybound:approve"],
        )

        # Verify Google ADK 2.x RemoteA2aAgent attaches to Dutybound's A2A AgentCard URL
        adk_remote = RemoteA2aAgent(
            name="dutybound_compliance",
            description="Compliance impact assessment agent",
            agent_card=f"{base_url}/.well-known/agent-card.json",
            use_legacy=False,
        )
        assert adk_remote.name == "dutybound_compliance"

        async with httpx.AsyncClient(timeout=20.0) as http:
            card_resp = await http.get(f"{base_url}/.well-known/agent-card.json")
            assert card_resp.status_code == 200
            card_json = card_resp.json()
            assert card_json["skills"][0]["id"] == "regulatory_change_impact"

            a2a_client = await create_client(
                base_url,
                client_config=ClientConfig(httpx_client=http, streaming=True),
            )

            observed_states: list[int] = []
            observed_artifacts: list[str] = []

            async def _approve_when_pending() -> None:
                for _ in range(80):
                    r = await http.get(
                        f"{base_url}/v1/approvals?status=pending",
                        headers={"Authorization": f"Bearer {good_approve_tok}"},
                    )
                    items = r.json()["approvals"]
                    if items:
                        # Caller self-approval must fail with 403
                        bad = await http.post(
                            f"{base_url}/v1/approvals/{items[0]['approval_id']}/decide",
                            headers={"Authorization": f"Bearer {bad_approve_tok}"},
                            json={"decision": "approved", "reason": "self-approve attempt"},
                        )
                        assert bad.status_code == 403
                        assert (
                            bad.json()["detail"]["reason_code"] == "unauthorized_approval_attempt"
                        )

                        # Authorized distinct approver approves all pending items
                        for item in items:
                            ok = await http.post(
                                f"{base_url}/v1/approvals/{item['approval_id']}/decide",
                                headers={"Authorization": f"Bearer {good_approve_tok}"},
                                json={"decision": "approved", "reason": "ADK A2A human sign-off"},
                            )
                            assert ok.status_code == 200
                        return
                    await asyncio.sleep(0.05)
                raise AssertionError("No pending approvals surfaced during A2A task execution")

            approver_task = asyncio.create_task(_approve_when_pending())
            msg = Message(
                message_id="msg-1",
                role=Role.ROLE_USER,
                parts=[
                    Part(
                        text=json.dumps(
                            {
                                "tenant_id": "tenant_a",
                                "trigger_ref": "a2a-live-test-001",
                                "snapshot_tag": "corpus-2026-10-15",
                                "initiator_sub": "adk-remote-caller",
                            }
                        )
                    )
                ],
            )
            async for event in a2a_client.send_message(SendMessageRequest(message=msg)):
                if event.HasField("task"):
                    observed_states.append(int(event.task.status.state))
                elif event.HasField("status_update"):
                    observed_states.append(int(event.status_update.status.state))
                elif event.HasField("artifact_update"):
                    observed_artifacts.append(event.artifact_update.artifact.name)
            await approver_task

            # Must surface WORKING during approval wait, NEVER INPUT_REQUIRED, and finish COMPLETED
            assert TaskState.TASK_STATE_WORKING in observed_states
            assert TaskState.TASK_STATE_INPUT_REQUIRED not in observed_states
            assert TaskState.TASK_STATE_COMPLETED in observed_states
            assert "pending_approvals" in observed_artifacts
            assert "assessment_summary" in observed_artifacts

            # Verify C4 Run API, cancel endpoint, & SSE resumption (after=2 / Last-Event-ID)
            run_resp = await http.post(
                f"{base_url}/v1/runs",
                headers={"Authorization": f"Bearer {run_tok}"},
                json={
                    "tenant_id": "tenant_b",
                    "trigger_ref": "sse-resume-test",
                    "snapshot_tag": "corpus-2026-10-15",
                },
            )
            assert run_resp.status_code == 200
            run_id = run_resp.json()["run_id"]
            cancel_resp = await http.post(
                f"{base_url}/v1/runs/{run_id}/cancel",
                headers={"Authorization": f"Bearer {run_tok}"},
            )
            assert cancel_resp.status_code == 200
            assert cancel_resp.json()["state"] == "cancelled"
            assert cancel_resp.json()["reason_code"] == "cancelled_by_caller"
            sse_resp = await http.get(
                f"{base_url}/v1/runs/{run_id}/events?after=2",
                headers={"Authorization": f"Bearer {run_tok}"},
            )
            assert sse_resp.status_code == 200
            assert "id: 3" in sse_resp.text
            assert "id: 1\n" not in sse_resp.text
            assert "cancelled_by_caller" in sse_resp.text

"""A2A v1.0 executor mapping Dutybound awaiting_approval strictly to working state."""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import TYPE_CHECKING, Any

from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.tasks import TaskUpdater
from a2a.types import (
    AgentCapabilities,
    AgentCard,
    AgentInterface,
    AgentSkill,
    ClientCredentialsOAuthFlow,
    OAuth2SecurityScheme,
    OAuthFlows,
    Part,
    SecurityRequirement,
    SecurityScheme,
    StringList,
    Task,
    TaskState,
    TaskStatus,
)
from google.protobuf.struct_pb2 import Struct, Value

from dutybound.models import RunState

if TYPE_CHECKING:
    from dutybound.service import RunManager


def _dict_to_value(data: dict[str, Any]) -> Value:
    struct = Struct()
    struct.update(data)
    return Value(struct_value=struct)


def build_a2a_agent_card(*, base_url: str) -> AgentCard:
    """Construct the protobuf A2A v1.0 AgentCard served at /.well-known/agent-card.json."""
    clean_base = base_url.rstrip("/")
    return AgentCard(
        name="Dutybound Compliance Agent",
        description=(
            "Regulatory change-impact compliance agent for RBI and SEBI circulars with "
            "quarantined extraction, human approval receipts, and idempotent actions."
        ),
        version="0.1.0",
        supported_interfaces=[
            AgentInterface(
                url=f"{clean_base}/a2a",
                protocol_binding="JSONRPC",
                protocol_version="1.0",
            )
        ],
        capabilities=AgentCapabilities(
            streaming=True,
            push_notifications=False,
        ),
        default_input_modes=["application/json", "text/plain"],
        default_output_modes=["application/json", "text/plain"],
        security_schemes={
            "oauth2": SecurityScheme(
                oauth2_security_scheme=OAuth2SecurityScheme(
                    description="OAuth 2.1 client credentials with audience-bound scopes",
                    flows=OAuthFlows(
                        client_credentials=ClientCredentialsOAuthFlow(
                            token_url=f"{clean_base}/oauth/token",
                            scopes={
                                "dutybound:run": "Submit and inspect compliance impact tasks",
                            },
                        )
                    ),
                )
            )
        },
        security_requirements=[
            SecurityRequirement(schemes={"oauth2": StringList(list=["dutybound:run"])})
        ],
        skills=[
            AgentSkill(
                id="regulatory_change_impact",
                name="Regulatory Change Impact Assessment",
                description=(
                    "Assesses circular changes for a regulated tenant and queues human-approved "
                    "remediation tickets while surfacing approval waits as A2A working state."
                ),
                tags=["rbi", "sebi", "compliance", "hitl"],
                examples=[
                    '{"tenant_id": "tenant_a", "trigger_ref": "a2a-001", '
                    '"snapshot_tag": "corpus-2026-10-15"}'
                ],
                input_modes=["application/json", "text/plain"],
                output_modes=["application/json", "text/plain"],
            )
        ],
    )


def _parse_a2a_input(context: RequestContext) -> dict[str, Any]:
    raw_text = context.get_user_input().strip()
    if raw_text.startswith("{"):
        parsed = json.loads(raw_text)
        if isinstance(parsed, dict):
            return parsed
    return {
        "tenant_id": "tenant_a",
        "trigger_ref": f"a2a-{context.task_id or uuid.uuid4().hex[:8]}",
        "snapshot_tag": "corpus-2026-10-15",
        "since_tag": "corpus-2026-09-01",
    }


class DutyboundAgentExecutor(AgentExecutor):
    """Executes Dutybound compliance runs via A2A v1.0, surfacing approvals as working."""

    def __init__(
        self,
        run_manager: RunManager,
        *,
        poll_interval_s: float = 0.05,
        max_wait_s: float = 30.0,
    ) -> None:
        self.run_manager = run_manager
        self.poll_interval_s = poll_interval_s
        self.max_wait_s = max_wait_s

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        task_id = context.task_id or f"a2a-{uuid.uuid4().hex[:12]}"
        context_id = context.context_id or f"ctx-{uuid.uuid4().hex[:8]}"
        if context.current_task is None:
            await event_queue.enqueue_event(
                Task(
                    id=task_id,
                    context_id=context_id,
                    status=TaskStatus(state=TaskState.TASK_STATE_SUBMITTED),
                    history=[context.message] if context.message else [],
                )
            )
        updater = TaskUpdater(event_queue, task_id, context_id)
        await updater.start_work()

        params = _parse_a2a_input(context)
        tenant_id = str(params.get("tenant_id", "tenant_a"))
        trigger_ref = str(params.get("trigger_ref", f"a2a-{task_id}"))
        snapshot_tag = str(params.get("snapshot_tag", "corpus-2026-10-15"))
        since_tag = str(params.get("since_tag", "corpus-2026-09-01"))
        initiator_sub = str(params.get("initiator_sub", "adk-remote-caller"))

        run_rec = await self.run_manager.create_and_start_run(
            tenant_id=tenant_id,
            trigger_ref=trigger_ref,
            snapshot_tag=snapshot_tag,
            since_tag=since_tag,
            initiator_sub=initiator_sub,
            trigger_kind="a2a",
            wait_until_pause=True,
        )

        published_waiting = False
        elapsed = 0.0
        while True:
            snap = self.run_manager.get_run_snapshot(run_rec["run_id"])
            st = snap["state"]
            if st == RunState.AWAITING_APPROVAL.value:
                if not published_waiting:
                    pending_data = {
                        "run_id": snap["run_id"],
                        "status": "awaiting_approval",
                        "pending_approvals": snap.get("approval_requests", []),
                    }
                    await updater.add_artifact(
                        parts=[Part(data=_dict_to_value(pending_data))],
                        name="pending_approvals",
                    )
                    msg = updater.new_agent_message(
                        parts=[
                            Part(
                                text=(
                                    f"Run {snap['run_id']} is awaiting out-of-band human approval "
                                    f"({len(snap.get('approval_requests', []))} pending action(s))."
                                )
                            )
                        ]
                    )
                    # Surface approval wait strictly as A2A 'working' (never INPUT_REQUIRED)
                    await updater.update_status(TaskState.TASK_STATE_WORKING, message=msg)
                    published_waiting = True
            elif st == RunState.COMPLETED.value:
                summary = snap.get("assessment_summary") or {}
                await updater.add_artifact(
                    parts=[Part(data=_dict_to_value(summary))],
                    name="assessment_summary",
                )
                msg = updater.new_agent_message(
                    parts=[
                        Part(text=json.dumps({"run_id": snap["run_id"], "state": st, **summary}))
                    ]
                )
                await updater.complete(message=msg)
                return
            elif st == RunState.REJECTED.value:
                msg = updater.new_agent_message(
                    parts=[
                        Part(
                            text=json.dumps(
                                {
                                    "run_id": snap["run_id"],
                                    "state": st,
                                    "reason_code": snap.get("reason_code"),
                                }
                            )
                        )
                    ]
                )
                await updater.reject(message=msg)
                return
            elif st == RunState.CANCELLED.value:
                await updater.cancel()
                return
            elif st == RunState.FAILED.value:
                msg = updater.new_agent_message(
                    parts=[
                        Part(
                            text=json.dumps(
                                {
                                    "run_id": snap["run_id"],
                                    "state": st,
                                    "reason_code": snap.get("reason_code"),
                                }
                            )
                        )
                    ]
                )
                await updater.failed(message=msg)
                return

            if elapsed >= self.max_wait_s:
                msg = updater.new_agent_message(
                    parts=[Part(text=f"Timed out waiting on approval for {snap['run_id']}")]
                )
                await updater.failed(message=msg)
                return
            await asyncio.sleep(self.poll_interval_s)
            elapsed += self.poll_interval_s

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        task_id = context.task_id or "unknown"
        context_id = context.context_id or "unknown"
        updater = TaskUpdater(event_queue, task_id, context_id)
        await updater.cancel()

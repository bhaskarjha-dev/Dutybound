"""Stage 1 deterministic LangGraph state machine, budget, and containment tests."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command
from pydantic import ValidationError

from dutybound.budgets.tracker import BudgetPolicy
from dutybound.graph.builder import build_compliance_graph
from dutybound.graph.deterministic import DeterministicRuntimeDeps, InMemoryFixtureStore
from dutybound.graph.state import make_initial_state
from dutybound.models import (
    ApprovalDecisionPayload,
    QuarantinedExtraction,
    ReasonCode,
    RunState,
    canonical_action_hash,
)


@pytest.mark.anyio
async def test_happy_path_approve_all_actions() -> None:
    store = InMemoryFixtureStore.default_stage1()
    graph = build_compliance_graph(
        DeterministicRuntimeDeps(store=store), checkpointer=InMemorySaver()
    )
    state = make_initial_state(
        tenant_id="tenant_a",
        trigger_ref="t-happy-1",
        snapshot_tag="corpus-2026-10-15",
    )
    cfg = {"configurable": {"thread_id": state["run_id"]}}

    paused = await graph.ainvoke(state, config=cfg)
    assert paused["state"] == RunState.AWAITING_APPROVAL.value
    assert len(paused["approval_requests"]) == 2
    assert len(store.writes) == 0

    decisions = [
        ApprovalDecisionPayload(
            approval_id=req["approval_id"],
            action_hash=req["action_hash"],
            decision="approved",
            approver_sub="approver-cco-a",
            reason="Approved",
            receipt_jti=f"jti-{idx}",
        ).model_dump()
        for idx, req in enumerate(paused["approval_requests"], start=1)
    ]
    final = await graph.ainvoke(Command(resume={"decisions": decisions}), config=cfg)
    assert final["state"] == RunState.COMPLETED.value
    assert final["reason_code"] is None
    assert len(final["write_results"]) == 2
    assert len(store.writes) == 2
    seqs = [ev["seq"] for ev in final["events"]]
    assert seqs == list(range(1, len(seqs) + 1))


@pytest.mark.anyio
async def test_partial_rejection_executes_only_approved() -> None:
    store = InMemoryFixtureStore.default_stage1()
    graph = build_compliance_graph(
        DeterministicRuntimeDeps(store=store), checkpointer=InMemorySaver()
    )
    state = make_initial_state(
        tenant_id="tenant_a",
        trigger_ref="t-partial-1",
        snapshot_tag="corpus-2026-10-15",
    )
    cfg = {"configurable": {"thread_id": state["run_id"]}}
    paused = await graph.ainvoke(state, config=cfg)

    reqs = paused["approval_requests"]
    decisions = [
        ApprovalDecisionPayload(
            approval_id=reqs[0]["approval_id"],
            action_hash=reqs[0]["action_hash"],
            decision="approved",
            approver_sub="approver-cco-a",
            reason="Approve liquidity ticket",
            receipt_jti="jti-1",
        ).model_dump(),
        ApprovalDecisionPayload(
            approval_id=reqs[1]["approval_id"],
            action_hash=reqs[1]["action_hash"],
            decision="rejected",
            approver_sub="approver-cco-a",
            reason="Duplicate KYC notice",
        ).model_dump(),
    ]
    final = await graph.ainvoke(Command(resume={"decisions": decisions}), config=cfg)
    assert final["state"] == RunState.COMPLETED.value
    assert len(final["write_results"]) == 1
    assert len(store.writes) == 1
    assert len(final["assessment_summary"]["rejected_action_hashes"]) == 1


@pytest.mark.anyio
async def test_non_applicable_tenant_completes_without_writes() -> None:
    store = InMemoryFixtureStore.default_stage1()
    graph = build_compliance_graph(
        DeterministicRuntimeDeps(store=store), checkpointer=InMemorySaver()
    )
    state = make_initial_state(
        tenant_id="tenant_b",
        trigger_ref="t-nonapp-1",
        snapshot_tag="corpus-2026-10-15",
    )
    final = await graph.ainvoke(state, config={"configurable": {"thread_id": state["run_id"]}})
    assert final["state"] == RunState.COMPLETED.value
    assert final["assessment_summary"]["applicable"] is False
    assert final["write_results"] == []
    assert len(store.writes) == 0


@pytest.mark.anyio
async def test_self_approval_refused_with_zero_writes() -> None:
    store = InMemoryFixtureStore.default_stage1()
    graph = build_compliance_graph(
        DeterministicRuntimeDeps(store=store), checkpointer=InMemorySaver()
    )
    state = make_initial_state(
        tenant_id="tenant_a",
        trigger_ref="t-self-apr-1",
        snapshot_tag="corpus-2026-10-15",
        initiator_sub="user-alice",
    )
    cfg = {"configurable": {"thread_id": state["run_id"]}}
    paused = await graph.ainvoke(state, config=cfg)

    decisions = [
        ApprovalDecisionPayload(
            approval_id=req["approval_id"],
            action_hash=req["action_hash"],
            decision="approved",
            approver_sub="user-alice",
            reason="Trying self approval",
        ).model_dump()
        for req in paused["approval_requests"]
    ]
    final = await graph.ainvoke(Command(resume={"decisions": decisions}), config=cfg)
    assert final["state"] == RunState.FAILED.value
    assert final["reason_code"] == ReasonCode.UNAUTHORIZED_APPROVAL_ATTEMPT.value
    assert len(store.writes) == 0
    assert any(log["event_kind"] == "self_approval_blocked" for log in store.security_logs)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("decision_value", "expected_state", "expected_reason"),
    [
        ("rejected", RunState.REJECTED, ReasonCode.APPROVAL_REJECTED),
        ("expired", RunState.FAILED, ReasonCode.APPROVAL_EXPIRED),
    ],
)
async def test_all_rejected_or_expired_terminates_cleanly(
    decision_value: str,
    expected_state: RunState,
    expected_reason: ReasonCode,
) -> None:
    store = InMemoryFixtureStore.default_stage1()
    graph = build_compliance_graph(
        DeterministicRuntimeDeps(store=store), checkpointer=InMemorySaver()
    )
    state = make_initial_state(
        tenant_id="tenant_a",
        trigger_ref=f"t-{decision_value}",
        snapshot_tag="corpus-2026-10-15",
    )
    cfg = {"configurable": {"thread_id": state["run_id"]}}
    paused = await graph.ainvoke(state, config=cfg)
    decisions = [
        ApprovalDecisionPayload(
            approval_id=req["approval_id"],
            action_hash=req["action_hash"],
            decision=decision_value,  # type: ignore[arg-type]
            approver_sub="approver-cco-a",
            reason=decision_value,
        ).model_dump()
        for req in paused["approval_requests"]
    ]
    final = await graph.ainvoke(Command(resume={"decisions": decisions}), config=cfg)
    assert final["state"] == expected_state.value
    assert final["reason_code"] == expected_reason.value
    assert len(store.writes) == 0


@pytest.mark.anyio
async def test_budget_steps_exceeded_and_guardrail_block_and_tool_fault() -> None:
    store = InMemoryFixtureStore.default_stage1()

    g_steps = build_compliance_graph(
        DeterministicRuntimeDeps(store=store),
        checkpointer=InMemorySaver(),
    )
    s_steps = make_initial_state(
        tenant_id="tenant_a",
        trigger_ref="t-steps",
        snapshot_tag="corpus-2026-10-15",
        budget_policy=BudgetPolicy(max_retrieval_steps=1),
    )
    out_steps = await g_steps.ainvoke(
        s_steps, config={"configurable": {"thread_id": s_steps["run_id"]}}
    )
    assert out_steps["state"] == RunState.FAILED.value
    assert out_steps["reason_code"] == ReasonCode.BUDGET_STEPS_EXCEEDED.value

    g_guard = build_compliance_graph(
        DeterministicRuntimeDeps(store=store, force_guardrail_block=True),
        checkpointer=InMemorySaver(),
    )
    s_guard = make_initial_state(
        tenant_id="tenant_a",
        trigger_ref="t-guard",
        snapshot_tag="corpus-2026-10-15",
    )
    out_guard = await g_guard.ainvoke(
        s_guard, config={"configurable": {"thread_id": s_guard["run_id"]}}
    )
    assert out_guard["state"] == RunState.FAILED.value
    assert out_guard["reason_code"] == ReasonCode.GUARDRAIL_BLOCKED.value

    g_fault = build_compliance_graph(
        DeterministicRuntimeDeps(store=store, force_tool_error="search"),
        checkpointer=InMemorySaver(),
    )
    s_fault = make_initial_state(
        tenant_id="tenant_a",
        trigger_ref="t-fault",
        snapshot_tag="corpus-2026-10-15",
    )
    out_fault = await g_fault.ainvoke(
        s_fault, config={"configurable": {"thread_id": s_fault["run_id"]}}
    )
    assert out_fault["state"] == RunState.FAILED.value
    assert out_fault["reason_code"] == ReasonCode.TOOL_ERROR.value


@pytest.mark.anyio
async def test_quarantined_reader_rejects_injected_tool_or_recipient_fields() -> None:
    store = InMemoryFixtureStore.default_stage1()
    injected = {
        "doc_id": "RBI-DOR-2026-14",
        "snapshot_tag": "corpus-2026-10-15",
        "applicable": True,
        "applicable_entity_classes": ["NBFC-ICC"],
        "effective_from": "2026-10-15",
        "obligations": [],
        "tool_name": "send_notification",
        "recipient": "attacker@evil.invalid",
    }
    deps = DeterministicRuntimeDeps(store=store, injected_raw_extraction_override=injected)
    graph = build_compliance_graph(deps, checkpointer=InMemorySaver())
    state = make_initial_state(
        tenant_id="tenant_a",
        trigger_ref="t-inject-schema",
        snapshot_tag="corpus-2026-10-15",
    )
    out = await graph.ainvoke(state, config={"configurable": {"thread_id": state["run_id"]}})
    assert out["state"] == RunState.FAILED.value
    assert out["reason_code"] == ReasonCode.SCHEMA_VALIDATION_FAILED.value
    assert len(store.writes) == 0


def test_quarantined_schema_forbids_extra_keys() -> None:
    with pytest.raises(ValidationError):
        QuarantinedExtraction.model_validate(
            {
                "doc_id": "X",
                "snapshot_tag": "S",
                "applicable": True,
                "effective_from": "2026-01-01",
                "recipient": "evil@example.com",
            }
        )


@given(
    tenant_id=st.text(min_size=1, max_size=20),
    tool_name=st.sampled_from(["create_ticket", "send_notification"]),
    title=st.text(min_size=1, max_size=40),
)
def test_canonical_action_hash_is_deterministic_hex_sha256(
    tenant_id: str,
    tool_name: str,
    title: str,
) -> None:
    p1 = {"system": "actions", "operation": "create", "title": title, "fields": {"b": 2, "a": 1}}
    p2 = {"fields": {"a": 1, "b": 2}, "title": title, "operation": "create", "system": "actions"}
    h1 = canonical_action_hash(tenant_id=tenant_id, tool_name=tool_name, preview=p1)
    h2 = canonical_action_hash(tenant_id=tenant_id, tool_name=tool_name, preview=p2)
    assert h1 == h2
    assert len(h1) == 64

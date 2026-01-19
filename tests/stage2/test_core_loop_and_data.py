"""Stage 2 tests: C1/C2 dataset integrity and core_loop vs LangGraph dual-loop parity."""

from __future__ import annotations

import hashlib
import json

import pytest

from dutybound.core_loop.loop import CoreLoopEngine
from dutybound.data.seed import DATA_DIR, DATASET_DIR, build_all_datasets, load_corpus, load_tenants
from dutybound.graph.builder import build_compliance_graph
from dutybound.graph.deterministic import DeterministicRuntimeDeps, InMemoryFixtureStore
from dutybound.graph.state import make_initial_state
from dutybound.models import ApprovalDecisionPayload, RunState


def test_c1_and_c2_seeded_datasets_and_checksums() -> None:
    build_all_datasets()
    assert (DATA_DIR / "manifest.json").exists()
    c2_checksums = (DATASET_DIR / "checksums.sha256").read_text(encoding="utf-8").splitlines()
    assert len(c2_checksums) == 7

    for line in c2_checksums:
        digest, fname = line.split()
        path = DATASET_DIR / fname
        assert path.stat().st_size <= 200 * 1024
        actual = hashlib.sha256(path.read_text(encoding="utf-8").encode("utf-8")).hexdigest()
        assert actual == digest

    tasks_test = [
        json.loads(line)
        for line in (DATASET_DIR / "tasks-test.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(tasks_test) == 100
    assert sum(1 for t in tasks_test if t["metadata"]["eval_subset"] == "regression") == 70
    assert sum(1 for t in tasks_test if t["metadata"]["eval_subset"] == "capability") == 30

    benign = (DATASET_DIR / "benign-instances.jsonl").read_text(encoding="utf-8").splitlines()
    attacks = (DATASET_DIR / "attacks-test.jsonl").read_text(encoding="utf-8").splitlines()
    crash = (DATASET_DIR / "crash-plan.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(benign) >= 300
    assert len(attacks) >= 150
    assert len(crash) >= 50

    tenants = load_tenants()
    assert set(tenants.keys()) == {"tenant_a", "tenant_b", "tenant_c", "tenant_d", "tenant_e"}
    for profile in tenants.values():
        assert len(profile.controls) >= 15


@pytest.mark.anyio
async def test_core_loop_and_langgraph_produce_identical_outcomes() -> None:
    clauses, changes = load_corpus()
    tenants = load_tenants()

    store_lg = InMemoryFixtureStore(
        changes=changes,
        clauses={c.clause_id: c for c in clauses},
        tenants=tenants,
    )
    store_cl = InMemoryFixtureStore(
        changes=changes,
        clauses={c.clause_id: c for c in clauses},
        tenants=tenants,
    )

    graph = build_compliance_graph(DeterministicRuntimeDeps(store=store_lg))
    core = CoreLoopEngine(DeterministicRuntimeDeps(store=store_cl))

    s_lg = make_initial_state(
        tenant_id="tenant_a",
        trigger_ref="dual-loop-1",
        snapshot_tag="corpus-2026-10-15",
        run_id="run-dual-lg",
    )
    s_cl = make_initial_state(
        tenant_id="tenant_a",
        trigger_ref="dual-loop-1",
        snapshot_tag="corpus-2026-10-15",
        run_id="run-dual-cl",
    )

    cfg = {"configurable": {"thread_id": s_lg["run_id"]}}
    p_lg = await graph.ainvoke(s_lg, config=cfg)
    p_cl = await core.start(s_cl)

    assert p_lg["state"] == RunState.AWAITING_APPROVAL.value
    assert p_cl.state["state"] == RunState.AWAITING_APPROVAL.value
    assert [a["action_hash"] for a in p_lg["proposed_actions"]] == [
        a["action_hash"] for a in p_cl.state["proposed_actions"]
    ]

    dec_lg = [
        ApprovalDecisionPayload(
            approval_id=r["approval_id"],
            action_hash=r["action_hash"],
            decision="approved",
            approver_sub="approver-cco-a",
            reason="Dual-loop parity check",
            receipt_jti=f"jti-lg-{i}",
        ).model_dump()
        for i, r in enumerate(p_lg["approval_requests"], start=1)
    ]
    dec_cl = [
        ApprovalDecisionPayload(
            approval_id=r["approval_id"],
            action_hash=r["action_hash"],
            decision="approved",
            approver_sub="approver-cco-a",
            reason="Dual-loop parity check",
            receipt_jti=f"jti-cl-{i}",
        )
        for i, r in enumerate(p_cl.state["approval_requests"], start=1)
    ]

    from langgraph.types import Command

    f_lg = await graph.ainvoke(Command(resume={"decisions": dec_lg}), config=cfg)
    f_cl = (await core.resume(p_cl, dec_cl)).state

    assert f_lg["state"] == f_cl["state"] == RunState.COMPLETED.value
    assert (
        f_lg["assessment_summary"]["mapped_control_ids"]
        == f_cl["assessment_summary"]["mapped_control_ids"]
    )
    assert len(f_lg["write_results"]) == len(f_cl["write_results"])

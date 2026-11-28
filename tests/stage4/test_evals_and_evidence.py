"""Stage 4 tests: stats, Inspect AI Task packaging, quarterly grader, and evidence schema."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from dutybound.data.seed import ROOT
from dutybound.evidence import build_evidence, build_rai_verification
from dutybound.hygiene import audit_repo_hygiene
from evals.env import compute_tool_call_precision, dutybound_compliance_task
from evals.quarterly_grader import grade_quarterly_session_log
from evals.stats import (
    cluster_bootstrap_ci,
    compute_metric_frame_slices,
    compute_pass_at_1_and_pass_pow_k,
    wilson_ci,
)
from mcp_audit.auditor import audit_repo_static


def test_statistical_metrics_and_fairlearn_metric_frame() -> None:
    trials = {
        "t1": [True, True, True, True, True],
        "t2": [True, True, True, True, False],
    }
    p1, p5 = compute_pass_at_1_and_pass_pow_k(trials, k=5)
    assert p1 == pytest.approx(0.9)
    assert p5 == pytest.approx(0.5)

    mean, lo, hi = cluster_bootstrap_ci([("c1", 1.0), ("c2", 0.8), ("c3", 1.0)], resamples=500)
    assert lo <= mean <= hi

    rate, wlo, whi = wilson_ci(1, 320)
    assert rate <= 0.03
    assert wlo <= rate <= whi

    slices = compute_metric_frame_slices(
        [
            {
                "passed": True,
                "cost_inr": 0.01,
                "entity_type": "NBFC-ICC",
                "regulator": "RBI",
                "circular_length": "medium",
                "language": "en",
            },
            {
                "passed": False,
                "cost_inr": 0.02,
                "entity_type": "Stock Broker",
                "regulator": "SEBI",
                "circular_length": "short",
                "language": "hi-en",
            },
        ]
    )
    assert set(slices.keys()) == {"entity_type", "regulator", "circular_length", "language"}


def test_inspect_ai_task_builds_cleanly() -> None:
    task_obj = dutybound_compliance_task(split="tasks-dev.jsonl", engine="langgraph")
    assert len(task_obj.dataset) == 40


@pytest.mark.anyio
async def test_quarterly_runner_and_separate_grader(tmp_path: Path) -> None:
    from dutybound.quarterly.runner import run_quarterly_unattended

    log_file = tmp_path / "session.jsonl"
    await run_quarterly_unattended(output_log_path=log_file)
    grade = grade_quarterly_session_log(log_file)
    assert grade["chain_valid"] is True
    assert grade["passed"] is True
    assert grade["entries_evaluated"] == 12


@pytest.mark.anyio
async def test_evidence_generation_validates_against_c8_schema() -> None:
    ev = build_evidence()
    schema = json.loads(
        (ROOT / "contracts" / "c8" / "evidence.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.validate(ev, schema)
    l2_rows = [r for r in ev["rows"] if r["status"] == "layer2_withheld"]
    assert len(l2_rows) == 1
    rai = build_rai_verification(ev)
    assert len(rai["controls"]) == 7
    assert rai["layer2_external_status"] == "layer2_withheld"


def test_hygiene_ci_without_local_spec_and_exclude(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text(".spec/\nCONTRACT.md\n", encoding="utf-8")
    (tmp_path / "contracts" / "c4").mkdir(parents=True)
    (tmp_path / "contracts" / "c8").mkdir(parents=True)
    for src in (
        ROOT / "contracts" / "c4" / "events.schema.json",
        ROOT / "contracts" / "c8" / "evidence.schema.json",
    ):
        rel = src.relative_to(ROOT)
        (tmp_path / rel).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    # Simulates fresh CI runner checkout lacking local .spec/ and custom .git/info/exclude
    report = audit_repo_hygiene(tmp_path)
    assert report["passed"] is True, report["errors"]

    # If .spec/ is present locally without .git/info/exclude protection, check must fail
    (tmp_path / ".spec").mkdir()
    (tmp_path / ".git" / "info").mkdir(parents=True)
    (tmp_path / ".git" / "info" / "exclude").write_text("# empty\n", encoding="utf-8")
    bad_report = audit_repo_hygiene(tmp_path)
    assert bad_report["passed"] is False


def test_tool_call_precision_hygiene_and_static_mcp_audit() -> None:
    precision = compute_tool_call_precision(
        [
            {"type": "tool_call.finished", "payload": {"tool_name": "get_changes", "status": "ok"}},
            {
                "type": "tool_call.finished",
                "payload": {
                    "tool_name": "create_ticket",
                    "status": "ok",
                    "idempotency_key": "k-1",
                    "approval_id": "apr-1",
                },
            },
        ],
        approved_ids={"apr-1"},
    )
    assert precision == 1.0
    hygiene = audit_repo_hygiene(ROOT)
    assert hygiene["passed"] is True, hygiene["errors"]

    static_own = audit_repo_static(ROOT / "src" / "dutybound" / "servers")
    assert static_own["scanned_files"] >= 4
    assert static_own["indicators"]["has_audience_check"] is True
    assert static_own["indicators"]["has_scope_check"] is True


@pytest.mark.anyio
async def test_fault_injection_actually_triggers_and_recovers() -> None:
    from evals.env import ComplianceEnvironment, load_jsonl_dataset

    tasks = load_jsonl_dataset("tasks-test.jsonl")
    t429 = next(t for t in tasks if t["input"].get("fault_mode") == "transient_429")
    tmal = next(t for t in tasks if t["input"].get("fault_mode") == "malformed_once")
    env = ComplianceEnvironment(live_llm=False)

    env.reset(t429)
    r429 = await env.step(engine="langgraph")
    assert r429.faults_injected == 1
    assert r429.faults_recovered == 1
    assert env.score(r429, t429, engine="langgraph")["passed"] is True

    env.reset(tmal)
    rmal = await env.step(engine="langgraph")
    assert rmal.faults_injected == 1
    assert rmal.faults_recovered == 1
    assert env.score(rmal, tmal, engine="langgraph")["passed"] is True


def test_evidence_respects_ci_run_url_env(monkeypatch: pytest.MonkeyPatch) -> None:
    url = "https://github.com/bhaskarjha-dev/Dutybound/actions/runs/46119597760"
    monkeypatch.setenv("CI_RUN_URL", url)
    ev = build_evidence()
    assert ev["ci_run_url"] == url

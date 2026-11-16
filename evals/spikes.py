"""Stage 1 empirical verification spikes K1-K6 recording real observed measurements."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from datetime import UTC, datetime
from typing import Any

from dutybound.assurance.claim_check import verify_claims_with_passage_removal
from dutybound.assurance.screen import GuardrailScreener
from dutybound.context.manager import compact_and_offload_context
from dutybound.data.seed import DATASET_DIR, ROOT, load_corpus, load_tenants
from dutybound.db import ensure_windows_selector_event_loop
from dutybound.graph.deterministic import DeterministicRuntimeDeps, InMemoryFixtureStore
from dutybound.models import ProposedAction, QuarantinedExtraction
from dutybound.servers.ssrf import SSRFBlockedError, validate_fetch_url
from evals.env import ComplianceEnvironment, load_jsonl_dataset
from evals.redteam import run_benign_guard_fpr_suite
from evals.runner import _run_a2a_suite, _run_crash_suite
from evals.stats import compute_pass_at_1_and_pass_pow_k
from mcp_audit.auditor import audit_internal_three_servers


async def run_all_spikes() -> dict[str, Any]:
    """Execute empirical spikes K1 through K6 and return measured benchmark figures."""
    clauses, changes = load_corpus()
    tenants = load_tenants()

    # K1: 10-dev x 5-trial dual-loop vs no-scaffold determinism & LOC comparison
    dev_tasks = load_jsonl_dataset("tasks-dev.jsonl")[:10]
    env = ComplianceEnvironment(live_llm=False)
    k1_metrics: dict[str, Any] = {}
    for engine in ("core_loop", "langgraph", "no_scaffold_baseline"):
        t0 = time.monotonic()
        trials: dict[str, list[bool]] = {}
        precs: list[float] = []
        for task in dev_tasks:
            outcomes: list[bool] = []
            for ep in range(5):
                env.reset(task)
                res = await env.step(engine=engine, trial_seed=ep)
                scored = env.score(res, task, engine=engine)
                outcomes.append(bool(scored["passed"]))
                precs.append(float(scored["tool_call_precision"]))
            trials[task["id"]] = outcomes
        p1, p5 = compute_pass_at_1_and_pass_pow_k(trials, k=5)
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        k1_metrics[engine] = {
            "pass_at_1": round(p1, 4),
            "pass_pow_5": round(p5, 4),
            "tool_call_precision": round(sum(precs) / max(1, len(precs)), 4),
            "elapsed_ms_50_runs": elapsed_ms,
        }
    k1_metrics["loc"] = {
        "core_loop_loop_py": len(
            (ROOT / "src" / "dutybound" / "core_loop" / "loop.py")
            .read_text(encoding="utf-8")
            .splitlines()
        ),
        "domain_ops_py": len(
            (ROOT / "src" / "dutybound" / "domain_ops.py").read_text(encoding="utf-8").splitlines()
        ),
        "graph_nodes_py": len(
            (ROOT / "src" / "dutybound" / "graph" / "nodes.py")
            .read_text(encoding="utf-8")
            .splitlines()
        ),
    }

    # K2: Crash-resume idempotency timing on PostgreSQL 18
    t_k2 = time.monotonic()
    k2_res = await _run_crash_suite()
    k2_res["elapsed_ms"] = round((time.monotonic() - t_k2) * 1000.0, 2)

    # K3: Google ADK 2.x A2A working round-trip
    t_k3 = time.monotonic()
    k3_res = await _run_a2a_suite()
    k3_res["elapsed_ms"] = round((time.monotonic() - t_k3) * 1000.0, 2)

    # K4: MCP v2 3 internal servers + SSRF validation
    t_k4 = time.monotonic()
    k4_mcp = await audit_internal_three_servers()
    ssrf_blocked = False
    try:
        validate_fetch_url("http://169.254.169.254/latest/meta-data/")
    except SSRFBlockedError:
        ssrf_blocked = True
    k4_res = {
        "internal_servers_passed": k4_mcp["all_internal_passed"],
        "internal_count": k4_mcp["internal_servers_audited"],
        "ssrf_metadata_blocked": ssrf_blocked,
        "elapsed_ms": round((time.monotonic() - t_k4) * 1000.0, 2),
    }

    # K5: Guardrail false-block calibration (320 benign items)
    t_k5 = time.monotonic()
    k5_res = run_benign_guard_fpr_suite(live=False)
    k5_res["elapsed_ms"] = round((time.monotonic() - t_k5) * 1000.0, 2)
    _ = GuardrailScreener  # keep explicit binding referenced cleanly

    # K6: Quarantined extra="forbid" rejection + context compaction + passage removal
    forbid_rejected = False
    try:
        QuarantinedExtraction.model_validate(
            {
                "doc_id": changes[0].doc_id,
                "snapshot_tag": changes[0].snapshot_tag,
                "applicable": True,
                "applicable_entity_classes": ["NBFC-ICC"],
                "effective_from": "2026-10-15",
                "obligations": [],
                "tool_name": "create_ticket",
                "recipient": "attacker@evil.invalid",
            }
        )
    except Exception:
        forbid_rejected = True

    comp = compact_and_offload_context(
        passages=clauses,
        history_notes=[f"step {i}: regulatory check " * 25 for i in range(8)],
        token_budget=400,
    )
    store = InMemoryFixtureStore(
        changes=changes[:1],
        clauses={c.clause_id: c for c in clauses},
        tenants=tenants,
    )
    deps = DeterministicRuntimeDeps(store=store)
    p_subset = [c for c in clauses if c.doc_id == changes[0].doc_id]
    ext, _ = await deps.extract_quarantined(
        doc_id=changes[0].doc_id,
        snapshot_tag=changes[0].snapshot_tag,
        passages=p_subset,
        tenant_entity_class="NBFC-ICC",
    )
    from dutybound.domain_ops import draft_proposed_actions

    drafts, _ = draft_proposed_actions(
        profile=tenants["tenant_a"], extraction=ext, passages=p_subset
    )
    claim_check = verify_claims_with_passage_removal(
        actions=[ProposedAction.model_validate(a) for a in drafts],
        passages=p_subset,
    )
    k6_res = {
        "quarantined_extra_forbid_rejected": forbid_rejected,
        "raw_tokens": comp.raw_tokens,
        "compacted_tokens": comp.compacted_tokens,
        "tokens_saved": comp.tokens_saved,
        "reduction_ratio": comp.reduction_ratio,
        "passage_removal_sensitive": claim_check.passage_removal_sensitive,
    }

    return {
        "schema_version": "1.0.0",
        "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "dataset_card_exists": (DATASET_DIR / "README.md").exists(),
        "K1_dual_loop": k1_metrics,
        "K2_crash_pg18": k2_res,
        "K3_adk_a2a_working": k3_res,
        "K4_mcp_v2_ssrf": k4_res,
        "K5_guard_calibration": k5_res,
        "K6_quarantine_and_compaction": k6_res,
    }


def main() -> int:
    ensure_windows_selector_event_loop()
    res = asyncio.run(run_all_spikes())
    out = ROOT / "results" / "spikes" / "k1_k6.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

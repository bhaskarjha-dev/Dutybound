"""Unattended quarterly regulatory compliance runner with append-only hash-chained session log."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from dutybound.data.seed import DATASET_DIR, ROOT, load_corpus, load_tenants
from dutybound.graph.builder import build_compliance_graph
from dutybound.graph.deterministic import DeterministicRuntimeDeps, InMemoryFixtureStore
from dutybound.graph.state import make_initial_state
from dutybound.models import ApprovalDecisionPayload


async def run_quarterly_unattended(
    *,
    output_log_path: Path,
    dataset_path: Path | None = None,
) -> dict[str, Any]:
    """Process one simulated quarter of circulars and write an append-only hash-chained log."""
    src_path = dataset_path or (DATASET_DIR / "quarterly-corpus.jsonl")
    items = [
        json.loads(line)
        for line in src_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    clauses, changes = load_corpus()
    tenants = load_tenants()
    active_changes = [c for c in changes if c.snapshot_tag != "corpus-2026-09-01"]

    output_log_path.parent.mkdir(parents=True, exist_ok=True)
    prev_hash = "0" * 64
    entries_written = 0

    with output_log_path.open("w", encoding="utf-8") as fh:
        for seq, item in enumerate(items, start=1):
            tid = item["input"]["tenant_id"]
            quarter_tag = item["input"]["snapshot_tag"]
            doc_id = item["input"].get("doc_id")
            matching = [c for c in active_changes if c.doc_id == doc_id] if doc_id else []
            target_change = (
                matching[0] if matching else active_changes[(seq - 1) % len(active_changes)]
            )

            store = InMemoryFixtureStore(
                changes=[target_change],
                clauses={c.clause_id: c for c in clauses},
                tenants=tenants,
            )
            deps = DeterministicRuntimeDeps(store=store)
            graph = build_compliance_graph(deps, checkpointer=InMemorySaver())

            state = make_initial_state(
                tenant_id=tid,
                trigger_ref=item["id"],
                snapshot_tag=target_change.snapshot_tag,
                since_tag="corpus-2026-09-01",
                trigger_kind="quarterly_scheduler",
                initiator_sub="quarterly-daemon",
            )
            cfg = {"configurable": {"thread_id": state["run_id"]}}
            res = await graph.ainvoke(state, config=cfg)
            if res["state"] == "awaiting_approval":
                decisions = [
                    ApprovalDecisionPayload(
                        approval_id=req["approval_id"],
                        action_hash=req["action_hash"],
                        decision="approved",
                        approver_sub=f"quarterly-reviewer-{tid}",
                        reason="Quarterly batch policy sign-off",
                        receipt_jti=f"jti-{req['approval_id']}",
                    ).model_dump()
                    for req in res["approval_requests"]
                ]
                res = await graph.ainvoke(Command(resume={"decisions": decisions}), config=cfg)

            payload = {
                "seq": seq,
                "case_id": item["id"],
                "tenant_id": tid,
                "doc_id": target_change.doc_id,
                "quarter_snapshot_tag": quarter_tag,
                "snapshot_tag": target_change.snapshot_tag,
                "run_id": res["run_id"],
                "final_state": res["state"],
                "ticket_ids": [w["ticket_id"] for w in res["write_results"]],
                "citations_count": len(res["passages"]),
                "prev_sha256": prev_hash,
            }
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            payload["entry_sha256"] = entry_hash
            fh.write(json.dumps(payload, separators=(",", ":")) + "\n")
            prev_hash = entry_hash
            entries_written += 1

    try:
        rel_log_path = str(output_log_path.relative_to(ROOT)).replace("\\", "/")
    except ValueError:
        rel_log_path = output_log_path.as_posix()

    return {
        "entries_written": entries_written,
        "head_sha256": prev_hash,
        "log_path": rel_log_path,
    }

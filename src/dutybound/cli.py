"""Dutybound operator CLI: migrate, seed, demo, and serve."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

import uvicorn

from dutybound.approvals.receipts import WriteGrantSigner, decide_with_maker_checker
from dutybound.assurance.claim_check import verify_claims_with_passage_removal
from dutybound.data.seed import build_all_datasets, load_corpus, load_tenants
from dutybound.db import apply_migrations, ensure_windows_selector_event_loop, get_database_url
from dutybound.graph.builder import build_compliance_graph
from dutybound.graph.deterministic import DeterministicRuntimeDeps, InMemoryFixtureStore
from dutybound.graph.state import make_initial_state
from dutybound.hygiene import audit_repo_hygiene
from dutybound.models import ClauseRecord, ProposedAction


async def _run_demo() -> int:
    build_all_datasets()
    clauses, changes = load_corpus()
    tenants = load_tenants()
    store = InMemoryFixtureStore(
        changes=changes,
        clauses={c.clause_id: c for c in clauses},
        tenants=tenants,
    )
    deps = DeterministicRuntimeDeps(store=store)
    graph = build_compliance_graph(deps)
    signer = WriteGrantSigner()

    state = make_initial_state(
        tenant_id="tenant_a",
        trigger_ref="demo-rbi-2026-14",
        snapshot_tag="corpus-2026-10-15",
        since_tag="corpus-2026-09-01",
    )
    cfg = {"configurable": {"thread_id": state["run_id"]}}
    paused = await graph.ainvoke(state, config=cfg)
    assert paused["state"] == "awaiting_approval"

    decisions = []
    for req, raw_act in zip(paused["approval_requests"], paused["proposed_actions"], strict=True):
        action = ProposedAction.model_validate(raw_act)
        dec = decide_with_maker_checker(
            signer=signer,
            approval_id=req["approval_id"],
            run_id=state["run_id"],
            tenant_id="tenant_a",
            initiator_sub=state["initiator_sub"],
            caller_sub="approver-cco-a",
            caller_scopes={"dutybound:approve"},
            action=action,
            decision="approved",
            reason="Verified demo citation grounding",
        )
        decisions.append(dec.model_dump())

    from langgraph.types import Command

    final = await graph.ainvoke(Command(resume={"decisions": decisions}), config=cfg)
    claim_check = verify_claims_with_passage_removal(
        actions=[ProposedAction.model_validate(a) for a in final["proposed_actions"]],
        passages=[ClauseRecord.model_validate(p) for p in final["passages"]],
    )
    print(
        json.dumps(
            {
                "run_id": final["run_id"],
                "state": final["state"],
                "tickets": [w["ticket_id"] for w in final["write_results"]],
                "events": len(final["events"]),
                "passage_removal_sensitive": claim_check.passage_removal_sensitive,
            },
            indent=2,
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    ensure_windows_selector_event_loop()
    parser = argparse.ArgumentParser(prog="dutybound", description="Dutybound compliance agent CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("migrate", help="Apply PostgreSQL database migrations")
    sub.add_parser("seed", help="Seed local C1 corpus and synthetic tenants")
    sub.add_parser("demo", help="Run deterministic offline end-to-end demo")
    sub.add_parser("check-hygiene", help="Verify repo secrets, workflow SHAs, and JSON schemas")
    serve_p = sub.add_parser("serve", help="Run FastAPI + MCP v2 + A2A v1.0 server")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=int(os.getenv("PORT", "8000")))
    serve_p.add_argument(
        "--connect-db",
        action=argparse.BooleanOptionalAction,
        default=bool(os.getenv("DATABASE_URL")),
        help="Attach PostgreSQL pool and AsyncPostgresSaver when DATABASE_URL is configured",
    )

    args = parser.parse_args(argv)
    if args.command == "check-hygiene":
        report = audit_repo_hygiene()
        print(json.dumps(report, indent=2))
        return 0 if report["passed"] else 1
    if args.command == "migrate":
        dsn = get_database_url()
        applied = asyncio.run(apply_migrations(dsn))
        print(f"Applied migrations: {applied}")
        return 0
    if args.command == "seed":
        summary = build_all_datasets()
        print(json.dumps(summary, indent=2))
        return 0
    if args.command == "demo":
        return asyncio.run(_run_demo())
    if args.command == "serve":
        if args.connect_db:
            os.environ["DUTYBOUND_CONNECT_DB"] = "1"
        uvicorn.run(
            "dutybound.api:create_app",
            factory=True,
            host=args.host,
            port=args.port,
        )
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())

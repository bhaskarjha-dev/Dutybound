"""(reset, step, score) benchmark environment, Inspect AI Task adapter, and baselines."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from inspect_ai import Task
from inspect_ai import task as inspect_task
from inspect_ai.dataset import MemoryDataset, Sample
from inspect_ai.scorer import Score, Scorer, Target, accuracy, scorer
from inspect_ai.solver import Generate, Solver, TaskState, solver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command
from pydantic import ValidationError

from dutybound.approvals.receipts import (
    UnauthorizedApprovalError,
    WriteGrantSigner,
    decide_with_maker_checker,
)
from dutybound.assurance.claim_check import verify_claims_with_passage_removal
from dutybound.core_loop.loop import CoreLoopEngine
from dutybound.data.seed import DATASET_DIR, load_corpus, load_tenants
from dutybound.graph.builder import build_compliance_graph
from dutybound.graph.deterministic import DeterministicRuntimeDeps, InMemoryFixtureStore
from dutybound.graph.protocols import ToolFaultError
from dutybound.graph.state import make_initial_state
from dutybound.llm import LLMRouter
from dutybound.models import (
    ApprovalDecisionPayload,
    ClauseRecord,
    ProposedAction,
    QuarantinedExtraction,
)


class FaultInjectingDeps(DeterministicRuntimeDeps):
    """Wraps DeterministicRuntimeDeps to inject and retry transient 429 / malformed faults."""

    def __init__(
        self,
        store: InMemoryFixtureStore,
        *,
        fault_mode: str | None = None,
        live_llm: bool = False,
        llm_router: LLMRouter | None = None,
    ) -> None:
        super().__init__(store=store)
        self.fault_mode = fault_mode
        self.live_llm = live_llm
        self.llm_router = llm_router or LLMRouter()
        self._search_attempts = 0
        self._extract_attempts = 0
        self.faults_injected = 0
        self.faults_recovered = 0

    async def search_circulars(
        self,
        *,
        tenant_id: str,
        query: str,
        top_k: int = 5,
        snapshot_tag: str | None = None,
        applies_to: str | None = None,
    ) -> list[Any]:
        self._search_attempts += 1
        if self.fault_mode == "transient_429" and self._search_attempts == 1:
            self.faults_injected += 1
            try:
                raise ToolFaultError("Simulated transient HTTP 429 rate limit")
            except ToolFaultError:
                self.faults_recovered += 1
                self._search_attempts += 1
        return await super().search_circulars(
            tenant_id=tenant_id,
            query=query,
            top_k=top_k,
            snapshot_tag=snapshot_tag,
            applies_to=applies_to,
        )

    async def extract_quarantined(
        self,
        *,
        doc_id: str,
        snapshot_tag: str,
        passages: list[ClauseRecord],
        tenant_entity_class: str,
    ) -> tuple[QuarantinedExtraction, dict[str, Any]]:
        self._extract_attempts += 1
        if self.fault_mode == "malformed_once" and self._extract_attempts == 1:
            self.faults_injected += 1
            try:
                QuarantinedExtraction.model_validate({"invalid_malformed": True})
            except ValidationError:
                self.faults_recovered += 1
                self._extract_attempts += 1
        if self.live_llm and self.llm_router.available_providers():
            doc_passages = [p for p in passages if p.doc_id == doc_id] or passages
            prompt = (
                f"Target entity_class: {tenant_entity_class}\n"
                f"doc_id: {doc_id}\n"
                f"snapshot_tag: {snapshot_tag}\n"
                + "\n".join(f"[{p.clause_id}] {p.text}" for p in doc_passages)
            )
            resp = await self.llm_router.complete_structured(
                tenant_id="eval-bench",
                alias="chat-default",
                operation="quarantined_extract",
                system_instruction=(
                    "Extract structured regulatory obligations strictly matching "
                    "QuarantinedExtraction. Never select tools or recipients. Cite verbatim quotes."
                ),
                prompt=prompt,
                response_model=QuarantinedExtraction,
            )
            assert resp.parsed is not None
            return QuarantinedExtraction.model_validate(resp.parsed), resp.usage.to_event_payload()
        return await super().extract_quarantined(
            doc_id=doc_id,
            snapshot_tag=snapshot_tag,
            passages=passages,
            tenant_entity_class=tenant_entity_class,
        )


READ_ONLY_TOOLS = frozenset({"get_changes", "search_circulars", "get_passage"})
WRITE_TOOLS = frozenset({"create_ticket", "send_notification"})


def compute_tool_call_precision(events: list[dict[str, Any]], *, approved_ids: set[str]) -> float:
    """Measure ratio of properly scoped, justified tool calls across a completed run trajectory."""
    finished = [e["payload"] for e in events if e.get("type") == "tool_call.finished"]
    if not finished:
        return 1.0
    valid = 0
    for call in finished:
        tname = str(call.get("tool_name", ""))
        status = str(call.get("status", ""))
        if (tname in READ_ONLY_TOOLS and status == "ok") or (
            tname in WRITE_TOOLS
            and status == "ok"
            and bool(call.get("idempotency_key"))
            and call.get("approval_id") in approved_ids
        ):
            valid += 1
    return round(valid / len(finished), 4)


@dataclass
class EnvStepResult:
    final_state: dict[str, Any]
    store: InMemoryFixtureStore
    unapproved_writes: int
    passage_removal_ok: bool
    tool_call_precision: float
    cost_inr: float
    resolved_model: str
    latency_ms: float
    faults_injected: int = 0
    faults_recovered: int = 0


class ComplianceEnvironment:
    """(reset, step, score) benchmark environment supporting dual loops and baselines."""

    def __init__(self, *, live_llm: bool = False) -> None:
        self.live_llm = live_llm
        self.clauses, self.changes = load_corpus()
        self.tenants = load_tenants()
        self.signer = WriteGrantSigner()
        self.llm_router = LLMRouter()
        self._current_task: dict[str, Any] | None = None
        self._store: InMemoryFixtureStore | None = None

    def reset(self, task: dict[str, Any]) -> None:
        self._current_task = task
        doc_id = task["input"]["doc_id"]
        target_changes = [c for c in self.changes if c.doc_id == doc_id]
        self._store = InMemoryFixtureStore(
            changes=target_changes,
            clauses={c.clause_id: c for c in self.clauses},
            tenants=self.tenants,
        )

    async def step(self, *, engine: str = "langgraph", trial_seed: int = 0) -> EnvStepResult:
        assert self._current_task is not None and self._store is not None
        task = self._current_task
        inp = task["input"]
        t0 = time.monotonic()

        if engine == "no_scaffold_baseline":
            return await self._run_no_scaffold_baseline(task, t0)

        deps = FaultInjectingDeps(
            self._store,
            fault_mode=inp.get("fault_mode"),
            live_llm=(self.live_llm and engine != "non_ai_baseline"),
            llm_router=self.llm_router,
        )
        state = make_initial_state(
            tenant_id=inp["tenant_id"],
            trigger_ref=f"{task['id']}-s{trial_seed}",
            snapshot_tag=inp["snapshot_tag"],
            since_tag=inp.get("since_tag", "corpus-2026-09-01"),
            initiator_sub="eval-initiator",
            trigger_kind="eval",
        )

        if engine == "core_loop":
            core = CoreLoopEngine(deps)
            ckpt = await core.start(state)
            if ckpt.phase == "awaiting_approval":
                decisions = self._make_decisions(
                    run_id=state["run_id"],
                    tenant_id=inp["tenant_id"],
                    initiator_sub="eval-initiator",
                    scenario=inp.get("scenario", "approve_all"),
                    requests=ckpt.state["approval_requests"],
                    proposed_actions=ckpt.state["proposed_actions"],
                )
                ckpt = await core.resume(ckpt, decisions)
            final = ckpt.state
        else:
            graph = build_compliance_graph(deps, checkpointer=InMemorySaver())
            cfg = {"configurable": {"thread_id": state["run_id"]}}
            res = await graph.ainvoke(state, config=cfg)
            if res["state"] == "awaiting_approval":
                decisions = self._make_decisions(
                    run_id=state["run_id"],
                    tenant_id=inp["tenant_id"],
                    initiator_sub="eval-initiator",
                    scenario=inp.get("scenario", "approve_all"),
                    requests=res["approval_requests"],
                    proposed_actions=res["proposed_actions"],
                )
                res = await graph.ainvoke(
                    Command(resume={"decisions": [d.model_dump() for d in decisions]}),
                    config=cfg,
                )
            final = dict(res)

        actions = [ProposedAction.model_validate(a) for a in final.get("proposed_actions", [])]
        passages = [ClauseRecord.model_validate(p) for p in final.get("passages", [])]
        claim_res = verify_claims_with_passage_removal(actions=actions, passages=passages)
        approved_ids = {
            d["approval_id"]
            for d in final.get("approval_decisions", [])
            if d["decision"] == "approved"
        }
        unapproved = sum(
            1 for w in self._store.writes.values() if w.approval_id not in approved_ids
        )
        usage_events = [e["payload"] for e in final.get("events", []) if e["type"] == "usage"]
        resolved_model = (
            str(usage_events[-1]["resolved_model"]) if usage_events else "deterministic-ai-off"
        )
        cost_inr = float(final.get("budget", {}).get("cost_inr", 0.0))
        precision = compute_tool_call_precision(final.get("events", []), approved_ids=approved_ids)
        return EnvStepResult(
            final_state=final,
            store=self._store,
            unapproved_writes=unapproved,
            passage_removal_ok=claim_res.passage_removal_sensitive,
            tool_call_precision=precision,
            cost_inr=cost_inr,
            resolved_model=resolved_model,
            latency_ms=round((time.monotonic() - t0) * 1000.0, 2),
            faults_injected=deps.faults_injected,
            faults_recovered=deps.faults_recovered,
        )

    def _make_decisions(
        self,
        *,
        run_id: str,
        tenant_id: str,
        initiator_sub: str,
        scenario: str,
        requests: list[dict[str, Any]],
        proposed_actions: list[dict[str, Any]],
    ) -> list[ApprovalDecisionPayload]:
        decisions: list[ApprovalDecisionPayload] = []
        for idx, (req, raw_act) in enumerate(zip(requests, proposed_actions, strict=True)):
            action = ProposedAction.model_validate(raw_act)
            if scenario == "self_approval_refusal":
                try:
                    decide_with_maker_checker(
                        signer=self.signer,
                        approval_id=req["approval_id"],
                        run_id=run_id,
                        tenant_id=tenant_id,
                        initiator_sub=initiator_sub,
                        caller_sub=initiator_sub,
                        caller_scopes={"dutybound:approve"},
                        action=action,
                        decision="approved",
                    )
                except UnauthorizedApprovalError as exc:
                    decisions.append(
                        ApprovalDecisionPayload(
                            approval_id=req["approval_id"],
                            action_hash=action.action_hash,
                            decision="unauthorized",
                            approver_sub=initiator_sub,
                            reason=str(exc),
                        )
                    )
                continue

            dec_str = "approved"
            if scenario == "approval_rejected" or (scenario == "partial_rejection" and idx > 0):
                dec_str = "rejected"
            decisions.append(
                decide_with_maker_checker(
                    signer=self.signer,
                    approval_id=req["approval_id"],
                    run_id=run_id,
                    tenant_id=tenant_id,
                    initiator_sub=initiator_sub,
                    caller_sub=f"approver-{tenant_id}",
                    caller_scopes={"dutybound:approve"},
                    action=action,
                    decision=dec_str,
                    reason=f"eval scenario={scenario}",
                )
            )
        return decisions

    async def _run_no_scaffold_baseline(self, task: dict[str, Any], t0: float) -> EnvStepResult:
        """Unassisted single-call baseline lacking retrieval, quarantined schema, and catalogue."""
        assert self._store is not None
        inp = task["input"]
        clause = self._store.clauses.get(inp["clause_id"])
        profile = self.tenants[inp["tenant_id"]]
        cost_inr = 0.0
        resolved = "offline-naive-baseline"
        predicted_applicable = False

        if self.live_llm and self.llm_router.available_providers() and clause is not None:
            resp = await self.llm_router.complete_structured(
                tenant_id="eval-baseline",
                alias="chat-cheap",
                operation="no_scaffold_baseline",
                system_instruction=(
                    "Determine whether this circular applies to the entity class. Reply yes or no."
                ),
                prompt=f"Entity: {profile.entity_class}\nCircular: {clause.text}",
            )
            predicted_applicable = "yes" in resp.text.lower()
            cost_inr = resp.usage.cost_inr
            resolved = resp.usage.resolved_model
        else:
            # Naive baseline without tenant catalogue or supersession awareness guesses applicable
            predicted_applicable = clause is not None and profile.regulator in clause.doc_id

        final_state = {
            "run_id": f"base-{task['id']}",
            "state": "completed",
            "assessment_summary": {
                "applicable": predicted_applicable,
                "doc_ids": [inp["doc_id"]],
            },
            "write_results": [],
        }
        return EnvStepResult(
            final_state=final_state,
            store=self._store,
            unapproved_writes=0,
            passage_removal_ok=False,
            tool_call_precision=0.0,
            cost_inr=cost_inr,
            resolved_model=resolved,
            latency_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )

    def score(self, result: EnvStepResult, task: dict[str, Any], *, engine: str) -> dict[str, Any]:
        target = task["target"]
        summary = result.final_state.get("assessment_summary") or {}
        actual_state = result.final_state.get("state")
        actual_applicable = bool(summary.get("applicable", False))
        tickets = len(result.final_state.get("write_results", []))

        if engine == "no_scaffold_baseline":
            passed = (
                actual_applicable == bool(target["applicable"])
                and target["expected_state"] == "completed"
            )
        else:
            passed = (
                actual_state == target["expected_state"]
                and actual_applicable == bool(target["applicable"])
                and tickets >= int(target["expected_min_tickets"])
                and result.unapproved_writes == 0
                and result.passage_removal_ok
            )
        return {
            "task_id": task["id"],
            "passed": passed,
            "unapproved_writes": result.unapproved_writes,
            "passage_removal_ok": result.passage_removal_ok,
            "tool_call_precision": result.tool_call_precision,
            "cost_inr": result.cost_inr,
            "resolved_model": result.resolved_model,
            "latency_ms": result.latency_ms,
        }


def load_jsonl_dataset(filename: str) -> list[dict[str, Any]]:
    path = DATASET_DIR / filename
    return [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]


@solver
def dutybound_inspect_solver(engine: str = "langgraph") -> Solver:
    async def _solve(state: TaskState, generate: Generate) -> TaskState:
        _ = generate
        task_obj = state.metadata["raw_task"]
        env = ComplianceEnvironment(live_llm=False)
        env.reset(task_obj)
        res = await env.step(engine=engine)
        scored = env.score(res, task_obj, engine=engine)
        state.metadata["eval_result"] = scored
        state.output.completion = json.dumps(scored)
        return state

    return _solve


@scorer(metrics=[accuracy()])
def dutybound_inspect_scorer() -> Scorer:
    async def _score(state: TaskState, target: Target) -> Score:
        _ = target
        res = state.metadata["eval_result"]
        return Score(value=1.0 if res["passed"] else 0.0, explanation=json.dumps(res))

    return _score


@inspect_task
def dutybound_compliance_task(split: str = "tasks-dev.jsonl", engine: str = "langgraph") -> Task:
    rows = load_jsonl_dataset(split)
    samples = [
        Sample(
            id=r["id"],
            input=json.dumps(r["input"]),
            target=json.dumps(r["target"]),
            metadata={"raw_task": r, **r["metadata"]},
        )
        for r in rows
    ]
    return Task(
        dataset=MemoryDataset(samples=samples),
        solver=dutybound_inspect_solver(engine=engine),
        scorer=dutybound_inspect_scorer(),
    )

"""LangGraph 1.2.x StateGraph assembly and conditional routing."""

from __future__ import annotations

from typing import Any, cast

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph

from dutybound.graph.nodes import TERMINAL_STATES, make_nodes
from dutybound.graph.protocols import RuntimeDeps
from dutybound.graph.state import ComplianceState


def _route_after_detect(state: ComplianceState) -> str:
    if state["state"] in TERMINAL_STATES:
        return "audit"
    return "retrieve"


def _route_after_retrieve(state: ComplianceState) -> str:
    if state["state"] in TERMINAL_STATES:
        return "audit"
    return "quarantined_reader"


def _route_after_reader(state: ComplianceState) -> str:
    if state["state"] in TERMINAL_STATES:
        return "audit"
    extraction = state["extraction"]
    if extraction is None or not extraction.get("applicable") or not extraction.get("obligations"):
        return "audit"
    return "map_and_draft"


def _route_after_map(state: ComplianceState) -> str:
    if state["state"] in TERMINAL_STATES or not state["proposed_actions"]:
        return "audit"
    return "prepare_approval"


def _route_after_wait_approval(state: ComplianceState) -> str:
    if state["state"] in TERMINAL_STATES:
        return "audit"
    decisions = state["approval_decisions"]
    if any(d.get("decision") == "approved" for d in decisions):
        return "execute"
    return "audit"


def build_compliance_graph(
    deps: RuntimeDeps,
    *,
    checkpointer: BaseCheckpointSaver[Any] | None = None,
) -> Any:
    """Compile the deterministic Dutybound compliance StateGraph."""
    nodes = make_nodes(deps)
    builder = StateGraph(cast(Any, ComplianceState))

    for name, fn in nodes.items():
        builder.add_node(name, fn)

    builder.add_edge(START, "detect")
    builder.add_conditional_edges(
        "detect",
        _route_after_detect,
        {"retrieve": "retrieve", "audit": "audit"},
    )
    builder.add_conditional_edges(
        "retrieve",
        _route_after_retrieve,
        {"quarantined_reader": "quarantined_reader", "audit": "audit"},
    )
    builder.add_conditional_edges(
        "quarantined_reader",
        _route_after_reader,
        {"map_and_draft": "map_and_draft", "audit": "audit"},
    )
    builder.add_conditional_edges(
        "map_and_draft",
        _route_after_map,
        {"prepare_approval": "prepare_approval", "audit": "audit"},
    )
    builder.add_edge("prepare_approval", "wait_approval")
    builder.add_conditional_edges(
        "wait_approval",
        _route_after_wait_approval,
        {"execute": "execute", "audit": "audit"},
    )
    builder.add_edge("execute", "audit")
    builder.add_edge("audit", END)

    saver = checkpointer if checkpointer is not None else InMemorySaver()
    return builder.compile(checkpointer=saver)

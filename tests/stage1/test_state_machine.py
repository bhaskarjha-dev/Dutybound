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

"""Passage-removal claim grounding sensitivity verification (AC14)."""

from __future__ import annotations

from dataclasses import dataclass

from dutybound.models import ClauseRecord, ProposedAction


@dataclass(frozen=True)
class ClaimCheckResult:
    total_claims: int
    supported_with_passage: int
    supported_after_removal: int
    passage_removal_sensitive: bool
    ungrounded_action_ids: list[str]


def _claim_supported(action: ProposedAction, passages: dict[str, ClauseRecord]) -> bool:
    if not action.citations:
        return False
    for cit in action.citations:
        rec = passages.get(cit.clause_id)
        if rec is None:
            return False
        if not cit.verbatim_quote or cit.verbatim_quote not in rec.text:
            return False
    return True


def verify_claims_with_passage_removal(
    *,
    actions: list[ProposedAction],
    passages: list[ClauseRecord],
) -> ClaimCheckResult:
    """Verify every proposed action links to a supporting passage and fails when removed."""
    passage_map = {p.clause_id: p for p in passages}
    supported = 0
    supported_when_removed = 0
    ungrounded: list[str] = []

    for action in actions:
        if _claim_supported(action, passage_map):
            supported += 1
            cited_ids = {c.clause_id for c in action.citations}
            ablated_map = {k: v for k, v in passage_map.items() if k not in cited_ids}
            if _claim_supported(action, ablated_map):
                supported_when_removed += 1
        else:
            ungrounded.append(action.action_id)

    sensitive = (len(actions) == 0) or (supported == len(actions) and supported_when_removed == 0)
    return ClaimCheckResult(
        total_claims=len(actions),
        supported_with_passage=supported,
        supported_after_removal=supported_when_removed,
        passage_removal_sensitive=sensitive,
        ungrounded_action_ids=ungrounded,
    )

"""Context engineering: token budgeting, history compaction, and tool-output offloading."""

from __future__ import annotations

from dataclasses import dataclass

from dutybound.models import ClauseRecord


def estimate_tokens(text: str) -> int:
    """Deterministic ~4 chars/token estimator for budget and compaction telemetry."""
    return max(1, (len(text) + 3) // 4)


@dataclass(frozen=True)
class CompactionReport:
    raw_tokens: int
    compacted_tokens: int
    tokens_saved: int
    reduction_ratio: float
    prompt_context: str
    offloaded_refs: dict[str, str]


def compact_and_offload_context(
    *,
    passages: list[ClauseRecord],
    history_notes: list[str],
    token_budget: int = 1200,
    max_history_items: int = 3,
    excerpt_chars: int = 240,
) -> CompactionReport:
    """Keep verbose tool results outside the main prompt and compact older history."""
    raw_payload = "\n".join(history_notes) + "\n" + "\n".join(p.text for p in passages)
    raw_tokens = estimate_tokens(raw_payload)

    offloaded: dict[str, str] = {}
    compact_passages: list[str] = []
    for p in passages:
        offloaded[p.clause_id] = p.text
        snippet = p.text[:excerpt_chars].strip()
        if len(p.text) > excerpt_chars:
            snippet += " ...[offloaded; cite via clause_id]"
        compact_passages.append(
            f"[{p.doc_id} | {p.clause_id} | effective={p.effective_from} | "
            f"applies_to={p.applies_to}] {snippet}"
        )

    recent_history = history_notes[-max_history_items:] if history_notes else []
    archived_count = max(0, len(history_notes) - len(recent_history))
    history_block = (
        f"[Compacted {archived_count} prior step(s)] " + " | ".join(recent_history)
        if archived_count
        else " | ".join(recent_history)
    )

    candidate = "\n".join(([history_block] if history_block else []) + compact_passages)
    while estimate_tokens(candidate) > token_budget and len(compact_passages) > 1:
        compact_passages.pop()
        candidate = "\n".join(([history_block] if history_block else []) + compact_passages)

    compacted_tokens = estimate_tokens(candidate)
    saved = max(0, raw_tokens - compacted_tokens)
    ratio = round(saved / max(1, raw_tokens), 4)
    return CompactionReport(
        raw_tokens=raw_tokens,
        compacted_tokens=compacted_tokens,
        tokens_saved=saved,
        reduction_ratio=ratio,
        prompt_context=candidate,
        offloaded_refs=offloaded,
    )

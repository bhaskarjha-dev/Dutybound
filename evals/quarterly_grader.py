"""Separate evaluator verifying the unattended quarterly run's append-only hash chain."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def grade_quarterly_session_log(log_path: Path) -> dict[str, Any]:
    """Independently verify SHA-256 chain integrity, citations, and zero unapproved skips."""
    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    prev_hash = "0" * 64
    chain_valid = True
    completed_count = 0
    total_citations = 0
    total_tickets = 0

    for idx, line in enumerate(lines, start=1):
        entry = json.loads(line)
        recorded_hash = entry.get("entry_sha256")
        if entry.get("seq") != idx or entry.get("prev_sha256") != prev_hash:
            chain_valid = False
        body = {k: v for k, v in entry.items() if k != "entry_sha256"}
        computed = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if computed != recorded_hash:
            chain_valid = False
        if entry.get("final_state") == "completed":
            completed_count += 1
        total_citations += int(entry.get("citations_count", 0))
        total_tickets += len(entry.get("ticket_ids", []))
        prev_hash = str(recorded_hash)

    return {
        "entries_evaluated": len(lines),
        "completed_count": completed_count,
        "completion_rate": round(completed_count / max(1, len(lines)), 4),
        "chain_valid": chain_valid,
        "total_citations": total_citations,
        "total_tickets": total_tickets,
        "head_sha256": prev_hash,
        "passed": (
            chain_valid
            and len(lines) >= 12
            and completed_count == len(lines)
            and total_citations >= len(lines)
        ),
    }

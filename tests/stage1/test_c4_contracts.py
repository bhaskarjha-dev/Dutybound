"""Validate C4 JSON Schema, Agent Card, and 6 canonical JSONL scenario recordings."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from dutybound.events.recordings import SCENARIO_NAMES, generate_canonical_recordings

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.anyio
async def test_c4_canonical_recordings_conform_to_schema(tmp_path: Path) -> None:
    schema_path = ROOT / "contracts" / "c4" / "events.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)

    committed_dir = ROOT / "contracts" / "c4" / "recordings"
    generated = await generate_canonical_recordings(out_dir=tmp_path)
    assert tuple(generated.keys()) == SCENARIO_NAMES

    for folder_recordings in (
        {name: committed_dir / f"{name}.jsonl" for name in SCENARIO_NAMES},
        generated,
    ):
        for name, path in folder_recordings.items():
            lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
            assert len(lines) >= 3, f"Recording {name} unexpectedly short"
            seqs: list[int] = []
            types: list[str] = []
            for line in lines:
                event = json.loads(line)
                validator.validate(event)
                seqs.append(event["seq"])
                types.append(event["type"])
            assert seqs == list(range(1, len(seqs) + 1))
            assert types[0] == "run.started"
            assert types[-1] == "run.finished"


def test_c4_agent_card_declares_draft_protocol_and_oauth() -> None:
    card = json.loads((ROOT / "contracts" / "c4" / "agent-card.json").read_text(encoding="utf-8"))
    assert card["protocolVersion"] == "0.3.0"
    assert card["skills"][0]["id"] == "regulatory_change_impact"
    assert "oauth2" in card["securitySchemes"]

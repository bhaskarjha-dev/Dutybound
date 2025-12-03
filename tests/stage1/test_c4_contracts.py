"""Validate C4 JSON Schema and draft Agent Card."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema

ROOT = Path(__file__).resolve().parents[2]


def test_c4_schema_valid() -> None:
    schema = json.loads((ROOT / "contracts" / "c4" / "events.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)


def test_c4_agent_card_declares_draft_protocol_and_oauth() -> None:
    card = json.loads((ROOT / "contracts" / "c4" / "agent-card.json").read_text(encoding="utf-8"))
    assert card["protocolVersion"] == "0.3.0"
    assert "oauth2" in card["securitySchemes"]

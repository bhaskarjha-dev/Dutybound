"""Assurance layer: spotlighting, Model Armor v3 screening, and passage-removal verification."""

from dutybound.assurance.screen import GuardrailResult, GuardrailScreener
from dutybound.assurance.spotlighting import (
    contains_canary_leak,
    spotlight_untrusted_text,
)

__all__ = [
    "GuardrailResult",
    "GuardrailScreener",
    "contains_canary_leak",
    "spotlight_untrusted_text",
]

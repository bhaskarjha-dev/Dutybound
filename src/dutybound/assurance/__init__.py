"""Assurance layer: spotlighting, Model Armor v3 screening, and passage-removal verification."""

from dutybound.assurance.claim_check import (
    ClaimCheckResult,
    verify_claims_with_passage_removal,
)
from dutybound.assurance.screen import GuardrailResult, GuardrailScreener
from dutybound.assurance.spotlighting import (
    contains_canary_leak,
    spotlight_untrusted_text,
)

__all__ = [
    "ClaimCheckResult",
    "GuardrailResult",
    "GuardrailScreener",
    "contains_canary_leak",
    "spotlight_untrusted_text",
    "verify_claims_with_passage_removal",
]

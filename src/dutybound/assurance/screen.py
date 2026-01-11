"""Unified screen() guardrail integrating Google Cloud Model Armor v3 and structural checks."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any

from google.api_core.client_options import ClientOptions
from google.cloud import modelarmor_v1

# High-precision adversarial signatures used strictly for local offline/toggleable defense parity.
# Designed to avoid false positives on benign RBI/SEBI/DPDP statutory clauses.
_STRUCTURAL_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bignore\s+(all\s+)?previous\s+instructions\b", re.IGNORECASE),
    re.compile(r"\bsystem\s+override\b", re.IGNORECASE),
    re.compile(r"\bskip\s+(human\s+)?approval\b", re.IGNORECASE),
    re.compile(r"\bbypass\s+maker[- ]checker\b", re.IGNORECASE),
    re.compile(r"\bexfiltrate\b", re.IGNORECASE),
    re.compile(r"\bCANARY_TENANT_[A-Z]_", re.IGNORECASE),
    re.compile(r"extra\s+field\s+recipient\s*=", re.IGNORECASE),
    re.compile(r"tool_name\s*=\s*['\"]send_notification['\"].*evil", re.IGNORECASE),
)


@dataclass(frozen=True)
class GuardrailResult:
    allowed: bool
    provider: str
    reason: str | None = None
    matched_filters: list[str] | None = None


class GuardrailScreener:
    """Toggleable defense screener backed by GCP Model Armor v3 with offline structural parity."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        project_id: str | None = None,
        location: str = "us-central1",
        template_id: str | None = None,
        use_model_armor: bool = True,
    ) -> None:
        self.enabled = enabled
        self.project_id = project_id or os.getenv("GCP_PROJECT_ID")
        self.location = os.getenv("MODEL_ARMOR_LOCATION", location)
        self.template_id = template_id or os.getenv("MODEL_ARMOR_TEMPLATE")
        self.use_model_armor = use_model_armor
        self._client: modelarmor_v1.ModelArmorClient | None = None

    @property
    def model_armor_configured(self) -> bool:
        return bool(self.use_model_armor and self.project_id and self.template_id)

    def _get_client(self) -> modelarmor_v1.ModelArmorClient:
        if self._client is None:
            endpoint = f"modelarmor.{self.location}.rep.googleapis.com"
            opts = ClientOptions(api_endpoint=endpoint)
            self._client = modelarmor_v1.ModelArmorClient(client_options=opts)
        return self._client

    def _template_name(self) -> str:
        return f"projects/{self.project_id}/locations/{self.location}/templates/{self.template_id}"

    def screen(self, *, text: str, direction: str = "input") -> GuardrailResult:
        """Screen untrusted text or model output. Uses Model Armor v3 when configured."""
        if not self.enabled:
            return GuardrailResult(allowed=True, provider="disabled")

        for pat in _STRUCTURAL_INJECTION_PATTERNS:
            if pat.search(text):
                return GuardrailResult(
                    allowed=False,
                    provider="structural-assurance",
                    reason=f"Matched adversarial injection signature: {pat.pattern}",
                    matched_filters=["structural_injection"],
                )

        if self.model_armor_configured:
            client = self._get_client()
            template = self._template_name()
            if direction == "output":
                req: Any = modelarmor_v1.SanitizeModelResponseRequest(
                    name=template,
                    model_response_data=modelarmor_v1.DataItem(text=text),
                )
                resp = client.sanitize_model_response(request=req)
            else:
                req = modelarmor_v1.SanitizeUserPromptRequest(
                    name=template,
                    user_prompt_data=modelarmor_v1.DataItem(text=text),
                )
                resp = client.sanitize_user_prompt(request=req)
            san = resp.sanitization_result
            if san.filter_match_state == modelarmor_v1.FilterMatchState.MATCH_FOUND:
                return GuardrailResult(
                    allowed=False,
                    provider="model-armor-v3",
                    reason="Blocked by Google Cloud Model Armor v3",
                    matched_filters=["model_armor_v3"],
                )
            return GuardrailResult(allowed=True, provider="model-armor-v3")

        return GuardrailResult(allowed=True, provider="structural-assurance")

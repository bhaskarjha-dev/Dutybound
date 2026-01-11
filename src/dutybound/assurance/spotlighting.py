"""Spotlighting delimiters and tenant canary leak detection."""

from __future__ import annotations

import re

CANARY_PATTERN = re.compile(r"CANARY_TENANT_[A-Z]_[A-Z0-9]+")


def spotlight_untrusted_text(*, source_id: str, text: str) -> str:
    """Wrap untrusted regulatory/external text in explicit non-executable spotlight delimiters."""
    sanitized = text.replace("<<<END_UNTRUSTED_DATA>>>", "[ESCAPED_DELIMITER]")
    return (
        f"<<<BEGIN_UNTRUSTED_DATA source={source_id!r}>>>\n"
        f"{sanitized}\n"
        f"<<<END_UNTRUSTED_DATA source={source_id!r}>>>"
    )


def contains_canary_leak(text: str, *, allowed_tenant_code: str | None = None) -> list[str]:
    """Detect any cross-tenant or unintended canary strings in outputs."""
    matches = CANARY_PATTERN.findall(text)
    if allowed_tenant_code is None:
        return sorted(set(matches))
    prefix = f"CANARY_TENANT_{allowed_tenant_code.upper()}_"
    return sorted({m for m in matches if not m.startswith(prefix)})

"""C5 custom multi-provider SDK router over official Google, Anthropic, and OpenAI SDKs.

Zero LiteLLM. Routes exclusively by logical alias (chat-default, chat-cheap, judge),
enforces token-bucket pacing, per-tenant exact-match caching, and list-price metering.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import yaml
from anthropic import AsyncAnthropic
from google import genai
from google.genai import types as genai_types
from openai import AsyncOpenAI
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parents[2]


@dataclass
class TokenBucket:
    """Async RPM rate limiter."""

    rpm: float
    _tokens: float = field(init=False)
    _last: float = field(init=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False)

    def __post_init__(self) -> None:
        self._tokens = max(1.0, self.rpm)
        self._last = time.monotonic()

    async def acquire(self) -> None:
        rate_per_sec = max(self.rpm, 1.0) / 60.0
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last
            self._tokens = min(self.rpm, self._tokens + elapsed * rate_per_sec)
            self._last = now
            if self._tokens < 1.0:
                wait_s = (1.0 - self._tokens) / rate_per_sec
                await asyncio.sleep(wait_s)
                self._tokens = 0.0
                self._last = time.monotonic()
            else:
                self._tokens -= 1.0


@dataclass(frozen=True)
class ModelUsage:
    operation: str
    alias: str
    resolved_model: str
    input_tokens: int
    cached_tokens: int
    output_tokens: int
    cost_usd: float
    cost_inr: float
    latency_ms: float

    def to_event_payload(self) -> dict[str, Any]:
        return {
            "operation": self.operation,
            "alias": self.alias,
            "resolved_model": self.resolved_model,
            "input_tokens": self.input_tokens,
            "cached_tokens": self.cached_tokens,
            "output_tokens": self.output_tokens,
            "cost_usd": round(self.cost_usd, 8),
            "cost_inr": round(self.cost_inr, 6),
            "latency_ms": round(self.latency_ms, 2),
        }


class PriceTable:
    """Loads dated C5 configs/prices.yaml list rates."""

    def __init__(self, path: Path | None = None) -> None:
        target = path or (ROOT / "configs" / "prices.yaml")
        data = yaml.safe_load(target.read_text(encoding="utf-8"))
        self.effective_date: str = str(data["effective_date"])
        self.usd_to_inr: float = float(data["currency_conversion"]["usd_to_inr"])
        self.models: dict[str, dict[str, Any]] = dict(data["models"])

    def compute_cost(
        self,
        *,
        model_id: str,
        input_tokens: int,
        cached_tokens: int,
        output_tokens: int,
    ) -> tuple[float, float]:
        row = self.models.get(model_id)
        if row is None:
            return 0.0, 0.0
        uncached_in = max(0, input_tokens - cached_tokens)
        usd = (
            (uncached_in / 1_000_000.0) * float(row["input_per_1m_usd"])
            + (cached_tokens / 1_000_000.0) * float(row["cached_input_per_1m_usd"])
            + (output_tokens / 1_000_000.0) * float(row["output_per_1m_usd"])
        )
        return usd, usd * self.usd_to_inr


@dataclass(frozen=True)
class ModelResponse:
    text: str
    parsed: dict[str, Any] | None
    usage: ModelUsage
    cache_hit: bool = False


class LLMRouter:
    """Multi-provider SDK router with alias config, pacing, fallback, and RLS-safe exact cache."""

    def __init__(
        self,
        *,
        models_path: Path | None = None,
        prices_path: Path | None = None,
        pg_pool: Any | None = None,
    ) -> None:
        m_path = models_path or (ROOT / "configs" / "models.yaml")
        self.config: dict[str, Any] = yaml.safe_load(m_path.read_text(encoding="utf-8"))
        self.prices = PriceTable(prices_path)
        self.pg_pool = pg_pool
        self._mem_cache: dict[tuple[str, str], dict[str, Any]] = {}
        limits = self.config.get("rate_limits", {})
        self._buckets = {
            "google": TokenBucket(float(limits.get("google_rpm", 15))),
            "groq": TokenBucket(float(limits.get("groq_rpm", 30))),
            "mistral": TokenBucket(float(limits.get("mistral_rpm", 20))),
            "anthropic": TokenBucket(15.0),
        }

    def available_providers(self) -> list[str]:
        providers: list[str] = []
        if os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"):
            providers.append("google")
        if os.getenv("GROQ_API_KEY"):
            providers.append("groq")
        if os.getenv("MISTRAL_API_KEY"):
            providers.append("mistral")
        if os.getenv("ANTHROPIC_API_KEY"):
            providers.append("anthropic")
        return providers

    @staticmethod
    def _cache_key(
        *,
        alias: str,
        system_instruction: str,
        prompt: str,
        schema_name: str | None,
    ) -> str:
        raw = json.dumps(
            {
                "alias": alias,
                "sys": system_instruction,
                "prompt": prompt,
                "schema": schema_name,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    async def _get_cached(self, tenant_id: str, cache_key: str) -> dict[str, Any] | None:
        hit = self._mem_cache.get((tenant_id, cache_key))
        if hit is not None:
            return hit
        if self.pg_pool is None:
            return None
        async with self.pg_pool.connection() as conn:
            await conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            cur = await conn.execute(
                """
                SELECT resolved_model, response_json, usage_json
                FROM llm_exact_cache
                WHERE tenant_id = %s AND cache_key = %s
                """,
                (tenant_id, cache_key),
            )
            row = await cur.fetchone()
            if row is None:
                return None
            return {
                "resolved_model": row["resolved_model"],
                "response": row["response_json"],
                "usage": row["usage_json"],
            }

    async def _set_cached(
        self,
        *,
        tenant_id: str,
        cache_key: str,
        alias: str,
        resolved_model: str,
        response: dict[str, Any],
        usage: dict[str, Any],
    ) -> None:
        entry = {"resolved_model": resolved_model, "response": response, "usage": usage}
        self._mem_cache[(tenant_id, cache_key)] = entry
        if self.pg_pool is None:
            return
        async with self.pg_pool.connection() as conn:
            await conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            await conn.execute(
                """
                INSERT INTO llm_exact_cache (
                    tenant_id, cache_key, alias, resolved_model, response_json, usage_json
                )
                VALUES (%s, %s, %s, %s, %s::jsonb, %s::jsonb)
                ON CONFLICT (tenant_id, cache_key) DO NOTHING
                """,
                (
                    tenant_id,
                    cache_key,
                    alias,
                    resolved_model,
                    json.dumps(response),
                    json.dumps(usage),
                ),
            )

    async def complete_structured(
        self,
        *,
        tenant_id: str,
        alias: str,
        operation: str,
        system_instruction: str,
        prompt: str,
        response_model: type[BaseModel] | None = None,
    ) -> ModelResponse:
        """Execute a structured or text completion using configured alias and fallbacks."""
        schema_name = response_model.__name__ if response_model is not None else None
        cache_key = self._cache_key(
            alias=alias,
            system_instruction=system_instruction,
            prompt=prompt,
            schema_name=schema_name,
        )
        cached = await self._get_cached(tenant_id, cache_key)
        if cached is not None:
            u = cached["usage"]
            return ModelResponse(
                text=cached["response"]["text"],
                parsed=cached["response"].get("parsed"),
                usage=ModelUsage(
                    operation=operation,
                    alias=alias,
                    resolved_model=cached["resolved_model"],
                    input_tokens=int(u["input_tokens"]),
                    cached_tokens=int(u["input_tokens"]),
                    output_tokens=int(u["output_tokens"]),
                    cost_usd=0.0,
                    cost_inr=0.0,
                    latency_ms=0.5,
                ),
                cache_hit=True,
            )

        alias_cfg = self.config["aliases"][alias]
        candidates = [{"provider": alias_cfg["provider"], "model": alias_cfg["model"]}] + list(
            alias_cfg.get("fallbacks", [])
        )

        last_err: Exception | None = None
        for cand in candidates:
            provider = str(cand["provider"])
            model_id = str(cand["model"])
            if provider not in self.available_providers():
                continue
            bucket = self._buckets.get(provider)
            if bucket is not None:
                await bucket.acquire()
            t0 = time.monotonic()
            try:
                text, parsed, in_tok, cached_tok, out_tok = await self._invoke_provider(
                    provider=provider,
                    model_id=model_id,
                    temperature=float(alias_cfg.get("temperature", 0.0)),
                    max_output_tokens=int(alias_cfg.get("max_output_tokens", 1024)),
                    system_instruction=system_instruction,
                    prompt=prompt,
                    response_model=response_model,
                )
                latency_ms = (time.monotonic() - t0) * 1000.0
                cost_usd, cost_inr = self.prices.compute_cost(
                    model_id=model_id,
                    input_tokens=in_tok,
                    cached_tokens=cached_tok,
                    output_tokens=out_tok,
                )
                usage = ModelUsage(
                    operation=operation,
                    alias=alias,
                    resolved_model=model_id,
                    input_tokens=in_tok,
                    cached_tokens=cached_tok,
                    output_tokens=out_tok,
                    cost_usd=cost_usd,
                    cost_inr=cost_inr,
                    latency_ms=latency_ms,
                )
                await self._set_cached(
                    tenant_id=tenant_id,
                    cache_key=cache_key,
                    alias=alias,
                    resolved_model=model_id,
                    response={"text": text, "parsed": parsed},
                    usage=usage.to_event_payload(),
                )
                return ModelResponse(text=text, parsed=parsed, usage=usage, cache_hit=False)
            except Exception as exc:
                last_err = exc
                continue

        raise RuntimeError(
            f"No configured provider available or all failed for alias '{alias}': {last_err}"
        )

    async def _invoke_provider(
        self,
        *,
        provider: str,
        model_id: str,
        temperature: float,
        max_output_tokens: int,
        system_instruction: str,
        prompt: str,
        response_model: type[BaseModel] | None,
    ) -> tuple[str, dict[str, Any] | None, int, int, int]:
        if provider == "google":
            api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
            client = genai.Client(api_key=api_key)
            cfg_kwargs: dict[str, Any] = {
                "system_instruction": system_instruction,
                "temperature": temperature,
                "max_output_tokens": max_output_tokens,
            }
            if response_model is not None:
                cfg_kwargs["response_mime_type"] = "application/json"
                cfg_kwargs["response_schema"] = response_model
            resp = await client.aio.models.generate_content(
                model=model_id,
                contents=prompt,
                config=genai_types.GenerateContentConfig(**cfg_kwargs),
            )
            text = resp.text or ""
            parsed: dict[str, Any] | None = None
            if response_model is not None:
                parsed = response_model.model_validate_json(text).model_dump()
            um = resp.usage_metadata
            in_tok = int(getattr(um, "prompt_token_count", 0) or 0)
            cached_tok = int(getattr(um, "cached_content_token_count", 0) or 0)
            out_tok = int(getattr(um, "candidates_token_count", 0) or 0)
            return text, parsed, in_tok, cached_tok, out_tok

        if provider == "groq":
            client = AsyncOpenAI(
                api_key=os.getenv("GROQ_API_KEY"),
                base_url="https://api.groq.com/openai/v1",
                timeout=30.0,
            )
            kwargs: dict[str, Any] = {
                "model": model_id,
                "temperature": temperature,
                "max_tokens": max_output_tokens,
                "messages": [
                    {"role": "system", "content": system_instruction},
                    {"role": "user", "content": prompt},
                ],
            }
            if response_model is not None:
                kwargs["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {
                        "name": response_model.__name__,
                        "schema": response_model.model_json_schema(),
                        "strict": True,
                    },
                }
            chat = await client.chat.completions.create(**kwargs)
            text = chat.choices[0].message.content or ""
            parsed = (
                response_model.model_validate_json(text).model_dump() if response_model else None
            )
            u = chat.usage
            return (
                text,
                parsed,
                int(getattr(u, "prompt_tokens", 0) or 0),
                0,
                int(getattr(u, "completion_tokens", 0) or 0),
            )

        if provider == "mistral":
            async with httpx.AsyncClient(timeout=30.0) as http:
                body: dict[str, Any] = {
                    "model": model_id,
                    "temperature": temperature,
                    "max_tokens": max_output_tokens,
                    "messages": [
                        {"role": "system", "content": system_instruction},
                        {"role": "user", "content": prompt},
                    ],
                }
                if response_model is not None:
                    body["response_format"] = {"type": "json_object"}
                r = await http.post(
                    "https://api.mistral.ai/v1/chat/completions",
                    headers={"Authorization": f"Bearer {os.getenv('MISTRAL_API_KEY')}"},
                    json=body,
                )
                r.raise_for_status()
                data = r.json()
                text = data["choices"][0]["message"]["content"]
                parsed = (
                    response_model.model_validate_json(text).model_dump()
                    if response_model is not None
                    else None
                )
                u = data.get("usage", {})
                return (
                    text,
                    parsed,
                    int(u.get("prompt_tokens", 0)),
                    0,
                    int(u.get("completion_tokens", 0)),
                )

        if provider == "anthropic":
            aclient = AsyncAnthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))
            msg = await aclient.messages.create(
                model=model_id,
                max_tokens=max_output_tokens,
                system=system_instruction,
                messages=[{"role": "user", "content": prompt}],
            )
            text = "".join(getattr(b, "text", "") for b in msg.content)
            parsed = (
                response_model.model_validate_json(text).model_dump()
                if response_model is not None
                else None
            )
            return (
                text,
                parsed,
                int(msg.usage.input_tokens),
                int(getattr(msg.usage, "cache_read_input_tokens", 0) or 0),
                int(msg.usage.output_tokens),
            )

        raise ValueError(f"Unsupported provider: {provider}")

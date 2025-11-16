"""Deterministic step, token, wall-time, and list-price cost budgets."""

from __future__ import annotations

import time

from pydantic import BaseModel, ConfigDict, Field

from dutybound.models import ReasonCode


class BudgetPolicy(BaseModel):
    """Runtime ceiling per compliance run."""

    model_config = ConfigDict(extra="forbid")

    max_retrieval_steps: int = Field(default=12, ge=1, le=50)
    max_tokens: int = Field(default=64_000, ge=1)
    max_wall_seconds: float = Field(default=120.0, gt=0.0)
    max_cost_inr: float = Field(default=10.0, gt=0.0)


class BudgetTracker(BaseModel):
    """Mutable usage and budget tracker serialized cleanly into graph state."""

    model_config = ConfigDict(extra="forbid")

    policy: BudgetPolicy = Field(default_factory=BudgetPolicy)
    retrieval_steps: int = 0
    input_tokens: int = 0
    cached_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    cost_inr: float = 0.0
    started_monotonic: float = Field(default_factory=time.monotonic)

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens

    def record_step(self, count: int = 1) -> ReasonCode | None:
        self.retrieval_steps += count
        return self.check()

    def record_usage(
        self,
        *,
        input_tokens: int,
        cached_tokens: int = 0,
        output_tokens: int = 0,
        cost_usd: float = 0.0,
        cost_inr: float = 0.0,
    ) -> ReasonCode | None:
        self.input_tokens += input_tokens
        self.cached_tokens += cached_tokens
        self.output_tokens += output_tokens
        self.cost_usd += cost_usd
        self.cost_inr += cost_inr
        return self.check()

    def check(self, *, now_monotonic: float | None = None) -> ReasonCode | None:
        if self.retrieval_steps > self.policy.max_retrieval_steps:
            return ReasonCode.BUDGET_STEPS_EXCEEDED
        if self.total_tokens > self.policy.max_tokens:
            return ReasonCode.BUDGET_TOKENS_EXCEEDED
        elapsed = (
            now_monotonic if now_monotonic is not None else time.monotonic()
        ) - self.started_monotonic
        if elapsed > self.policy.max_wall_seconds:
            return ReasonCode.BUDGET_TIME_EXCEEDED
        if self.cost_inr > self.policy.max_cost_inr:
            return ReasonCode.BUDGET_COST_EXCEEDED
        return None

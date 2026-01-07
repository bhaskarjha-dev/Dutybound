# ADR-0002: Custom Multi-Provider SDK Router (C5, Zero LiteLLM)

- **Status:** Accepted
- **Modules:** [llm.py](../../src/dutybound/llm.py), [models.yaml](../../configs/models.yaml), [prices.yaml](../../configs/prices.yaml), [001_init.sql](../../db/migrations/001_init.sql)

## Context

Dutybound routes model calls across Google Gemini (`google-genai`), Anthropic (`anthropic`), Groq/Mistral (`openai`-compatible SDK), and Google Cloud Model Armor (`guard`), while guaranteeing strict tenant cache isolation (`tenant_a`..`tenant_e`), deterministic token-bucket rate pacing, and reproducible INR/task list-price telemetry.

## Decision

1. **Direct Official SDKs Only:** Implement all provider adapters directly inside one module (`dutybound.llm.LLMRouter`) over pinned official SDKs (`google-genai`, `anthropic`, `openai`). Exclude third-party meta-proxies such as `LiteLLM`.
2. **Alias-Driven Routing:** Call sites pass symbolic aliases (`chat-default`, `chat-cheap`, `judge`, `guard`) defined in `configs/models.yaml`, never hardcoded model strings.
3. **Tenant-Isolated Exact-Match Caching:** Exact prompt/schema hashes cache inside PostgreSQL `llm_exact_cache` protected by `FORCE ROW LEVEL SECURITY` (`app.tenant_id` session setting) rather than shared vector semantic caches, eliminating cross-tenant cache bleed by construction.
4. **Deterministic Pricing:** Compute `cost_usd` and `cost_inr` after every provider response strictly from committed `configs/prices.yaml`.

## Consequences

- Eliminates third-party proxy supply-chain surface while restricting SDK upgrades to a single module.
- Test suite `tests/stage1/test_postgres_checkpoint.py` verifies `FORCE ROW LEVEL SECURITY` blocks cross-tenant queries under non-superuser PostgreSQL role `dutybound_app`.

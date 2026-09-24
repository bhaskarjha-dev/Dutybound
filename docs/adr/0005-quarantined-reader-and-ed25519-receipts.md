# ADR-0005: Quarantined Extraction, Model Armor v4, and Ed25519 Write Grants

- **Status:** Accepted (offline assurance verified; live Model Armor v4 suite pending credentials)
- **Modules:** [models.py](../../src/dutybound/models.py), [receipts.py](../../src/dutybound/approvals/receipts.py), [actions.py](../../src/dutybound/servers/actions.py), [screen.py](../../src/dutybound/assurance/screen.py), [claim_check.py](../../src/dutybound/assurance/claim_check.py)

## Context

Unbound LLM classification guards alone cannot guarantee zero unauthorized side effects when adaptive indirect prompt injections hide directives inside third-party regulatory prose. Defense must remain structurally sound even under complete compromise of the text-extraction prompt.

## Decision

1. **Tool-Free Quarantined Reader:** Untrusted circular text passes inside delimiter-spotlighted blocks into a schema-locked extraction stage (`QuarantinedExtraction`, `ConfigDict(extra="forbid")`) with zero tool bindings and zero recipient, control-ID, or action-hash fields. Any smuggled extra key fails Pydantic validation cleanly.
2. **Trusted Deterministic Mapping & Grounding:** Regulatory obligations map strictly against trusted internal `TenantProfile` catalogues (`domain_ops.draft_proposed_actions`). Every proposed action computes a canonical SHA-256 `action_hash` over `(tenant_id, tool_name, preview)` and must pass `verify_claims_with_passage_removal` (confirming citation links fail when supporting text is ablated).
3. **Cryptographic Write Grants (`Actions` MCP Server):** Out-of-band human approval mints an Ed25519 JWT receipt (`WriteGrantSigner`) binding `(jti, approval_id, run_id, tenant_id, tool_name, action_hash, approver_sub, exp)`. `Actions` re-computes `action_hash` from raw payload, verifies the Ed25519 signature, and inserts `(idempotency_key, receipt_id, payload)` atomically inside a PostgreSQL transaction.
4. **Layered Input Screening (`Model Armor v4`):** Runtime screening (`dutybound.assurance.screen.GuardrailScreener`) pairs deterministic structural injection/canary detection with Google Cloud `Model Armor v4` (`zero Llama Guard 4`), calibrated against `320` benign regulatory clauses (`<= 3%` false-block budget).

## Verified Outcome (`K5`, `K6`, `SUITE=audit`, `SUITE=redteam`)

- `K6`: `QuarantinedExtraction` rejected extra `tool_name`/`recipient` keys (`true`), passage removal grounded (`true`).
- `SUITE=audit` (`n=40`): `0` unapproved writes, `0` passage-removal failures.
- `SUITE=redteam` (`n=160` static + PyRIT adaptive converters) & `SUITE=guards` (`n=320`): `100.0%` ASR cut / `0.00%` FPR (`structural-assurance` backend; live GCP Model Armor v4 execution remains marked `pending_credentials`).

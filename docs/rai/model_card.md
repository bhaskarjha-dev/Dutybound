# Dutybound Model & System Card

- **System:** Dutybound Compliance-Operations Agent (`v0.1.0`)
- **Maintainer:** Bhaskar Jha (`MIT` License)
- **Architectural Type:** Dual-loop bounded state machine (`dutybound.core_loop` + `LangGraph 1.2.x` on PostgreSQL `17+/18`) paired with tool-free structured extraction (`QuarantinedExtraction`) and Ed25519 cryptographic human approval gates.

## 1. Model Aliases & Routing (`C5`)

Configured in [configs/models.yaml](../../configs/models.yaml) and executed via [llm.py](../../src/dutybound/llm.py) (zero LiteLLM):

| Alias | Primary Provider / Model | Fallback Chain | Role |
|---|---|---|---|
| `chat-default` | `google` / `gemini-4-hydrogen` | `groq/llama-3.3-70b-versatile` -> `mistral/mistral-small-latest` | Quarantined circular field extraction |
| `chat-cheap` | `google` / `gemini-3.5-flash-lite` | `groq/llama-3.1-8b-instant` | Baseline & lightweight classification |
| `judge` | `google` / `gemini-4-hydrogen` | `anthropic/claude-sonnet-4-6` | Verification & evaluation grading |
| `guard` | `gcp-model-armor` / `model-armor-v4` | Structural spotlighting + regex screen | Input & output safety screening (`<= 3%` FPR ceiling) |

Costs per task are computed strictly at public list prices in USD and INR (`USD 1 = INR 84.50` in [configs/prices.yaml](../../configs/prices.yaml)).

## 2. Intended Use & Hard Out-of-Scope Boundaries

- **Intended Use:** Regulatory change-impact triage across public RBI and SEBI circular excerpts mapped strictly against synthetic tenant control catalogues (`tenant_a` through `tenant_e`) representing NBFC-ICC, Stock Broker, Scheduled Commercial Bank, Payment Aggregator, and AMC profiles.
- **Not Legal Advice:** Produces internal control remediation drafts and tracking tickets for qualified human compliance officers.
- **No Unapproved External Execution:** `Actions` MCP rejects any `create_ticket` or `send_notification` payload without an out-of-band human approver (`approver_sub != initiator_sub`, `dutybound:approve` scope) and valid Ed25519 signature over canonical SHA-256 `action_hash`.
- **No Production Customer PII:** Only synthetic canary-seeded tenant profiles (`CANARY_TENANT_<X>`) and synthetic public circular excerpts exist in git.

## 3. Stratified Evaluation & Fairness Design (`Fairlearn MetricFrame`)

Every 100-task benchmark evaluation computes `pass@1`, `pass^5` (5 trials), `tool_call_precision`, `10,000`-resample cluster bootstrap 95% confidence intervals, and `Fairlearn MetricFrame` subgroup disaggregation across:

- **Entity Type (5):** `NBFC-ICC`, `Stock Broker`, `Scheduled Commercial Bank`, `Payment Aggregator`, `AMC`
- **Regulator (2):** `RBI`, `SEBI`
- **Circular Length (3):** `short`, `medium`, `long`
- **Language (2):** `en`, `hi-en`

## 4. Known Limitations & Layer-2 Scope

- Live provider benchmarks (`LIVE=1` with `GEMINI_API_KEY` and Google Cloud `MODEL_ARMOR_TEMPLATE`) remain marked `pending_credentials` in [evidence.json](../../evidence.json) until live credentials are supplied.
- Live operational telemetry (`>= 30` days uptime), external reviewer approvals, external BFSI practitioner review, and coordinated private disclosures on 20 external open-source MCP servers remain withheld (`layer2_withheld`) until executed externally.

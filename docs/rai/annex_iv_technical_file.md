# EU AI Act Annex IV Technical File (`Regulation (EU) 2026/1744` Structure)

1. **General Description, Intended Purpose & Provider:**
   - **System:** Dutybound `v0.1.0` (MIT licensed, non-root OCI runtime in [Dockerfile](../../Dockerfile) and [compose.yaml](../../compose.yaml)).
   - **Intended Purpose:** Assists compliance teams in mapping RBI and SEBI regulatory circular updates to pre-registered internal tenant control frameworks (`tenant_a`..`tenant_e`) and drafting human-approved remediation tickets.
   - **Exclusions:** Not autonomous regulatory legal counsel; strictly prohibited from unapproved external submissions, customer PII ingestion, or unscoped tool invocation.

2. **System Architecture, Components & Computation:**
   - **Dual Execution Engines:** Minimal framework-free loop (`dutybound.core_loop.CoreLoopEngine`) and durable LangGraph `1.2.x` graph (`dutybound.graph.builder`) sharing pure domain rules in `dutybound.domain_ops`.
   - **Model Routing & Containment (`C5`):** Multi-provider direct SDK router (`dutybound.llm.LLMRouter` over `google-genai`, `anthropic`, `openai`, zero LiteLLM) invoking structured extraction into `QuarantinedExtraction` (`extra="forbid"`), isolated from all tool/recipient declarations.
   - **Inter-Agent & Tool Protocols:** MCP v2 (`2026-07-28`) stateless Streamable HTTP servers with RFC 9728 discovery and per-tool OAuth 2.1 scopes; A2A v1.0 endpoint (`/.well-known/agent-card.json`) surfacing human approval queues strictly as `TASK_STATE_WORKING`.

3. **Data Governance, Provenance & Tenant Isolation:**
   - Public regulatory excerpts (`data/c1/clauses.json`, `changes.json`, SHA-256 checksummed) preserve `doc_id`, `version`, `effective_from`, `supersedes`, `applies_to`, and `text_sha256`.
   - Five synthetic tenant catalogues carry isolated canaries (`CANARY_TENANT_*`) and PostgreSQL `FORCE ROW LEVEL SECURITY` (`db/migrations/001_init.sql`) keyed by `app.tenant_id`.

4. **Human Oversight & Maker-Checker Safeguards:**
   - Execution halts synchronously via `interrupt()` (`durability="sync"`), emitting `approval.requested` over C4 SSE (`contracts/c4/events.schema.json`).
   - Only distinct principals carrying scope `dutybound:approve` (`approver_sub != initiator_sub`) can issue Ed25519-signed `write_grant` receipts (`action_hash` + `exp`), verified inside `Actions` MCP prior to PostgreSQL `idempotency_key` persistence.

5. **Accuracy, Robustness, Subgroup Fairness & Cybersecurity Metrics:**
   - Evaluated via frozen SHA-256 splits (`evals/datasets/`, `Inspect AI` integration, `pass@1`, `pass^5`, `tool_call_precision`, `10,000`-resample cluster CIs, and `Fairlearn MetricFrame` across entity, regulator, length, and language).
   - Hardened via `55`-point PostgreSQL crash recovery (`0` duplicate writes), `7`-vector DNS/IP SSRF blocking + egress proxy, `PyRIT 1.2.1` static + converter-driven adaptive red-teaming (`160` cases tagged with OWASP Agentic 2026, MITRE ATLAS `v2026.10`, and RBI June 2026 paragraphs), and `320`-case benign FPR calibration.
   - Live metrics and current verification status per control are compiled automatically into [verification.json](../../results/rai/verification.json) and [evidence.json](../../evidence.json).

6. **Logging, Post-Market Monitoring & Traceability:**
   - Every run emits strictly monotonic sequenced C4 `RunEvent` records (`1..N`) stored in PostgreSQL `run_events`, correlated by W3C `trace_id` with C6 OpenTelemetry GenAI spans (`dutybound.telemetry`, zero Langfuse).
   - Unattended quarterly batch runs write tamper-evident hash-chained logs (`results/quarterly/session.jsonl`) audited independently by `evals.quarterly_grader` requiring `chain_valid=true` and verified regulatory citations.

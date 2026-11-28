# ADR-0003: Single Pinned OpenTelemetry GenAI Adapter (C6, Zero Langfuse)

- **Status:** Accepted
- **Modules:** [telemetry.py](../../src/dutybound/telemetry.py), [sample_trace.json](../../contracts/c6/sample_trace.json), [test_ssrf_and_assurance.py](../../tests/stage3/test_ssrf_and_assurance.py)

## Context

OpenTelemetry GenAI semantic conventions continue to evolve across instrumentation backends, and multi-tenant compliance platforms must guarantee that untrusted regulatory text or tenant data never leaks into third-party tracing SaaS payloads.

## Decision

1. **Single Adapter Module:** Encapsulate all `TracerProvider`, `SpanExporter`, W3C `traceparent` + `baggage` propagation (`app.eval.case_id`), GenAI semantic attributes (`gen_ai.provider.name`), and cost telemetry (`app.cost_usd`, `app.cost_inr`, `app.tenant`, `app.run_id`) strictly inside `dutybound.telemetry`.
2. **Default Body Redaction:** Omit raw prompt and completion bodies from exported spans by default; emit only structured operational counters and identifiers.
3. **OTLP/HTTP Native Export:** Export via standard OpenTelemetry SDK exporters (`SimpleSpanProcessor` + `InMemorySpanCollector` in tests / OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` is configured) with zero `Langfuse` dependency.

## Consequences

- Semantic-convention migrations touch a single isolated file.
- Every run event and cost summary maintains W3C `trace_id` correlation between PostgreSQL `run_events` logs and OTel spans.

"""Pinned C6 OpenTelemetry GenAI instrumentation adapter (zero Langfuse).

Maps GenAI semantic conventions (gen_ai.provider.name) and Dutybound cost/tenant
attributes inside one module, propagating W3C traceparent and baggage (app.eval.case_id).
"""

from __future__ import annotations

import atexit
import os
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any

from opentelemetry import baggage, propagate, trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)
from opentelemetry.trace import Span

from dutybound.llm import ModelUsage


class InMemorySpanCollector(SpanExporter):
    """Lightweight exporter storing sanitized spans for CI and contract fixture tests."""

    def __init__(self) -> None:
        self.spans: list[dict[str, Any]] = []

    def export(self, spans: Any) -> SpanExportResult:
        for sp in spans:
            self.spans.append(
                {
                    "name": sp.name,
                    "trace_id": format(sp.context.trace_id, "032x"),
                    "span_id": format(sp.context.span_id, "016x"),
                    "attributes": dict(sp.attributes or {}),
                }
            )
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        return None


_PROVIDER: TracerProvider | None = None
_COLLECTOR = InMemorySpanCollector()


def init_telemetry(service_name: str = "dutybound") -> InMemorySpanCollector:
    """Initialize OTel tracer provider once and attach optional OTLP/HTTP export."""
    global _PROVIDER
    if _PROVIDER is None:
        provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
        provider.add_span_processor(SimpleSpanProcessor(_COLLECTOR))
        otlp_endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
        if otlp_endpoint:
            traces_url = (
                otlp_endpoint
                if otlp_endpoint.rstrip("/").endswith("/v1/traces")
                else f"{otlp_endpoint.rstrip('/')}/v1/traces"
            )
            provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=traces_url)))
        trace.set_tracer_provider(provider)
        _PROVIDER = provider
        atexit.register(shutdown_telemetry)
    return _COLLECTOR


def flush_telemetry() -> None:
    """Flush active OTel span processors without shutting down the process provider."""
    if _PROVIDER is not None:
        _PROVIDER.force_flush()


def shutdown_telemetry() -> None:
    """Flush and shut down active OTel span processors cleanly on process exit."""
    global _PROVIDER
    if _PROVIDER is not None:
        _PROVIDER.force_flush()
        _PROVIDER.shutdown()
        _PROVIDER = None


def inject_w3c_headers(
    headers: dict[str, str],
    *,
    eval_case_id: str | None = None,
) -> dict[str, str]:
    """Inject W3C traceparent and optional app.eval.case_id baggage into outbound headers."""
    ctx = trace.set_span_in_context(trace.get_current_span())
    if eval_case_id:
        ctx = baggage.set_baggage("app.eval.case_id", eval_case_id, context=ctx)
    propagate.inject(headers, context=ctx)
    return headers


def extract_w3c_context(headers: dict[str, str]) -> Any:
    """Extract W3C trace context and baggage from inbound HTTP/A2A/MCP headers."""
    return propagate.extract(headers)


@contextmanager
def start_genai_span(
    name: str,
    *,
    tenant_id: str,
    run_id: str,
    headers: dict[str, str] | None = None,
) -> Generator[Span]:
    """Start a GenAI span carrying required C6 attributes (never prompt/response payloads)."""
    init_telemetry()
    tracer = trace.get_tracer("dutybound.telemetry")
    ctx = extract_w3c_context(headers) if headers else None
    eval_case = baggage.get_baggage("app.eval.case_id", context=ctx)
    with tracer.start_as_current_span(name, context=ctx) as span:
        span.set_attribute("app.tenant", tenant_id)
        span.set_attribute("app.run_id", run_id)
        if eval_case:
            span.set_attribute("app.eval.case_id", str(eval_case))
        yield span


def record_genai_usage(span: Span, *, provider_name: str, usage: ModelUsage) -> None:
    """Attach pinned GenAI semantic convention attributes and list-price INR/USD cost."""
    span.set_attribute("gen_ai.provider.name", provider_name)
    span.set_attribute("gen_ai.operation.name", usage.operation)
    span.set_attribute("gen_ai.request.model", usage.alias)
    span.set_attribute("gen_ai.response.model", usage.resolved_model)
    span.set_attribute("gen_ai.usage.input_tokens", usage.input_tokens)
    span.set_attribute("gen_ai.usage.cached_tokens", usage.cached_tokens)
    span.set_attribute("gen_ai.usage.output_tokens", usage.output_tokens)
    span.set_attribute("app.cost_usd", round(usage.cost_usd, 8))
    span.set_attribute("app.cost_inr", round(usage.cost_inr, 6))

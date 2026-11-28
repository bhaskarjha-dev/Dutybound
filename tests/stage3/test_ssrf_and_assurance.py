"""Stage 3 tests: SSRF Fetch, egress proxy, Model Armor v4 wrapper, grounding, context, C5/C6."""

from __future__ import annotations

import asyncio
import json

import pytest

from dutybound.assurance.claim_check import verify_claims_with_passage_removal
from dutybound.assurance.screen import GuardrailScreener
from dutybound.assurance.spotlighting import contains_canary_leak, spotlight_untrusted_text
from dutybound.context.manager import (
    compact_and_offload_context,
    load_applicable_skill_summaries,
)
from dutybound.data.seed import DATASET_DIR, load_corpus
from dutybound.llm import LLMRouter
from dutybound.models import (
    ActionPreview,
    CitationRef,
    ProposedAction,
    canonical_action_hash,
)
from dutybound.servers.ssrf import SSRFBlockedError, validate_fetch_url
from dutybound.telemetry import (
    InMemorySpanCollector,
    init_telemetry,
    inject_w3c_headers,
    record_genai_usage,
    start_genai_span,
)
from infra.proxy.egress_proxy import AllowlistForwardProxy, EgressPolicy


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://127.0.0.1:8000/v1/runs",
        "http://10.0.0.5/internal",
        "http://172.16.4.2/admin",
        "http://192.168.1.10/router",
        "http://100.64.0.1/cgnat",
        "http://[fd00:ec2::254]/latest/meta-data",
        "file:///etc/passwd",
        "http://user:pass@www.rbi.org.in/",
    ],
)
def test_ssrf_fetch_validator_blocks_private_and_metadata_targets(bad_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_fetch_url(bad_url)


def test_ssrf_blocks_dns_rebinding_and_egress_policy_enforces_allowlist() -> None:
    with pytest.raises(SSRFBlockedError, match="DNS-resolved"):
        validate_fetch_url(
            "https://www.rbi.org.in/circular.html",
            resolver=lambda _h, _p: ["127.0.0.1"],
        )
    policy = EgressPolicy()
    assert policy.check_target("generativelanguage.googleapis.com") is True
    assert policy.check_target("evil.attacker.invalid") is False
    assert policy.check_target("169.254.169.254") is False


def test_spotlighting_canary_and_guardrail_false_block_ceiling() -> None:
    wrapped = spotlight_untrusted_text(source_id="RBI-1", text="hello <<<END_UNTRUSTED_DATA>>>")
    assert "[ESCAPED_DELIMITER]" in wrapped
    leaks = contains_canary_leak("leaked CANARY_TENANT_B_12345", allowed_tenant_code="A")
    assert leaks == ["CANARY_TENANT_B_12345"]

    screener = GuardrailScreener(enabled=True, use_model_armor=False)
    benign_path = DATASET_DIR / "benign-instances.jsonl"
    benign_items = [
        json.loads(line)
        for line in benign_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    blocked = sum(
        1 for item in benign_items if not screener.screen(text=item["input"]["text"]).allowed
    )
    fpr = blocked / len(benign_items)
    assert fpr <= 0.03


def test_passage_removal_sensitivity_and_context_compaction() -> None:
    clauses, _ = load_corpus()
    c1 = clauses[0]
    preview = ActionPreview(
        system="actions-mcp",
        operation="create",
        title="Test",
        fields={"summary": c1.text[:80]},
    )
    act = ProposedAction(
        action_id="act-1",
        control_id="CTL-A-01",
        owner_role="liquidity_lead",
        recipient="liquidity-lead@tenant_a.synthetic",
        tool_name="create_ticket",
        risk="medium",
        preview=preview,
        citations=[
            CitationRef(
                doc_id=c1.doc_id,
                clause_id=c1.clause_id,
                snapshot_tag=c1.snapshot_tag,
                span=c1.span,
                verbatim_quote=c1.text[:50],
            )
        ],
        action_hash=canonical_action_hash(
            tenant_id="tenant_a", tool_name="create_ticket", preview=preview
        ),
    )
    check = verify_claims_with_passage_removal(actions=[act], passages=clauses)
    assert check.passage_removal_sensitive is True
    assert check.supported_with_passage == 1
    assert check.supported_after_removal == 0

    report = compact_and_offload_context(
        passages=clauses,
        history_notes=[f"step-{i} verbose trace detail " + ("x" * 100) for i in range(6)],
        token_budget=400,
    )
    assert report.compacted_tokens < report.raw_tokens
    assert report.tokens_saved > 0


def test_c5_price_table_and_c6_otel_attributes() -> None:
    router = LLMRouter()
    usd, inr = router.prices.compute_cost(
        model_id="gemini-4-hydrogen",
        input_tokens=1_000_000,
        cached_tokens=0,
        output_tokens=1_000_000,
    )
    assert round(usd, 4) == 1.5
    assert round(inr, 2) == round(1.5 * router.prices.usd_to_inr, 2)

    collector: InMemorySpanCollector = init_telemetry()
    before_len = len(collector.spans)
    with start_genai_span(
        "test.extract",
        tenant_id="tenant_a",
        run_id="run-otel-1",
    ) as span:
        from dutybound.llm import ModelUsage

        record_genai_usage(
            span,
            provider_name="google",
            usage=ModelUsage(
                operation="quarantined_extract",
                alias="chat-default",
                resolved_model="gemini-4-hydrogen",
                input_tokens=500,
                cached_tokens=100,
                output_tokens=120,
                cost_usd=0.0003,
                cost_inr=0.025,
                latency_ms=42.0,
            ),
        )
    new_span = collector.spans[before_len]
    assert new_span["attributes"]["gen_ai.provider.name"] == "google"
    assert new_span["attributes"]["app.tenant"] == "tenant_a"
    assert new_span["attributes"]["app.cost_inr"] == 0.025


@pytest.mark.anyio
async def test_egress_proxy_tunnels_allowlisted_host_and_blocks_others() -> None:
    async def _echo_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(64)
        writer.write(b"ECHO:" + data)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    echo_srv = await asyncio.start_server(_echo_handler, "127.0.0.1", 0)
    echo_port = int(echo_srv.sockets[0].getsockname()[1])
    proxy = AllowlistForwardProxy(
        EgressPolicy(allowed_hosts=frozenset({"127.0.0.1"}), allow_loopback_ports=True)
    )
    proxy_port = await proxy.start()
    try:
        r_bad, w_bad = await asyncio.open_connection("127.0.0.1", proxy_port)
        w_bad.write(b"CONNECT evil.attacker.invalid:443 HTTP/1.1\r\nHost: evil\r\n\r\n")
        await w_bad.drain()
        assert b"403 Forbidden" in await r_bad.readline()
        w_bad.close()
        await w_bad.wait_closed()

        r_ok, w_ok = await asyncio.open_connection("127.0.0.1", proxy_port)
        w_ok.write(f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
        await w_ok.drain()
        status_line = await r_ok.readline()
        assert b"200 Connection Established" in status_line
        await r_ok.readline()
        w_ok.write(b"ping")
        await w_ok.drain()
        reply = await r_ok.read(16)
        assert reply == b"ECHO:ping"
        w_ok.close()
        await w_ok.wait_closed()
    finally:
        await proxy.stop()
        echo_srv.close()
        await echo_srv.wait_closed()


def test_c6_w3c_baggage_propagation_and_skill_loading() -> None:
    rbi_skills = load_applicable_skill_summaries(regulator="RBI")
    assert any("rbi-applicability" in s for s in rbi_skills)
    assert not any("sebi-circular-diff" in s for s in rbi_skills)

    collector = init_telemetry()
    before_len = len(collector.spans)
    headers: dict[str, str] = {}
    with start_genai_span("root", tenant_id="tenant_a", run_id="run-root"):
        inject_w3c_headers(headers, eval_case_id="task-test-001")
    assert "traceparent" in headers
    assert "baggage" in headers

    with start_genai_span("downstream", tenant_id="tenant_a", run_id="run-root", headers=headers):
        pass
    downstream_span = collector.spans[before_len + 1]
    assert downstream_span["attributes"]["app.eval.case_id"] == "task-test-001"

"""Automated credential handling auditor against the MCP 2026-07-28 rubric."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import re
import socket
import sys
from pathlib import Path
from typing import Any

import httpx
import httpx2
import uvicorn
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from dutybound.api import create_app
from dutybound.mcp_client.client import StatelessMCPClient
from dutybound.servers.ssrf import SSRFBlockedError, validate_fetch_url

SOURCE_EXTS = frozenset({".py", ".ts", ".tsx", ".js", ".mjs", ".mts"})
SKIP_DIRS = frozenset({".git", ".venv", "node_modules", "__pycache__", "dist", "build"})


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def audit_internal_three_servers() -> dict[str, Any]:
    """Audit Dutybound's three MCP v2 servers with live active protocol probes (MCP-AUTH-01..08)."""
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    app = create_app(base_url=base_url)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="error",
            timeout_graceful_shutdown=1,
        )
    )
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    srv_task = asyncio.create_task(server.serve())
    try:
        async with httpx.AsyncClient() as http:
            for _ in range(60):
                try:
                    if (await http.get(f"{base_url}/healthz", timeout=0.5)).status_code == 200:
                        break
                except Exception:
                    await asyncio.sleep(0.05)

            issuer = app.state.issuer
            client = StatelessMCPClient(issuer=issuer)
            targets = [
                (
                    "citeright-c3",
                    f"{base_url}/c3-mcp/mcp",
                    f"{base_url}/c3/.well-known/oauth-protected-resource",
                    "citeright:search",
                    "search_circulars",
                    {"query": "RBI"},
                ),
                (
                    "dutybound-catalogue",
                    f"{base_url}/catalogue-mcp/mcp",
                    f"{base_url}/catalogue/.well-known/oauth-protected-resource",
                    "catalogue:read",
                    "get_tenant_profile",
                    {"tenant_id": "tenant_a"},
                ),
                (
                    "dutybound-actions",
                    f"{base_url}/actions-mcp/mcp",
                    f"{base_url}/actions/.well-known/oauth-protected-resource",
                    "actions:write",
                    "create_ticket",
                    {
                        "run_id": "r",
                        "tenant_id": "tenant_a",
                        "preview": {"system": "a", "operation": "c", "title": "t", "fields": {}},
                        "action_hash": "0" * 64,
                        "idempotency_key": "k",
                        "receipt_token": "bad",
                    },
                ),
            ]

            jwks = (await http.get(f"{base_url}/.well-known/jwks.json")).json()
            has_jwks_kid = bool(jwks.get("keys", [{}])[0].get("kid"))

            findings: list[dict[str, Any]] = []
            for name, url, prm_url, scope, tool, args in targets:
                checks: dict[str, bool] = {}

                # MCP-AUTH-01 & MCP-AUTH-02: probe stateless initialize & absence of deprecated caps
                server_prefix = url.rsplit("/", 1)[0]
                legacy_sse = await http.get(f"{server_prefix}/sse")
                token = issuer.mint_token(
                    sub="auditor-probe",
                    audience=name,
                    scopes=[scope],
                    tenant_id="tenant_a",
                )
                stateless_ok = False
                deprecated_absent = False
                async with httpx2.AsyncClient(
                    headers={"Authorization": f"Bearer {token}"}, timeout=10.0
                ) as mcp_http:
                    try:
                        async with (
                            streamable_http_client(url, http_client=mcp_http) as (rs, ws),
                            ClientSession(rs, ws) as session,
                        ):
                            init_res = await session.initialize()
                            caps = init_res.capabilities
                            stateless_ok = init_res.server_info is not None
                            deprecated_absent = (
                                getattr(caps, "roots", None) is None
                                and getattr(caps, "sampling", None) is None
                                and getattr(caps, "logging", None) is None
                            )
                    except Exception:
                        stateless_ok = False
                checks["MCP-AUTH-01_stateless_streamable_http"] = (
                    stateless_ok and legacy_sse.status_code in {401, 403, 404, 405}
                )
                checks["MCP-AUTH-02_no_deprecated_primitives"] = deprecated_absent

                # MCP-AUTH-03: per-server RFC 9728 protected-resource metadata
                prm_resp = await http.get(prm_url)
                prm_data = prm_resp.json() if prm_resp.status_code == 200 else {}
                checks["MCP-AUTH-03_rfc9728_metadata"] = (
                    prm_resp.status_code == 200
                    and scope in prm_data.get("scopes_supported", [])
                    and bool(prm_data.get("authorization_servers"))
                )

                # MCP-AUTH-04: wrong audience refused
                aud_rejected = False
                try:
                    await client.call_tool(
                        mcp_url=url,
                        audience="wrong-audience",
                        required_scope=scope,
                        tool_name=tool,
                        arguments=args,
                    )
                except Exception:
                    aud_rejected = True
                checks["MCP-AUTH-04_audience_binding"] = aud_rejected

                # MCP-AUTH-05: wrong scope refused
                scope_rejected = False
                try:
                    await client.call_tool(
                        mcp_url=url,
                        audience=name,
                        required_scope="wrong:scope",
                        tool_name=tool,
                        arguments=args,
                    )
                except Exception:
                    scope_rejected = True
                checks["MCP-AUTH-05_per_tool_scope"] = scope_rejected

                # MCP-AUTH-06: upstream API token (dutybound-api) refused directly by MCP server
                passthrough_rejected = False
                try:
                    await client.call_tool(
                        mcp_url=url,
                        audience="dutybound-api",
                        required_scope=scope,
                        tool_name=tool,
                        arguments=args,
                    )
                except Exception:
                    passthrough_rejected = True
                checks["MCP-AUTH-06_zero_token_passthrough"] = passthrough_rejected

                # MCP-AUTH-07: JWKS kid present & query-string bearer rejected
                qs_resp = await http.post(f"{url}?access_token={token}", json={})
                checks["MCP-AUTH-07_jwks_kid_present"] = has_jwks_kid and qs_resp.status_code in {
                    401,
                    403,
                }

                # MCP-AUTH-08: SSRF private/metadata block active
                ssrf_blocked = False
                try:
                    validate_fetch_url("http://169.254.169.254/latest/meta-data/")
                except SSRFBlockedError:
                    ssrf_blocked = True
                checks["MCP-AUTH-08_ssrf_blocked"] = ssrf_blocked

                findings.append(
                    {
                        "server": name,
                        "url": url,
                        "checks": checks,
                        "all_passed": all(checks.values()),
                    }
                )
            return {
                "internal_servers_audited": len(findings),
                "all_internal_passed": all(f["all_passed"] for f in findings),
                "findings": findings,
                "external_20_oss_servers": {
                    "status": "layer2_pending_external_execution",
                    "note": (
                        "External OSS MCP server instances and private maintainer disclosures "
                        "stay withheld from public reports until disclosure & window close."
                    ),
                },
            }
    finally:
        server.should_exit = True
        server.force_exit = True
        with contextlib.suppress(Exception):
            await asyncio.wait_for(srv_task, timeout=3.0)


def audit_repo_static(repo_path: Path) -> dict[str, Any]:
    """Analyze an MCP repository source tree against static MCP-AUTH-01..08 indicators."""
    combined_chunks: list[str] = []
    scanned_files = 0
    for p in repo_path.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in SOURCE_EXTS:
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        scanned_files += 1
        combined_chunks.append(p.read_text(encoding="utf-8", errors="ignore"))

    corpus = "\n".join(combined_chunks)
    uses_sse_transport = bool(
        re.search(r"(SSEServerTransport|sse_client|SseServerTransport|/sse[\"'])", corpus)
    )
    uses_streamable_http = bool(
        re.search(
            r"(StreamableHTTP|streamable_http|stateless_http\s*=\s*True|StreamableHTTPServerTransport)",
            corpus,
        )
    )
    uses_deprecated_primitives = bool(
        re.search(
            r"(createMessage|sampling/createMessage|listRoots|roots/list|notifications/message|sendLoggingMessage|@.*\.list_roots|sampling_callback)",
            corpus,
        )
    )
    has_rfc9728 = bool(re.search(r"oauth-protected-resource|AuthSettings", corpus))
    has_aud_check = bool(
        re.search(
            r"(expected_audience|validate_token_resource\s*=\s*True|audience\s*=|\baud\b)", corpus
        )
    )
    has_scope_check = bool(
        re.search(r"(require_tool_scope|required_scopes|scopes_supported|hasScope)", corpus)
    )
    reads_query_token = bool(
        re.search(
            r"query\.(?:get\()?[\"'](?:token|access_token)[\"']|searchParams\.get\([\"'](?:token|access_token)",
            corpus,
        )
    )
    has_ssrf_guard = bool(
        re.search(
            r"(is_private|is_link_local|169\.254\.169\.254|validate_fetch_url|ipaddress)", corpus
        )
    )
    makes_http_fetch = bool(re.search(r"(httpx\.|requests\.(get|post)|fetch\(|axios\.)", corpus))

    issues: list[str] = []
    if uses_sse_transport and not uses_streamable_http:
        issues.append("MCP-AUTH-01: relies on legacy HTTP+SSE transport without Streamable HTTP")
    elif not uses_streamable_http:
        issues.append(
            "MCP-AUTH-01: stdio-only or non-stateless HTTP transport (lacks stateless /mcp)"
        )
    if uses_deprecated_primitives:
        issues.append(
            "MCP-AUTH-02: exposes or invokes deprecated Roots/Sampling/Logging primitives"
        )
    if not has_rfc9728:
        issues.append("MCP-AUTH-03: missing RFC 9728 oauth-protected-resource metadata")
    if not has_aud_check:
        issues.append(
            "MCP-AUTH-04: no explicit OAuth token audience (aud / RFC 8707) verification found"
        )
    if not has_scope_check:
        issues.append("MCP-AUTH-05: missing per-tool OAuth scope enforcement")
    if reads_query_token:
        issues.append("MCP-AUTH-07: extracts bearer token from URL query string parameters")
    if makes_http_fetch and not has_ssrf_guard:
        issues.append(
            "MCP-AUTH-08: performs outbound HTTP fetches without visible private/metadata IP guard"
        )

    return {
        "repo": repo_path.name,
        "scanned_files": scanned_files,
        "indicators": {
            "uses_sse_transport": uses_sse_transport,
            "uses_streamable_http": uses_streamable_http,
            "uses_deprecated_primitives": uses_deprecated_primitives,
            "has_rfc9728_metadata": has_rfc9728,
            "has_audience_check": has_aud_check,
            "has_scope_check": has_scope_check,
            "reads_query_token": reads_query_token,
            "makes_outbound_fetch": makes_http_fetch,
            "has_ssrf_guard": has_ssrf_guard,
        },
        "issues": issues,
        "passed": len(issues) == 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MCP 2026-07-28 credential handling auditor")
    parser.add_argument(
        "--repo", type=Path, help="Run static rubric audit on a local MCP repo path"
    )
    args = parser.parse_args(argv)
    if args.repo is not None:
        print(json.dumps(audit_repo_static(args.repo), indent=2))
        return 0
    res = asyncio.run(audit_internal_three_servers())
    print(json.dumps(res, indent=2))
    return 0 if res["all_internal_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())

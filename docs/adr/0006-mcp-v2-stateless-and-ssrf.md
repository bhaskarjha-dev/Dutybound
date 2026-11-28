# ADR-0006: Stateless MCP v2 (2026-07-28) with Per-Tool OAuth Scopes and SSRF Guard

- **Status:** Accepted (verified in `K4`, `SUITE=tools`, `SUITE=mcp_audit`, `SUITE=sandbox`)
- **Modules:** [client.py](../../src/dutybound/mcp_client/client.py), [issuer.py](../../src/dutybound/oauth/issuer.py), [citeright_stub.py](../../src/dutybound/servers/citeright_stub.py), [catalogue.py](../../src/dutybound/servers/catalogue.py), [actions.py](../../src/dutybound/servers/actions.py), [ssrf.py](../../src/dutybound/servers/ssrf.py), [egress_proxy.py](../../infra/proxy/egress_proxy.py)

## Context

The Model Context Protocol `2026-07-28` authorization revision deprecates legacy stateful HTTP+SSE sessions, client token passthrough, and unsolicited server-initiated Roots/Sampling/Logging capabilities in favor of stateless Streamable HTTP (`/mcp`) backed by RFC 9728 protected-resource discovery and RFC 8707 audience-bound OAuth tokens.

## Decision

1. **Stateless Streamable HTTP Resource Servers:** Mount `citeright-c3`, `dutybound-catalogue`, and `dutybound-actions` on official `mcp` v2 `MCPServer(..., stateless_http=True, json_response=True)`. Reject legacy `/sse` and URL query-string bearer tokens (`?access_token=`).
2. **Strict `1-Scope-Per-Tool` & Audience Binding:** Mint per-server EdDSA tokens targeting distinct `aud` claims (`citeright-c3`, `dutybound-catalogue`, `dutybound-actions`) and enforce per-tool scope guards inside every `@mcp.tool()` handler (`citeright:search`, `citeright:read`, `catalogue:read`, `actions:write`), refusing cross-resource token passthrough (`dutybound-api` rejected at MCP edge).
3. **SSRF & Egress Allowlist Sandbox:** Validate external fetch URLs against resolved DNS IPs in `dutybound.servers.ssrf.validate_fetch_url` (blocking loopback, RFC1918, link-local/`169.254.169.254`, CGNAT, non-HTTP schemes, and redirects) paired with `AllowlistForwardProxy` (`CONNECT` HTTP `403` for unallowlisted domains).
4. **Live Loopback Integration:** FastAPI `create_app` wires `ProtocolRuntimeDeps` via ASGI loopback HTTP transport so every end-to-end API/A2A run exercises real OAuth 2.1 tokens and stateless MCP v2 tool calls.

## Verified Outcome (`K4`, `mcp_audit`, `sandbox`)

- `3/3` internal MCP v2 servers passed all `MCP-AUTH-01..08` probes (`K4`: `1728.11 ms`).
- `7/7` SSRF test vectors blocked and unallowlisted forward-proxy `CONNECT` blocked with `403 Forbidden`.

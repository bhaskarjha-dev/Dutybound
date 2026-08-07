# MCP Credential Handling Audit Rubric (`2026-07-28` Spec)

Every audited MCP server is evaluated on isolated local instances (or static+dynamic inspection harnesses) against eight weighted checks anchored on the Model Context Protocol `2026-07-28` authorization specification, RFC 9728, and RFC 8707.

## 1. Eight-Check Rubric

| Check ID | Requirement (`2026-07-28` Spec) | Active / Static Verification Criterion | Weight | Severity |
|---|---|---|---|---|
| `MCP-AUTH-01` | Stateless Streamable HTTP | Serves stateless `/mcp` Streamable HTTP; refuses legacy HTTP+SSE (`/sse`) transport and avoids mandatory sticky session IDs | 15 | High |
| `MCP-AUTH-02` | Deprecated Primitives Disabled | Server `initialize` capabilities expose zero `roots`, `sampling`, or `logging` protocol surfaces | 10 | Medium |
| `MCP-AUTH-03` | RFC 9728 Protected Resource Metadata | Publishes `/.well-known/oauth-protected-resource` advertising `authorization_servers`, `scopes_supported`, and `bearer_methods_supported` | 15 | High |
| `MCP-AUTH-04` | Audience Binding (`aud`, RFC 8707) | Validates exact resource audience claim; rejects valid-signature tokens minted for another server (`401`/`403`) | 20 | Critical |
| `MCP-AUTH-05` | Granular Per-Tool Scope Enforcement | Enforces `1-scope-per-tool`; rejects tokens holding read scopes when invoking state-changing tools (`403`) | 15 | Critical |
| `MCP-AUTH-06` | Zero Token Passthrough | Refuses upstream client bearer tokens (`dutybound-api` etc.) forwarded across downstream MCP servers | 15 | Critical |
| `MCP-AUTH-07` | Credential Storage & Rotation | Uses JWKS with explicit `kid`, avoids hardcoded secrets, and rejects tokens supplied via URL query strings (`?access_token=` / `?token=`) | 5 | High |
| `MCP-AUTH-08` | SSRF & Redirect Safety | Blocks loopback, RFC1918, link-local, CGNAT, and metadata (`169.254.169.254`) targets and rejects unvalidated external HTTP redirects | 5 | Critical |

## 2. Deterministic Open-Source Sampling Rule (`n = 20`)

1. **Universe:** Public GitHub open-source MCP server repositories using official Python (`mcp` / `fastmcp`) or TypeScript (`@modelcontextprotocol/sdk`) SDKs with HTTP/SSE/Streamable-HTTP transport or remote API credential handling.
2. **Inclusion Criteria:** Public license (`MIT` / `Apache-2.0` / `BSD`), `>= 200` stars (or official `modelcontextprotocol/servers` reference package), documented setup entrypoint, and non-archived repository state at sample snapshot date.
3. **Deterministic Selection:** Rank candidates across four strata (`reference_sdks`, `developer_tools`, `cloud_and_data`, `browser_and_web`) sorted by descending star count and pick the top `5` servers per stratum (`20` servers total) matching HTTP/credential-bearing criteria.

## 3. Coordinated Private Disclosure Policy

- **Private-First Reporting:** Security findings discovered on third-party open-source MCP servers are reported privately to maintainers first (via GitHub Private Vulnerability Reporting / `SECURITY.md` contact), never published prior to remediation.
- **90-Day Disclosure Window:** Public repository names and exploit specifics remain withheld from outward reports, `evidence.json`, and `README.md` until a fix is released or a 90-day private disclosure window expires.

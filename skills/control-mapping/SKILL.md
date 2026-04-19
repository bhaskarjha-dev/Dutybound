---
name: control-mapping
description: Map extracted obligations deterministically to trusted tenant controls and directory owners.
---

# Control Mapping Procedure

1. Match each `ObligationItem` against trusted `TenantControl` records loaded from the Catalogue MCP server.
2. Resolve `owner_role` and `recipient` exclusively from `TenantProfile.directory`.
3. Compute canonical SHA-256 `action_hash` over `(tenant_id, tool_name, preview)` before raising human approval requests.

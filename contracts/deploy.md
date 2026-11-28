# Dutybound Deployment Contract (C7)

| Variable | Required | Secret | Purpose |
|---|---|---|---|
| `PORT` | Yes (default `8000`) | No | HTTP listener port for FastAPI, C4 SSE, and A2A v1.0 |
| `DATABASE_URL` | Yes | Yes (platform secret ref) | PostgreSQL 17+/18 DSN for checkpoints, leases, approvals, writes, RLS cache |
| `DUTYBOUND_ISSUER_URL` | No (default `http://127.0.0.1:8000`) | No | OIDC/OAuth 2.1 issuer base URL |
| `DUTYBOUND_CONNECT_DB` | No (default `0`; enabled automatically by `dutybound serve`) | No | Open managed PostgreSQL `AsyncConnectionPool` & `AsyncPostgresSaver` in lifespan |
| `DUTYBOUND_AUTO_MIGRATE` | No (default `0`) | No | Apply SQL migrations automatically during container boot (Compose convenience) |
| `PROXY_HOST` / `PROXY_PORT` | No (default `0.0.0.0:8888`) | No | Listen host and port for `infra.proxy.egress_proxy` allowlist forward proxy |
| `CITERIGHT_MCP_URL` | No | No | External C3 CiteRight MCP v2 endpoint (falls back to embedded C3 server) |
| `GEMINI_API_KEY` | Live LLM only | Yes (platform secret ref) | Google AI Studio / Gemini API credential for `llm.py` |
| `GROQ_API_KEY` | Optional fallback | Yes (platform secret ref) | Groq fallback credential |
| `MISTRAL_API_KEY` | Optional fallback | Yes (platform secret ref) | Mistral fallback credential |
| `GCP_PROJECT_ID` | Live Model Armor only | No | Google Cloud project ID hosting Model Armor v4 templates |
| `MODEL_ARMOR_TEMPLATE` | Live Model Armor only | No | Model Armor v4 template ID |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Optional | No | OTLP/HTTP collector URL for C6 GenAI spans |

## Operational Probes & Jobs

- Liveness: `GET /healthz` returns `200 {"status":"ok"}`.
- Readiness: `GET /readyz` verifies PostgreSQL pool connectivity (`503` if unavailable).
- Migrations & Seed: run `dutybound migrate` and `dutybound seed` as separate idempotent jobs before serving traffic.
- Graceful shutdown: handles `SIGTERM`, draining active leases and flushing OTel span processors.

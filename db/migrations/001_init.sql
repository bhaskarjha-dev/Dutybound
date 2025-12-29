-- Dutybound PostgreSQL 17+/18 Schema

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    trigger_kind TEXT NOT NULL,
    trigger_ref TEXT NOT NULL,
    snapshot_tag TEXT NOT NULL,
    initiator_sub TEXT NOT NULL,
    state TEXT NOT NULL,
    reason_code TEXT,
    assessment_summary JSONB,
    ticket_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    total_cost_inr DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, trigger_ref)
);

CREATE TABLE IF NOT EXISTS run_events (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL,
    trace_id TEXT NOT NULL,
    type TEXT NOT NULL,
    payload JSONB NOT NULL,
    PRIMARY KEY (run_id, seq)
);

CREATE TABLE IF NOT EXISTS worker_leases (
    run_id TEXT PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL,
    lease_epoch INTEGER NOT NULL DEFAULT 1,
    expires_at TIMESTAMPTZ NOT NULL,
    heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_worker_leases_expires_at
    ON worker_leases (expires_at);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    action_hash TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    preview JSONB NOT NULL,
    risk TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    initiator_sub TEXT NOT NULL,
    approver_sub TEXT,
    decision_reason TEXT,
    receipt_jti TEXT,
    receipt_token TEXT,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_approvals_status_expires
    ON approvals (status, expires_at);

CREATE TABLE IF NOT EXISTS action_writes (
    idempotency_key TEXT PRIMARY KEY,
    receipt_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    action_hash TEXT NOT NULL,
    payload JSONB NOT NULL,
    result JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_action_writes_run_id
    ON action_writes (run_id);

CREATE TABLE IF NOT EXISTS security_audit_log (
    id BIGSERIAL PRIMARY KEY,
    event_kind TEXT NOT NULL,
    run_id TEXT,
    tenant_id TEXT,
    actor_sub TEXT,
    tool_name TEXT,
    details JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS llm_exact_cache (
    tenant_id TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    alias TEXT NOT NULL,
    resolved_model TEXT NOT NULL,
    response_json JSONB NOT NULL,
    usage_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, cache_key)
);

ALTER TABLE llm_exact_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE llm_exact_cache FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON llm_exact_cache;
CREATE POLICY tenant_isolation ON llm_exact_cache
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

CREATE TABLE IF NOT EXISTS quarterly_session_log (
    seq INTEGER PRIMARY KEY,
    snapshot_tag TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    prev_sha256 TEXT NOT NULL,
    entry_sha256 TEXT NOT NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

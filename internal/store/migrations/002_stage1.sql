-- 002_stage1.sql: Stage 1 Core Protection schema

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    module TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    title TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('open', 'acknowledged', 'snoozed', 'allowlisted', 'resolved')),
    snooze_until TEXT,
    allowlist_reason TEXT NOT NULL DEFAULT '',
    remediation_json TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_module ON findings(module);

CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    module TEXT NOT NULL UNIQUE,
    cron_expr TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    config_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS job_runs (
    id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    module TEXT NOT NULL,
    trigger_type TEXT NOT NULL CHECK (trigger_type IN ('manual', 'scheduled')),
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'done', 'cancelled', 'failed')),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    error_message TEXT NOT NULL DEFAULT '',
    log_archive_path TEXT NOT NULL DEFAULT '',
    log_size_bytes INTEGER NOT NULL DEFAULT 0,
    log_sha256 TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_job_runs_module ON job_runs(module, started_at DESC);

CREATE TABLE IF NOT EXISTS module_configs (
    module TEXT PRIMARY KEY,
    active_preset TEXT NOT NULL,
    custom_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_channels (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    channel_type TEXT NOT NULL,
    config_enc BLOB NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_rules (
    id TEXT PRIMARY KEY,
    channel_id TEXT NOT NULL REFERENCES alert_channels(id) ON DELETE CASCADE,
    min_severity TEXT NOT NULL CHECK (min_severity IN ('info', 'low', 'medium', 'high', 'critical')),
    quiet_hours_json TEXT NOT NULL DEFAULT '{}',
    cooldown_sec INTEGER NOT NULL DEFAULT 3600
);

CREATE TABLE IF NOT EXISTS alert_deliveries (
    fingerprint TEXT NOT NULL,
    channel_id TEXT NOT NULL,
    last_sent_at TEXT NOT NULL,
    PRIMARY KEY (fingerprint, channel_id)
);

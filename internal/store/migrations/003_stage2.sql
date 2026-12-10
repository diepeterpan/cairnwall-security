-- 003_stage2.sql: Hardening history, firewall ownership, and resource priority

CREATE TABLE IF NOT EXISTS hardening_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    recorded_at TEXT NOT NULL,
    lynis_score INTEGER NOT NULL,
    warnings_count INTEGER NOT NULL DEFAULT 0,
    suggestions_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS firewall_state (
    id TEXT PRIMARY KEY,
    ownership_mode TEXT NOT NULL CHECK (ownership_mode IN ('readonly', 'managed', 'disabled')),
    docker_user_enforced INTEGER NOT NULL DEFAULT 0,
    rules_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);

ALTER TABLE jobs ADD COLUMN resource_priority TEXT NOT NULL DEFAULT 'medium';

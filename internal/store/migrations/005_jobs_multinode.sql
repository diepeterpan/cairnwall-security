-- Fix jobs table UNIQUE constraint for multi-node: (node_id, module) instead of global module UNIQUE.

CREATE TABLE IF NOT EXISTS jobs_v2 (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL DEFAULT 'local',
    module TEXT NOT NULL,
    cron_expr TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    config_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL,
    resource_priority TEXT NOT NULL DEFAULT 'medium',
    UNIQUE(node_id, module)
);

INSERT OR IGNORE INTO jobs_v2 (id, node_id, module, cron_expr, enabled, config_json, updated_at, resource_priority)
SELECT id, node_id, module, cron_expr, enabled, config_json, updated_at, resource_priority FROM jobs;

DROP TABLE jobs;
ALTER TABLE jobs_v2 RENAME TO jobs;
CREATE INDEX IF NOT EXISTS idx_jobs_node ON jobs(node_id);

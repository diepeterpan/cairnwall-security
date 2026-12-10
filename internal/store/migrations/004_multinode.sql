-- Stage 3: Multi-Node Remote Agents (gRPC + mTLS)

CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'remote' CHECK (kind IN ('local', 'remote')),
    address TEXT NOT NULL DEFAULT '',
    socket_path TEXT NOT NULL DEFAULT '',
    token_enc BLOB NOT NULL,
    cert_pem TEXT NOT NULL DEFAULT '',
    cert_expires_at TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    os_name TEXT NOT NULL DEFAULT '',
    arch TEXT NOT NULL DEFAULT '',
    agent_version TEXT NOT NULL DEFAULT '',
    ram_profile TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'online',
    paired_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

-- Migrate existing single-host agent_state into nodes as id='local'
INSERT OR IGNORE INTO nodes (
    id, name, kind, address, socket_path, token_enc, hostname, os_name, arch, agent_version, status, paired_at, last_seen_at
)
SELECT
    'local',
    COALESCE(NULLIF(hostname, ''), 'Local Host'),
    'local',
    '',
    socket_path,
    token_enc,
    hostname,
    os_name,
    arch,
    agent_version,
    'online',
    paired_at,
    last_seen_at
FROM agent_state
WHERE id = 'local';

-- Scope jobs, job_runs, and findings by node_id
ALTER TABLE jobs ADD COLUMN node_id TEXT NOT NULL DEFAULT 'local';
ALTER TABLE job_runs ADD COLUMN node_id TEXT NOT NULL DEFAULT 'local';
ALTER TABLE findings ADD COLUMN node_id TEXT NOT NULL DEFAULT 'local';

CREATE INDEX IF NOT EXISTS idx_jobs_node ON jobs(node_id);
CREATE INDEX IF NOT EXISTS idx_job_runs_node ON job_runs(node_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_node ON findings(node_id, status, last_seen DESC);

-- Recreate module_configs with composite (node_id, module) primary key
CREATE TABLE IF NOT EXISTS module_configs_v2 (
    node_id TEXT NOT NULL DEFAULT 'local',
    module TEXT NOT NULL,
    active_preset TEXT NOT NULL,
    custom_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (node_id, module)
);
INSERT OR IGNORE INTO module_configs_v2 (node_id, module, active_preset, custom_json, updated_at)
SELECT 'local', module, active_preset, custom_json, updated_at FROM module_configs;
DROP TABLE module_configs;
ALTER TABLE module_configs_v2 RENAME TO module_configs;

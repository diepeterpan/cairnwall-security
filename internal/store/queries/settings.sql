-- name: UpsertSetting :exec
INSERT INTO settings (key, value_text, value_enc, updated_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(key) DO UPDATE SET
    value_text = excluded.value_text,
    value_enc = excluded.value_enc,
    updated_at = excluded.updated_at;

-- name: GetSetting :one
SELECT * FROM settings WHERE key = ? LIMIT 1;

-- name: UpsertAgentState :exec
INSERT INTO agent_state (id, hostname, os_name, arch, agent_version, socket_path, token_enc, paired_at, last_seen_at)
VALUES ('primary', ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    hostname = excluded.hostname,
    os_name = excluded.os_name,
    arch = excluded.arch,
    agent_version = excluded.agent_version,
    socket_path = excluded.socket_path,
    token_enc = excluded.token_enc,
    last_seen_at = excluded.last_seen_at;

-- name: GetAgentState :one
SELECT * FROM agent_state WHERE id = 'primary' LIMIT 1;

-- name: TouchAgentLastSeen :exec
UPDATE agent_state SET last_seen_at = ?, hostname = ?, os_name = ?, arch = ?, agent_version = ? WHERE id = 'primary';

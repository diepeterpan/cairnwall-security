-- name: InsertHardeningHistory :exec
INSERT INTO hardening_history (recorded_at, lynis_score, warnings_count, suggestions_count)
VALUES (?, ?, ?, ?);

-- name: ListHardeningHistory :many
SELECT * FROM hardening_history ORDER BY id DESC LIMIT ?;

-- name: UpsertFirewallState :exec
INSERT INTO firewall_state (id, ownership_mode, docker_user_enforced, rules_json, updated_at)
VALUES ('primary', ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    ownership_mode = excluded.ownership_mode,
    docker_user_enforced = excluded.docker_user_enforced,
    rules_json = excluded.rules_json,
    updated_at = excluded.updated_at;

-- name: GetFirewallState :one
SELECT * FROM firewall_state WHERE id = 'primary' LIMIT 1;

-- name: UpdateJobPriority :exec
UPDATE jobs SET resource_priority = ?, updated_at = ? WHERE module = ?;

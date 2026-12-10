-- name: InsertAlertChannel :one
INSERT INTO alert_channels (id, name, channel_type, config_enc, enabled, created_at)
VALUES (?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: ListAlertChannels :many
SELECT * FROM alert_channels ORDER BY created_at ASC;

-- name: GetAlertChannel :one
SELECT * FROM alert_channels WHERE id = ? LIMIT 1;

-- name: DeleteAlertChannel :exec
DELETE FROM alert_channels WHERE id = ?;

-- name: UpsertAlertRule :exec
INSERT INTO alert_rules (id, channel_id, min_severity, quiet_hours_json, cooldown_sec)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    min_severity = excluded.min_severity,
    quiet_hours_json = excluded.quiet_hours_json,
    cooldown_sec = excluded.cooldown_sec;

-- name: ListAlertRules :many
SELECT r.*, c.name AS channel_name, c.channel_type, c.config_enc, c.enabled
FROM alert_rules r
JOIN alert_channels c ON c.id = r.channel_id;

-- name: GetAlertDelivery :one
SELECT * FROM alert_deliveries WHERE fingerprint = ? AND channel_id = ? LIMIT 1;

-- name: UpsertAlertDelivery :exec
INSERT INTO alert_deliveries (fingerprint, channel_id, last_sent_at)
VALUES (?, ?, ?)
ON CONFLICT(fingerprint, channel_id) DO UPDATE SET last_sent_at = excluded.last_sent_at;

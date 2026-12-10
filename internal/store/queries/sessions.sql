-- name: CreateSession :one
INSERT INTO sessions (
    id, user_id, token_hash, source_ip, user_agent, expires_at, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: GetSessionByTokenHash :one
SELECT s.*, u.username, u.role, u.totp_enabled
FROM sessions s
JOIN users u ON u.id = s.user_id
WHERE s.token_hash = ?
  AND s.revoked_at IS NULL
LIMIT 1;

-- name: RevokeSession :exec
UPDATE sessions SET revoked_at = ? WHERE id = ?;

-- name: RevokeUserSessions :exec
UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL;

-- name: PruneExpiredSessions :exec
DELETE FROM sessions WHERE expires_at < ?;

-- name: CountUsers :one
SELECT COUNT(*) FROM users;

-- name: CountVerifiedAdmins :one
SELECT COUNT(*) FROM users WHERE role = 'admin' AND totp_enabled = 1;

-- name: DeleteUnverifiedAdmins :exec
DELETE FROM users WHERE role = 'admin' AND totp_enabled = 0;

-- name: CreateUser :one
INSERT INTO users (
    id, username, password_hash, role, totp_secret_enc, totp_enabled, recovery_codes_hash, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: GetUserByUsername :one
SELECT * FROM users WHERE username = ? LIMIT 1;

-- name: GetUserByID :one
SELECT * FROM users WHERE id = ? LIMIT 1;

-- name: ListUsers :many
SELECT id, username, role, totp_enabled, created_at, updated_at FROM users ORDER BY created_at ASC;

-- name: UpdateUserPassword :exec
UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?;

-- name: UpdateUserRole :exec
UPDATE users SET role = ?, updated_at = ? WHERE id = ?;

-- name: UpdateUserTOTP :exec
UPDATE users SET totp_secret_enc = ?, totp_enabled = ?, recovery_codes_hash = ?, updated_at = ? WHERE id = ?;

-- name: UpdateUserRecoveryCodes :exec
UPDATE users SET recovery_codes_hash = ?, updated_at = ? WHERE id = ?;

-- name: DeleteUser :exec
DELETE FROM users WHERE id = ?;

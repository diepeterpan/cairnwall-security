-- name: InsertAuditLog :one
INSERT INTO audit_log (
    created_at, actor, source_ip, action, target, diff_json, outcome
) VALUES (?, ?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: ListAuditLogs :many
SELECT * FROM audit_log
WHERE (
    CAST(?1 AS TEXT) = ''
    OR action LIKE '%' || CAST(?1 AS TEXT) || '%'
    OR actor LIKE '%' || CAST(?1 AS TEXT) || '%'
    OR target LIKE '%' || CAST(?1 AS TEXT) || '%'
)
ORDER BY id DESC
LIMIT ?2 OFFSET ?3;

-- name: CountAuditLogs :one
SELECT COUNT(*) FROM audit_log
WHERE (
    CAST(?1 AS TEXT) = ''
    OR action LIKE '%' || CAST(?1 AS TEXT) || '%'
    OR actor LIKE '%' || CAST(?1 AS TEXT) || '%'
    OR target LIKE '%' || CAST(?1 AS TEXT) || '%'
);

-- name: PruneOldAuditLogs :execrows
DELETE FROM audit_log WHERE created_at < ?;

-- name: ExportAuditLogs :many
SELECT * FROM audit_log ORDER BY id DESC LIMIT ?;

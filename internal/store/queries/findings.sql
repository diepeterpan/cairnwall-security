-- name: UpsertFinding :one
INSERT INTO findings (
    id, fingerprint, module, severity, title, target, detail, status, snooze_until, allowlist_reason, remediation_json, first_seen, last_seen
) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', NULL, '', ?, ?, ?)
ON CONFLICT(fingerprint) DO UPDATE SET
    severity = excluded.severity,
    title = excluded.title,
    detail = excluded.detail,
    remediation_json = excluded.remediation_json,
    last_seen = excluded.last_seen,
    status = CASE
        WHEN findings.status = 'resolved' THEN 'open'
        ELSE findings.status
    END
RETURNING *;

-- name: ListFindings :many
SELECT * FROM findings
WHERE (?1 = '' OR status = ?1)
  AND (?2 = '' OR module = ?2)
ORDER BY
    CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END,
    last_seen DESC
LIMIT ?3;

-- name: GetFindingByID :one
SELECT * FROM findings WHERE id = ? LIMIT 1;

-- name: UpdateFindingStatus :exec
UPDATE findings SET status = ?, snooze_until = ?, allowlist_reason = ? WHERE id = ?;

-- name: ReopenExpiredSnoozes :exec
UPDATE findings SET status = 'open', snooze_until = NULL WHERE status = 'snoozed' AND snooze_until IS NOT NULL AND snooze_until < ?;

-- name: ResolveMissingFindingsForModule :exec
UPDATE findings SET status = 'resolved' WHERE module = ? AND status IN ('open', 'acknowledged') AND last_seen < ?;

-- name: CountOpenFindings :one
SELECT COUNT(*) FROM findings WHERE status IN ('open', 'acknowledged');

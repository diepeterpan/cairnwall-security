-- name: UpsertJob :exec
INSERT INTO jobs (id, module, cron_expr, enabled, config_json, updated_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(module) DO UPDATE SET
    cron_expr = excluded.cron_expr,
    enabled = excluded.enabled,
    config_json = excluded.config_json,
    updated_at = excluded.updated_at;

-- name: ListJobs :many
SELECT * FROM jobs ORDER BY module ASC;

-- name: GetJobByModule :one
SELECT * FROM jobs WHERE module = ? LIMIT 1;

-- name: InsertJobRun :exec
INSERT INTO job_runs (id, job_id, module, trigger_type, status, started_at)
VALUES (?, ?, ?, ?, ?, ?);

-- name: UpdateJobRun :exec
UPDATE job_runs
SET status = ?, finished_at = ?, error_message = ?, log_archive_path = ?, log_size_bytes = ?, log_sha256 = ?
WHERE id = ?;

-- name: ListJobRuns :many
SELECT * FROM job_runs ORDER BY started_at DESC LIMIT ?;

-- name: UpsertModuleConfig :exec
INSERT INTO module_configs (module, active_preset, custom_json, updated_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(module) DO UPDATE SET
    active_preset = excluded.active_preset,
    custom_json = excluded.custom_json,
    updated_at = excluded.updated_at;

-- name: GetModuleConfig :one
SELECT * FROM module_configs WHERE module = ? LIMIT 1;

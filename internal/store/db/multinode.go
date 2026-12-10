package db

import (
	"context"
	"database/sql"
	"time"
)

type Node struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Kind          string `json:"kind"` // "local" | "remote"
	Address       string `json:"address"`
	SocketPath    string `json:"socket_path"`
	TokenEnc      []byte `json:"-"`
	CertPEM       string `json:"cert_pem,omitempty"`
	CertExpiresAt string `json:"cert_expires_at,omitempty"`
	Hostname      string `json:"hostname"`
	OSName        string `json:"os_name"`
	Arch          string `json:"arch"`
	AgentVersion  string `json:"agent_version"`
	RAMProfile    string `json:"ram_profile"`
	Status        string `json:"status"`
	Posture       string `json:"posture,omitempty"`
	PairedAt      string `json:"paired_at"`
	LastSeenAt    string `json:"last_seen_at"`
}

func (q *Queries) ListNodes(ctx context.Context) ([]Node, error) {
	rows, err := q.db.QueryContext(ctx, `
		SELECT id, name, kind, address, socket_path, token_enc, cert_pem, cert_expires_at,
		       hostname, os_name, arch, agent_version, ram_profile, status, paired_at, last_seen_at
		FROM nodes
		ORDER BY CASE WHEN id = 'local' THEN 0 ELSE 1 END, paired_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		var n Node
		if err := rows.Scan(
			&n.ID, &n.Name, &n.Kind, &n.Address, &n.SocketPath, &n.TokenEnc, &n.CertPEM, &n.CertExpiresAt,
			&n.Hostname, &n.OSName, &n.Arch, &n.AgentVersion, &n.RAMProfile, &n.Status, &n.PairedAt, &n.LastSeenAt,
		); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (q *Queries) GetNode(ctx context.Context, id string) (Node, error) {
	var n Node
	err := q.db.QueryRowContext(ctx, `
		SELECT id, name, kind, address, socket_path, token_enc, cert_pem, cert_expires_at,
		       hostname, os_name, arch, agent_version, ram_profile, status, paired_at, last_seen_at
		FROM nodes WHERE id = ?
	`, id).Scan(
		&n.ID, &n.Name, &n.Kind, &n.Address, &n.SocketPath, &n.TokenEnc, &n.CertPEM, &n.CertExpiresAt,
		&n.Hostname, &n.OSName, &n.Arch, &n.AgentVersion, &n.RAMProfile, &n.Status, &n.PairedAt, &n.LastSeenAt,
	)
	return n, err
}

func (q *Queries) UpsertNode(ctx context.Context, n Node) error {
	_, err := q.db.ExecContext(ctx, `
		INSERT INTO nodes (
			id, name, kind, address, socket_path, token_enc, cert_pem, cert_expires_at,
			hostname, os_name, arch, agent_version, ram_profile, status, paired_at, last_seen_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			kind = excluded.kind,
			address = excluded.address,
			socket_path = excluded.socket_path,
			token_enc = excluded.token_enc,
			cert_pem = excluded.cert_pem,
			cert_expires_at = excluded.cert_expires_at,
			hostname = excluded.hostname,
			os_name = excluded.os_name,
			arch = excluded.arch,
			agent_version = excluded.agent_version,
			ram_profile = excluded.ram_profile,
			status = excluded.status,
			last_seen_at = excluded.last_seen_at
	`, n.ID, n.Name, n.Kind, n.Address, n.SocketPath, n.TokenEnc, n.CertPEM, n.CertExpiresAt,
		n.Hostname, n.OSName, n.Arch, n.AgentVersion, n.RAMProfile, n.Status, n.PairedAt, n.LastSeenAt)
	return err
}

func (q *Queries) TouchNodeStatus(ctx context.Context, id, status, agentVer, hostname, osName, arch, ramProfile string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := q.db.ExecContext(ctx, `
		UPDATE nodes
		SET status = ?,
		    agent_version = CASE WHEN ? != '' THEN ? ELSE agent_version END,
		    hostname = CASE WHEN ? != '' THEN ? ELSE hostname END,
		    os_name = CASE WHEN ? != '' THEN ? ELSE os_name END,
		    arch = CASE WHEN ? != '' THEN ? ELSE arch END,
		    ram_profile = CASE WHEN ? != '' THEN ? ELSE ram_profile END,
		    last_seen_at = ?
		WHERE id = ?
	`, status, agentVer, agentVer, hostname, hostname, osName, osName, arch, arch, ramProfile, ramProfile, now, id)
	return err
}

func (q *Queries) DeleteNodeData(ctx context.Context, id string) error {
	for _, stmt := range []string{
		`DELETE FROM jobs WHERE node_id = ?`,
		`DELETE FROM job_runs WHERE node_id = ?`,
		`DELETE FROM findings WHERE node_id = ?`,
		`DELETE FROM module_configs WHERE node_id = ?`,
		`DELETE FROM nodes WHERE id = ?`,
	} {
		if _, err := q.db.ExecContext(ctx, stmt, id); err != nil {
			return err
		}
	}
	if id == "local" {
		_, _ = q.db.ExecContext(ctx, `DELETE FROM agent_state WHERE id = 'local'`)
	}
	return nil
}

func (q *Queries) ListJobsByNode(ctx context.Context, nodeID string) ([]Job, error) {
	if nodeID == "" {
		nodeID = "local"
	}
	rows, err := q.db.QueryContext(ctx, `
		SELECT id, module, cron_expr, enabled, config_json, updated_at, resource_priority
		FROM jobs WHERE node_id = ? ORDER BY module
	`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Job
	for rows.Next() {
		var i Job
		if err := rows.Scan(&i.ID, &i.Module, &i.CronExpr, &i.Enabled, &i.ConfigJson, &i.UpdatedAt, &i.ResourcePriority); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

func (q *Queries) UpsertJobForNode(ctx context.Context, nodeID string, arg UpsertJobParams) error {
	if nodeID == "" {
		nodeID = "local"
	}
	id := arg.ID
	if nodeID != "local" && id == arg.Module {
		id = nodeID + ":" + arg.Module
	}
	_, err := q.db.ExecContext(ctx, `
		INSERT INTO jobs (id, node_id, module, cron_expr, enabled, config_json, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id, module) DO UPDATE SET
			cron_expr = excluded.cron_expr,
			enabled = excluded.enabled,
			config_json = excluded.config_json,
			updated_at = excluded.updated_at
	`, id, nodeID, arg.Module, arg.CronExpr, arg.Enabled, arg.ConfigJson, arg.UpdatedAt)
	return err
}

func (q *Queries) UpdateJobPriorityByNode(ctx context.Context, nodeID, module, priority, updatedAt string) error {
	if nodeID == "" {
		nodeID = "local"
	}
	_, err := q.db.ExecContext(ctx, `
		UPDATE jobs SET resource_priority = ?, updated_at = ?
		WHERE node_id = ? AND module = ?
	`, priority, updatedAt, nodeID, module)
	return err
}

func (q *Queries) SeedDefaultJobsForNode(ctx context.Context, nodeID string) {
	if nodeID == "" {
		nodeID = "local"
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	defaults := []struct {
		mod  string
		cron string
		en   int64
	}{
		{"yara", "0 3 * * 0", 1},
		{"rkhunter", "0 3 * * 3", 1},
		{"port_audit", "0 4 * * *", 1},
		{"clamav", "0 2 * * 6", 0},
		{"aide", "0 5 * * *", 1},
		{"lynis", "0 6 * * 1", 0},
		{"docker_audit", "0 4 * * *", 1},
		{"trivy", "0 2 * * *", 0},
	}
	for _, d := range defaults {
		id := d.mod
		if nodeID != "local" {
			id = nodeID + ":" + d.mod
		}
		_, _ = q.db.ExecContext(ctx, `
			INSERT OR IGNORE INTO jobs (id, node_id, module, cron_expr, enabled, config_json, updated_at)
			VALUES (?, ?, ?, ?, ?, '{"resource_priority":"medium"}', ?)
		`, id, nodeID, d.mod, d.cron, d.en, now)
	}
}

func (q *Queries) InsertJobRunForNode(ctx context.Context, nodeID string, arg InsertJobRunParams) error {
	if nodeID == "" {
		nodeID = "local"
	}
	_, err := q.db.ExecContext(ctx, `
		INSERT INTO job_runs (id, node_id, job_id, module, trigger_type, status, started_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, arg.ID, nodeID, arg.JobID, arg.Module, arg.TriggerType, arg.Status, arg.StartedAt)
	return err
}

func (q *Queries) UpdateJobRunRetryMeta(ctx context.Context, id string, retryAttempt, maxRetries int64, nextRetryAt string) error {
	_, err := q.db.ExecContext(ctx, `
		UPDATE job_runs
		SET retry_attempt = ?, max_retries = ?, next_retry_at = ?
		WHERE id = ?
	`, retryAttempt, maxRetries, nextRetryAt, id)
	return err
}

func (q *Queries) ListJobRunsByNode(ctx context.Context, nodeID string, limit int64) ([]JobRun, error) {
	if nodeID == "" {
		nodeID = "local"
	}
	rows, err := q.db.QueryContext(ctx, `
		SELECT id, job_id, module, trigger_type, status, started_at, finished_at, error_message, log_archive_path, log_size_bytes, log_sha256, retry_attempt, max_retries, next_retry_at
		FROM job_runs
		WHERE node_id = ?
		ORDER BY started_at DESC
		LIMIT ?
	`, nodeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []JobRun
	for rows.Next() {
		var i JobRun
		if err := rows.Scan(
			&i.ID, &i.JobID, &i.Module, &i.TriggerType, &i.Status, &i.StartedAt,
			&i.FinishedAt, &i.ErrorMessage, &i.LogArchivePath, &i.LogSizeBytes, &i.LogSha256,
			&i.RetryAttempt, &i.MaxRetries, &i.NextRetryAt,
		); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

func (q *Queries) GetModuleConfigByNode(ctx context.Context, nodeID, module string) (ModuleConfig, error) {
	if nodeID == "" {
		nodeID = "local"
	}
	var i ModuleConfig
	err := q.db.QueryRowContext(ctx, `
		SELECT module, active_preset, custom_json, updated_at
		FROM module_configs WHERE node_id = ? AND module = ?
	`, nodeID, module).Scan(&i.Module, &i.ActivePreset, &i.CustomJson, &i.UpdatedAt)
	return i, err
}

func (q *Queries) UpsertModuleConfigByNode(ctx context.Context, nodeID, module, preset, customJSON, updatedAt string) error {
	if nodeID == "" {
		nodeID = "local"
	}
	_, err := q.db.ExecContext(ctx, `
		INSERT INTO module_configs (node_id, module, active_preset, custom_json, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(node_id, module) DO UPDATE SET
			active_preset = excluded.active_preset,
			custom_json = excluded.custom_json,
			updated_at = excluded.updated_at
	`, nodeID, module, preset, customJSON, updatedAt)
	return err
}

func (q *Queries) ListFindingsByNode(ctx context.Context, nodeID, status string, limit int64) ([]Finding, error) {
	if nodeID == "" {
		nodeID = "local"
	}
	var rows *sql.Rows
	var err error
	if status == "" {
		rows, err = q.db.QueryContext(ctx, `
			SELECT id, fingerprint, module, severity, title, target, detail, status,
			       snooze_until, allowlist_reason, remediation_json, first_seen, last_seen
			FROM findings WHERE node_id = ?
			ORDER BY last_seen DESC LIMIT ?
		`, nodeID, limit)
	} else {
		rows, err = q.db.QueryContext(ctx, `
			SELECT id, fingerprint, module, severity, title, target, detail, status,
			       snooze_until, allowlist_reason, remediation_json, first_seen, last_seen
			FROM findings WHERE node_id = ? AND status = ?
			ORDER BY last_seen DESC LIMIT ?
		`, nodeID, status, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Finding
	for rows.Next() {
		var i Finding
		if err := rows.Scan(
			&i.ID, &i.Fingerprint, &i.Module, &i.Severity, &i.Title, &i.Target,
			&i.Detail, &i.Status, &i.SnoozeUntil, &i.AllowlistReason, &i.RemediationJson, &i.FirstSeen, &i.LastSeen,
		); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	return items, rows.Err()
}

func (q *Queries) UpsertFindingForNode(ctx context.Context, nodeID string, arg UpsertFindingParams) error {
	if nodeID == "" {
		nodeID = "local"
	}
	fp := arg.Fingerprint
	if nodeID != "local" {
		fp = nodeID + ":" + fp
	}
	_, err := q.db.ExecContext(ctx, `
		INSERT INTO findings (
			id, node_id, fingerprint, module, severity, title, target, detail, status, remediation_json, first_seen, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
		ON CONFLICT(fingerprint) DO UPDATE SET
			last_seen = excluded.last_seen,
			detail = excluded.detail,
			status = CASE WHEN findings.status = 'resolved' THEN 'open' ELSE findings.status END
	`, arg.ID, nodeID, fp, arg.Module, arg.Severity, arg.Title, arg.Target, arg.Detail, arg.RemediationJson, arg.FirstSeen, arg.LastSeen)
	return err
}

func (q *Queries) ResolveMissingFindingsForModuleByNode(ctx context.Context, nodeID, module, lastSeen string) error {
	if nodeID == "" {
		nodeID = "local"
	}
	_, err := q.db.ExecContext(ctx, `
		UPDATE findings
		SET status = 'resolved'
		WHERE node_id = ? AND module = ? AND status = 'open' AND last_seen < ?
		  AND target NOT IN ('clamav-db', 'trivy-db', 'crowdsec-hub', 'os-updates', 'reboot-required', 'mtls-cert')
	`, nodeID, module, lastSeen)
	return err
}

func (q *Queries) ResolveFindingByFingerprintForNode(ctx context.Context, nodeID, rawFP string) error {
	if nodeID == "" {
		nodeID = "local"
	}
	fp := rawFP
	if nodeID != "local" {
		fp = nodeID + ":" + rawFP
	}
	_, err := q.db.ExecContext(ctx, `
		UPDATE findings
		SET status = 'resolved'
		WHERE node_id = ? AND fingerprint = ? AND status IN ('open', 'acknowledged', 'snoozed')
	`, nodeID, fp)
	return err
}

func (q *Queries) UpdateNodeCertExpiry(ctx context.Context, nodeID, expiresAt string) error {
	_, err := q.db.ExecContext(ctx, `
		UPDATE nodes SET cert_expires_at = ?, updated_at = ? WHERE id = ?
	`, expiresAt, time.Now().UTC().Format(time.RFC3339Nano), nodeID)
	return err
}

func (q *Queries) UpdateAlertChannel(ctx context.Context, id, name, channelType string, configEnc []byte, enabled int64, updateConfig bool) error {
	if updateConfig {
		_, err := q.db.ExecContext(ctx, `
			UPDATE alert_channels
			SET name = ?, channel_type = ?, config_enc = ?, enabled = ?
			WHERE id = ?
		`, name, channelType, configEnc, enabled, id)
		return err
	}
	_, err := q.db.ExecContext(ctx, `
		UPDATE alert_channels
		SET name = ?, channel_type = ?, enabled = ?
		WHERE id = ?
	`, name, channelType, enabled, id)
	return err
}

func (q *Queries) UpdateAlertRuleByChannelID(ctx context.Context, channelID, minSeverity, quietHoursJSON string, cooldownSec int64) error {
	_, err := q.db.ExecContext(ctx, `
		UPDATE alert_rules
		SET min_severity = ?, quiet_hours_json = ?, cooldown_sec = ?
		WHERE channel_id = ?
	`, minSeverity, quietHoursJSON, cooldownSec, channelID)
	return err
}

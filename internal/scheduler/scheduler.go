package scheduler

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"github.com/diepeterpan/cairnwall/internal/notify"
	"github.com/diepeterpan/cairnwall/internal/rpcclient"
	"github.com/diepeterpan/cairnwall/internal/store"
	"github.com/diepeterpan/cairnwall/internal/store/db"
	"github.com/google/uuid"
	"github.com/robfig/cron/v3"
)

type Scheduler struct {
	store  *store.Store
	rpc    *rpcclient.Client
	alerts *notify.Router

	mu   sync.Mutex
	cron *cron.Cron
}

func New(st *store.Store, rpc *rpcclient.Client, alerts *notify.Router) *Scheduler {
	return &Scheduler{
		store:  st,
		rpc:    rpc,
		alerts: alerts,
	}
}

// EnsureDefaultSchedules seeds staggered, light-hardware-friendly default schedules for every paired node.
func (s *Scheduler) EnsureDefaultSchedules(ctx context.Context) {
	nodes, err := s.store.Queries.ListNodes(ctx)
	if err != nil || len(nodes) == 0 {
		s.store.Queries.SeedDefaultJobsForNode(ctx, "local")
		return
	}
	for _, n := range nodes {
		s.store.Queries.SeedDefaultJobsForNode(ctx, n.ID)
	}
}

func (s *Scheduler) Start(ctx context.Context) {
	s.EnsureDefaultSchedules(ctx)
	s.Reload(ctx)
}

func (s *Scheduler) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cron != nil {
		s.cron.Stop()
	}
}

func (s *Scheduler) Reload(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cron != nil {
		s.cron.Stop()
	}
	c := cron.New()
	// Re-open expired snoozes every 15 minutes
	_, _ = c.AddFunc("*/15 * * * *", func() {
		_ = s.store.Queries.ReopenExpiredSnoozes(context.Background(), sqlNullStr(time.Now().UTC().Format(time.RFC3339Nano)))
	})
	// Periodically sync autonomous agent state (schedules, runs, findings, configs, baselines, exceptions).
	_, _ = c.AddFunc("* * * * *", func() {
		s.SyncAllNodes(context.Background())
	})
	c.Start()
	s.cron = c
}

func (s *Scheduler) SyncAllNodes(ctx context.Context) {
	nodes, err := s.store.Queries.ListNodes(ctx)
	if err != nil {
		return
	}
	for _, n := range nodes {
		_ = s.SyncNodeState(ctx, n.ID)
	}
}

// SyncNodeState syncs schedules, tools, baselines, and exceptions from the agent.
func (s *Scheduler) SyncNodeState(ctx context.Context, nodeID string) error {
	return s.syncNodeState(ctx, nodeID, true, 10*time.Second)
}

// SyncNodeStateFast syncs schedules, baselines, and exceptions from the agent
// with a short timeout and skips slow tool detection for interactive refreshes.
func (s *Scheduler) SyncNodeStateFast(ctx context.Context, nodeID string) error {
	return s.syncNodeState(ctx, nodeID, false, 3*time.Second)
}

func (s *Scheduler) syncNodeState(ctx context.Context, nodeID string, includeTools bool, timeout time.Duration) error {
	if nodeID == "" {
		nodeID = "local"
	}
	syncCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	st, err := s.rpc.GetNodeState(syncCtx, nodeID)
	if err != nil {
		return err
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, j := range st.Jobs {
		var en int64
		if j.Enabled {
			en = 1
		}
		_ = s.store.Queries.UpsertJobForNode(ctx, nodeID, db.UpsertJobParams{
			ID:         j.Module,
			Module:     j.Module,
			CronExpr:   j.CronExpr,
			Enabled:    en,
			ConfigJson: "{}",
			UpdatedAt:  j.UpdatedAt,
		})
		if j.ResourcePriority != "" {
			_ = s.store.Queries.UpdateJobPriorityByNode(ctx, nodeID, j.Module, j.ResourcePriority, now)
		}
	}

	for _, mc := range st.ModuleConfigs {
		_ = s.store.Queries.UpsertModuleConfigByNode(ctx, nodeID, mc.Module, mc.ActivePreset, mc.CustomJSON, mc.UpdatedAt)
	}

	settingKey := func(k string) string {
		if nodeID == "local" {
			return k
		}
		return "node:" + nodeID + ":" + k
	}
	if includeTools {
		if conn, dCtx, dErr := s.rpc.DialNode(syncCtx, nodeID); dErr == nil {
			if toolsResp, tErr := pb.NewProvisionServiceClient(conn).DetectTools(dCtx, &pb.DetectToolsRequest{}); tErr == nil {
				installed := make([]string, 0, len(toolsResp.GetTools()))
				stoppedDaemons := make([]string, 0)
				for _, t := range toolsResp.GetTools() {
					if t.GetInstalled() {
						installed = append(installed, t.GetId())
						switch t.GetId() {
						case "ufw", "fail2ban", "crowdsec":
							if !t.GetServiceActive() {
								stoppedDaemons = append(stoppedDaemons, t.GetId())
							}
						}
					}
				}
				if b, mErr := json.Marshal(installed); mErr == nil {
					_ = s.store.Queries.UpsertSetting(ctx, db.UpsertSettingParams{
						Key:       settingKey("installed_tools"),
						ValueText: sqlNullStr(string(b)),
						UpdatedAt: now,
					})
				}
				if b, mErr := json.Marshal(stoppedDaemons); mErr == nil {
					_ = s.store.Queries.UpsertSetting(ctx, db.UpsertSettingParams{
						Key:       settingKey("stopped_daemons"),
						ValueText: sqlNullStr(string(b)),
						UpdatedAt: now,
					})
				}
			}
			_ = conn.Close()
		}
		_ = s.SyncMaintenanceFindings(ctx, nodeID)
	}
	for mod, ts := range st.Baselines {
		if ts != "" {
			_ = s.store.Queries.UpsertSetting(ctx, db.UpsertSettingParams{
				Key:       settingKey("last_baseline_at:" + mod),
				ValueText: sqlNullStr(ts),
				UpdatedAt: now,
			})
		}
	}
	for k, ex := range st.RiskExceptions {
		var dbPrefix string
		var exID string
		if strings.HasPrefix(k, "hardening:") {
			dbPrefix = "hardening_exception:"
			exID = strings.TrimPrefix(k, "hardening:")
		} else if strings.HasPrefix(k, "firewall:") {
			dbPrefix = "firewall_exception:"
			exID = strings.TrimPrefix(k, "firewall:")
		} else {
			continue
		}
		b, _ := json.Marshal(struct {
			Reason     string `json:"reason"`
			AcceptedBy string `json:"accepted_by"`
			AcceptedAt string `json:"accepted_at"`
			ExpiresAt  string `json:"expires_at,omitempty"`
		}{ex.Reason, ex.AcceptedBy, ex.AcceptedAt, ex.ExpiresAt})
		_ = s.store.Queries.UpsertSetting(ctx, db.UpsertSettingParams{
			Key:       settingKey(dbPrefix + exID),
			ValueText: sqlNullStr(string(b)),
			UpdatedAt: now,
		})
	}

	existingRuns := map[string]db.JobRun{}
	if rows, rErr := s.store.Queries.ListJobRunsByNode(ctx, nodeID, 100); rErr == nil {
		for _, r := range rows {
			existingRuns[r.ID] = r
		}
	}
	for _, r := range st.JobRuns {
		prev, exists := existingRuns[r.ID]
		if !exists {
			_ = s.store.Queries.InsertJobRunForNode(ctx, nodeID, db.InsertJobRunParams{
				ID:          r.ID,
				JobID:       r.JobID,
				Module:      r.Module,
				TriggerType: r.TriggerType,
				Status:      r.Status,
				StartedAt:   r.StartedAt,
			})
		}
		metaChanged := !exists ||
			prev.RetryAttempt != int64(r.RetryAttempt) ||
			prev.MaxRetries != int64(r.MaxRetries) ||
			prev.NextRetryAt != r.NextRetryAt
		if metaChanged {
			_ = s.store.Queries.UpdateJobRunRetryMeta(ctx, r.ID, int64(r.RetryAttempt), int64(r.MaxRetries), r.NextRetryAt)
		}
		if !exists || prev.Status != r.Status {
			_ = s.store.Queries.UpdateJobRun(ctx, db.UpdateJobRunParams{
				Status:         r.Status,
				FinishedAt:     sqlNullStr(r.FinishedAt),
				ErrorMessage:   r.ErrorMessage,
				LogArchivePath: r.LogArchivePath,
				LogSizeBytes:   int64(r.LogSizeBytes),
				LogSha256:      r.LogSHA256,
				ID:             r.ID,
			})
			if r.Status == "done" && len(r.Findings) > 0 {
				pbFindings := make([]*pb.ScanFinding, 0, len(r.Findings))
				for _, f := range r.Findings {
					pbFindings = append(pbFindings, &pb.ScanFinding{
						RuleId:   f.RuleID,
						Severity: f.Severity,
						Title:    f.Title,
						Target:   f.Target,
						Detail:   f.Detail,
					})
				}
				s.recordScanFindings(nodeID, r.Module, pbFindings)
			}
			if r.Status == "failed" && (r.TriggerType != "scheduled" || r.NextRetryAt == "") {
				s.DispatchJobFailureAlert(ctx, nodeID, r.Module, r.ID, r.TriggerType, r.RetryAttempt, r.MaxRetries, r.ErrorMessage)
			}
		}
	}
	return nil
}

func (s *Scheduler) TriggerModule(ctx context.Context, module, triggerType string) (string, error) {
	return s.TriggerModuleForNode(ctx, "local", module, triggerType)
}

func (s *Scheduler) TriggerModuleForNode(ctx context.Context, nodeID, module, triggerType string) (string, error) {
	return s.TriggerModuleForNodeOptions(ctx, nodeID, module, triggerType, false)
}

func (s *Scheduler) TriggerModuleForNodeOptions(ctx context.Context, nodeID, module, triggerType string, force bool) (string, error) {
	if nodeID == "" {
		nodeID = "local"
	}
	if module == "port_audit" {
		return s.runPortAudit(ctx, nodeID, triggerType)
	}

	cfgJSON := "{}"
	if mc, err := s.store.Queries.GetModuleConfigByNode(ctx, nodeID, module); err == nil && mc.CustomJson != "" {
		cfgJSON = mc.CustomJson
	}
	priority := "medium"
	if jobs, err := s.store.Queries.ListJobsByNode(ctx, nodeID); err == nil {
		for _, jobRow := range jobs {
			if jobRow.Module == module && jobRow.ResourcePriority != "" {
				priority = jobRow.ResourcePriority
				break
			}
		}
	}

	conn, authCtx, err := s.rpc.DialNode(ctx, nodeID)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	resp, err := pb.NewScanServiceClient(conn).StartScan(authCtx, &pb.StartScanRequest{
		Module:           module,
		ConfigJson:       cfgJSON,
		ResourcePriority: priority,
		Force:            force,
	})
	if err != nil {
		return "", err
	}

	jobID := resp.GetJobId()
	_ = s.store.Queries.InsertJobRunForNode(ctx, nodeID, db.InsertJobRunParams{
		ID:          jobID,
		JobID:       module,
		Module:      module,
		TriggerType: triggerType,
		Status:      "running",
		StartedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	})

	go s.watchJob(nodeID, jobID, module, triggerType)
	return jobID, nil
}

func (s *Scheduler) watchJob(nodeID, jobID, module, triggerType string) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		conn, authCtx, err := s.rpc.DialNode(ctx, nodeID)
		if err != nil {
			cancel()
			continue
		}
		st, err := pb.NewScanServiceClient(conn).GetJobStatus(authCtx, &pb.GetJobStatusRequest{JobId: jobID})
		_ = conn.Close()
		cancel()
		if err != nil {
			continue
		}
		if st.GetStatus() == "queued" || st.GetStatus() == "running" {
			continue
		}

		fin := time.Now().UTC().Format(time.RFC3339Nano)
		_ = s.store.Queries.UpdateJobRun(context.Background(), db.UpdateJobRunParams{
			Status:         st.GetStatus(),
			FinishedAt:     sqlNullStr(fin),
			ErrorMessage:   st.GetErrorMessage(),
			LogArchivePath: st.GetLogArchivePath(),
			LogSizeBytes:   int64(st.GetLogSizeBytes()),
			LogSha256:      st.GetLogSha256(),
			ID:             jobID,
		})

		s.recordScanFindings(nodeID, module, st.GetFindings())
		if st.GetStatus() == "failed" {
			s.DispatchJobFailureAlert(context.Background(), nodeID, module, jobID, triggerType, 0, 0, st.GetErrorMessage())
		}
		log.Printf("node %s job %s (%s) finished with status=%s findings=%d", nodeID, jobID, module, st.GetStatus(), len(st.GetFindings()))
		return
	}
}

func (s *Scheduler) runPortAudit(ctx context.Context, nodeID, triggerType string) (string, error) {
	runID := uuid.NewString()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_ = s.store.Queries.InsertJobRunForNode(ctx, nodeID, db.InsertJobRunParams{
		ID:          runID,
		JobID:       "port_audit",
		Module:      "port_audit",
		TriggerType: triggerType,
		Status:      "running",
		StartedAt:   now,
	})

	conn, authCtx, err := s.rpc.DialNode(ctx, nodeID)
	if err != nil {
		_ = s.store.Queries.UpdateJobRun(ctx, db.UpdateJobRunParams{Status: "failed", FinishedAt: sqlNullStr(now), ErrorMessage: err.Error(), ID: runID})
		return runID, err
	}
	defer conn.Close()

	audit, err := pb.NewFirewallAuditServiceClient(conn).AuditPortsAndDocker(authCtx, &pb.AuditPortsAndDockerRequest{})
	if err != nil {
		_ = s.store.Queries.UpdateJobRun(ctx, db.UpdateJobRunParams{Status: "failed", FinishedAt: sqlNullStr(now), ErrorMessage: err.Error(), ID: runID})
		return runID, err
	}

	var findings []*pb.ScanFinding
	seenBypass := map[string]bool{}
	seenExposed := map[string]bool{}
	for _, p := range audit.GetPorts() {
		target := p.GetContainerName()
		if target == "" {
			target = p.GetProcessName()
		}
		if target == "" {
			target = "unknown"
		}
		portKey := strings.ToLower(fmt.Sprintf("%s:%d:%s", p.GetProtocol(), p.GetPort(), strings.ReplaceAll(target, " ", "_")))
		if p.GetUfwBypassRisk() {
			if seenBypass[portKey] {
				continue
			}
			seenBypass[portKey] = true
			findings = append(findings, &pb.ScanFinding{
				RuleId:   "docker_ufw_bypass",
				Severity: "high",
				Title:    "Docker Container Bypasses Host Firewall",
				Target:   p.GetContainerName() + ":" + strconv.Itoa(int(p.GetPort())),
				Detail:   p.GetSummary(),
			})
		} else if p.GetRiskLevel() != "low" && p.GetRiskLevel() != "" {
			if seenExposed[portKey] {
				continue
			}
			seenExposed[portKey] = true
			findings = append(findings, &pb.ScanFinding{
				RuleId:   "port_exposed",
				Severity: p.GetRiskLevel(),
				Title:    fmt.Sprintf("Exposed Port %s %d (%s)", strings.ToUpper(p.GetProtocol()), p.GetPort(), target),
				Target:   portKey,
				Detail:   p.GetSummary(),
			})
		}
	}
	s.recordScanFindings(nodeID, "port_audit", findings)
	_ = s.store.Queries.UpdateJobRun(ctx, db.UpdateJobRunParams{
		Status:     "done",
		FinishedAt: sqlNullStr(time.Now().UTC().Format(time.RFC3339Nano)),
		ID:         runID,
	})
	return runID, nil
}

// DispatchJobFailureAlert sends a high-severity alert when a manual run fails or a scheduled run exhausts its retries.
func (s *Scheduler) DispatchJobFailureAlert(ctx context.Context, nodeID, module, jobID, triggerType string, retryAttempt, maxRetries int, errMsg string) {
	if s.alerts == nil {
		return
	}
	if nodeID == "" {
		nodeID = "local"
	}
	title := fmt.Sprintf("[%s] %s %s run failed", nodeID, strings.ToUpper(module), triggerType)
	if triggerType == "scheduled" && maxRetries > 0 && retryAttempt >= maxRetries {
		title = fmt.Sprintf("[%s] %s scheduled run failed after %d retries", nodeID, strings.ToUpper(module), maxRetries)
	}
	detail := strings.TrimSpace(errMsg)
	if detail == "" {
		detail = "Scan job failed without an error message."
	}
	fp := fmt.Sprintf("%s:job_failed:%s:%s", nodeID, module, jobID)
	s.alerts.DispatchFinding(ctx, fp, "high", title, module, detail)
}

func (s *Scheduler) recordScanFindings(nodeID, module string, raw []*pb.ScanFinding) {
	ctx := context.Background()
	if nodeID == "" {
		nodeID = "local"
	}
	switch module {
	case "trivy_update_db", "clamav_freshclam", "crowdsec_hub_update", "os_upgrade":
		_ = s.SyncMaintenanceFindings(ctx, nodeID)
		return
	case "containers_check_updates":
		return
	}
	scanStart := time.Now().UTC().Format(time.RFC3339Nano)
	nodeLabel := nodeID
	if n, nErr := s.store.Queries.GetNode(ctx, nodeID); nErr == nil && strings.TrimSpace(n.Name) != "" {
		nodeLabel = strings.TrimSpace(n.Name)
	}

	for _, f := range raw {
		if module == "trivy" && f.GetRuleId() == "trivy_batch_clean" {
			_ = s.store.Queries.ResolveFindingByFingerprintForNode(ctx, nodeID, Fingerprint("trivy", "trivy_image_cves", f.GetTarget()))
			continue
		}
		fp := Fingerprint(module, f.GetRuleId(), f.GetTarget())
		rem, _ := json.Marshal([]string{})
		_ = s.store.Queries.UpsertFindingForNode(ctx, nodeID, db.UpsertFindingParams{
			ID:              uuid.NewString(),
			Fingerprint:     fp,
			Module:          module,
			Severity:        f.GetSeverity(),
			Title:           f.GetTitle(),
			Target:          f.GetTarget(),
			Detail:          f.GetDetail(),
			RemediationJson: string(rem),
			FirstSeen:       scanStart,
			LastSeen:        scanStart,
		})
	}
	if module != "trivy" {
		_ = s.store.Queries.ResolveMissingFindingsForModuleByNode(ctx, nodeID, module, scanStart)
	}

	if s.alerts == nil {
		return
	}
	openRows, err := s.store.Queries.ListFindingsByNode(ctx, nodeID, "open", 500)
	if err != nil {
		return
	}
	var critCnt, highCnt, medCnt, lowCnt int
	var samples []string
	for _, f := range openRows {
		if f.Module != module {
			continue
		}
		switch strings.ToLower(f.Severity) {
		case "critical":
			critCnt++
		case "high":
			highCnt++
		case "medium":
			medCnt++
		case "low":
			lowCnt++
		default:
			continue
		}
		if len(samples) < 5 {
			item := f.Target
			if item == "" {
				item = f.Title
			}
			samples = append(samples, fmt.Sprintf("- [%s] %s", strings.ToUpper(f.Severity), item))
		}
	}
	total := critCnt + highCnt + medCnt + lowCnt
	if total == 0 {
		return
	}
	highestSev := "low"
	if medCnt > 0 {
		highestSev = "medium"
	}
	if highCnt > 0 {
		highestSev = "high"
	}
	if critCnt > 0 {
		highestSev = "critical"
	}
	plural := "s"
	if total == 1 {
		plural = ""
	}
	title := fmt.Sprintf("[%s] %s Scan Summary (%d finding%s)", nodeLabel, strings.ToUpper(module), total, plural)
	var b strings.Builder
	fmt.Fprintf(&b, "Open findings by severity:\n  Critical: %d | High: %d | Medium: %d | Low: %d", critCnt, highCnt, medCnt, lowCnt)
	if len(samples) > 0 {
		b.WriteString("\n\nSample findings:\n")
		b.WriteString(strings.Join(samples, "\n"))
		if total > len(samples) {
			fmt.Fprintf(&b, "\n...and %d more (open Findings in Cairnwall to review)", total-len(samples))
		}
	}
	summaryFP := fmt.Sprintf("%s:summary:%s:%s", nodeID, module, highestSev)
	s.alerts.DispatchFinding(ctx, summaryFP, highestSev, title, module, b.String())
}

// SyncMaintenanceFindings queries host maintenance state (ClamAV DB, CrowdSec hub,
// pending OS updates, reboot-required) and node mTLS cert expiry, syncing them as
// medium-severity findings that can be snoozed/acknowledged/allowlisted.
func (s *Scheduler) SyncMaintenanceFindings(ctx context.Context, nodeID string) error {
	if nodeID == "" {
		nodeID = "local"
	}
	syncCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	conn, dCtx, dErr := s.rpc.DialNode(syncCtx, nodeID)
	if dErr != nil {
		return dErr
	}
	defer conn.Close()

	st, err := pb.NewAgentServiceClient(conn).GetHostMaintenanceStatus(dCtx, &pb.GetHostMaintenanceStatusRequest{})
	if err != nil {
		return err
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	syncItem := func(active bool, module, ruleID, target, title, detail string) {
		fp := Fingerprint(module, ruleID, target)
		if !active {
			_ = s.store.Queries.ResolveFindingByFingerprintForNode(ctx, nodeID, fp)
			return
		}
		_ = s.store.Queries.UpsertFindingForNode(ctx, nodeID, db.UpsertFindingParams{
			ID:              uuid.NewString(),
			Fingerprint:     fp,
			Module:          module,
			Severity:        "medium",
			Title:           title,
			Target:          target,
			Detail:          detail,
			RemediationJson: "[]",
			FirstSeen:       now,
			LastSeen:        now,
		})
	}

	syncItem(
		st.GetClamavDbOutdated(),
		"clamav", "clamav_db_outdated", "clamav-db",
		"ClamAV Virus Signatures Outdated",
		fmt.Sprintf("ClamAV signature database is %s (>48h). Click Update Signatures on Malware & Scans.", st.GetClamavDbAge()),
	)
	syncItem(
		st.GetTrivyDbOutdated(),
		"trivy", "trivy_db_outdated", "trivy-db",
		"Trivy CVE Database Outdated",
		fmt.Sprintf("Trivy vulnerability database is %s (>48h). Click Update CVE DB on Containers.", st.GetTrivyDbAge()),
	)
	syncItem(
		st.GetCrowdsecHubOutdatedCount() > 0,
		"crowdsec", "crowdsec_hub_outdated", "crowdsec-hub",
		fmt.Sprintf("CrowdSec Hub Updates Available (%d)", st.GetCrowdsecHubOutdatedCount()),
		fmt.Sprintf("Outdated hub items: %s. Click Update Hub on Intrusion Prevention -> CrowdSec.", strings.Join(st.GetCrowdsecHubOutdated(), ", ")),
	)
	syncItem(
		st.GetOsUpdatesCount() > 0,
		"hardening", "os_updates_pending", "os-updates",
		fmt.Sprintf("OS Package Updates Pending (%d)", st.GetOsUpdatesCount()),
		fmt.Sprintf("Upgradable packages: %s. Apply updates on Host Hardening.", strings.Join(st.GetOsUpdatePkgs(), ", ")),
	)
	syncItem(
		st.GetRebootRequired(),
		"hardening", "reboot_required", "reboot-required",
		"Host Reboot Required",
		func() string {
			if len(st.GetRebootPkgs()) > 0 {
				return "Kernel/system updates require a reboot: " + strings.Join(st.GetRebootPkgs(), ", ")
			}
			return "System updates require a host reboot to take effect."
		}(),
	)

	certExpiring := false
	certDetail := ""
	if n, nErr := s.store.Queries.GetNode(ctx, nodeID); nErr == nil && n.Kind != "local" && n.CertExpiresAt != "" {
		if exp, pErr := time.Parse(time.RFC3339Nano, n.CertExpiresAt); pErr == nil {
			rem := time.Until(exp)
			if rem < 30*24*time.Hour {
				certExpiring = true
				days := int(rem.Hours() / 24)
				if days < 0 {
					certDetail = fmt.Sprintf("Node mTLS certificate expired %d day(s) ago (%s).", -days, exp.Format("2006-01-02"))
				} else {
					certDetail = fmt.Sprintf("Node mTLS certificate expires in %d day(s) (%s). Renew on Modules & Agent.", days, exp.Format("2006-01-02"))
				}
			}
		}
	}
	syncItem(
		certExpiring,
		"agent", "mtls_cert_expiring", "mtls-cert",
		"Node mTLS Certificate Expiring Soon",
		certDetail,
	)
	return nil
}

func Fingerprint(module, ruleID, target string) string {
	sum := sha256.Sum256([]byte(module + "|" + ruleID + "|" + target))
	return hex.EncodeToString(sum[:])
}

func sqlNullStr(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

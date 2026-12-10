package agent

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/diepeterpan/cairnwall/internal/adapters"
	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"github.com/google/uuid"
	"github.com/robfig/cron/v3"
)

const (
	DefaultStatePath = "/var/lib/cairnwall/state.json"
	MaxAgentJobRuns  = 100
)

type AgentJobSchedule struct {
	Module           string `json:"module"`
	CronExpr         string `json:"cron_expr"`
	Enabled          bool   `json:"enabled"`
	ResourcePriority string `json:"resource_priority"`
	UpdatedAt        string `json:"updated_at"`
}

type AgentFinding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Target   string `json:"target"`
	Detail   string `json:"detail"`
}

type AgentJobRun struct {
	ID             string         `json:"id"`
	JobID          string         `json:"job_id"`
	Module         string         `json:"module"`
	TriggerType    string         `json:"trigger_type"`
	Status         string         `json:"status"`
	StartedAt      string         `json:"started_at"`
	FinishedAt     string         `json:"finished_at,omitempty"`
	ErrorMessage   string         `json:"error_message,omitempty"`
	LogArchivePath string         `json:"log_archive_path,omitempty"`
	LogSizeBytes   uint64         `json:"log_size_bytes,omitempty"`
	LogSHA256      string         `json:"log_sha256,omitempty"`
	Findings       []AgentFinding `json:"findings,omitempty"`
	RetryAttempt   int            `json:"retry_attempt,omitempty"`
	MaxRetries     int            `json:"max_retries,omitempty"`
	NextRetryAt    string         `json:"next_retry_at,omitempty"`
}

type AgentModuleConfig struct {
	Module       string `json:"module"`
	ActivePreset string `json:"active_preset"`
	CustomJSON   string `json:"custom_json"`
	UpdatedAt    string `json:"updated_at"`
}

type AgentRiskException struct {
	Key        string `json:"key"`
	Reason     string `json:"reason"`
	AcceptedBy string `json:"accepted_by"`
	AcceptedAt string `json:"accepted_at"`
	ExpiresAt  string `json:"expires_at,omitempty"`
}

type AgentState struct {
	Jobs           map[string]AgentJobSchedule   `json:"jobs"`
	JobRuns        []AgentJobRun                 `json:"job_runs"`
	ModuleConfigs  map[string]AgentModuleConfig  `json:"module_configs"`
	Baselines      map[string]string             `json:"baselines"`
	RiskExceptions map[string]AgentRiskException `json:"risk_exceptions"`
	CPUPercent     float64                       `json:"cpu_percent,omitempty"`
}

type StateStore struct {
	path  string
	mu    sync.Mutex
	state AgentState
}

func NewStateStore(path string) *StateStore {
	if path == "" {
		path = DefaultStatePath
	}
	s := &StateStore{path: path}
	s.load()
	return s
}

func (s *StateStore) ensureMaps() {
	if s.state.Jobs == nil {
		s.state.Jobs = map[string]AgentJobSchedule{}
	}
	if s.state.ModuleConfigs == nil {
		s.state.ModuleConfigs = map[string]AgentModuleConfig{}
	}
	if s.state.Baselines == nil {
		s.state.Baselines = map[string]string{}
	}
	if s.state.RiskExceptions == nil {
		s.state.RiskExceptions = map[string]AgentRiskException{}
	}
}

func (s *StateStore) load() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if raw, err := os.ReadFile(s.path); err == nil {
		_ = json.Unmarshal(raw, &s.state)
	}
	s.ensureMaps()

	// Reconcile any interrupted running/queued runs from a prior agent crash/restart.
	now := time.Now().UTC().Format(time.RFC3339Nano)
	changed := false
	for i := range s.state.JobRuns {
		if s.state.JobRuns[i].Status == "running" || s.state.JobRuns[i].Status == "queued" {
			s.state.JobRuns[i].Status = "failed"
			s.state.JobRuns[i].FinishedAt = now
			if s.state.JobRuns[i].ErrorMessage == "" {
				s.state.JobRuns[i].ErrorMessage = "Interrupted (agent restarted)"
			}
			s.state.JobRuns[i].NextRetryAt = ""
			changed = true
		} else if s.state.JobRuns[i].NextRetryAt != "" {
			// Clear stale retry timestamps from a prior agent process whose in-memory timer was lost.
			s.state.JobRuns[i].NextRetryAt = ""
			changed = true
		}
	}

	// Seed default schedules if any default module is missing.
	defaults := []struct {
		mod  string
		cron string
		en   bool
		prio string
	}{
		{"yara", "0 3 * * 0", true, "medium"},
		{"rkhunter", "0 3 * * 3", true, "medium"},
		{"port_audit", "0 4 * * *", true, "medium"},
		{"clamav", "0 2 * * 6", false, "medium"},
		{"aide", "0 5 * * *", true, "medium"},
		{"lynis", "0 6 * * 1", false, "medium"},
		{"docker_audit", "0 4 * * *", true, "low"},
		{"trivy", "0 2 * * *", false, "low"},
	}
	for _, d := range defaults {
		if _, exists := s.state.Jobs[d.mod]; !exists {
			s.state.Jobs[d.mod] = AgentJobSchedule{
				Module:           d.mod,
				CronExpr:         d.cron,
				Enabled:          d.en,
				ResourcePriority: d.prio,
				UpdatedAt:        now,
			}
			changed = true
		}
	}

	if changed {
		_ = s.saveLocked()
	}
}

func (s *StateStore) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *StateStore) Snapshot() AgentState {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := AgentState{
		Jobs:           make(map[string]AgentJobSchedule, len(s.state.Jobs)),
		JobRuns:        append([]AgentJobRun(nil), s.state.JobRuns...),
		ModuleConfigs:  make(map[string]AgentModuleConfig, len(s.state.ModuleConfigs)),
		Baselines:      make(map[string]string, len(s.state.Baselines)),
		RiskExceptions: make(map[string]AgentRiskException, len(s.state.RiskExceptions)),
	}
	for k, v := range s.state.Jobs {
		out.Jobs[k] = v
	}
	for k, v := range s.state.ModuleConfigs {
		out.ModuleConfigs[k] = v
	}
	for k, v := range s.state.Baselines {
		out.Baselines[k] = v
	}
	for k, v := range s.state.RiskExceptions {
		out.RiskExceptions[k] = v
	}
	return out
}

func (s *StateStore) UpsertJob(j AgentJobSchedule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	if j.ResourcePriority == "" {
		if prev, ok := s.state.Jobs[j.Module]; ok && prev.ResourcePriority != "" {
			j.ResourcePriority = prev.ResourcePriority
		} else {
			j.ResourcePriority = "medium"
		}
	}
	if j.UpdatedAt == "" {
		j.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	s.state.Jobs[j.Module] = j
	return s.saveLocked()
}

func (s *StateStore) RecordJobRun(run AgentJobRun) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	replaced := false
	for i := range s.state.JobRuns {
		if s.state.JobRuns[i].ID == run.ID {
			s.state.JobRuns[i] = run
			replaced = true
			break
		}
	}
	if !replaced {
		s.state.JobRuns = append([]AgentJobRun{run}, s.state.JobRuns...)
		if len(s.state.JobRuns) > MaxAgentJobRuns {
			s.state.JobRuns = s.state.JobRuns[:MaxAgentJobRuns]
		}
	}
	return s.saveLocked()
}

func (s *StateStore) UpsertModuleConfig(cfg AgentModuleConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	if cfg.UpdatedAt == "" {
		cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	s.state.ModuleConfigs[cfg.Module] = cfg
	return s.saveLocked()
}

func (s *StateStore) GetModuleConfig(mod string) (AgentModuleConfig, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, ok := s.state.ModuleConfigs[mod]
	return cfg, ok
}

func (s *StateStore) SetBaseline(mod, ts string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	s.state.Baselines[mod] = ts
	return s.saveLocked()
}

func (s *StateStore) SetRiskException(ex AgentRiskException) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	s.state.RiskExceptions[ex.Key] = ex
	return s.saveLocked()
}

func (s *StateStore) DeleteRiskException(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()
	delete(s.state.RiskExceptions, key)
	return s.saveLocked()
}

const maxScheduledRetries = 3

var scheduledRetryBackoffs = []time.Duration{
	1 * time.Minute,
	5 * time.Minute,
	15 * time.Minute,
}

func retryBackoffForAttempt(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt >= len(scheduledRetryBackoffs) {
		return scheduledRetryBackoffs[len(scheduledRetryBackoffs)-1]
	}
	return scheduledRetryBackoffs[attempt]
}

// AgentScheduler runs cron jobs autonomously on the agent host.
type AgentScheduler struct {
	store  *StateStore
	runner *JobRunner
	mu     sync.Mutex
	cron   *cron.Cron
	stopCh chan struct{}
}

func NewAgentScheduler(store *StateStore, runner *JobRunner) *AgentScheduler {
	return &AgentScheduler{
		store:  store,
		runner: runner,
		stopCh: make(chan struct{}),
	}
}

func (as *AgentScheduler) Reload() {
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.cron != nil {
		as.cron.Stop()
	}
	if as.stopCh == nil {
		as.stopCh = make(chan struct{})
	}
	c := cron.New()
	snap := as.store.Snapshot()
	for _, j := range snap.Jobs {
		if !j.Enabled || j.CronExpr == "" {
			continue
		}
		mod := j.Module
		prio := j.ResourcePriority
		_, _ = c.AddFunc(j.CronExpr, func() {
			as.trigger(mod, prio)
		})
	}
	c.Start()
	as.cron = c
}

func (as *AgentScheduler) Stop() {
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.cron != nil {
		as.cron.Stop()
	}
	if as.stopCh != nil {
		close(as.stopCh)
		as.stopCh = nil
	}
}

func (as *AgentScheduler) trigger(mod, prio string) {
	if mod == "port_audit" {
		as.runPortAudit()
		return
	}
	as.triggerAttempt(mod, prio, 0)
}

func (as *AgentScheduler) triggerAttempt(mod, prio string, attempt int) {
	cfgJSON := "{}"
	if mc, ok := as.store.GetModuleConfig(mod); ok && mc.CustomJSON != "" {
		cfgJSON = mc.CustomJSON
	}
	jobID, err := as.runner.Start(mod, cfgJSON, prio)
	started := time.Now().UTC().Format(time.RFC3339Nano)
	if err != nil {
		log.Printf("agent scheduler: start %s (attempt %d/%d) failed: %v", mod, attempt, maxScheduledRetries, err)
		nextRetryAt := ""
		if attempt < maxScheduledRetries {
			delay := retryBackoffForAttempt(attempt)
			nextRetryAt = time.Now().UTC().Add(delay).Format(time.RFC3339Nano)
			go as.scheduleRetry(mod, prio, attempt+1, delay)
		}
		_ = as.store.RecordJobRun(AgentJobRun{
			ID:           uuid.NewString(),
			JobID:        mod,
			Module:       mod,
			TriggerType:  "scheduled",
			Status:       "failed",
			StartedAt:    started,
			FinishedAt:   started,
			ErrorMessage: err.Error(),
			RetryAttempt: attempt,
			MaxRetries:   maxScheduledRetries,
			NextRetryAt:  nextRetryAt,
		})
		return
	}
	_ = as.store.RecordJobRun(AgentJobRun{
		ID:           jobID,
		JobID:        mod,
		Module:       mod,
		TriggerType:  "scheduled",
		Status:       "running",
		StartedAt:    started,
		RetryAttempt: attempt,
		MaxRetries:   maxScheduledRetries,
	})
	go as.watchJob(jobID, mod, prio, started, attempt)
}

func (as *AgentScheduler) watchJob(jobID, mod, prio, started string, attempt int) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		job, ok := as.runner.Get(jobID)
		if !ok {
			return
		}
		job.mu.Lock()
		st := job.Status
		errMsg := job.ErrorMessage
		zipPath := job.LogArchivePath
		size := job.LogSizeBytes
		sum := job.LogSHA256
		rawFindings := append([]*pb.ScanFinding(nil), job.Findings...)
		fin := job.FinishedAt
		job.mu.Unlock()

		if st == "queued" || st == "running" {
			continue
		}
		finStr := time.Now().UTC().Format(time.RFC3339Nano)
		if !fin.IsZero() {
			finStr = fin.UTC().Format(time.RFC3339Nano)
		}
		nextRetryAt := ""
		if st == "failed" && attempt < maxScheduledRetries {
			delay := retryBackoffForAttempt(attempt)
			nextRetryAt = time.Now().UTC().Add(delay).Format(time.RFC3339Nano)
			go as.scheduleRetry(mod, prio, attempt+1, delay)
		}
		_ = as.store.RecordJobRun(AgentJobRun{
			ID:             jobID,
			JobID:          mod,
			Module:         mod,
			TriggerType:    "scheduled",
			Status:         st,
			StartedAt:      started,
			FinishedAt:     finStr,
			ErrorMessage:   errMsg,
			LogArchivePath: zipPath,
			LogSizeBytes:   size,
			LogSHA256:      sum,
			Findings:       toAgentFindings(rawFindings),
			RetryAttempt:   attempt,
			MaxRetries:     maxScheduledRetries,
			NextRetryAt:    nextRetryAt,
		})
		return
	}
}

func (as *AgentScheduler) scheduleRetry(mod, prio string, nextAttempt int, delay time.Duration) {
	as.mu.Lock()
	stopCh := as.stopCh
	as.mu.Unlock()
	if stopCh == nil {
		return
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-stopCh:
		return
	case <-timer.C:
	}
	snap := as.store.Snapshot()
	for _, j := range snap.Jobs {
		if j.Module == mod {
			if !j.Enabled {
				return
			}
			if j.ResourcePriority != "" {
				prio = j.ResourcePriority
			}
			break
		}
	}
	as.triggerAttempt(mod, prio, nextAttempt)
}

func (as *AgentScheduler) runPortAudit() {
	runID := uuid.NewString()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	audit := adapters.AuditPortsAndDocker()
	snap := as.store.Snapshot()
	var findings []AgentFinding
	seenBypass := map[string]bool{}
	for _, p := range audit.GetPorts() {
		if p.GetUfwBypassRisk() {
			target := p.GetContainerName()
			if target == "" {
				target = p.GetProcessName()
			}
			if target == "" {
				target = "unknown"
			}
			key := strings.ToLower(fmt.Sprintf("%s:%d:%s", p.GetProtocol(), p.GetPort(), strings.ReplaceAll(target, " ", "_")))
			if seenBypass[key] {
				continue
			}
			seenBypass[key] = true
			exKey := "firewall:" + key
			if ex, ok := snap.RiskExceptions[exKey]; ok {
				if ex.ExpiresAt == "" {
					continue
				}
				if exp, err := time.Parse(time.RFC3339Nano, ex.ExpiresAt); err == nil && exp.After(time.Now().UTC()) {
					continue
				}
			}
			findings = append(findings, AgentFinding{
				RuleID:   "docker_ufw_bypass",
				Severity: "high",
				Title:    "Docker Container Bypasses Host Firewall",
				Target:   p.GetContainerName() + ":" + strconv.Itoa(int(p.GetPort())),
				Detail:   p.GetSummary(),
			})
		}
	}
	_ = as.store.RecordJobRun(AgentJobRun{
		ID:          runID,
		JobID:       "port_audit",
		Module:      "port_audit",
		TriggerType: "scheduled",
		Status:      "done",
		StartedAt:   now,
		FinishedAt:  time.Now().UTC().Format(time.RFC3339Nano),
		Findings:    findings,
	})
}

func toAgentFindings(in []*pb.ScanFinding) []AgentFinding {
	if len(in) == 0 {
		return nil
	}
	out := make([]AgentFinding, 0, len(in))
	for _, f := range in {
		out = append(out, AgentFinding{
			RuleID:   f.GetRuleId(),
			Severity: f.GetSeverity(),
			Title:    f.GetTitle(),
			Target:   f.GetTarget(),
			Detail:   f.GetDetail(),
		})
	}
	return out
}

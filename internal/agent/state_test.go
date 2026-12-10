package agent

import (
	"path/filepath"
	"testing"
	"time"
)

func TestStateStorePersistenceAndReconcile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st := NewStateStore(path)

	snap := st.Snapshot()
	if len(snap.Jobs) != 8 {
		t.Fatalf("expected 8 default schedules, got %d", len(snap.Jobs))
	}

	if err := st.UpsertJob(AgentJobSchedule{
		Module:           "yara",
		CronExpr:         "15 2 * * *",
		Enabled:          true,
		ResourcePriority: "low",
	}); err != nil {
		t.Fatalf("UpsertJob: %v", err)
	}
	if err := st.RecordJobRun(AgentJobRun{
		ID:        "run-1",
		JobID:     "yara",
		Module:    "yara",
		Status:    "running",
		StartedAt: "2026-12-07T00:00:00Z",
	}); err != nil {
		t.Fatalf("RecordJobRun: %v", err)
	}
	_ = st.SetBaseline("aide", "2026-12-07T10:00:00Z")
	_ = st.SetRiskException(AgentRiskException{
		Key:        "firewall:tcp:8443:cairnwall",
		Reason:     "Trusted LAN",
		AcceptedBy: "admin",
		AcceptedAt: "2026-12-07T10:00:00Z",
	})

	// Reload from disk and verify interrupted run is reconciled + state preserved.
	st2 := NewStateStore(path)
	snap2 := st2.Snapshot()
	if snap2.Jobs["yara"].CronExpr != "15 2 * * *" || snap2.Jobs["yara"].ResourcePriority != "low" {
		t.Fatalf("unexpected reloaded yara job: %+v", snap2.Jobs["yara"])
	}
	if len(snap2.JobRuns) != 1 || snap2.JobRuns[0].Status != "failed" {
		t.Fatalf("expected interrupted run to be reconciled to failed, got %+v", snap2.JobRuns)
	}
	if snap2.Baselines["aide"] != "2026-12-07T10:00:00Z" {
		t.Fatalf("expected aide baseline preserved, got %q", snap2.Baselines["aide"])
	}
	if ex, ok := snap2.RiskExceptions["firewall:tcp:8443:cairnwall"]; !ok || ex.Reason != "Trusted LAN" {
		t.Fatalf("expected firewall exception preserved, got %+v", snap2.RiskExceptions)
	}
}

func TestAgentSchedulerRetryBackoffAndLimit(t *testing.T) {
	if retryBackoffForAttempt(0) != 1*time.Minute ||
		retryBackoffForAttempt(1) != 5*time.Minute ||
		retryBackoffForAttempt(2) != 15*time.Minute {
		t.Fatalf("unexpected default retry backoffs")
	}

	origBackoffs := scheduledRetryBackoffs
	scheduledRetryBackoffs = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}
	defer func() { scheduledRetryBackoffs = origBackoffs }()

	st := NewStateStore(filepath.Join(t.TempDir(), "state.json"))
	_ = st.UpsertJob(AgentJobSchedule{
		Module:           "unknown_mod",
		CronExpr:         "0 * * * *",
		Enabled:          true,
		ResourcePriority: "medium",
	})
	runner := NewJobRunner()
	as := NewAgentScheduler(st, runner)
	defer as.Stop()

	as.triggerAttempt("unknown_mod", "medium", 0)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := st.Snapshot()
		if len(snap.JobRuns) == 4 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	snap := st.Snapshot()
	if len(snap.JobRuns) != 4 {
		t.Fatalf("expected 4 total attempts (initial + 3 retries), got %d", len(snap.JobRuns))
	}
	// JobRuns are prepended (newest first), so index 0 is attempt 3.
	if snap.JobRuns[0].RetryAttempt != 3 || snap.JobRuns[0].MaxRetries != 3 || snap.JobRuns[0].NextRetryAt != "" {
		t.Fatalf("expected final attempt 3/3 with empty NextRetryAt, got %+v", snap.JobRuns[0])
	}
	if snap.JobRuns[3].RetryAttempt != 0 || snap.JobRuns[3].NextRetryAt == "" {
		t.Fatalf("expected initial attempt 0 with NextRetryAt set, got %+v", snap.JobRuns[3])
	}
}

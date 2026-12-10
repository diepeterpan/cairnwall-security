package server

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/diepeterpan/cairnwall/internal/store"
	"github.com/diepeterpan/cairnwall/internal/store/db"
)

func TestRecordBaselineVerifiedRun(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	app := &App{store: st}
	ctx := context.Background()

	// Seed an older failed AIDE run.
	if err := st.Queries.InsertJobRun(ctx, db.InsertJobRunParams{
		ID:          "old-failed",
		JobID:       "aide",
		Module:      "aide",
		TriggerType: "scheduled",
		Status:      "failed",
		StartedAt:   "2026-12-07T06:00:00Z",
	}); err != nil {
		t.Fatalf("InsertJobRun: %v", err)
	}

	app.recordBaselineVerifiedRun(ctx, "local", "aide", "", 0, "")

	runs, err := st.Queries.ListJobRuns(ctx, 10)
	if err != nil {
		t.Fatalf("ListJobRuns: %v", err)
	}
	if len(runs) != 2 {
		t.Fatalf("expected 2 runs, got %d", len(runs))
	}
	if runs[0].Module != "aide" || runs[0].Status != "done" || runs[0].JobID != "baseline-aide" {
		t.Fatalf("expected newest run to be completed baseline-aide, got %+v", runs[0])
	}
	if s, err := st.Queries.GetSetting(ctx, "last_baseline_at:aide"); err != nil || !s.ValueText.Valid || s.ValueText.String == "" {
		t.Fatalf("expected last_baseline_at:aide to be recorded, got err=%v val=%+v", err, s)
	}
}

func TestReconcileBaselineRuns(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	app := &App{store: st}
	ctx := context.Background()

	if err := st.Queries.InsertJobRun(ctx, db.InsertJobRunParams{
		ID:          "old-rk-failed",
		JobID:       "rkhunter",
		Module:      "rkhunter",
		TriggerType: "manual",
		Status:      "failed",
		StartedAt:   "2026-12-07T10:24:37Z",
	}); err != nil {
		t.Fatalf("InsertJobRun: %v", err)
	}
	if err := st.Queries.UpsertSetting(ctx, db.UpsertSettingParams{
		Key:       "last_baseline_at:rkhunter",
		ValueText: sqlNullStr("2026-12-07T10:40:53Z"),
		UpdatedAt: "2026-12-07T10:40:53Z",
	}); err != nil {
		t.Fatalf("UpsertSetting: %v", err)
	}

	runs, _ := st.Queries.ListJobRuns(ctx, 50)
	if !app.reconcileBaselineRuns(ctx, "local", runs) {
		t.Fatalf("expected reconcileBaselineRuns to insert missing baseline run")
	}
	runs, _ = st.Queries.ListJobRuns(ctx, 50)
	if runs[0].Module != "rkhunter" || runs[0].Status != "done" || runs[0].JobID != "baseline-rkhunter" {
		t.Fatalf("expected newest rkhunter run to be done baseline-rkhunter, got %+v", runs[0])
	}
	// Second call should be a no-op.
	if app.reconcileBaselineRuns(ctx, "local", runs) {
		t.Fatalf("expected second reconcileBaselineRuns call to be a no-op")
	}
}

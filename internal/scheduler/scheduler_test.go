package scheduler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/diepeterpan/cairnwall/internal/crypto"
	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"github.com/diepeterpan/cairnwall/internal/notify"
	"github.com/diepeterpan/cairnwall/internal/store"
	"github.com/diepeterpan/cairnwall/internal/store/db"
)

func TestEnsureDefaultSchedules(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "sched.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	s := New(st, nil, nil)
	ctx := context.Background()
	s.EnsureDefaultSchedules(ctx)
	// Calling twice should be idempotent
	s.EnsureDefaultSchedules(ctx)

	jobs, err := st.Queries.ListJobs(ctx)
	if err != nil {
		t.Fatalf("ListJobs: %v", err)
	}
	expected := map[string]bool{
		"yara":       false,
		"rkhunter":   false,
		"port_audit": false,
		"lynis":      false,
		"aide":       false,
		"clamav":     false,
	}
	for _, j := range jobs {
		if _, ok := expected[j.Module]; ok {
			expected[j.Module] = true
		}
	}
	for mod, seen := range expected {
		if !seen {
			t.Fatalf("expected default schedule for %s", mod)
		}
	}
}

func TestJobRunRetryMetaPersistence(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "sched.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	err = st.Queries.InsertJobRunForNode(ctx, "local", db.InsertJobRunParams{
		ID:          "run-retry-1",
		JobID:       "lynis",
		Module:      "lynis",
		TriggerType: "scheduled",
		Status:      "failed",
		StartedAt:   "2026-12-07T03:00:00Z",
	})
	if err != nil {
		t.Fatalf("InsertJobRunForNode: %v", err)
	}
	if err := st.Queries.UpdateJobRunRetryMeta(ctx, "run-retry-1", 2, 3, "2026-12-07T03:15:00Z"); err != nil {
		t.Fatalf("UpdateJobRunRetryMeta: %v", err)
	}
	runs, err := st.Queries.ListJobRunsByNode(ctx, "local", 10)
	if err != nil {
		t.Fatalf("ListJobRunsByNode: %v", err)
	}
	if len(runs) != 1 || runs[0].RetryAttempt != 2 || runs[0].MaxRetries != 3 || runs[0].NextRetryAt != "2026-12-07T03:15:00Z" {
		t.Fatalf("unexpected retry metadata: %+v", runs)
	}
}

func TestRecordScanFindingsSummaryAndCritical(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "sched.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			Body string `json:"body"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		bodies = append(bodies, p.Body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cipher, err := crypto.NewCipherFromKey(make([]byte, 32))
	if err != nil {
		t.Fatalf("NewCipherFromKey: %v", err)
	}
	enc, _ := cipher.Encrypt([]byte(`{"url":"` + srv.URL + `"}`))
	ctx := context.Background()
	_, _ = st.Queries.InsertAlertChannel(ctx, db.InsertAlertChannelParams{
		ID:          "ch-summary",
		Name:        "Mock",
		ChannelType: "apprise",
		ConfigEnc:   enc,
		Enabled:     1,
		CreatedAt:   "2026-12-08T00:00:00Z",
	})
	_ = st.Queries.UpsertAlertRule(ctx, db.UpsertAlertRuleParams{
		ID:             "rule-summary",
		ChannelID:      "ch-summary",
		MinSeverity:    "low",
		QuietHoursJson: `{"enabled":false}`,
		CooldownSec:    3600,
	})

	s := New(st, nil, notify.NewRouter(st, cipher))
	s.recordScanFindings("local", "aide", []*pb.ScanFinding{
		{RuleId: "aide_file_change", Severity: "medium", Title: "File Integrity Change", Target: "/etc/a", Detail: "changed"},
		{RuleId: "aide_file_change", Severity: "medium", Title: "File Integrity Change", Target: "/etc/b", Detail: "added"},
		{RuleId: "aide_file_change", Severity: "low", Title: "Minor Note", Target: "/etc/c", Detail: "note"},
	})
	s.recordScanFindings("local", "clamav", []*pb.ScanFinding{
		{RuleId: "clam_1", Severity: "critical", Title: "Malware Found", Target: "/tmp/eicar", Detail: "Eicar"},
	})

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 {
		t.Fatalf("expected 2 alerts (1 AIDE summary + 1 ClamAV critical), got %d: %v", len(bodies), bodies)
	}
	if !strings.Contains(bodies[0], "AIDE Scan Summary (3 findings)") || !strings.Contains(bodies[0], "High: 0 | Medium: 2 | Low: 1") {
		t.Fatalf("unexpected AIDE summary alert: %q", bodies[0])
	}
	if !strings.Contains(bodies[1], "[CRITICAL]") || !strings.Contains(bodies[1], "/tmp/eicar") {
		t.Fatalf("unexpected ClamAV critical alert: %q", bodies[1])
	}
}

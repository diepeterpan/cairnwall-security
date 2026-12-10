package agent_test

import (
	"testing"

	"github.com/diepeterpan/cairnwall/internal/agent"
)

func TestJobRunnerRejectsUnsupportedAndTracksEmptyActive(t *testing.T) {
	r := agent.NewJobRunner()
	if active := r.ActiveJobs(); len(active) != 0 {
		t.Fatalf("expected 0 active jobs, got %d", len(active))
	}
	if _, err := r.Start("invalid_mod", "{}", "medium"); err == nil {
		t.Fatal("expected error for unsupported module")
	}
	if r.Cancel("non-existent-id") {
		t.Fatal("expected false cancelling non-existent job")
	}
}

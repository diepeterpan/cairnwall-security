package store_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/diepeterpan/cairnwall/internal/store"
	"github.com/diepeterpan/cairnwall/internal/store/db"
)

func TestStoreMigrationsAndAuditRetention(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "cairnwall.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	st.RecordAudit(ctx, "admin", "127.0.0.1", "user.login", "admin", map[string]string{"mfa": "totp"}, "success")

	// Insert an old row (100 days ago) directly to verify 90-day pruning.
	oldTS := time.Now().UTC().Add(-100 * 24 * time.Hour).Format(time.RFC3339Nano)
	_, err = st.Queries.InsertAuditLog(ctx, db.InsertAuditLogParams{
		CreatedAt: oldTS,
		Actor:     "admin",
		SourceIp:  "127.0.0.1",
		Action:    "old.event",
		Target:    "test",
		DiffJson:  "{}",
		Outcome:   "success",
	})
	if err != nil {
		t.Fatalf("InsertAuditLog old: %v", err)
	}

	deleted, err := st.PruneAuditOlderThan(ctx, 90*24*time.Hour)
	if err != nil {
		t.Fatalf("PruneAuditOlderThan: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("expected 1 pruned row, got %d", deleted)
	}

	rows, err := st.Queries.ListAuditLogs(ctx, db.ListAuditLogsParams{Column1: "", Limit: 10, Offset: 0})
	if err != nil || len(rows) != 1 || rows[0].Action != "user.login" {
		t.Fatalf("unexpected remaining audit rows: %+v err=%v", rows, err)
	}
}

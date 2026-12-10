package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/diepeterpan/cairnwall/internal/store/db"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

type Store struct {
	DB      *sql.DB
	Queries *db.Queries
}

func Open(dbPath string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)", dbPath)
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	sqlDB.SetMaxOpenConns(1)
	if err := runMigrations(sqlDB); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return &Store{
		DB:      sqlDB,
		Queries: db.New(sqlDB),
	}, nil
}

func (s *Store) Close() error {
	return s.DB.Close()
}

func runMigrations(sqlDB *sql.DB) error {
	if _, err := sqlDB.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		var exists int
		if err := sqlDB.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, name).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		raw, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		if _, err := sqlDB.Exec(string(raw)); err != nil {
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
		if _, err := sqlDB.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, name, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return err
		}
	}
	return nil
}

// RecordAudit appends an audit event to the 90-day rolling log.
func (s *Store) RecordAudit(ctx context.Context, actor, sourceIP, action, target string, diff any, outcome string) {
	diffJSON := "{}"
	if diff != nil {
		if b, err := json.Marshal(diff); err == nil {
			diffJSON = string(b)
		}
	}
	_, _ = s.Queries.InsertAuditLog(ctx, db.InsertAuditLogParams{
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Actor:     actor,
		SourceIp:  sourceIP,
		Action:    action,
		Target:    target,
		DiffJson:  diffJSON,
		Outcome:   outcome,
	})
}

// PruneAuditOlderThan deletes audit entries older than retention (e.g. 90 days).
func (s *Store) PruneAuditOlderThan(ctx context.Context, retention time.Duration) (int64, error) {
	cutoff := time.Now().UTC().Add(-retention).Format(time.RFC3339Nano)
	return s.Queries.PruneOldAuditLogs(ctx, cutoff)
}

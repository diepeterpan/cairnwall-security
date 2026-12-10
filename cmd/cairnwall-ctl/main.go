package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/diepeterpan/cairnwall/internal/auth"
	"github.com/diepeterpan/cairnwall/internal/store"
	"github.com/diepeterpan/cairnwall/internal/store/db"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: cairnwall-ctl <reset-mfa|reset-password> --user <username> [--password <new>]")
		os.Exit(2)
	}
	sub := os.Args[1]
	fs := flag.NewFlagSet(sub, flag.ExitOnError)
	user := fs.String("user", "", "target username")
	pass := fs.String("password", "", "new password (for reset-password)")
	_ = fs.Parse(os.Args[2:])
	if *user == "" {
		log.Fatal("--user is required")
	}

	dataDir := os.Getenv("CAIRNWALL_DATA_DIR")
	if dataDir == "" {
		dataDir = "/data"
	}
	st, err := store.Open(filepath.Join(dataDir, "cairnwall.db"))
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	u, err := st.Queries.GetUserByUsername(ctx, *user)
	if err != nil {
		log.Fatalf("user %q not found: %v", *user, err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)

	switch sub {
	case "reset-mfa":
		if err := st.Queries.UpdateUserTOTP(ctx, db.UpdateUserTOTPParams{
			TotpSecretEnc:     nil,
			TotpEnabled:       0,
			RecoveryCodesHash: sql.NullString{},
			UpdatedAt:         now,
			ID:                u.ID,
		}); err != nil {
			log.Fatalf("reset-mfa failed: %v", err)
		}
		_ = st.Queries.RevokeUserSessions(ctx, db.RevokeUserSessionsParams{RevokedAt: sql.NullString{String: now, Valid: true}, UserID: u.ID})
		st.RecordAudit(ctx, "cairnwall-ctl", "127.0.0.1", "breakglass.reset_mfa", u.Username, nil, "success")
		fmt.Printf("MFA disabled and sessions revoked for %s\n", u.Username)

	case "reset-password":
		if len(*pass) < 8 {
			log.Fatal("--password (min 8 chars) is required")
		}
		hash, err := auth.HashPassword(*pass)
		if err != nil {
			log.Fatalf("hash password: %v", err)
		}
		if err := st.Queries.UpdateUserPassword(ctx, db.UpdateUserPasswordParams{
			PasswordHash: hash,
			UpdatedAt:    now,
			ID:           u.ID,
		}); err != nil {
			log.Fatalf("reset-password failed: %v", err)
		}
		_ = st.Queries.RevokeUserSessions(ctx, db.RevokeUserSessionsParams{RevokedAt: sql.NullString{String: now, Valid: true}, UserID: u.ID})
		st.RecordAudit(ctx, "cairnwall-ctl", "127.0.0.1", "breakglass.reset_password", u.Username, nil, "success")
		fmt.Printf("Password updated and sessions revoked for %s\n", u.Username)

	default:
		log.Fatalf("unknown subcommand %q", sub)
	}
}

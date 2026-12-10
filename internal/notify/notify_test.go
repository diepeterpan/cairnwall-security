package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/diepeterpan/cairnwall/internal/crypto"
	"github.com/diepeterpan/cairnwall/internal/store"
	"github.com/diepeterpan/cairnwall/internal/store/db"
)

func TestInQuietHours(t *testing.T) {
	if inQuietHours("", time.Now()) {
		t.Fatal("empty quiet hours should be false")
	}
	sameDay := `{"enabled":true,"start_hour":9,"end_hour":17}`
	if !inQuietHours(sameDay, time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)) {
		t.Fatal("expected 12:00 to be inside 09-17 quiet hours")
	}
	if inQuietHours(sameDay, time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC)) {
		t.Fatal("expected 18:00 to be outside 09-17 quiet hours")
	}
	overnight := `{"enabled":true,"start_hour":22,"end_hour":6}`
	if !inQuietHours(overnight, time.Date(2026, 1, 1, 23, 0, 0, 0, time.UTC)) {
		t.Fatal("expected 23:00 to be inside 22-06 quiet hours")
	}
	if !inQuietHours(overnight, time.Date(2026, 1, 1, 3, 0, 0, 0, time.UTC)) {
		t.Fatal("expected 03:00 to be inside 22-06 quiet hours")
	}
	if inQuietHours(overnight, time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)) {
		t.Fatal("expected 12:00 to be outside 22-06 quiet hours")
	}
}

func TestDispatchFindingAndCooldown(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "notify.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	key := make([]byte, 32)
	cipher, err := crypto.NewCipherFromKey(key)
	if err != nil {
		t.Fatalf("NewCipherFromKey: %v", err)
	}
	cfgBytes, _ := json.Marshal(ChannelConfig{URL: srv.URL})
	encCfg, err := cipher.Encrypt(cfgBytes)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	ctx := context.Background()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := st.Queries.InsertAlertChannel(ctx, db.InsertAlertChannelParams{
		ID:          "ch1",
		Name:        "Test Apprise",
		ChannelType: "apprise",
		ConfigEnc:   encCfg,
		Enabled:     1,
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("InsertAlertChannel: %v", err)
	}
	if err := st.Queries.UpsertAlertRule(ctx, db.UpsertAlertRuleParams{
		ID:             "rule1",
		ChannelID:      "ch1",
		MinSeverity:    "medium",
		QuietHoursJson: `{"enabled":false}`,
		CooldownSec:    3600,
	}); err != nil {
		t.Fatalf("UpsertAlertRule: %v", err)
	}

	router := NewRouter(st, cipher)

	// Low severity should be filtered out (< medium)
	router.DispatchFinding(ctx, "fp-low", "low", "Low issue", "/tmp/a", "detail")
	if hits.Load() != 0 {
		t.Fatalf("expected 0 hits for low severity, got %d", hits.Load())
	}

	// High severity should deliver once, then cooldown suppresses repeat
	router.DispatchFinding(ctx, "fp-high", "high", "Malware found", "/tmp/bad", "detail")
	router.DispatchFinding(ctx, "fp-high", "high", "Malware found", "/tmp/bad", "detail")
	if hits.Load() != 1 {
		t.Fatalf("expected 1 hit after cooldown dedup, got %d", hits.Load())
	}
}

func TestFormatEmailHTMLAndSMTPTarget(t *testing.T) {
	ts := time.Date(2026, 12, 7, 21, 40, 0, 0, time.UTC)
	body := FormatEmailHTML("high", "[node-example1] Lynis Hardening Warning", "PKGS-7388", "No security repo <test>", ts)
	for _, want := range []string{
		"data:image/png;base64,",
		"Cairnwall",
		"HIGH",
		"node-example1",
		"Lynis Hardening Warning",
		"PKGS-7388",
		"2026-12-07 21:40:00 UTC",
		"No security repo &lt;test&gt;",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected HTML email to contain %q", want)
		}
	}

	out := prepareSMTPTarget("smtp://mail.lan:25/?from=cairnwall@lan&to=you@example.com&auth=None&encryption=None", "high", "[node-example1] Lynis Hardening Warning")
	u, err := url.Parse(out)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	q := u.Query()
	if q.Get("usehtml") != "Yes" || q.Get("fromname") != "Cairnwall" {
		t.Fatalf("unexpected SMTP query params: %v", q)
	}
	if q.Get("subject") != "[Cairnwall] [HIGH] [node-example1] Lynis Hardening Warning" {
		t.Fatalf("unexpected subject: %q", q.Get("subject"))
	}
}

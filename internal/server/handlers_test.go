package server_test

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/diepeterpan/cairnwall/internal/auth"
	"github.com/diepeterpan/cairnwall/internal/crypto"
	"github.com/diepeterpan/cairnwall/internal/server"
	"github.com/diepeterpan/cairnwall/internal/store"
	"github.com/pquerna/otp/totp"
)

func TestSetupAuthRBACAndAudit(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	c, err := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateMasterKey: %v", err)
	}

	fakeWeb := fstest.MapFS{
		"dist/index.html": {Data: []byte("<html>Cairnwall</html>")},
	}
	app := server.NewApp(server.Config{
		DataDir:        dir,
		AgentSock:      filepath.Join(dir, "agent.sock"),
		TrustedProxies: server.ParseTrustedProxies("10.0.0.0/8"),
	}, st, c, fakeWeb)
	h := app.Router()

	// 1. Setup status -> needs_admin=true
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/setup/status", nil))
	if rec.Code != 200 {
		t.Fatalf("setup status code %d", rec.Code)
	}

	// 2. Create Admin (unverified TOTP)
	body, _ := json.Marshal(map[string]string{"username": "admin", "password": "strong-password-123"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/setup/admin", bytes.NewReader(body)))
	if rec.Code != 201 {
		t.Fatalf("setup admin code %d: %s", rec.Code, rec.Body.String())
	}

	// 2b. Unverified admin must still report needs_admin=true and be blocked from login
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/setup/status", nil))
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"needs_admin":true`)) {
		t.Fatalf("expected needs_admin=true before TOTP verify, got %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewReader(body)))
	if rec.Code != 403 {
		t.Fatalf("expected 403 for unverified admin login, got %d", rec.Code)
	}

	// 2c. Re-submitting /api/v1/setup/admin resets abandoned setup cleanly
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/setup/admin", bytes.NewReader(body)))
	if rec.Code != 201 {
		t.Fatalf("re-setup admin code %d: %s", rec.Code, rec.Body.String())
	}
	var setupResp struct {
		Secret        string   `json:"secret"`
		RecoveryCodes []string `json:"recovery_codes"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &setupResp)
	if setupResp.Secret == "" || len(setupResp.RecoveryCodes) != 8 {
		t.Fatalf("unexpected setup resp: %+v", setupResp)
	}

	// 3. Verify TOTP -> sets session cookie
	code, err := totp.GenerateCode(setupResp.Secret, time.Now())
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	vBody, _ := json.Marshal(map[string]string{"username": "admin", "code": code})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/setup/admin/verify-totp", bytes.NewReader(vBody)))
	if rec.Code != 200 || len(rec.Result().Cookies()) == 0 {
		t.Fatalf("verify-totp failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	adminCookie := rec.Result().Cookies()[0]

	// 4. Create a viewer user
	uBody, _ := json.Marshal(map[string]string{"username": "bob", "password": "viewer-pass-123", "role": "viewer"})
	req := httptest.NewRequest("POST", "/api/v1/users", bytes.NewReader(uBody))
	req.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("create viewer failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Login as viewer
	lBody, _ := json.Marshal(map[string]string{"username": "bob", "password": "viewer-pass-123"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewReader(lBody)))
	if rec.Code != 200 || len(rec.Result().Cookies()) == 0 {
		t.Fatalf("viewer login failed: %d %s", rec.Code, rec.Body.String())
	}
	viewerCookie := rec.Result().Cookies()[0]

	// 6. Viewer cannot access admin-only /api/v1/users (403 Forbidden)
	req = httptest.NewRequest("GET", "/api/v1/users", nil)
	req.AddCookie(viewerCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("expected 403 for viewer on /users, got %d", rec.Code)
	}

	// 7. Admin can export audit log CSV
	req = httptest.NewRequest("GET", "/api/v1/audit/export?format=csv", nil)
	req.AddCookie(adminCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte("setup.admin_created")) {
		t.Fatalf("audit export failed: %d %s", rec.Code, rec.Body.String())
	}

	// 8. Trusted proxy X-Forwarded-For extraction
	rTrusted := httptest.NewRequest("GET", "/", nil)
	rTrusted.RemoteAddr = "10.0.0.5:12345"
	rTrusted.Header.Set("X-Forwarded-For", "192.168.1.99")
	if got := server.ExtractClientIP(rTrusted, server.ParseTrustedProxies("10.0.0.0/8")); got != "192.168.1.99" {
		t.Fatalf("expected 192.168.1.99, got %s", got)
	}
	rUntrusted := httptest.NewRequest("GET", "/", nil)
	rUntrusted.RemoteAddr = "203.0.113.5:12345"
	rUntrusted.Header.Set("X-Forwarded-For", "192.168.1.99")
	if got := server.ExtractClientIP(rUntrusted, server.ParseTrustedProxies("10.0.0.0/8")); got != "203.0.113.5" {
		t.Fatalf("expected 203.0.113.5, got %s", got)
	}
	_ = auth.ValidateTOTP
}

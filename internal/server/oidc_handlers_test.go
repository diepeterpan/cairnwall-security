package server_test

import (
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/diepeterpan/cairnwall/internal/auth"
	"github.com/diepeterpan/cairnwall/internal/crypto"
	"github.com/diepeterpan/cairnwall/internal/server"
	"github.com/diepeterpan/cairnwall/internal/store"
	"github.com/diepeterpan/cairnwall/internal/store/db"
)

func newServerMockOIDC(t *testing.T, clientID string) (*httptest.Server, *string, *string, *string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	var lastChallenge, lastNonce, currentUser string
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/authorize",
			"token_endpoint":         srv.URL + "/token",
			"jwks_uri":               srv.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if lastChallenge != base64.RawURLEncoding.EncodeToString(sum[:]) {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}
		now := time.Now().Unix()
		hdrJSON, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"})
		bodyJSON, _ := json.Marshal(map[string]any{
			"iss": srv.URL, "aud": clientID, "sub": "sub-" + currentUser,
			"iat": now, "exp": now + 300, "nonce": lastNonce,
			"preferred_username": currentUser,
		})
		si := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(bodyJSON)
		dig := sha256.Sum256([]byte(si))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, stdcrypto.SHA256, dig[:])
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok", "token_type": "Bearer", "expires_in": 300,
			"id_token": si + "." + base64.RawURLEncoding.EncodeToString(sig),
		})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &lastChallenge, &lastNonce, &currentUser
}

func TestOIDCServerFlowAndStrictSeparation(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	c, err := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("master key: %v", err)
	}

	oidcSrv, lastChallenge, lastNonce, currentUser := newServerMockOIDC(t, "cairnwall-test")
	oidcSvc := auth.NewOIDCService(auth.OIDCConfig{
		Enabled:       true,
		DisplayName:   "Authelia",
		IssuerURL:     oidcSrv.URL,
		ClientID:      "cairnwall-test",
		Scopes:        []string{"openid", "profile", "email"},
		UsernameClaim: "preferred_username",
	})

	fakeWeb := fstest.MapFS{"dist/index.html": {Data: []byte("<html>Cairnwall</html>")}}
	app := server.NewApp(server.Config{
		DataDir:     dir,
		AgentSock:   filepath.Join(dir, "agent.sock"),
		DisableTOTP: true,
		OIDC:        oidcSvc,
	}, st, c, fakeWeb)
	h := app.Router()

	// Seed local admin user and log in.
	pwHash, _ := auth.HashPassword("admin-pass-123")
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = st.Queries.CreateUser(context.Background(), db.CreateUserParams{
		ID: "u-admin", Username: "localadmin", PasswordHash: pwHash, Role: "admin", AuthType: "local", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("CreateUser localadmin: %v", err)
	}

	loginBody, _ := json.Marshal(map[string]string{"username": "localadmin", "password": "admin-pass-123"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewReader(loginBody)))
	if rec.Code != 200 {
		t.Fatalf("local login failed: %d %s", rec.Code, rec.Body.String())
	}
	adminCookies := rec.Result().Cookies()

	// 1. OIDC public config
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/auth/oidc/config", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"enabled":true`) || !strings.Contains(rec.Body.String(), `"Authelia"`) {
		t.Fatalf("unexpected oidc config: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Admin creates an OIDC operator user (no password required)
	createBody, _ := json.Marshal(map[string]string{"username": "alice", "role": "operator", "auth_type": "oidc"})
	req := httptest.NewRequest("POST", "/api/v1/users", bytes.NewReader(createBody))
	for _, ck := range adminCookies {
		req.AddCookie(ck)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 201 || !strings.Contains(rec.Body.String(), `"auth_type":"oidc"`) {
		t.Fatalf("create oidc user failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. OIDC user cannot sign in via local password login (403)
	oidcLocalAttempt, _ := json.Marshal(map[string]string{"username": "alice", "password": "anything"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewReader(oidcLocalAttempt)))
	if rec.Code != 403 {
		t.Fatalf("expected 403 for oidc user local login, got %d %s", rec.Code, rec.Body.String())
	}

	// Helper to run /oidc/login -> /oidc/callback
	runOIDCFlow := func(username string) *httptest.ResponseRecorder {
		*currentUser = username
		loginRec := httptest.NewRecorder()
		h.ServeHTTP(loginRec, httptest.NewRequest("GET", "/api/v1/auth/oidc/login", nil))
		if loginRec.Code != http.StatusFound {
			t.Fatalf("oidc login expected 302, got %d", loginRec.Code)
		}
		loc, _ := url.Parse(loginRec.Header().Get("Location"))
		q := loc.Query()
		*lastChallenge = q.Get("code_challenge")
		*lastNonce = q.Get("nonce")

		cbRec := httptest.NewRecorder()
		h.ServeHTTP(cbRec, httptest.NewRequest("GET", "/api/v1/auth/oidc/callback?code=c1&state="+url.QueryEscape(q.Get("state")), nil))
		return cbRec
	}

	// 4. Unprovisioned OIDC user is rejected (no auto-provisioning)
	cbRec := runOIDCFlow("stranger")
	if cbRec.Code != http.StatusFound || !strings.Contains(cbRec.Header().Get("Location"), "oidc_error=User+stranger+is+not+provisioned") {
		t.Fatalf("expected unprovisioned error redirect, got %d %s", cbRec.Code, cbRec.Header().Get("Location"))
	}

	// 5. Local user cannot sign in via OIDC
	cbRec = runOIDCFlow("localadmin")
	if cbRec.Code != http.StatusFound || !strings.Contains(cbRec.Header().Get("Location"), "Local+users+cannot+sign+in+via+OIDC") {
		t.Fatalf("expected local user error redirect, got %d %s", cbRec.Code, cbRec.Header().Get("Location"))
	}

	// 6. Provisioned OIDC user succeeds and receives HttpOnly session cookie
	cbRec = runOIDCFlow("alice")
	if cbRec.Code != http.StatusFound || cbRec.Header().Get("Location") != "/" {
		t.Fatalf("expected redirect to /, got %d %s", cbRec.Code, cbRec.Header().Get("Location"))
	}
	cookies := cbRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie on OIDC callback")
	}
	meReq := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	for _, ck := range cookies {
		meReq.AddCookie(ck)
	}
	meRec := httptest.NewRecorder()
	h.ServeHTTP(meRec, meReq)
	if meRec.Code != 200 || !strings.Contains(meRec.Body.String(), `"username":"alice"`) || !strings.Contains(meRec.Body.String(), `"role":"operator"`) {
		t.Fatalf("expected /me for alice, got %d %s", meRec.Code, meRec.Body.String())
	}
}

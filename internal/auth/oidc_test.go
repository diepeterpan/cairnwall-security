package auth_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/diepeterpan/cairnwall/internal/auth"
)

type mockOIDCProvider struct {
	server        *httptest.Server
	key           *rsa.PrivateKey
	kid           string
	clientID      string
	lastChallenge string
	lastNonce     string
	idClaims      map[string]any
	userinfo      map[string]any
}

func newMockOIDCProvider(t *testing.T, clientID string) *mockOIDCProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	m := &mockOIDCProvider{
		key:      key,
		kid:      "test-key-1",
		clientID: clientID,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 m.server.URL,
			"authorization_endpoint": m.server.URL + "/authorize",
			"token_endpoint":         m.server.URL + "/token",
			"jwks_uri":               m.server.URL + "/jwks",
			"userinfo_endpoint":      m.server.URL + "/userinfo",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(m.key.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(m.key.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": m.kid,
					"n":   n,
					"e":   e,
				},
			},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		verifier := r.Form.Get("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		if m.lastChallenge != "" && gotChallenge != m.lastChallenge {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}

		now := time.Now().Unix()
		claims := map[string]any{
			"iss":   m.server.URL,
			"aud":   m.clientID,
			"sub":   "sub-123",
			"iat":   now,
			"exp":   now + 300,
			"nonce": m.lastNonce,
		}
		for k, v := range m.idClaims {
			claims[k] = v
		}
		idToken := signRS256JWT(t, m.key, m.kid, claims)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-access-token",
			"token_type":   "Bearer",
			"expires_in":   300,
			"id_token":     idToken,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(m.userinfo)
	})
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func signRS256JWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	bodyJSON, _ := json.Marshal(claims)
	hdr := base64.RawURLEncoding.EncodeToString(hdrJSON)
	body := base64.RawURLEncoding.EncodeToString(bodyJSON)
	signingInput := hdr + "." + body
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCPKCEAndVerification(t *testing.T) {
	mock := newMockOIDCProvider(t, "cairnwall-client")
	mock.idClaims = map[string]any{"preferred_username": "alice"}

	svc := auth.NewOIDCService(auth.OIDCConfig{
		Enabled:       true,
		DisplayName:   "Authelia",
		IssuerURL:     mock.server.URL,
		ClientID:      "cairnwall-client",
		ClientSecret:  "secret",
		Scopes:        []string{"openid", "profile", "email"},
		UsernameClaim: "preferred_username",
	})

	ctx := context.Background()
	authURL, err := svc.BeginAuth(ctx, "https://cairnwall.local/api/v1/auth/oidc/callback")
	if err != nil {
		t.Fatalf("BeginAuth: %v", err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse authURL: %v", err)
	}
	q := parsed.Query()
	if q.Get("code_challenge_method") != "S256" {
		t.Fatalf("expected S256 PKCE, got %q", q.Get("code_challenge_method"))
	}
	mock.lastChallenge = q.Get("code_challenge")
	mock.lastNonce = q.Get("nonce")
	state := q.Get("state")

	username, err := svc.CompleteAuth(ctx, "auth-code-1", state)
	if err != nil {
		t.Fatalf("CompleteAuth: %v", err)
	}
	if username != "alice" {
		t.Fatalf("expected alice, got %q", username)
	}

	// Reusing the same state must fail (single-use).
	if _, err := svc.CompleteAuth(ctx, "auth-code-1", state); err == nil {
		t.Fatal("expected replay state error, got nil")
	}
}

func TestOIDCNonceMismatchAndUserInfoFallback(t *testing.T) {
	mock := newMockOIDCProvider(t, "cairnwall-client")
	mock.userinfo = map[string]any{"sub": "sub-123", "preferred_username": "bob"}

	svc := auth.NewOIDCService(auth.OIDCConfig{
		Enabled:       true,
		DisplayName:   "Authelia",
		IssuerURL:     mock.server.URL,
		ClientID:      "cairnwall-client",
		Scopes:        []string{"openid", "profile"},
		UsernameClaim: "preferred_username",
	})

	ctx := context.Background()
	authURL, err := svc.BeginAuth(ctx, "https://cairnwall.local/api/v1/auth/oidc/callback")
	if err != nil {
		t.Fatalf("BeginAuth: %v", err)
	}
	q, _ := url.ParseQuery(strings.SplitN(authURL, "?", 2)[1])
	mock.lastChallenge = q.Get("code_challenge")
	mock.lastNonce = "wrong-nonce"

	if _, err := svc.CompleteAuth(ctx, "code-2", q.Get("state")); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("expected nonce mismatch error, got %v", err)
	}

	// Now test UserInfo fallback when preferred_username is omitted from id_token.
	authURL2, err := svc.BeginAuth(ctx, "https://cairnwall.local/api/v1/auth/oidc/callback")
	if err != nil {
		t.Fatalf("BeginAuth 2: %v", err)
	}
	q2, _ := url.ParseQuery(strings.SplitN(authURL2, "?", 2)[1])
	mock.lastChallenge = q2.Get("code_challenge")
	mock.lastNonce = q2.Get("nonce")

	username, err := svc.CompleteAuth(ctx, "code-3", q2.Get("state"))
	if err != nil {
		t.Fatalf("CompleteAuth userinfo fallback: %v", err)
	}
	if username != "bob" {
		t.Fatalf("expected bob from userinfo, got %q", username)
	}
}

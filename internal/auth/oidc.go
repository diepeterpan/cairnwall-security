package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	oidcStateTTL        = 5 * time.Minute
	oidcDiscoveryTTL    = 10 * time.Minute
	defaultOIDCDisplay  = "SSO / OIDC"
	defaultOIDCScopes   = "openid profile email"
	defaultUsernameClaim = "preferred_username"
)

// OIDCConfig holds OpenID Connect configuration loaded from CAIRNWALL_OIDC_* environment variables.
type OIDCConfig struct {
	Enabled       bool
	DisplayName   string
	IssuerURL     string
	ClientID      string
	ClientSecret  string
	RedirectURI   string
	Scopes        []string
	UsernameClaim string
}

// LoadOIDCConfigFromEnv reads OIDC settings from CAIRNWALL_OIDC_* environment variables.
func LoadOIDCConfigFromEnv() OIDCConfig {
	enabledRaw := strings.ToLower(strings.TrimSpace(os.Getenv("CAIRNWALL_OIDC_ENABLED")))
	enabledFlag := enabledRaw == "1" || enabledRaw == "true" || enabledRaw == "yes" || enabledRaw == "on"

	issuer := strings.TrimRight(strings.TrimSpace(os.Getenv("CAIRNWALL_OIDC_ISSUER_URL")), "/")
	clientID := strings.TrimSpace(os.Getenv("CAIRNWALL_OIDC_CLIENT_ID"))
	clientSecret := strings.TrimSpace(os.Getenv("CAIRNWALL_OIDC_CLIENT_SECRET"))
	redirectURI := strings.TrimSpace(os.Getenv("CAIRNWALL_OIDC_REDIRECT_URI"))

	displayName := strings.TrimSpace(os.Getenv("CAIRNWALL_OIDC_DISPLAY_NAME"))
	if displayName == "" {
		displayName = defaultOIDCDisplay
	}

	scopesRaw := strings.TrimSpace(os.Getenv("CAIRNWALL_OIDC_SCOPES"))
	if scopesRaw == "" {
		scopesRaw = defaultOIDCScopes
	}
	scopes := strings.Fields(scopesRaw)

	usernameClaim := strings.TrimSpace(os.Getenv("CAIRNWALL_OIDC_USERNAME_CLAIM"))
	if usernameClaim == "" {
		usernameClaim = defaultUsernameClaim
	}

	return OIDCConfig{
		Enabled:       enabledFlag && issuer != "" && clientID != "",
		DisplayName:   displayName,
		IssuerURL:     issuer,
		ClientID:      clientID,
		ClientSecret:  clientSecret,
		RedirectURI:   redirectURI,
		Scopes:        scopes,
		UsernameClaim: usernameClaim,
	}
}

type oidcStateEntry struct {
	createdAt   time.Time
	nonce       string
	verifier    string
	redirectURI string
}

// OIDCService manages OIDC discovery, PKCE S256 authorization URLs, and callback verification.
type OIDCService struct {
	cfg        OIDCConfig
	httpClient *http.Client

	mu           sync.Mutex
	provider     *oidc.Provider
	providerAt   time.Time
	states       map[string]oidcStateEntry
}

// NewOIDCService constructs an OIDCService for the given configuration.
func NewOIDCService(cfg OIDCConfig) *OIDCService {
	return &OIDCService{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: 10 * time.Second},
		states:     make(map[string]oidcStateEntry),
	}
}

// PublicConfig returns whether OIDC is enabled and its display name for the login screen.
func (s *OIDCService) PublicConfig() (enabled bool, displayName string) {
	if s == nil {
		return false, defaultOIDCDisplay
	}
	return s.cfg.Enabled, s.cfg.DisplayName
}

func (s *OIDCService) getProvider(ctx context.Context) (*oidc.Provider, error) {
	s.mu.Lock()
	if s.provider != nil && time.Since(s.providerAt) < oidcDiscoveryTTL {
		p := s.provider
		s.mu.Unlock()
		return p, nil
	}
	s.mu.Unlock()

	pCtx := oidc.ClientContext(ctx, s.httpClient)
	p, err := oidc.NewProvider(pCtx, s.cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery failed: %w", err)
	}

	s.mu.Lock()
	s.provider = p
	s.providerAt = time.Now()
	s.mu.Unlock()
	return p, nil
}

func (s *OIDCService) pruneExpiredStatesLocked(now time.Time) {
	for k, v := range s.states {
		if now.Sub(v.createdAt) > oidcStateTTL {
			delete(s.states, k)
		}
	}
}

func randomURLSafe(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// BeginAuth creates an authorization redirect URL with PKCE S256, state, and nonce.
func (s *OIDCService) BeginAuth(ctx context.Context, defaultRedirectURI string) (string, error) {
	if s == nil || !s.cfg.Enabled {
		return "", errors.New("OIDC authentication is not enabled")
	}
	provider, err := s.getProvider(ctx)
	if err != nil {
		return "", err
	}

	redirectURI := s.cfg.RedirectURI
	if redirectURI == "" {
		redirectURI = defaultRedirectURI
	}

	state, err := randomURLSafe(32)
	if err != nil {
		return "", err
	}
	nonce, err := randomURLSafe(32)
	if err != nil {
		return "", err
	}
	verifier := oauth2.GenerateVerifier()

	now := time.Now()
	s.mu.Lock()
	s.pruneExpiredStatesLocked(now)
	s.states[state] = oidcStateEntry{
		createdAt:   now,
		nonce:       nonce,
		verifier:    verifier,
		redirectURI: redirectURI,
	}
	s.mu.Unlock()

	oauthCfg := oauth2.Config{
		ClientID:     s.cfg.ClientID,
		ClientSecret: s.cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  redirectURI,
		Scopes:       s.cfg.Scopes,
	}
	return oauthCfg.AuthCodeURL(
		state,
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(verifier),
	), nil
}

// CompleteAuth validates state, exchanges the authorization code, verifies the ID token
// (and UserInfo if needed), and returns the authenticated username.
func (s *OIDCService) CompleteAuth(ctx context.Context, code, state string) (string, error) {
	if s == nil || !s.cfg.Enabled {
		return "", errors.New("OIDC authentication is not enabled")
	}
	if strings.TrimSpace(code) == "" || strings.TrimSpace(state) == "" {
		return "", errors.New("missing OIDC authorization code or state")
	}

	now := time.Now()
	s.mu.Lock()
	s.pruneExpiredStatesLocked(now)
	entry, ok := s.states[state]
	if ok {
		delete(s.states, state)
	}
	s.mu.Unlock()
	if !ok || now.Sub(entry.createdAt) > oidcStateTTL {
		return "", errors.New("invalid or expired OIDC state")
	}

	provider, err := s.getProvider(ctx)
	if err != nil {
		return "", err
	}

	pCtx := oidc.ClientContext(ctx, s.httpClient)
	oauthCfg := oauth2.Config{
		ClientID:     s.cfg.ClientID,
		ClientSecret: s.cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  entry.redirectURI,
		Scopes:       s.cfg.Scopes,
	}
	tok, err := oauthCfg.Exchange(pCtx, code, oauth2.VerifierOption(entry.verifier))
	if err != nil {
		return "", fmt.Errorf("oidc token exchange failed: %w", err)
	}

	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return "", errors.New("OIDC provider did not return an id_token")
	}

	verifier := provider.Verifier(&oidc.Config{ClientID: s.cfg.ClientID})
	idToken, err := verifier.Verify(pCtx, rawIDToken)
	if err != nil {
		return "", fmt.Errorf("oidc id_token verification failed: %w", err)
	}
	if idToken.Nonce != entry.nonce {
		return "", errors.New("OIDC nonce mismatch")
	}

	claims := make(map[string]any)
	if err := idToken.Claims(&claims); err != nil {
		return "", fmt.Errorf("failed to parse id_token claims: %w", err)
	}

	if !hasNonEmptyStringClaim(claims, s.cfg.UsernameClaim) {
		if ui, uiErr := provider.UserInfo(pCtx, oauth2.StaticTokenSource(tok)); uiErr == nil {
			if ui.Subject != "" && idToken.Subject != "" && ui.Subject != idToken.Subject {
				return "", errors.New("OIDC userinfo subject mismatch")
			}
			var uiClaims map[string]any
			if err := ui.Claims(&uiClaims); err == nil {
				for k, v := range uiClaims {
					if !hasNonEmptyStringClaim(claims, k) {
						claims[k] = v
					}
				}
			}
		}
	}

	for _, key := range []string{s.cfg.UsernameClaim, "preferred_username", "email", "sub"} {
		if v, ok := claims[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), nil
		}
	}
	return "", errors.New("OIDC token missing username claim")
}

func hasNonEmptyStringClaim(claims map[string]any, key string) bool {
	if key == "" {
		return false
	}
	v, ok := claims[key].(string)
	return ok && strings.TrimSpace(v) != ""
}

package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/diepeterpan/cairnwall/internal/auth"
	"github.com/diepeterpan/cairnwall/internal/bootstrap"
	"github.com/diepeterpan/cairnwall/internal/crypto"
	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"github.com/diepeterpan/cairnwall/internal/notify"
	"github.com/diepeterpan/cairnwall/internal/rpcclient"
	"github.com/diepeterpan/cairnwall/internal/scheduler"
	"github.com/diepeterpan/cairnwall/internal/store"
	"github.com/diepeterpan/cairnwall/internal/store/db"
	"github.com/diepeterpan/cairnwall/internal/version"
	"github.com/google/uuid"
)

const sessionCookieName = "cairnwall_session"

type Config struct {
	DataDir        string
	AgentSock      string
	AgentsDir      string
	TrustedProxies []*net.IPNet
	DisableTOTP    bool
	OIDC           *auth.OIDCService
}

type App struct {
	cfg       Config
	store     *store.Store
	cipher    *crypto.Cipher
	rpc       *rpcclient.Client
	alerts    *notify.Router
	scheduler *scheduler.Scheduler
	webFS     fs.FS

	rlMu           sync.Mutex
	attempts       map[string][]time.Time
	upgradeMu      sync.Mutex
	upgradingNodes map[string]time.Time
}

func NewApp(cfg Config, st *store.Store, c *crypto.Cipher, webDist fs.FS) *App {
	if cfg.OIDC == nil {
		cfg.OIDC = auth.NewOIDCService(auth.OIDCConfig{})
	}
	sub, _ := fs.Sub(webDist, "dist")
	rpc := rpcclient.New(st, c)
	alerts := notify.NewRouter(st, c)
	sched := scheduler.New(st, rpc, alerts)
	return &App{
		cfg:            cfg,
		store:          st,
		cipher:         c,
		rpc:            rpc,
		alerts:         alerts,
		scheduler:      sched,
		webFS:          sub,
		attempts:       make(map[string][]time.Time),
		upgradingNodes: make(map[string]time.Time),
	}
}

func (a *App) markNodeUpgrading(nodeID string) {
	if nodeID == "" {
		nodeID = "local"
	}
	a.upgradeMu.Lock()
	defer a.upgradeMu.Unlock()
	if a.upgradingNodes == nil {
		a.upgradingNodes = make(map[string]time.Time)
	}
	a.upgradingNodes[nodeID] = time.Now().Add(30 * time.Second)
}

func (a *App) clearNodeUpgrading(nodeID string) {
	if nodeID == "" {
		nodeID = "local"
	}
	a.upgradeMu.Lock()
	defer a.upgradeMu.Unlock()
	delete(a.upgradingNodes, nodeID)
}

func (a *App) isNodeUpgrading(nodeID string) bool {
	if nodeID == "" {
		nodeID = "local"
	}
	a.upgradeMu.Lock()
	defer a.upgradeMu.Unlock()
	exp, ok := a.upgradingNodes[nodeID]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(a.upgradingNodes, nodeID)
		return false
	}
	return true
}

func (a *App) StartScheduler(ctx context.Context) { a.scheduler.Start(ctx) }
func (a *App) StopScheduler()                    { a.scheduler.Stop() }

func (a *App) Router() http.Handler {
	mux := http.NewServeMux()

	// Setup & Auth (unauthenticated)
	mux.HandleFunc("GET /api/v1/setup/status", a.handleSetupStatus)
	mux.HandleFunc("POST /api/v1/setup/admin", a.handleSetupAdmin)
	mux.HandleFunc("POST /api/v1/setup/admin/verify-totp", a.handleSetupVerifyTOTP)
	mux.HandleFunc("POST /api/v1/auth/login", a.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", a.handleLogout)
	mux.HandleFunc("GET /api/v1/auth/oidc/config", a.handleOIDCConfig)
	mux.HandleFunc("GET /api/v1/auth/oidc/login", a.handleOIDCLogin)
	mux.HandleFunc("GET /api/v1/auth/oidc/callback", a.handleOIDCCallback)

	// Authenticated routes
	mux.Handle("GET /api/v1/auth/me", a.requireAuth(http.HandlerFunc(a.handleMe)))

	// Bootstrap (Admin only)
	mux.Handle("POST /api/v1/setup/bootstrap/fingerprint", a.requireRole("admin", http.HandlerFunc(a.handleBootstrapFingerprint)))
	mux.Handle("POST /api/v1/setup/bootstrap/ssh", a.requireRole("admin", http.HandlerFunc(a.handleBootstrapSSH)))
	mux.Handle("GET /api/v1/setup/bootstrap/manual-command", a.requireRole("admin", http.HandlerFunc(a.handleBootstrapManual)))
	mux.Handle("POST /api/v1/setup/bootstrap/verify-socket", a.requireRole("admin", http.HandlerFunc(a.handleBootstrapVerifySocket)))

	// Agent & Provisioning
	mux.Handle("GET /api/v1/agent/inventory", a.requireRole("viewer", http.HandlerFunc(a.handleInventory)))
	mux.Handle("GET /api/v1/agent/tools", a.requireRole("viewer", http.HandlerFunc(a.handleDetectTools)))
	mux.Handle("POST /api/v1/agent/tools/install", a.requireRole("admin", http.HandlerFunc(a.handleInstallModule)))
	mux.Handle("POST /api/v1/agent/tools/uninstall", a.requireRole("admin", http.HandlerFunc(a.handleUninstallModule)))
	mux.Handle("POST /api/v1/agent/upgrade", a.requireRole("admin", http.HandlerFunc(a.handleUpgradeAgent)))
	mux.Handle("GET /api/v1/agent/auth-timeline", a.requireRole("viewer", http.HandlerFunc(a.handleAuthTimeline)))

	// Audit Log
	mux.Handle("GET /api/v1/audit", a.requireRole("viewer", http.HandlerFunc(a.handleListAudit)))
	mux.Handle("GET /api/v1/audit/export", a.requireRole("operator", http.HandlerFunc(a.handleExportAudit)))

	// Users (Admin only)
	mux.Handle("GET /api/v1/users", a.requireRole("admin", http.HandlerFunc(a.handleListUsers)))
	mux.Handle("POST /api/v1/users", a.requireRole("admin", http.HandlerFunc(a.handleCreateUser)))

	// Stage 1, Stage 2 & Stage 3 (Multi-Node) routes
	a.registerStage1Routes(mux)
	a.registerStage2Routes(mux)
	a.registerMultiNodeRoutes(mux)

	// Embedded React SPA fallback
	mux.Handle("/", a.handleSPA())

	return a.securityHeaders(mux)
}

func (a *App) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func (a *App) clientIP(r *http.Request) string {
	return ExtractClientIP(r, a.cfg.TrustedProxies)
}

type ctxKey string

const userCtxKey ctxKey = "user"

type authedUser struct {
	ID       string
	Username string
	Role     string
}

func (a *App) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil || cookie.Value == "" {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		row, err := a.store.Queries.GetSessionByTokenHash(r.Context(), crypto.HashToken(cookie.Value))
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid or expired session")
			return
		}
		exp, err := time.Parse(time.RFC3339Nano, row.ExpiresAt)
		if err != nil || time.Now().UTC().After(exp) {
			_ = a.store.Queries.RevokeSession(r.Context(), db.RevokeSessionParams{
				RevokedAt: sqlNullStr(time.Now().UTC().Format(time.RFC3339Nano)),
				ID:        row.ID,
			})
			writeError(w, http.StatusUnauthorized, "session expired")
			return
		}
		ctx := context.WithValue(r.Context(), userCtxKey, authedUser{
			ID:       row.UserID,
			Username: row.Username,
			Role:     row.Role,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (a *App) requireRole(minRole string, next http.Handler) http.Handler {
	rank := map[string]int{"viewer": 1, "operator": 2, "admin": 3}
	return a.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := r.Context().Value(userCtxKey).(authedUser)
		if rank[u.Role] < rank[minRole] {
			writeError(w, http.StatusForbidden, "insufficient permissions")
			return
		}
		next.ServeHTTP(w, r)
	}))
}

func (a *App) allowLoginAttempt(ip string) bool {
	a.rlMu.Lock()
	defer a.rlMu.Unlock()
	now := time.Now()
	cutoff := now.Add(-5 * time.Minute)
	var recent []time.Time
	for _, t := range a.attempts[ip] {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	if len(recent) >= 15 {
		a.attempts[ip] = recent
		return false
	}
	a.attempts[ip] = append(recent, now)
	return true
}

func (a *App) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	cnt, _ := a.store.Queries.CountVerifiedAdmins(r.Context())
	state, agentErr := a.store.Queries.GetAgentState(r.Context())
	nodes, _ := a.store.Queries.ListNodes(r.Context())
	hubOnly := a.isHubOnly(r.Context())
	paired := len(nodes) > 0 || (agentErr == nil && state.Hostname != "") || hubOnly
	writeJSON(w, http.StatusOK, map[string]any{
		"needs_admin":  cnt == 0,
		"agent_paired": paired,
		"hub_only":     hubOnly,
		"version":      version.Version,
		"disable_totp": a.cfg.DisableTOTP,
	})
}

func (a *App) handleSetupAdmin(w http.ResponseWriter, r *http.Request) {
	cnt, err := a.store.Queries.CountVerifiedAdmins(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if cnt > 0 {
		writeError(w, http.StatusConflict, "admin already configured")
		return
	}
	// Clean up any abandoned unverified admin so setup can restart safely.
	_ = a.store.Queries.DeleteUnverifiedAdmins(r.Context())
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	body.Username = strings.TrimSpace(body.Username)
	if body.Username == "" {
		writeError(w, http.StatusBadRequest, "username required")
		return
	}
	pwHash, err := auth.HashPassword(body.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	secret, otpURL, err := auth.GenerateTOTP(body.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	encSecret, err := a.cipher.Encrypt([]byte(secret))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	plainCodes, hashedCodes, err := auth.GenerateRecoveryCodes(8)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	totpEnabled := int64(0)
	if a.cfg.DisableTOTP {
		totpEnabled = 1
	}
	createdUser, err := a.store.Queries.CreateUser(r.Context(), db.CreateUserParams{
		ID:                uuid.NewString(),
		Username:          body.Username,
		PasswordHash:      pwHash,
		Role:              "admin",
		TotpSecretEnc:     encSecret,
		TotpEnabled:       totpEnabled,
		RecoveryCodesHash: sqlNullStr(hashedCodes),
		CreatedAt:         now,
		UpdatedAt:         now,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if a.cfg.DisableTOTP {
		_ = a.createSessionCookie(w, r, createdUser.ID)
	}
	a.store.RecordAudit(r.Context(), body.Username, a.clientIP(r), "setup.admin_created", body.Username, nil, "success")
	writeJSON(w, http.StatusCreated, map[string]any{
		"secret":         secret,
		"otpauth_url":    otpURL,
		"recovery_codes": plainCodes,
		"disable_totp":   a.cfg.DisableTOTP,
	})
}

func (a *App) handleSetupVerifyTOTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Code     string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	u, err := a.store.Queries.GetUserByUsername(r.Context(), strings.TrimSpace(body.Username))
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	sec, err := a.cipher.Decrypt(u.TotpSecretEnc)
	if err != nil || !auth.ValidateTOTP(body.Code, string(sec)) {
		writeError(w, http.StatusBadRequest, "invalid TOTP code")
		return
	}
	_ = a.store.Queries.UpdateUserTOTP(r.Context(), db.UpdateUserTOTPParams{
		TotpSecretEnc:     u.TotpSecretEnc,
		TotpEnabled:       1,
		RecoveryCodesHash: u.RecoveryCodesHash,
		UpdatedAt:         time.Now().UTC().Format(time.RFC3339Nano),
		ID:                u.ID,
	})
	if err := a.createSessionCookie(w, r, u.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "setup.mfa_verified", u.Username, nil, "success")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := a.clientIP(r)
	if !a.allowLoginAttempt(ip) {
		writeError(w, http.StatusTooManyRequests, "too many login attempts, please wait")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	u, err := a.store.Queries.GetUserByUsername(r.Context(), strings.TrimSpace(body.Username))
	if err != nil {
		a.store.RecordAudit(r.Context(), body.Username, ip, "auth.login", body.Username, nil, "fail")
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if u.AuthType == "oidc" {
		a.store.RecordAudit(r.Context(), u.Username, ip, "auth.login", u.Username, map[string]string{"reason": "oidc_only"}, "fail")
		writeError(w, http.StatusForbidden, "This account uses OIDC authentication.")
		return
	}
	ok, err := auth.VerifyPassword(body.Password, u.PasswordHash)
	if err != nil || !ok {
		a.store.RecordAudit(r.Context(), u.Username, ip, "auth.login", u.Username, nil, "fail")
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !a.cfg.DisableTOTP {
		if u.Role == "admin" && u.TotpEnabled == 0 {
			a.store.RecordAudit(r.Context(), u.Username, ip, "auth.login", u.Username, map[string]string{"reason": "mfa_setup_incomplete"}, "fail")
			writeError(w, http.StatusForbidden, "admin MFA setup is incomplete — please complete the Setup Wizard")
			return
		}
		if u.TotpEnabled == 1 {
			sec, decErr := a.cipher.Decrypt(u.TotpSecretEnc)
			totpOK := decErr == nil && auth.ValidateTOTP(body.TOTPCode, string(sec))
			if !totpOK {
				used, updatedJSON, recErr := auth.ConsumeRecoveryCode(body.TOTPCode, u.RecoveryCodesHash.String)
				if recErr != nil || !used {
					a.store.RecordAudit(r.Context(), u.Username, ip, "auth.login_mfa", u.Username, nil, "fail")
					writeError(w, http.StatusUnauthorized, "invalid TOTP or recovery code")
					return
				}
				_ = a.store.Queries.UpdateUserRecoveryCodes(r.Context(), db.UpdateUserRecoveryCodesParams{
					RecoveryCodesHash: sqlNullStr(updatedJSON),
					UpdatedAt:         time.Now().UTC().Format(time.RFC3339Nano),
					ID:                u.ID,
				})
				a.store.RecordAudit(r.Context(), u.Username, ip, "auth.recovery_code_used", u.Username, nil, "success")
			}
		}
	}
	if err := a.createSessionCookie(w, r, u.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, ip, "auth.login", u.Username, nil, "success")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) createSessionCookie(w http.ResponseWriter, r *http.Request, userID string) error {
	rawTok, err := crypto.RandomTokenHex(32)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	exp := now.Add(12 * time.Hour)
	_, err = a.store.Queries.CreateSession(r.Context(), db.CreateSessionParams{
		ID:        uuid.NewString(),
		UserID:    userID,
		TokenHash: crypto.HashToken(rawTok),
		SourceIp:  a.clientIP(r),
		UserAgent: r.UserAgent(),
		ExpiresAt: exp.Format(time.RFC3339Nano),
		CreatedAt: now.Format(time.RFC3339Nano),
	})
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawTok,
		Path:     "/",
		Expires:  exp,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})
	return nil
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if row, err := a.store.Queries.GetSessionByTokenHash(r.Context(), crypto.HashToken(c.Value)); err == nil {
			_ = a.store.Queries.RevokeSession(r.Context(), db.RevokeSessionParams{
				RevokedAt: sqlNullStr(time.Now().UTC().Format(time.RFC3339Nano)),
				ID:        row.ID,
			})
			a.store.RecordAudit(r.Context(), row.Username, a.clientIP(r), "auth.logout", row.Username, nil, "success")
		}
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) handleMe(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       u.ID,
		"username": u.Username,
		"role":     u.Role,
	})
}

func (a *App) handleBootstrapFingerprint(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	fp, err := bootstrap.FetchHostFingerprint(body.Host, body.Port)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"fingerprint": fp})
}

func (a *App) handleBootstrapSSH(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		Host                string `json:"host"`
		Port                int    `json:"port"`
		Username            string `json:"username"`
		Password            string `json:"password"`
		PrivateKey          string `json:"private_key"`
		ExpectedFingerprint string `json:"expected_fingerprint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	tok, err := crypto.RandomTokenHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	opts := bootstrap.SSHOptions{
		Host:                body.Host,
		Port:                body.Port,
		Username:            body.Username,
		Password:            body.Password,
		PrivateKey:          body.PrivateKey,
		ExpectedFingerprint: body.ExpectedFingerprint,
		AgentsDir:           a.cfg.AgentsDir,
		SocketPath:          a.cfg.AgentSock,
		BootstrapToken:      tok,
	}
	body.Password = ""
	body.PrivateKey = ""

	if err := bootstrap.InstallAgentOverSSH(&opts); err != nil {
		a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "agent.bootstrap_ssh", body.Host, map[string]string{"err": err.Error()}, "fail")
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	// Verify gRPC Handshake over the Unix socket.
	var hs *pb.HandshakeResponse
	for i := 0; i < 10; i++ {
		hs, err = rpcclient.HandshakeWithToken(r.Context(), a.cfg.AgentSock, tok, version.Version)
		if err == nil {
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("agent installed but socket handshake failed: %v", err))
		return
	}

	encTok, err := a.cipher.Encrypt([]byte(tok))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err := a.store.Queries.UpsertAgentState(r.Context(), db.UpsertAgentStateParams{
		Hostname:     hs.GetHostname(),
		OsName:       hs.GetOsId(),
		Arch:         hs.GetArch(),
		AgentVersion: hs.GetAgentVersion(),
		SocketPath:   a.cfg.AgentSock,
		TokenEnc:     encTok,
		PairedAt:     now,
		LastSeenAt:   now,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = a.store.Queries.UpsertNode(r.Context(), db.Node{
		ID:           "local",
		Name:         hs.GetHostname(),
		Kind:         "local",
		SocketPath:   a.cfg.AgentSock,
		TokenEnc:     encTok,
		Hostname:     hs.GetHostname(),
		OSName:       hs.GetOsId(),
		Arch:         hs.GetArch(),
		AgentVersion: hs.GetAgentVersion(),
		Status:       "online",
		PairedAt:     now,
		LastSeenAt:   now,
	})
	a.store.Queries.SeedDefaultJobsForNode(r.Context(), "local")
	a.scheduler.Reload(r.Context())

	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "agent.bootstrap_ssh", hs.GetHostname(), map[string]string{"arch": hs.GetArch()}, "success")
	writeJSON(w, http.StatusOK, map[string]string{"message": fmt.Sprintf("Paired with %s (%s)", hs.GetHostname(), hs.GetArch())})
}

func (a *App) handleBootstrapManual(w http.ResponseWriter, r *http.Request) {
	tok, err := crypto.RandomTokenHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	encTok, err := a.cipher.Encrypt([]byte(tok))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err := a.store.Queries.UpsertSetting(r.Context(), db.UpsertSettingParams{
		Key:       "pending_manual_agent_token",
		ValueEnc:  encTok,
		UpdatedAt: now,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"command": bootstrap.ManualInstallCommand(tok, a.cfg.AgentSock),
	})
}

func (a *App) handleBootstrapVerifySocket(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	setting, err := a.store.Queries.GetSetting(r.Context(), "pending_manual_agent_token")
	if err != nil || len(setting.ValueEnc) == 0 {
		writeError(w, http.StatusBadRequest, "no pending manual install token; generate the command first")
		return
	}
	tokBytes, err := a.cipher.Decrypt(setting.ValueEnc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hs, err := rpcclient.HandshakeWithToken(r.Context(), a.cfg.AgentSock, string(tokBytes), version.Version)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("agent not reachable on socket yet: %v", err))
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err := a.store.Queries.UpsertAgentState(r.Context(), db.UpsertAgentStateParams{
		Hostname:     hs.GetHostname(),
		OsName:       hs.GetOsId(),
		Arch:         hs.GetArch(),
		AgentVersion: hs.GetAgentVersion(),
		SocketPath:   a.cfg.AgentSock,
		TokenEnc:     setting.ValueEnc,
		PairedAt:     now,
		LastSeenAt:   now,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = a.store.Queries.UpsertNode(r.Context(), db.Node{
		ID:           "local",
		Name:         hs.GetHostname(),
		Kind:         "local",
		SocketPath:   a.cfg.AgentSock,
		TokenEnc:     setting.ValueEnc,
		Hostname:     hs.GetHostname(),
		OSName:       hs.GetOsId(),
		Arch:         hs.GetArch(),
		AgentVersion: hs.GetAgentVersion(),
		Status:       "online",
		PairedAt:     now,
		LastSeenAt:   now,
	})
	a.store.Queries.SeedDefaultJobsForNode(r.Context(), "local")
	a.scheduler.Reload(r.Context())
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "agent.bootstrap_manual", hs.GetHostname(), map[string]string{"arch": hs.GetArch()}, "success")
	writeJSON(w, http.StatusOK, map[string]string{"message": fmt.Sprintf("Paired with %s (%s)", hs.GetHostname(), hs.GetArch())})
}

func formatAgentReachError(err error) string {
	msg := err.Error()
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(msg, "DeadlineExceeded") || strings.Contains(msg, "context deadline exceeded") {
		return "Connection timed out — check that cairnwall-agent is running and port 9443 is allowed."
	}
	if strings.Contains(msg, "connection refused") {
		return "Connection refused — cairnwall-agent may be stopped or restarting."
	}
	if strings.Contains(msg, "no such host") {
		return "Host unreachable — DNS lookup failed for agent address."
	}
	return "Unable to reach cairnwall-agent — check that the service is running and port 9443 is allowed."
}

func (a *App) handleInventory(w http.ResponseWriter, r *http.Request) {
	nodeID := nodeIDFromRequest(r)
	rpcCtx, rpcCancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer rpcCancel()
	conn, ctx, err := a.rpc.DialNode(rpcCtx, nodeID)
	if err != nil {
		_ = a.store.Queries.TouchNodeStatus(r.Context(), nodeID, "offline", "", "", "", "", "")
		writeError(w, http.StatusBadGateway, formatAgentReachError(err))
		return
	}
	defer conn.Close()
	inv, err := pb.NewAgentServiceClient(conn).GetHostInventory(ctx, &pb.GetHostInventoryRequest{})
	if err != nil {
		_ = a.store.Queries.TouchNodeStatus(r.Context(), nodeID, "offline", "", "", "", "", "")
		writeError(w, http.StatusBadGateway, formatAgentReachError(err))
		return
	}
	_ = a.store.Queries.TouchNodeStatus(r.Context(), nodeID, "online", inv.GetAgentVersion(), inv.GetHostname(), inv.GetOsName(), inv.GetArch(), inv.GetRamProfile())
	cpuPercent := 0.0
	if st, sErr := a.rpc.GetNodeState(ctx, nodeID); sErr == nil {
		cpuPercent = st.CPUPercent
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"hostname":              inv.GetHostname(),
		"os_name":               inv.GetOsName(),
		"os_version":            inv.GetOsVersion(),
		"kernel_version":        inv.GetKernelVersion(),
		"arch":                  inv.GetArch(),
		"cpu_cores":             inv.GetCpuCores(),
		"cpu_percent":           cpuPercent,
		"total_ram_bytes":       inv.GetTotalRamBytes(),
		"available_ram_bytes":   inv.GetAvailableRamBytes(),
		"ram_profile":           inv.GetRamProfile(),
		"root_disk_total_bytes": inv.GetRootDiskTotalBytes(),
		"root_disk_free_bytes":  inv.GetRootDiskFreeBytes(),
		"agent_version":         inv.GetAgentVersion(),
	})
}

func (a *App) handleDetectTools(w http.ResponseWriter, r *http.Request) {
	nodeID := nodeIDFromRequest(r)
	rpcCtx, rpcCancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer rpcCancel()
	conn, ctx, err := a.rpc.DialNode(rpcCtx, nodeID)
	if err != nil {
		_ = a.store.Queries.TouchNodeStatus(r.Context(), nodeID, "offline", "", "", "", "", "")
		writeError(w, http.StatusBadGateway, formatAgentReachError(err))
		return
	}
	defer conn.Close()
	resp, err := pb.NewProvisionServiceClient(conn).DetectTools(ctx, &pb.DetectToolsRequest{})
	if err != nil {
		_ = a.store.Queries.TouchNodeStatus(r.Context(), nodeID, "offline", "", "", "", "", "")
		writeError(w, http.StatusBadGateway, formatAgentReachError(err))
		return
	}
	agentVer := ""
	if inv, iErr := pb.NewAgentServiceClient(conn).GetHostInventory(ctx, &pb.GetHostInventoryRequest{}); iErr == nil {
		agentVer = inv.GetAgentVersion()
		_ = a.store.Queries.TouchNodeStatus(r.Context(), nodeID, "online", agentVer, inv.GetHostname(), inv.GetOsName(), inv.GetArch(), inv.GetRamProfile())
	}
	cairnwallInstalled := make([]string, 0)
	installedTools := make([]string, 0)
	stoppedDaemons := make([]string, 0)
	for _, t := range resp.GetTools() {
		if t.GetInstalled() {
			installedTools = append(installedTools, t.GetId())
			switch t.GetId() {
			case "ufw", "fail2ban", "crowdsec":
				if !t.GetServiceActive() {
					stoppedDaemons = append(stoppedDaemons, t.GetId())
				}
			}
		}
		if v, gErr := a.store.Queries.GetSetting(r.Context(), "installed_via_cairnwall:"+t.GetId()); gErr == nil && v.ValueText.String == "1" {
			cairnwallInstalled = append(cairnwallInstalled, t.GetId())
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if b, mErr := json.Marshal(installedTools); mErr == nil {
		_ = a.store.Queries.UpsertSetting(r.Context(), db.UpsertSettingParams{
			Key:       nodeSettingKey(nodeID, "installed_tools"),
			ValueText: sqlNullStr(string(b)),
			UpdatedAt: now,
		})
	}
	if b, mErr := json.Marshal(stoppedDaemons); mErr == nil {
		_ = a.store.Queries.UpsertSetting(r.Context(), db.UpsertSettingParams{
			Key:       nodeSettingKey(nodeID, "stopped_daemons"),
			ValueText: sqlNullStr(string(b)),
			UpdatedAt: now,
		})
	}
	if agentVer != "" && agentVer == version.Version {
		a.clearNodeUpgrading(nodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tools":               resp.GetTools(),
		"cairnwall_installed": cairnwallInstalled,
		"server_version":      version.Version,
		"agent_version":       agentVer,
		"agent_outdated":      agentVer != "" && agentVer != version.Version,
	})
}

func (a *App) handleUpgradeAgent(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	nodeID := nodeIDFromRequest(r)
	a.markNodeUpgrading(nodeID)
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeID)
	if err != nil {
		a.clearNodeUpgrading(nodeID)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()

	inv, err := pb.NewAgentServiceClient(conn).GetHostInventory(ctx, &pb.GetHostInventoryRequest{})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	arch := inv.GetArch()
	switch arch {
	case "x86_64", "amd64":
		arch = "amd64"
	case "aarch64", "arm64":
		arch = "arm64"
	default:
		writeError(w, http.StatusBadRequest, "unsupported host architecture: "+arch)
		return
	}

	binPath := fmt.Sprintf("/opt/cairnwall/agents/cairnwall-agent-linux-%s", arch)
	binBytes, err := os.ReadFile(binPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("bundled agent binary missing (%s): %v", binPath, err))
		return
	}
	sum := sha256.Sum256(binBytes)
	expectedSHA := hex.EncodeToString(sum[:])

	stream, err := pb.NewAgentServiceClient(conn).UpgradeAgent(ctx, &pb.UpgradeAgentRequest{
		TargetVersion:  version.Version,
		ExpectedSha256: expectedSHA,
		BinaryPayload:  binBytes,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	flusher, _ := w.(http.Flusher)
	outcome := "success"
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			// Agent restarts itself on success, which closes the socket cleanly or with EOF/unavailable.
			if strings.Contains(err.Error(), "EOF") || strings.Contains(err.Error(), "transport") {
				_, _ = fmt.Fprintln(w, "Agent service restarting with new binary...")
			} else {
				outcome = "fail"
				_, _ = fmt.Fprintf(w, "ERROR: %v\n", err)
			}
			break
		}
		if msg.GetMessage() != "" {
			_, _ = fmt.Fprintf(w, "[%s] %s\n", msg.GetStage(), msg.GetMessage())
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "agent.upgrade", version.Version, map[string]string{"arch": arch, "sha256": expectedSHA}, outcome)
}

func (a *App) handleInstallModule(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		ModuleID      string `json:"module_id"`
		AdminApproved bool   `json:"admin_approved"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()

	if active, aErr := pb.NewScanServiceClient(conn).GetActiveJobs(ctx, &pb.GetActiveJobsRequest{}); aErr == nil {
		for _, j := range active.GetJobs() {
			if strings.HasPrefix(j.GetModule(), "install:") || strings.HasPrefix(j.GetModule(), "remove:") || strings.HasPrefix(j.GetModule(), "purge:") {
				writeError(w, http.StatusConflict, "Another package operation is already running ("+j.GetModule()+")")
				return
			}
		}
	}

	stream, err := pb.NewProvisionServiceClient(conn).InstallApprovedModule(ctx, &pb.InstallApprovedModuleRequest{
		ModuleId:      body.ModuleID,
		AdminApproved: body.AdminApproved,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	flusher, _ := w.(http.Flusher)
	outcome := "success"
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			outcome = "fail"
			_, _ = fmt.Fprintf(w, "ERROR: %v\n", err)
			break
		}
		if msg.GetLine() != "" {
			_, _ = fmt.Fprintln(w, msg.GetLine())
		}
		if msg.GetErrorMessage() != "" {
			outcome = "fail"
			_, _ = fmt.Fprintf(w, "ERROR: %s\n", msg.GetErrorMessage())
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
	if outcome == "success" {
		_ = a.store.Queries.UpsertSetting(r.Context(), db.UpsertSettingParams{
			Key:       "installed_via_cairnwall:" + body.ModuleID,
			ValueText: sql.NullString{String: "1", Valid: true},
			UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		})
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "module.install", body.ModuleID, map[string]bool{"admin_approved": body.AdminApproved}, outcome)
}

func (a *App) handleUninstallModule(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		ModuleID      string `json:"module_id"`
		AdminApproved bool   `json:"admin_approved"`
		Purge         bool   `json:"purge"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if !body.AdminApproved {
		writeError(w, http.StatusForbidden, "explicit admin approval is required")
		return
	}
	if strings.Contains(body.ModuleID, ":") || body.ModuleID == "" {
		writeError(w, http.StatusBadRequest, "invalid module_id")
		return
	}
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()

	if active, aErr := pb.NewScanServiceClient(conn).GetActiveJobs(ctx, &pb.GetActiveJobsRequest{}); aErr == nil {
		for _, j := range active.GetJobs() {
			if j.GetModule() == body.ModuleID || strings.HasPrefix(j.GetModule(), "install:") || strings.HasPrefix(j.GetModule(), "remove:") || strings.HasPrefix(j.GetModule(), "purge:") {
				writeError(w, http.StatusConflict, "Cannot uninstall while "+j.GetModule()+" is running")
				return
			}
		}
	}

	prefix := "uninstall:"
	if body.Purge {
		prefix = "purge:"
	}
	stream, err := pb.NewProvisionServiceClient(conn).InstallApprovedModule(ctx, &pb.InstallApprovedModuleRequest{
		ModuleId:      prefix + body.ModuleID,
		AdminApproved: true,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	flusher, _ := w.(http.Flusher)
	outcome := "success"
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			outcome = "fail"
			_, _ = fmt.Fprintf(w, "ERROR: %v\n", err)
			break
		}
		if msg.GetLine() != "" {
			_, _ = fmt.Fprintln(w, msg.GetLine())
		}
		if msg.GetErrorMessage() != "" {
			outcome = "fail"
			_, _ = fmt.Fprintf(w, "ERROR: %s\n", msg.GetErrorMessage())
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
	if outcome == "success" {
		_ = a.store.Queries.UpsertSetting(r.Context(), db.UpsertSettingParams{
			Key:       "installed_via_cairnwall:" + body.ModuleID,
			ValueText: sql.NullString{String: "0", Valid: true},
			UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		})
		if jobRow, jErr := a.store.Queries.GetJobByModule(r.Context(), body.ModuleID); jErr == nil {
			_ = a.store.Queries.UpsertJob(r.Context(), db.UpsertJobParams{
				ID:         jobRow.ID,
				Module:     jobRow.Module,
				CronExpr:   jobRow.CronExpr,
				Enabled:    0,
				ConfigJson: jobRow.ConfigJson,
				UpdatedAt:  time.Now().UTC().Format(time.RFC3339Nano),
			})
		}
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "module.uninstall", body.ModuleID, map[string]bool{"purge": body.Purge}, outcome)
}

func (a *App) handleAuthTimeline(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewTelemetryServiceClient(conn).GetAuthTimeline(ctx, &pb.GetAuthTimelineRequest{Limit: uint32(limit)})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	type authEventDTO struct {
		Timestamp string `json:"timestamp"`
		Source    string `json:"source"`
		EventType string `json:"event_type"`
		Username  string `json:"username"`
		SourceIP  string `json:"source_ip"`
		Summary   string `json:"summary"`
	}
	events := make([]authEventDTO, 0, len(resp.GetEvents()))
	for _, e := range resp.GetEvents() {
		tsStr := ""
		if e.GetTimestamp() != nil {
			tsStr = e.GetTimestamp().AsTime().UTC().Format(time.RFC3339)
		}
		events = append(events, authEventDTO{
			Timestamp: tsStr,
			Source:    e.GetSource(),
			EventType: e.GetEventType(),
			Username:  e.GetUsername(),
			SourceIP:  e.GetSourceIp(),
			Summary:   e.GetSummary(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events":     events,
		"log_source": resp.GetLogSource(),
	})
}

func (a *App) handleListAudit(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := a.store.Queries.ListAuditLogs(r.Context(), db.ListAuditLogsParams{
		Column1: q,
		Limit:   int64(limit),
		Offset:  0,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": rows, "total": len(rows)})
}

func (a *App) handleExportAudit(w http.ResponseWriter, r *http.Request) {
	rows, err := a.store.Queries.ExportAuditLogs(r.Context(), 5000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if r.URL.Query().Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", `attachment; filename="cairnwall-audit.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"id", "created_at", "actor", "source_ip", "action", "target", "diff_json", "outcome"})
		for _, row := range rows {
			_ = cw.Write([]string{strconv.FormatInt(row.ID, 10), row.CreatedAt, row.Actor, row.SourceIp, row.Action, row.Target, row.DiffJson, row.Outcome})
		}
		cw.Flush()
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="cairnwall-audit.json"`)
	writeJSON(w, http.StatusOK, rows)
}

func (a *App) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := a.store.Queries.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (a *App) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	actor := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
		AuthType string `json:"auth_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	authType := strings.ToLower(strings.TrimSpace(body.AuthType))
	if authType == "" {
		authType = "local"
	}
	if authType != "local" && authType != "oidc" {
		writeError(w, http.StatusBadRequest, "invalid auth_type (must be local or oidc)")
		return
	}
	pwHash := "!oidc-only"
	if authType == "local" {
		var err error
		pwHash, err = auth.HashPassword(body.Password)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	created, err := a.store.Queries.CreateUser(r.Context(), db.CreateUserParams{
		ID:           uuid.NewString(),
		Username:     strings.TrimSpace(body.Username),
		PasswordHash: pwHash,
		Role:         body.Role,
		AuthType:     authType,
		CreatedAt:    now,
		UpdatedAt:    now,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), actor.Username, a.clientIP(r), "user.create", created.Username, map[string]string{"role": created.Role, "auth_type": created.AuthType}, "success")
	writeJSON(w, http.StatusCreated, map[string]string{
		"id":        created.ID,
		"username":  created.Username,
		"role":      created.Role,
		"auth_type": created.AuthType,
	})
}

func (a *App) handleOIDCConfig(w http.ResponseWriter, r *http.Request) {
	enabled, displayName := a.cfg.OIDC.PublicConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":      enabled,
		"display_name": displayName,
	})
}

func (a *App) defaultOIDCCallbackURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Host
	if fwdHost := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); fwdHost != "" {
		host = strings.Split(fwdHost, ",")[0]
	}
	return fmt.Sprintf("%s://%s/api/v1/auth/oidc/callback", scheme, strings.TrimSpace(host))
}

func (a *App) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	authURL, err := a.cfg.OIDC.BeginAuth(r.Context(), a.defaultOIDCCallbackURL(r))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func redirectOIDCError(w http.ResponseWriter, r *http.Request, msg string) {
	q := url.Values{}
	q.Set("oidc_error", msg)
	http.Redirect(w, r, "/?"+q.Encode(), http.StatusFound)
}

func (a *App) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	ip := a.clientIP(r)
	if oidcErr := strings.TrimSpace(r.URL.Query().Get("error")); oidcErr != "" {
		desc := strings.TrimSpace(r.URL.Query().Get("error_description"))
		if desc != "" {
			oidcErr = oidcErr + ": " + desc
		}
		redirectOIDCError(w, r, oidcErr)
		return
	}
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	username, err := a.cfg.OIDC.CompleteAuth(r.Context(), code, state)
	if err != nil {
		a.store.RecordAudit(r.Context(), "oidc", ip, "auth.login_oidc", "", map[string]string{"error": err.Error()}, "fail")
		redirectOIDCError(w, r, err.Error())
		return
	}
	u, err := a.store.Queries.GetUserByUsername(r.Context(), username)
	if err != nil {
		a.store.RecordAudit(r.Context(), username, ip, "auth.login_oidc", username, map[string]string{"reason": "not_provisioned"}, "fail")
		redirectOIDCError(w, r, fmt.Sprintf("User %s is not provisioned in Cairnwall", username))
		return
	}
	if u.AuthType != "oidc" {
		a.store.RecordAudit(r.Context(), u.Username, ip, "auth.login_oidc", u.Username, map[string]string{"reason": "local_account"}, "fail")
		redirectOIDCError(w, r, "Local users cannot sign in via OIDC")
		return
	}
	if err := a.createSessionCookie(w, r, u.ID); err != nil {
		redirectOIDCError(w, r, "Failed to create session")
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, ip, "auth.login_oidc", u.Username, map[string]string{"role": u.Role}, "success")
	http.Redirect(w, r, "/", http.StatusFound)
}

func (a *App) handleSPA() http.Handler {
	fileServer := http.FileServer(http.FS(a.webFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(a.webFS, p); err == nil {
			fileServer.ServeHTTP(w, r)
			return
		}
		// Fallback to index.html for client-side React Router paths.
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		fileServer.ServeHTTP(w, r2)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

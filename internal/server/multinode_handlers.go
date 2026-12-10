package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/diepeterpan/cairnwall/internal/bootstrap"
	"github.com/diepeterpan/cairnwall/internal/crypto"
	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"github.com/diepeterpan/cairnwall/internal/store/db"
	"github.com/diepeterpan/cairnwall/internal/version"
	"github.com/google/uuid"
	"google.golang.org/grpc"
)

func (a *App) handshakeRemoteWithRetry(ctx context.Context, addr, tok string) (*pb.HandshakeResponse, error) {
	var lastErr error
	for i := 0; i < 10; i++ {
		hs, err := a.rpc.HandshakeRemoteWithToken(ctx, addr, tok, version.Version)
		if err == nil {
			return hs, nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return nil, lastErr
}

func nodeIDFromRequest(r *http.Request) string {
	if id := strings.TrimSpace(r.Header.Get("X-Cairnwall-Node")); id != "" {
		return id
	}
	if id := strings.TrimSpace(r.URL.Query().Get("node_id")); id != "" {
		return id
	}
	return "local"
}

func nodeSettingKey(nodeID, key string) string {
	if nodeID == "" || nodeID == "local" {
		return key
	}
	return "node:" + nodeID + ":" + key
}

func (a *App) registerMultiNodeRoutes(mux *http.ServeMux) {
	mux.Handle("POST /api/v1/setup/hub-only", a.requireRole("admin", http.HandlerFunc(a.handleSetupHubOnly)))

	mux.Handle("GET /api/v1/nodes", a.requireRole("viewer", http.HandlerFunc(a.handleListNodes)))
	mux.Handle("POST /api/v1/nodes/ssh/fingerprint", a.requireRole("admin", http.HandlerFunc(a.handleBootstrapFingerprint)))
	mux.Handle("POST /api/v1/nodes/ssh", a.requireRole("admin", http.HandlerFunc(a.handlePairRemoteNodeSSH)))
	mux.Handle("POST /api/v1/nodes/enroll", a.requireRole("admin", http.HandlerFunc(a.handleCreateNodeEnrollment)))
	mux.Handle("POST /api/v1/nodes/{id}/test", a.requireRole("operator", http.HandlerFunc(a.handleTestNode)))
	mux.Handle("POST /api/v1/nodes/{id}/renew-cert", a.requireRole("admin", http.HandlerFunc(a.handleRenewNodeCert)))
	mux.Handle("DELETE /api/v1/nodes/{id}", a.requireRole("admin", http.HandlerFunc(a.handleUnenrollNode)))

	// Single-use token-gated remote enrollment endpoints (15-min TTL)
	mux.HandleFunc("GET /api/v1/nodes/enroll/{token}/script", a.handleNodeEnrollScript)
	mux.HandleFunc("GET /api/v1/nodes/enroll/{token}/binary/{arch}", a.handleNodeEnrollBinary)
	mux.HandleFunc("POST /api/v1/nodes/enroll/{token}/complete", a.handleNodeEnrollComplete)
}

func (a *App) isHubOnly(ctx context.Context) bool {
	s, err := a.store.Queries.GetSetting(ctx, "hub_only")
	return err == nil && s.ValueText.Valid && s.ValueText.String == "true"
}

func (a *App) handleRenewNodeCert(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	nodeID := r.PathValue("id")
	n, err := a.store.Queries.GetNode(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}
	if n.Kind == "local" {
		writeError(w, http.StatusBadRequest, "local socket node does not use an mTLS certificate")
		return
	}
	ca, err := a.rpc.EnsureInternalCA(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	host := strings.Split(n.Address, ":")[0]
	nodeCert, nodeKey, expiresAt, err := crypto.IssueNodeCert(ca.CACertPEM, ca.CAKeyPEM, nodeID, host)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewAgentServiceClient(conn).RotateNodeCert(ctx, &pb.RotateNodeCertRequest{
		CaCertPem:   ca.CACertPEM,
		NodeCertPem: nodeCert,
		NodeKeyPem:  nodeKey,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if !resp.GetSuccess() {
		writeError(w, http.StatusInternalServerError, resp.GetMessage())
		return
	}
	_ = a.store.Queries.UpdateNodeCertExpiry(r.Context(), nodeID, expiresAt.UTC().Format(time.RFC3339Nano))
	_ = a.scheduler.SyncMaintenanceFindings(r.Context(), nodeID)
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "node.renew_cert", nodeID, map[string]string{"expires_at": expiresAt.UTC().Format(time.RFC3339)}, "success")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": resp.GetMessage(), "cert_expires_at": expiresAt.UTC().Format(time.RFC3339Nano)})
}

func (a *App) handleSetupHubOnly(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err := a.store.Queries.UpsertSetting(r.Context(), db.UpsertSettingParams{
		Key:       "hub_only",
		ValueText: sqlNullStr("true"),
		UpdatedAt: now,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "setup.hub_only", "hub", nil, "success")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "hub_only": true})
}

func (a *App) computeNodePosture(ctx context.Context, n db.Node) string {
	if n.Status == "offline" {
		return "red"
	}
	hasAmber := false
	for _, st := range []string{"open", "acknowledged"} {
		if findings, err := a.store.Queries.ListFindingsByNode(ctx, n.ID, st, 200); err == nil {
			for _, f := range findings {
				if f.Module == "lynis" && f.Severity == "low" {
					continue
				}
				if f.Severity == "critical" || f.Severity == "high" {
					return "red"
				}
				if f.Severity == "medium" || f.Severity == "low" {
					hasAmber = true
				}
			}
		}
	}
	if runs, err := a.store.Queries.ListJobRunsByNode(ctx, n.ID, 50); err == nil {
		scanModules := map[string]bool{
			"yara":         true,
			"rkhunter":     true,
			"clamav":       true,
			"aide":         true,
			"lynis":        true,
			"port_audit":   true,
			"docker_audit": true,
			"trivy":        true,
		}
		seen := map[string]bool{}
		for _, r := range runs {
			if !scanModules[r.Module] || seen[r.Module] {
				continue
			}
			seen[r.Module] = true
			isRetrying := (r.Status == "failed" && r.TriggerType == "scheduled" && r.NextRetryAt != "" && r.RetryAttempt < r.MaxRetries) ||
				((r.Status == "running" || r.Status == "queued") && r.RetryAttempt > 0)
			if isRetrying {
				hasAmber = true
				continue
			}
			if r.Status == "failed" {
				return "red"
			}
		}
	}
	if s, err := a.store.Queries.GetSetting(ctx, nodeSettingKey(n.ID, "stopped_daemons")); err == nil && s.ValueText.Valid && s.ValueText.String != "" {
		var stopped []string
		if json.Unmarshal([]byte(s.ValueText.String), &stopped) == nil && len(stopped) > 0 {
			return "red"
		}
	}
	if hasAmber {
		return "amber"
	}

	var installedSet map[string]bool
	if s, err := a.store.Queries.GetSetting(ctx, nodeSettingKey(n.ID, "installed_tools")); err == nil && s.ValueText.Valid && s.ValueText.String != "" {
		var list []string
		if json.Unmarshal([]byte(s.ValueText.String), &list) == nil {
			installedSet = make(map[string]bool, len(list))
			for _, id := range list {
				installedSet[id] = true
			}
		}
	}

	if installedSet != nil {
		if jobs, err := a.store.Queries.ListJobsByNode(ctx, n.ID); err == nil {
			for _, j := range jobs {
				if j.Module != "port_audit" && installedSet[j.Module] && j.Enabled == 0 {
					return "amber"
				}
			}
		}
		for _, mod := range []string{"aide", "rkhunter"} {
			if !installedSet[mod] {
				continue
			}
			if s, err := a.store.Queries.GetSetting(ctx, nodeSettingKey(n.ID, "last_baseline_at:"+mod)); err != nil || !s.ValueText.Valid || s.ValueText.String == "" {
				return "amber"
			}
		}
	}
	return "green"
}

func (a *App) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := a.store.Queries.ListNodes(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if nodes == nil {
		nodes = []db.Node{}
	}
	type nodeItem struct {
		db.Node
		ActiveModule string `json:"active_module,omitempty"`
	}
	out := make([]nodeItem, len(nodes))
	var wg sync.WaitGroup
	for i := range nodes {
		nodes[i].Posture = a.computeNodePosture(r.Context(), nodes[i])
		out[i] = nodeItem{Node: nodes[i]}
		if a.isNodeUpgrading(nodes[i].ID) {
			out[i].ActiveModule = "upgrade"
			continue
		}
		if nodes[i].Status != "offline" {
			wg.Add(1)
			go func(idx int, nodeID string) {
				defer wg.Done()
				rpcCtx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
				defer cancel()
				if conn, dCtx, dErr := a.rpc.DialNode(rpcCtx, nodeID); dErr == nil {
					defer conn.Close()
					if aj, aErr := pb.NewScanServiceClient(conn).GetActiveJobs(dCtx, &pb.GetActiveJobsRequest{}); aErr == nil && len(aj.GetJobs()) > 0 {
						out[idx].ActiveModule = aj.GetJobs()[0].GetModule()
						return
					}
				}
				if runs, rErr := a.store.Queries.ListJobRunsByNode(r.Context(), nodeID, 10); rErr == nil {
					for _, run := range runs {
						if run.Module != "port_audit" && (run.Status == "running" || run.Status == "queued") {
							out[idx].ActiveModule = run.Module
							break
						}
					}
				}
			}(i, nodes[i].ID)
		}
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":    out,
		"hub_only": a.isHubOnly(r.Context()),
	})
}

func (a *App) handlePairRemoteNodeSSH(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		Name                string `json:"name"`
		Host                string `json:"host"`
		SSHPort             int    `json:"ssh_port"`
		AgentPort           int    `json:"agent_port"`
		Username            string `json:"username"`
		Password            string `json:"password"`
		PrivateKey          string `json:"private_key"`
		KeyPassphrase       string `json:"key_passphrase"`
		SudoPassword        string `json:"sudo_password"`
		ExpectedFingerprint string `json:"expected_fingerprint"`
		OpenUFW             *bool  `json:"open_ufw"`
		HubAllowFrom        string `json:"hub_allow_from"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	body.Host = strings.TrimSpace(body.Host)
	if body.Host == "" {
		writeError(w, http.StatusBadRequest, "host is required")
		return
	}
	if body.SSHPort <= 0 || body.SSHPort > 65535 {
		body.SSHPort = 22
	}
	if body.AgentPort <= 0 || body.AgentPort > 65535 {
		body.AgentPort = 9443
	}
	openUFW := true
	if body.OpenUFW != nil {
		openUFW = *body.OpenUFW
	}

	nodeID := "node-" + uuid.NewString()[:8]
	tok, err := crypto.RandomTokenHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ca, err := a.rpc.EnsureInternalCA(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	nodeCert, nodeKey, expiresAt, err := crypto.IssueNodeCert(ca.CACertPEM, ca.CAKeyPEM, nodeID, body.Host)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	opts := &bootstrap.SSHOptions{
		Host:                body.Host,
		Port:                body.SSHPort,
		Username:            body.Username,
		Password:            body.Password,
		KeyPassphrase:       body.KeyPassphrase,
		SudoPassword:        body.SudoPassword,
		PrivateKey:          body.PrivateKey,
		ExpectedFingerprint: body.ExpectedFingerprint,
		AgentsDir:           a.cfg.AgentsDir,
		SocketPath:          "",
		BootstrapToken:      tok,
		ListenMTLS:          fmt.Sprintf("0.0.0.0:%d", body.AgentPort),
		CACertPEM:           ca.CACertPEM,
		NodeCertPEM:         nodeCert,
		NodeKeyPEM:          nodeKey,
		OpenUFW:             openUFW,
		HubAllowFrom:        body.HubAllowFrom,
	}
	if err := bootstrap.InstallAgentOverSSH(opts); err != nil {
		a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "node.pair_ssh", body.Host, map[string]string{"err": err.Error()}, "fail")
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	addr := net.JoinHostPort(body.Host, fmt.Sprintf("%d", body.AgentPort))
	hs, err := a.handshakeRemoteWithRetry(r.Context(), addr, tok)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("agent deployed, but mTLS handshake to %s failed: %v", addr, err))
		return
	}

	encTok, err := a.cipher.Encrypt([]byte(tok))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	displayName := strings.TrimSpace(body.Name)
	if displayName == "" {
		displayName = hs.GetHostname()
	}
	if displayName == "" {
		displayName = body.Host
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	node := db.Node{
		ID:            nodeID,
		Name:          displayName,
		Kind:          "remote",
		Address:       addr,
		TokenEnc:      encTok,
		CertPEM:       string(nodeCert),
		CertExpiresAt: expiresAt.Format(time.RFC3339),
		Hostname:      hs.GetHostname(),
		OSName:        hs.GetOsId(),
		Arch:          hs.GetArch(),
		AgentVersion:  hs.GetAgentVersion(),
		Status:        "online",
		PairedAt:      now,
		LastSeenAt:    now,
	}
	if err := a.store.Queries.UpsertNode(r.Context(), node); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.store.Queries.SeedDefaultJobsForNode(r.Context(), nodeID)
	_ = a.scheduler.SyncNodeState(r.Context(), nodeID)
	a.scheduler.Reload(r.Context())
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "node.pair_ssh", nodeID, map[string]string{"address": addr, "hostname": hs.GetHostname()}, "success")
	writeJSON(w, http.StatusOK, map[string]any{"node": node, "message": fmt.Sprintf("Paired remote node %s (%s)", displayName, addr)})
}

type pendingEnrollment struct {
	NodeID       string `json:"node_id"`
	Name         string `json:"name"`
	Host         string `json:"host"`
	AgentPort    int    `json:"agent_port"`
	Token        string `json:"token"`
	NodeCertPEM  string `json:"node_cert_pem"`
	NodeKeyPEM   string `json:"node_key_pem"`
	CACertPEM    string `json:"ca_cert_pem"`
	ExpiresAt    string `json:"expires_at"`
	CertExpiry   string `json:"cert_expiry"`
	OpenUFW      bool   `json:"open_ufw"`
	HubAllowFrom string `json:"hub_allow_from"`
}

func (a *App) handleCreateNodeEnrollment(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		Name         string `json:"name"`
		Host         string `json:"host"`
		AgentPort    int    `json:"agent_port"`
		OpenUFW      *bool  `json:"open_ufw"`
		HubAllowFrom string `json:"hub_allow_from"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	body.Host = strings.TrimSpace(body.Host)
	if body.Host == "" {
		writeError(w, http.StatusBadRequest, "host (IP or DNS reachable from Hub) is required")
		return
	}
	if body.AgentPort <= 0 || body.AgentPort > 65535 {
		body.AgentPort = 9443
	}
	openUFW := true
	if body.OpenUFW != nil {
		openUFW = *body.OpenUFW
	}

	enrollTok, err := crypto.RandomTokenHex(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	agentTok, err := crypto.RandomTokenHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	nodeID := "node-" + uuid.NewString()[:8]
	ca, err := a.rpc.EnsureInternalCA(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	nodeCert, nodeKey, certExp, err := crypto.IssueNodeCert(ca.CACertPEM, ca.CAKeyPEM, nodeID, body.Host)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	expiresAt := time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339)
	pe := pendingEnrollment{
		NodeID:       nodeID,
		Name:         strings.TrimSpace(body.Name),
		Host:         body.Host,
		AgentPort:    body.AgentPort,
		Token:        agentTok,
		NodeCertPEM:  string(nodeCert),
		NodeKeyPEM:   string(nodeKey),
		CACertPEM:    string(ca.CACertPEM),
		ExpiresAt:    expiresAt,
		CertExpiry:   certExp.Format(time.RFC3339),
		OpenUFW:      openUFW,
		HubAllowFrom: strings.TrimSpace(body.HubAllowFrom),
	}
	raw, _ := json.Marshal(pe)
	enc, err := a.cipher.Encrypt(raw)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := a.store.Queries.UpsertSetting(r.Context(), db.UpsertSettingParams{
		Key:       "enroll:" + enrollTok,
		ValueEnc: enc,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	scheme := "https"
	if r.TLS == nil && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "http") {
		scheme = "http"
	}
	cmd := fmt.Sprintf("curl -fsSLk %q | sudo bash", fmt.Sprintf("%s://%s/api/v1/nodes/enroll/%s/script", scheme, r.Host, enrollTok))
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "node.enroll_token", nodeID, map[string]string{"host": body.Host}, "success")
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      enrollTok,
		"expires_at": expiresAt,
		"command":    cmd,
	})
}

func (a *App) loadEnrollment(ctx context.Context, tok string) (*pendingEnrollment, error) {
	s, err := a.store.Queries.GetSetting(ctx, "enroll:"+strings.TrimSpace(tok))
	if err != nil || len(s.ValueEnc) == 0 {
		return nil, fmt.Errorf("enrollment token not found or already used")
	}
	raw, err := a.cipher.Decrypt(s.ValueEnc)
	if err != nil {
		return nil, err
	}
	var pe pendingEnrollment
	if err := json.Unmarshal(raw, &pe); err != nil {
		return nil, err
	}
	if exp, err := time.Parse(time.RFC3339, pe.ExpiresAt); err == nil && time.Now().UTC().After(exp) {
		return nil, fmt.Errorf("enrollment token expired")
	}
	return &pe, nil
}

func (a *App) handleNodeEnrollScript(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	pe, err := a.loadEnrollment(r.Context(), tok)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	scheme := "https"
	if r.TLS == nil && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "http") {
		scheme = "http"
	}
	baseURL := fmt.Sprintf("%s://%s/api/v1/nodes/enroll/%s", scheme, r.Host, tok)
	ufwBlock := ""
	if pe.OpenUFW {
		if pe.HubAllowFrom != "" && pe.HubAllowFrom != "any" {
			ufwBlock = fmt.Sprintf(`if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow proto tcp from %s to any port %d comment 'Cairnwall Hub mTLS' || true
fi`, pe.HubAllowFrom, pe.AgentPort)
		} else {
			ufwBlock = fmt.Sprintf(`if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow %d/tcp comment 'Cairnwall Hub mTLS' || true
fi`, pe.AgentPort)
		}
	}
	script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "Unsupported arch: $ARCH_RAW" >&2; exit 1 ;;
esac
mkdir -p /etc/cairnwall /usr/local/bin
curl -fsSLk "%s/binary/${GOARCH}" -o /tmp/cairnwall-agent.new
install -m 0755 /tmp/cairnwall-agent.new /usr/local/bin/cairnwall-agent
rm -f /tmp/cairnwall-agent.new
cat <<'EOF' > /etc/cairnwall/ca.crt
%sEOF
chmod 0644 /etc/cairnwall/ca.crt
cat <<'EOF' > /etc/cairnwall/agent.crt
%sEOF
chmod 0600 /etc/cairnwall/agent.crt
cat <<'EOF' > /etc/cairnwall/agent.key
%sEOF
chmod 0600 /etc/cairnwall/agent.key
printf '%%s\n' '%s' > /etc/cairnwall/agent.token
chmod 0600 /etc/cairnwall/agent.token
cat <<'EOF' > /etc/systemd/system/cairnwall-agent.service
[Unit]
Description=Cairnwall Host Security Agent
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/cairnwall-agent --socket "" --listen-mtls "0.0.0.0:%d" --tls-ca /etc/cairnwall/ca.crt --tls-cert /etc/cairnwall/agent.crt --tls-key /etc/cairnwall/agent.key --token-file /etc/cairnwall/agent.token
Restart=always
RestartSec=3
NoNewPrivileges=no

[Install]
WantedBy=multi-user.target
EOF
%s
systemctl daemon-reload
systemctl enable cairnwall-agent.service
systemctl restart cairnwall-agent.service
sleep 1
curl -fsSLk -X POST "%s/complete"
echo ""
echo "Cairnwall remote agent enrolled and connected!"
`, baseURL, pe.CACertPEM, pe.NodeCertPEM, pe.NodeKeyPEM, pe.Token, pe.AgentPort, ufwBlock, baseURL)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(script))
}

func (a *App) handleNodeEnrollBinary(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	if _, err := a.loadEnrollment(r.Context(), tok); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	arch := r.PathValue("arch")
	if arch != "amd64" && arch != "arm64" {
		writeError(w, http.StatusBadRequest, "unsupported arch")
		return
	}
	b, err := os.ReadFile(filepath.Join(a.cfg.AgentsDir, "cairnwall-agent-linux-"+arch))
	if err != nil {
		writeError(w, http.StatusNotFound, "agent binary not found")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(b)
}

func (a *App) handleNodeEnrollComplete(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	pe, err := a.loadEnrollment(r.Context(), tok)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	addr := net.JoinHostPort(pe.Host, fmt.Sprintf("%d", pe.AgentPort))
	hs, err := a.handshakeRemoteWithRetry(r.Context(), addr, pe.Token)
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("mTLS handshake to %s failed: %v", addr, err))
		return
	}
	encTok, err := a.cipher.Encrypt([]byte(pe.Token))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	displayName := pe.Name
	if displayName == "" {
		displayName = hs.GetHostname()
	}
	if displayName == "" {
		displayName = pe.Host
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	node := db.Node{
		ID:            pe.NodeID,
		Name:          displayName,
		Kind:          "remote",
		Address:       addr,
		TokenEnc:      encTok,
		CertPEM:       pe.NodeCertPEM,
		CertExpiresAt: pe.CertExpiry,
		Hostname:      hs.GetHostname(),
		OSName:        hs.GetOsId(),
		Arch:          hs.GetArch(),
		AgentVersion:  hs.GetAgentVersion(),
		Status:        "online",
		PairedAt:      now,
		LastSeenAt:    now,
	}
	if err := a.store.Queries.UpsertNode(r.Context(), node); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Consume single-use token.
	_ = a.store.Queries.UpsertSetting(r.Context(), db.UpsertSettingParams{
		Key:       "enroll:" + tok,
		ValueEnc: nil,
		UpdatedAt: now,
	})
	a.store.Queries.SeedDefaultJobsForNode(r.Context(), pe.NodeID)
	_ = a.scheduler.SyncNodeState(r.Context(), pe.NodeID)
	a.scheduler.Reload(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node_id": pe.NodeID})
}

func (a *App) fetchNodeInventory(ctx context.Context, conn *grpc.ClientConn) (struct{ Hostname, OS, Arch, Ver string }, error) {
	inv, err := pb.NewAgentServiceClient(conn).GetHostInventory(ctx, &pb.GetHostInventoryRequest{})
	if err != nil {
		return struct{ Hostname, OS, Arch, Ver string }{}, err
	}
	return struct{ Hostname, OS, Arch, Ver string }{
		Hostname: inv.GetHostname(),
		OS:       inv.GetOsName(),
		Arch:     inv.GetArch(),
		Ver:      inv.GetAgentVersion(),
	}, nil
}

func (a *App) handleTestNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	start := time.Now()
	conn, ctx, err := a.rpc.DialNode(r.Context(), id)
	if err != nil {
		_ = a.store.Queries.TouchNodeStatus(r.Context(), id, "offline", "", "", "", "", "")
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	node, _ := a.store.Queries.GetNode(r.Context(), id)
	tokBytes, _ := a.cipher.Decrypt(node.TokenEnc)
	hs, err := func() (*struct {
		Hostname, OS, Arch, Ver string
	}, error) {
		inv, iErr := a.fetchNodeInventory(ctx, conn)
		if iErr != nil {
			return nil, iErr
		}
		return &struct{ Hostname, OS, Arch, Ver string }{
			Hostname: inv.Hostname, OS: inv.OS, Arch: inv.Arch, Ver: inv.Ver,
		}, nil
	}()
	_ = tokBytes
	if err != nil {
		_ = a.store.Queries.TouchNodeStatus(r.Context(), id, "offline", "", "", "", "", "")
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	_ = a.store.Queries.TouchNodeStatus(r.Context(), id, "online", hs.Ver, hs.Hostname, hs.OS, hs.Arch, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"latency_ms":    time.Since(start).Milliseconds(),
		"agent_version": hs.Ver,
		"hostname":      hs.Hostname,
	})
}

func (a *App) handleUnenrollNode(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing node id")
		return
	}
	force := r.URL.Query().Get("force") == "true"
	if err := a.rpc.UnenrollNode(r.Context(), id, id != "local"); err != nil && !force {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("agent un-enroll failed (pass ?force=true to remove from Hub anyway): %v", err))
		return
	}
	if err := a.store.Queries.DeleteNodeData(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.scheduler.Reload(r.Context())
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "node.unenroll", id, map[string]bool{"force": force}, "success")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

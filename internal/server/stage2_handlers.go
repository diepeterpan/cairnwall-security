package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/diepeterpan/cairnwall/internal/adapters"
	"github.com/diepeterpan/cairnwall/internal/agent"
	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"github.com/diepeterpan/cairnwall/internal/scheduler"
	"github.com/diepeterpan/cairnwall/internal/store/db"
	"github.com/google/uuid"
)

func (a *App) registerStage2Routes(mux *http.ServeMux) {
	// Firewall Ownership & Rules (with 60s rollback)
	mux.Handle("GET /api/v1/firewall/config", a.requireRole("viewer", http.HandlerFunc(a.handleGetFirewallConfig)))
	mux.Handle("POST /api/v1/firewall/apply", a.requireRole("admin", http.HandlerFunc(a.handleApplyFirewall)))
	mux.Handle("POST /api/v1/firewall/confirm", a.requireRole("admin", http.HandlerFunc(a.handleConfirmFirewall)))
	mux.Handle("POST /api/v1/firewall/exception", a.requireRole("admin", http.HandlerFunc(a.handleAcceptFirewallRisk)))
	mux.Handle("DELETE /api/v1/firewall/exception/{id}", a.requireRole("admin", http.HandlerFunc(a.handleRevokeFirewallRisk)))

	// Quarantine Vault
	mux.Handle("GET /api/v1/quarantine", a.requireRole("viewer", http.HandlerFunc(a.handleListQuarantine)))
	mux.Handle("POST /api/v1/quarantine", a.requireRole("operator", http.HandlerFunc(a.handleQuarantineFile)))
	mux.Handle("POST /api/v1/quarantine/{id}/restore", a.requireRole("admin", http.HandlerFunc(a.handleRestoreQuarantine)))
	mux.Handle("DELETE /api/v1/quarantine/{id}", a.requireRole("admin", http.HandlerFunc(a.handleDeleteQuarantine)))

	// Hardening (Lynis + Safe 1-Click Fixes)
	mux.Handle("GET /api/v1/hardening", a.requireRole("viewer", http.HandlerFunc(a.handleGetHardening)))
	mux.Handle("POST /api/v1/hardening/fix", a.requireRole("admin", http.HandlerFunc(a.handleApplyHardeningFix)))
	mux.Handle("POST /api/v1/hardening/confirm", a.requireRole("admin", http.HandlerFunc(a.handleConfirmHardening)))
	mux.Handle("POST /api/v1/hardening/exception", a.requireRole("admin", http.HandlerFunc(a.handleAcceptHardeningRisk)))
	mux.Handle("DELETE /api/v1/hardening/exception/{id}", a.requireRole("admin", http.HandlerFunc(a.handleRevokeHardeningRisk)))

	// AIDE Baseline, ClamAV Signatures & Container Security
	mux.Handle("POST /api/v1/scans/aide/baseline", a.requireRole("operator", http.HandlerFunc(a.handleAcceptAideBaseline)))
	mux.Handle("POST /api/v1/scans/clamav/freshclam", a.requireRole("operator", http.HandlerFunc(a.handleUpdateClamAVSignatures)))
	mux.Handle("POST /api/v1/scans/trivy/update-db", a.requireRole("operator", http.HandlerFunc(a.handleUpdateTrivyDB)))
	mux.Handle("GET /api/v1/containers", a.requireRole("viewer", http.HandlerFunc(a.handleGetContainerSecurity)))
	mux.Handle("POST /api/v1/containers/check-updates", a.requireRole("operator", http.HandlerFunc(a.handleCheckContainerUpdates)))
	mux.Handle("POST /api/v1/ids/crowdsec/hub/update", a.requireRole("operator", http.HandlerFunc(a.handleUpdateCrowdSecHub)))
	mux.Handle("POST /api/v1/hardening/os-upgrade", a.requireRole("admin", http.HandlerFunc(a.handleApplyOSUpdates)))
	mux.Handle("POST /api/v1/agent/reboot", a.requireRole("admin", http.HandlerFunc(a.handleRebootHost)))

	// CrowdSec IDS
	mux.Handle("GET /api/v1/ids/crowdsec", a.requireRole("viewer", http.HandlerFunc(a.handleGetCrowdSec)))
	mux.Handle("POST /api/v1/ids/crowdsec/service", a.requireRole("admin", a.handleControlCrowdSecUnit("crowdsec", "crowdsec.service")))
	mux.Handle("POST /api/v1/ids/crowdsec/bouncer/service", a.requireRole("admin", a.handleControlCrowdSecUnit("crowdsec-firewall-bouncer", "crowdsec.bouncer.service")))
	mux.Handle("POST /api/v1/ids/crowdsec/ban", a.requireRole("operator", http.HandlerFunc(a.handleCrowdSecBan)))
	mux.Handle("POST /api/v1/ids/crowdsec/unban", a.requireRole("operator", http.HandlerFunc(a.handleCrowdSecUnban)))
	mux.Handle("POST /api/v1/ids/crowdsec/lapi", a.requireRole("admin", http.HandlerFunc(a.handleSetCrowdSecLAPI)))
	mux.Handle("POST /api/v1/ids/crowdsec/bouncers", a.requireRole("admin", http.HandlerFunc(a.handleAddCrowdSecBouncer)))
	mux.Handle("DELETE /api/v1/ids/crowdsec/bouncers/{name}", a.requireRole("admin", http.HandlerFunc(a.handleDeleteCrowdSecBouncer)))

	// Per-Tool Resource Priority
	mux.Handle("POST /api/v1/jobs/{module}/priority", a.requireRole("admin", http.HandlerFunc(a.handleUpdateJobPriority)))
}

func (a *App) handleGetFirewallConfig(w http.ResponseWriter, r *http.Request) {
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewFirewallAuditServiceClient(conn).GetFirewallConfig(ctx, &pb.GetFirewallConfigRequest{})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if st, err := a.store.Queries.GetFirewallState(r.Context()); err == nil && st.OwnershipMode != "" {
		resp.OwnershipMode = st.OwnershipMode
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleApplyFirewall(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		OwnershipMode      string             `json:"ownership_mode"`
		DockerUserEnforced bool               `json:"docker_user_enforced"`
		Rules              []*pb.FirewallRule `json:"rules"`
		WebPort            uint32             `json:"web_port"`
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
	resp, err := pb.NewFirewallAuditServiceClient(conn).ApplyFirewallRuleset(ctx, &pb.ApplyFirewallRulesetRequest{
		OwnershipMode:      body.OwnershipMode,
		DockerUserEnforced: body.DockerUserEnforced,
		Rules:              body.Rules,
		WebPort:            body.WebPort,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if !resp.GetSuccess() {
		a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "firewall.apply", body.OwnershipMode, map[string]string{"err": resp.GetMessage()}, "fail")
		writeError(w, http.StatusBadRequest, resp.GetMessage())
		return
	}
	rulesBytes, _ := json.Marshal(body.Rules)
	var du int64
	if body.DockerUserEnforced {
		du = 1
	}
	_ = a.store.Queries.UpsertFirewallState(r.Context(), db.UpsertFirewallStateParams{
		OwnershipMode:      body.OwnershipMode,
		DockerUserEnforced: du,
		RulesJson:          string(rulesBytes),
		UpdatedAt:          time.Now().UTC().Format(time.RFC3339Nano),
	})
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "firewall.apply", body.OwnershipMode, body, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleConfirmFirewall(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewFirewallAuditServiceClient(conn).ConfirmFirewallRuleset(ctx, &pb.ConfirmFirewallRulesetRequest{})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "firewall.confirm", "ruleset", nil, "success")
	writeJSON(w, http.StatusOK, resp)
}

func parseQuarantineSourceTool(reason string) (tool, cleanReason string) {
	lower := strings.ToLower(strings.TrimSpace(reason))
	for _, t := range []string{"clamav", "yara", "rkhunter", "aide", "manual"} {
		prefix := "[" + t + "]"
		if strings.HasPrefix(lower, prefix) {
			return t, strings.TrimSpace(reason[len(prefix):])
		}
	}
	switch {
	case strings.Contains(lower, "clamav"):
		return "clamav", reason
	case strings.Contains(lower, "yara"):
		return "yara", reason
	case strings.Contains(lower, "rkhunter"):
		return "rkhunter", reason
	case strings.Contains(lower, "aide"):
		return "aide", reason
	default:
		return "manual", reason
	}
}

func (a *App) handleListQuarantine(w http.ResponseWriter, r *http.Request) {
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewQuarantineServiceClient(conn).ListQuarantine(ctx, &pb.ListQuarantineRequest{})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	type quarantineDTO struct {
		ID            string `json:"id"`
		OriginalPath  string `json:"original_path"`
		VaultPath     string `json:"vault_path"`
		SHA256        string `json:"sha256"`
		SizeBytes     uint64 `json:"size_bytes"`
		Reason        string `json:"reason"`
		SourceTool    string `json:"source_tool"`
		QuarantinedAt string `json:"quarantined_at"`
	}
	items := make([]quarantineDTO, 0, len(resp.GetItems()))
	for _, it := range resp.GetItems() {
		tool, clean := parseQuarantineSourceTool(it.GetReason())
		items = append(items, quarantineDTO{
			ID:            it.GetId(),
			OriginalPath:  it.GetOriginalPath(),
			VaultPath:     it.GetVaultPath(),
			SHA256:        it.GetSha256(),
			SizeBytes:     it.GetSizeBytes(),
			Reason:        clean,
			SourceTool:    tool,
			QuarantinedAt: it.GetQuarantinedAt(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *App) handleQuarantineFile(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		Path       string `json:"path"`
		Reason     string `json:"reason"`
		SourceTool string `json:"source_tool"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if st := strings.ToLower(strings.TrimSpace(body.SourceTool)); st != "" && !strings.HasPrefix(reason, "[") {
		reason = "[" + st + "] " + reason
	}
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewQuarantineServiceClient(conn).QuarantineFile(ctx, &pb.QuarantineFileRequest{Path: body.Path, Reason: reason})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "quarantine.add", body.Path, body, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleRestoreQuarantine(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	id := r.PathValue("id")
	var body struct {
		Allowlist    bool   `json:"allowlist"`
		OriginalPath string `json:"original_path"`
		SourceTool   string `json:"source_tool"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewQuarantineServiceClient(conn).RestoreQuarantineFile(ctx, &pb.RestoreQuarantineFileRequest{Id: id})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if resp.GetSuccess() && body.Allowlist && strings.TrimSpace(body.OriginalPath) != "" {
		a.appendExcludePath(r.Context(), nodeIDFromRequest(r), body.SourceTool, strings.TrimSpace(body.OriginalPath))
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "quarantine.restore", id, body, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) appendExcludePath(ctx context.Context, nodeID, mod, path string) {
	switch mod {
	case "clamav":
		cfg := adapters.ClamAVPresets["balanced"]
		if mc, err := a.store.Queries.GetModuleConfigByNode(ctx, nodeID, "clamav"); err == nil {
			cfg = adapters.ParseClamAVConfig(mc.CustomJson)
		}
		for _, p := range cfg.ExcludePaths {
			if p == path {
				return
			}
		}
		cfg.Preset = "custom"
		cfg.ExcludePaths = append(cfg.ExcludePaths, path)
		b, _ := json.Marshal(cfg)
		_ = a.store.Queries.UpsertModuleConfigByNode(ctx, nodeID, "clamav", "custom", string(b), time.Now().UTC().Format(time.RFC3339Nano))
	case "yara":
		cfg := adapters.YARAPresets["balanced"]
		if mc, err := a.store.Queries.GetModuleConfigByNode(ctx, nodeID, "yara"); err == nil {
			cfg = adapters.ParseYARAConfig(mc.CustomJson)
		}
		for _, p := range cfg.ExcludePaths {
			if p == path {
				return
			}
		}
		cfg.Preset = "custom"
		cfg.ExcludePaths = append(cfg.ExcludePaths, path)
		b, _ := json.Marshal(cfg)
		_ = a.store.Queries.UpsertModuleConfigByNode(ctx, nodeID, "yara", "custom", string(b), time.Now().UTC().Format(time.RFC3339Nano))
	}
}

func (a *App) handleDeleteQuarantine(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	id := r.PathValue("id")
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewQuarantineServiceClient(conn).DeleteQuarantineFile(ctx, &pb.DeleteQuarantineFileRequest{Id: id})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "quarantine.delete", id, nil, "success")
	writeJSON(w, http.StatusOK, resp)
}

type riskException struct {
	Reason     string `json:"reason"`
	AcceptedBy string `json:"accepted_by"`
	AcceptedAt string `json:"accepted_at"`
	ExpiresAt  string `json:"expires_at,omitempty"`
}

func (a *App) loadActiveRiskException(ctx context.Context, prefix, id string, now time.Time) (riskException, bool) {
	s, gErr := a.store.Queries.GetSetting(ctx, prefix+id)
	if gErr != nil || s.ValueText.String == "" {
		return riskException{}, false
	}
	var ex riskException
	if json.Unmarshal([]byte(s.ValueText.String), &ex) != nil || ex.Reason == "" {
		return riskException{}, false
	}
	if ex.ExpiresAt != "" {
		if expT, pErr := time.Parse(time.RFC3339, ex.ExpiresAt); pErr == nil && now.After(expT) {
			return riskException{}, false
		}
	}
	return ex, true
}

func (a *App) saveRiskException(r *http.Request, u authedUser, prefix, auditAction, id, reason string, expiresDays int) (riskException, error) {
	now := time.Now().UTC()
	ex := riskException{
		Reason:     reason,
		AcceptedBy: u.Username,
		AcceptedAt: now.Format(time.RFC3339),
	}
	if expiresDays > 0 {
		ex.ExpiresAt = now.Add(time.Duration(expiresDays) * 24 * time.Hour).Format(time.RFC3339)
	}
	b, _ := json.Marshal(ex)
	if err := a.store.Queries.UpsertSetting(r.Context(), db.UpsertSettingParams{
		Key:       prefix + id,
		ValueText: sqlNullStr(string(b)),
		UpdatedAt: now.Format(time.RFC3339Nano),
	}); err != nil {
		return riskException{}, err
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), auditAction, id, ex, "success")
	agentExPrefix := "hardening:"
	if strings.Contains(prefix, "firewall_exception:") {
		agentExPrefix = "firewall:"
	}
	_ = a.rpc.SaveNodeRiskException(r.Context(), nodeIDFromRequest(r), agent.AgentRiskException{
		Key:        agentExPrefix + id,
		Reason:     ex.Reason,
		AcceptedBy: ex.AcceptedBy,
		AcceptedAt: ex.AcceptedAt,
		ExpiresAt:  ex.ExpiresAt,
	})
	return ex, nil
}

func (a *App) revokeRiskException(r *http.Request, u authedUser, prefix, auditAction, id string) {
	_ = a.store.Queries.UpsertSetting(r.Context(), db.UpsertSettingParams{
		Key:       prefix + id,
		ValueText: sqlNullStr(""),
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	})
	agentExPrefix := "hardening:"
	if strings.Contains(prefix, "firewall_exception:") {
		agentExPrefix = "firewall:"
	}
	_ = a.rpc.DeleteNodeRiskException(r.Context(), nodeIDFromRequest(r), agentExPrefix+id)
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), auditAction, id, nil, "success")
}

func (a *App) handleGetHardening(w http.ResponseWriter, r *http.Request) {
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewHardeningServiceClient(conn).GetHardeningSummary(ctx, &pb.GetHardeningSummaryRequest{})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	type checkDTO struct {
		ID                 string `json:"id"`
		Title              string `json:"title"`
		Description        string `json:"description"`
		Status             string `json:"status"`
		FixSupported       bool   `json:"fix_supported"`
		BlockReason        string `json:"block_reason"`
		RiskAccepted       bool   `json:"risk_accepted"`
		ExceptionReason    string `json:"exception_reason,omitempty"`
		ExceptionBy        string `json:"exception_by,omitempty"`
		ExceptionAt        string `json:"exception_at,omitempty"`
		ExceptionExpiresAt string `json:"exception_expires_at,omitempty"`
	}
	now := time.Now().UTC()
	syncTS := now.Format(time.RFC3339Nano)
	nodeID := nodeIDFromRequest(r)
	checks := make([]checkDTO, 0, len(resp.GetChecks()))
	for _, c := range resp.GetChecks() {
		dto := checkDTO{
			ID:           c.GetId(),
			Title:        c.GetTitle(),
			Description:  c.GetDescription(),
			Status:       c.GetStatus(),
			FixSupported: c.GetFixSupported(),
			BlockReason:  c.GetBlockReason(),
		}
		if ex, ok := a.loadActiveRiskException(r.Context(), nodeSettingKey(nodeID, "hardening_exception:"), c.GetId(), now); ok {
			dto.RiskAccepted = true
			dto.ExceptionReason = ex.Reason
			dto.ExceptionBy = ex.AcceptedBy
			dto.ExceptionAt = ex.AcceptedAt
			dto.ExceptionExpiresAt = ex.ExpiresAt
		}
		if dto.Status != "pass" && !dto.RiskAccepted {
			sev := "medium"
			if dto.ID == "ssh_disable_password_auth" || dto.Status == "blocked" {
				sev = "high"
			}
			_ = a.store.Queries.UpsertFindingForNode(r.Context(), nodeID, db.UpsertFindingParams{
				ID:              uuid.NewString(),
				Fingerprint:     scheduler.Fingerprint("hardening", dto.ID, dto.ID),
				Module:          "hardening",
				Severity:        sev,
				Title:           dto.Title,
				Target:          dto.ID,
				Detail:          dto.Description,
				RemediationJson: "[]",
				FirstSeen:       syncTS,
				LastSeen:        syncTS,
			})
		}
		checks = append(checks, dto)
	}
	_ = a.store.Queries.ResolveMissingFindingsForModuleByNode(r.Context(), nodeID, "hardening", syncTS)
	writeJSON(w, http.StatusOK, map[string]any{
		"lynis_score":         resp.GetLynisScore(),
		"lynis_installed":     resp.GetLynisInstalled(),
		"ssh_confirm_pending": resp.GetSshConfirmPending(),
		"checks":              checks,
	})
}

func (a *App) syncHardeningFindingStatus(ctx context.Context, nodeID, checkID, targetStatus, reason string) {
	fromStatuses := []string{"open", "acknowledged", "snoozed"}
	if targetStatus == "open" {
		fromStatuses = []string{"allowlisted"}
	}
	for _, st := range fromStatuses {
		if rows, err := a.store.Queries.ListFindingsByNode(ctx, nodeID, st, 200); err == nil {
			for _, f := range rows {
				if f.Module == "hardening" && f.Target == checkID {
					_ = a.store.Queries.UpdateFindingStatus(ctx, db.UpdateFindingStatusParams{
						Status:          targetStatus,
						SnoozeUntil:     sqlNullStr(""),
						AllowlistReason: reason,
						ID:              f.ID,
					})
				}
			}
		}
	}
}

func (a *App) handleAcceptHardeningRisk(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		CheckID     string `json:"check_id"`
		Reason      string `json:"reason"`
		ExpiresDays int    `json:"expires_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	body.CheckID = strings.TrimSpace(body.CheckID)
	body.Reason = strings.TrimSpace(body.Reason)
	if body.CheckID == "" || body.Reason == "" {
		writeError(w, http.StatusBadRequest, "check_id and reason are required")
		return
	}
	nodeID := nodeIDFromRequest(r)
	ex, err := a.saveRiskException(r, u, nodeSettingKey(nodeID, "hardening_exception:"), "hardening.accept_risk", body.CheckID, body.Reason, body.ExpiresDays)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.syncHardeningFindingStatus(r.Context(), nodeID, body.CheckID, "allowlisted", body.Reason)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "exception": ex})
}

func (a *App) handleRevokeHardeningRisk(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing check id")
		return
	}
	nodeID := nodeIDFromRequest(r)
	a.revokeRiskException(r, u, nodeSettingKey(nodeID, "hardening_exception:"), "hardening.revoke_risk", id)
	a.syncHardeningFindingStatus(r.Context(), nodeID, id, "open", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleAcceptFirewallRisk(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		PortKey     string   `json:"port_key"`
		PortKeys    []string `json:"port_keys"`
		Reason      string   `json:"reason"`
		ExpiresDays int      `json:"expires_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	body.Reason = strings.TrimSpace(body.Reason)
	keys := body.PortKeys
	if k := strings.TrimSpace(body.PortKey); k != "" {
		keys = append(keys, k)
	}
	if len(keys) == 0 || body.Reason == "" {
		writeError(w, http.StatusBadRequest, "port_key(s) and reason are required")
		return
	}
	var lastEx riskException
	nodeID := nodeIDFromRequest(r)
	for _, k := range keys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		ex, err := a.saveRiskException(r, u, nodeSettingKey(nodeID, "firewall_exception:"), "firewall.accept_risk", k, body.Reason, body.ExpiresDays)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		lastEx = ex
		a.syncPortAuditFindingForKey(r.Context(), nodeID, k, "allowlisted", body.Reason)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "exception": lastEx})
}

func (a *App) handleRevokeFirewallRisk(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing port key")
		return
	}
	nodeID := nodeIDFromRequest(r)
	a.revokeRiskException(r, u, nodeSettingKey(nodeID, "firewall_exception:"), "firewall.revoke_risk", id)
	a.syncPortAuditFindingForKey(r.Context(), nodeID, id, "open", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) syncPortAuditFindingForKey(ctx context.Context, nodeID, portKey, targetStatus, reason string) {
	parts := strings.SplitN(strings.ToLower(strings.TrimSpace(portKey)), ":", 3)
	if len(parts) < 2 || parts[1] == "" {
		return
	}
	portSuffix := ":" + parts[1]
	fromStatus := "open"
	if targetStatus == "open" {
		fromStatus = "allowlisted"
	}
	findings, err := a.store.Queries.ListFindingsByNode(ctx, nodeID, fromStatus, 200)
	if err != nil {
		return
	}
	for _, f := range findings {
		if f.Module != "port_audit" {
			continue
		}
		if strings.HasSuffix(strings.ToLower(f.Target), portSuffix) {
			_ = a.store.Queries.UpdateFindingStatus(ctx, db.UpdateFindingStatusParams{
				Status:          targetStatus,
				SnoozeUntil:     sqlNullStr(""),
				AllowlistReason: reason,
				ID:              f.ID,
			})
		}
	}
}

func (a *App) handleApplyHardeningFix(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		FixID string `json:"fix_id"`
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
	resp, err := pb.NewHardeningServiceClient(conn).ApplyHardeningFix(ctx, &pb.ApplyHardeningFixRequest{FixId: body.FixID})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if !resp.GetSuccess() {
		a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "hardening.fix", body.FixID, map[string]string{"err": resp.GetMessage()}, "fail")
		writeError(w, http.StatusBadRequest, resp.GetMessage())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "hardening.fix", body.FixID, nil, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleConfirmHardening(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewHardeningServiceClient(conn).ConfirmHardeningChange(ctx, &pb.ConfirmHardeningChangeRequest{})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "hardening.confirm", "ssh", nil, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleAcceptAideBaseline(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewScanServiceClient(conn).AcceptAideBaseline(ctx, &pb.AcceptAideBaselineRequest{})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if !resp.GetSuccess() {
		a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "aide.accept_baseline", "aide", nil, "failed")
		msg := strings.TrimSpace(resp.GetOutput())
		if msg == "" {
			msg = "AIDE baseline initialization failed"
		}
		writeError(w, http.StatusInternalServerError, msg)
		return
	}
	archivePath := ""
	if idx := strings.Index(resp.GetOutput(), "\nCAIRNWALL_LOG_ARCHIVE:"); idx != -1 {
		archivePath = strings.TrimSpace(resp.GetOutput()[idx+len("\nCAIRNWALL_LOG_ARCHIVE:"):])
		resp.Output = resp.GetOutput()[:idx]
	}
	a.recordBaselineVerifiedRun(r.Context(), nodeIDFromRequest(r), "aide", archivePath, 0, "")
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "aide.accept_baseline", "aide", nil, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) triggerMaintenanceJob(w http.ResponseWriter, r *http.Request, module, auditAction, auditTarget, startMsg string) {
	u := r.Context().Value(userCtxKey).(authedUser)
	nodeID := nodeIDFromRequest(r)
	jobID, err := a.scheduler.TriggerModuleForNode(r.Context(), nodeID, module, "manual")
	if err != nil {
		if strings.Contains(err.Error(), "already running") {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), auditAction, auditTarget, nil, "error")
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), auditAction, auditTarget, map[string]string{"job_id": jobID}, "started")
	writeJSON(w, http.StatusAccepted, map[string]any{
		"job_id":  jobID,
		"success": true,
		"message": startMsg,
	})
}

func (a *App) handleUpdateClamAVSignatures(w http.ResponseWriter, r *http.Request) {
	a.triggerMaintenanceJob(w, r, "clamav_freshclam", "clamav.freshclam", "clamav", "ClamAV signature update started.")
}

func (a *App) handleUpdateCrowdSecHub(w http.ResponseWriter, r *http.Request) {
	a.triggerMaintenanceJob(w, r, "crowdsec_hub_update", "crowdsec.hub_update", "crowdsec", "CrowdSec Hub update started.")
}

func (a *App) handleApplyOSUpdates(w http.ResponseWriter, r *http.Request) {
	a.triggerMaintenanceJob(w, r, "os_upgrade", "hardening.os_upgrade", "os-updates", "OS package updates started.")
}

func (a *App) handleRebootHost(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	nodeID := nodeIDFromRequest(r)
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewAgentServiceClient(conn).RebootHost(ctx, &pb.RebootHostRequest{})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if !resp.GetSuccess() {
		writeError(w, http.StatusInternalServerError, resp.GetMessage())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "agent.reboot", nodeID, nil, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleUpdateTrivyDB(w http.ResponseWriter, r *http.Request) {
	a.triggerMaintenanceJob(w, r, "trivy_update_db", "trivy.update_db", "trivy", "Trivy CVE database update started.")
}

type containerFindingSummary struct {
	ID       string `json:"id"`
	Module   string `json:"module"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Target   string `json:"target"`
	Detail   string `json:"detail"`
	Status   string `json:"status"`
}

type enrichedContainerItem struct {
	ID                    string                    `json:"id"`
	Name                  string                    `json:"name"`
	Image                 string                    `json:"image"`
	ImageID               string                    `json:"image_id"`
	CreatedAt             string                    `json:"created_at"`
	CustomImage           bool                      `json:"custom_image"`
	Privileged            bool                      `json:"privileged"`
	DockerSockMount       bool                      `json:"docker_sock_mount"`
	HostNetwork           bool                      `json:"host_network"`
	HostPID               bool                      `json:"host_pid"`
	RootUser              bool                      `json:"root_user"`
	DangerousCaps         []string                  `json:"dangerous_caps"`
	RiskLevel             string                    `json:"risk_level"`
	LastTrivyScanAt       string                    `json:"last_trivy_scan_at"`
	InNextBatch           bool                      `json:"in_next_batch"`
	ImageChanged          bool                      `json:"image_changed"`
	RestartPending        bool                      `json:"restart_pending"`
	RemoteUpdateAvailable bool                      `json:"remote_update_available"`
	RemoteUpdateCheckedAt string                    `json:"remote_update_checked_at"`
	ScanSkippedUnchanged  bool                      `json:"scan_skipped_unchanged"`
	Findings              []containerFindingSummary `json:"findings"`
}

func (a *App) fetchContainerSecurity(w http.ResponseWriter, r *http.Request, checkRegistry bool) {
	nodeID := nodeIDFromRequest(r)
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewAgentServiceClient(conn).GetContainerSecurity(ctx, &pb.GetContainerSecurityRequest{
		CheckRegistry: checkRegistry,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if resp.GetTrivyInstalled() {
		fp := scheduler.Fingerprint("trivy", "trivy_db_outdated", "trivy-db")
		if resp.GetTrivyDbOutdated() {
			now := time.Now().UTC().Format(time.RFC3339Nano)
			_ = a.store.Queries.UpsertFindingForNode(r.Context(), nodeID, db.UpsertFindingParams{
				ID:              uuid.NewString(),
				Fingerprint:     fp,
				Module:          "trivy",
				Severity:        "medium",
				Title:           "Trivy CVE Database Outdated",
				Target:          "trivy-db",
				Detail:          fmt.Sprintf("Trivy vulnerability database is %s (>48h). Click Update CVE DB on Containers.", resp.GetTrivyDbAge()),
				RemediationJson: "[]",
				FirstSeen:       now,
				LastSeen:        now,
			})
		} else {
			_ = a.store.Queries.ResolveFindingByFingerprintForNode(r.Context(), nodeID, fp)
		}
	}

	var allFindings []db.Finding
	for _, st := range []string{"open", "acknowledged", "snoozed", "allowlisted", "resolved"} {
		if rows, lErr := a.store.Queries.ListFindingsByNode(r.Context(), nodeID, st, 200); lErr == nil {
			for _, f := range rows {
				if f.Module == "docker_audit" || f.Module == "trivy" {
					allFindings = append(allFindings, f)
				}
			}
		}
	}

	enriched := make([]enrichedContainerItem, 0, len(resp.GetContainers()))
	for _, c := range resp.GetContainers() {
		item := enrichedContainerItem{
			ID:                    c.GetId(),
			Name:                  c.GetName(),
			Image:                 c.GetImage(),
			ImageID:               c.GetImageId(),
			CreatedAt:             c.GetCreatedAt(),
			CustomImage:           c.GetCustomImage(),
			Privileged:            c.GetPrivileged(),
			DockerSockMount:       c.GetDockerSockMount(),
			HostNetwork:           c.GetHostNetwork(),
			HostPID:               c.GetHostPid(),
			RootUser:              c.GetRootUser(),
			DangerousCaps:         c.GetDangerousCaps(),
			RiskLevel:             c.GetRiskLevel(),
			LastTrivyScanAt:       c.GetLastTrivyScanAt(),
			InNextBatch:           c.GetInNextBatch(),
			ImageChanged:          c.GetImageChanged(),
			RestartPending:        c.GetRestartPending(),
			RemoteUpdateAvailable: c.GetRemoteUpdateAvailable(),
			RemoteUpdateCheckedAt: c.GetRemoteUpdateCheckedAt(),
			ScanSkippedUnchanged:  c.GetScanSkippedUnchanged(),
			Findings:              []containerFindingSummary{},
		}
		for _, f := range allFindings {
			if (f.Module == "docker_audit" && f.Target == c.GetName()) ||
				(f.Module == "trivy" && f.Target == c.GetImage()) {
				item.Findings = append(item.Findings, containerFindingSummary{
					ID:       f.ID,
					Module:   f.Module,
					Severity: f.Severity,
					Title:    f.Title,
					Target:   f.Target,
					Detail:   f.Detail,
					Status:   f.Status,
				})
			}
		}
		enriched = append(enriched, item)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"docker_installed":    resp.GetDockerInstalled(),
		"trivy_installed":     resp.GetTrivyInstalled(),
		"trivy_db_updated_at": resp.GetTrivyDbUpdatedAt(),
		"trivy_db_outdated":   resp.GetTrivyDbOutdated(),
		"trivy_db_age":        resp.GetTrivyDbAge(),
		"containers":          enriched,
	})
}

func (a *App) handleGetContainerSecurity(w http.ResponseWriter, r *http.Request) {
	a.fetchContainerSecurity(w, r, false)
}

func (a *App) handleCheckContainerUpdates(w http.ResponseWriter, r *http.Request) {
	a.triggerMaintenanceJob(w, r, "containers_check_updates", "containers.check_updates", "trivy", "Container registry update check started.")
}

func (a *App) handleGetCrowdSec(w http.ResponseWriter, r *http.Request) {
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewIDSServiceClient(conn).GetCrowdSecStatus(ctx, &pb.GetCrowdSecStatusRequest{})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleControlCrowdSecUnit(serviceName, auditAction string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := r.Context().Value(userCtxKey).(authedUser)
		var body struct {
			Action string `json:"action"` // start | stop | restart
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
		resp, err := pb.NewIDSServiceClient(conn).ControlService(ctx, &pb.ControlServiceRequest{
			ServiceName: serviceName,
			Action:      body.Action,
		})
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		if !resp.GetSuccess() {
			a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), auditAction, body.Action, nil, "error")
			writeError(w, http.StatusBadGateway, resp.GetMessage())
			return
		}
		a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), auditAction, body.Action, nil, "success")
		writeJSON(w, http.StatusOK, resp)
	}
}

func (a *App) handleCrowdSecBan(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		IP       string `json:"ip"`
		Duration string `json:"duration"`
		Reason   string `json:"reason"`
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
	resp, err := pb.NewIDSServiceClient(conn).CrowdSecBanIP(ctx, &pb.CrowdSecBanIPRequest{Ip: body.IP, Duration: body.Duration, Reason: body.Reason})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "crowdsec.ban", body.IP, body, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleCrowdSecUnban(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		IP string `json:"ip"`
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
	resp, err := pb.NewIDSServiceClient(conn).CrowdSecUnbanIP(ctx, &pb.CrowdSecUnbanIPRequest{Ip: body.IP})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "crowdsec.unban", body.IP, nil, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleSetCrowdSecLAPI(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		BindAddress string `json:"bind_address"`
		Port        uint32 `json:"port"`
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
	resp, err := pb.NewIDSServiceClient(conn).SetCrowdSecLAPI(ctx, &pb.SetCrowdSecLAPIConfigRequest{
		BindAddress: body.BindAddress,
		Port:        body.Port,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	status := "success"
	if !resp.GetSuccess() {
		status = "fail"
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "crowdsec.lapi.update", resp.GetListenUri(), body, status)
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleAddCrowdSecBouncer(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := adapters.ValidateCrowdSecBouncerName(body.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewIDSServiceClient(conn).AddCrowdSecBouncer(ctx, &pb.AddCrowdSecBouncerRequest{
		Name: strings.TrimSpace(body.Name),
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	status := "success"
	if !resp.GetSuccess() {
		status = "fail"
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "crowdsec.bouncer.add", strings.TrimSpace(body.Name), nil, status)
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleDeleteCrowdSecBouncer(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	name := strings.TrimSpace(r.PathValue("name"))
	if err := adapters.ValidateCrowdSecBouncerName(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewIDSServiceClient(conn).DeleteCrowdSecBouncer(ctx, &pb.DeleteCrowdSecBouncerRequest{
		Name: name,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	status := "success"
	if !resp.GetSuccess() {
		status = "fail"
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "crowdsec.bouncer.delete", name, nil, status)
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleUpdateJobPriority(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	mod := r.PathValue("module")
	var body struct {
		Priority string `json:"priority"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	resolved := adapters.ResolvePriority(body.Priority)
	nodeID := nodeIDFromRequest(r)
	var (
		hasPrevJob   bool
		prevCron     string
		prevEnabled  int64
		prevPriority string
	)
	if jobs, jErr := a.store.Queries.ListJobsByNode(r.Context(), nodeID); jErr == nil {
		for _, j := range jobs {
			if j.Module == mod {
				hasPrevJob = true
				prevCron = j.CronExpr
				prevEnabled = j.Enabled
				prevPriority = j.ResourcePriority
				break
			}
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err := a.store.Queries.UpdateJobPriorityByNode(r.Context(), nodeID, mod, resolved.Key, now); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if hasPrevJob {
		rpcCtx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		rpcErr := a.rpc.SaveNodeJobSchedule(rpcCtx, nodeID, agent.AgentJobSchedule{
			Module:           mod,
			CronExpr:         prevCron,
			Enabled:          prevEnabled == 1,
			ResourcePriority: resolved.Key,
		})
		cancel()
		if rpcErr != nil {
			if prevPriority == "" {
				prevPriority = "medium"
			}
			_ = a.store.Queries.UpdateJobPriorityByNode(r.Context(), nodeID, mod, prevPriority, time.Now().UTC().Format(time.RFC3339Nano))
			writeError(w, http.StatusBadGateway, "failed to apply priority on agent: "+rpcErr.Error())
			return
		}
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "job.priority", mod, map[string]string{"priority": resolved.Key}, "success")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "priority": resolved.Key})
}

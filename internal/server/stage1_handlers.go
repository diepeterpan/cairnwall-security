package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/diepeterpan/cairnwall/internal/adapters"
	"github.com/diepeterpan/cairnwall/internal/agent"
	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"github.com/diepeterpan/cairnwall/internal/notify"
	"github.com/diepeterpan/cairnwall/internal/scheduler"
	"github.com/diepeterpan/cairnwall/internal/store/db"
	"github.com/google/uuid"
	"github.com/robfig/cron/v3"
)

func (a *App) registerStage1Routes(mux *http.ServeMux) {
	// Findings / Risk Management
	mux.Handle("GET /api/v1/findings", a.requireRole("viewer", http.HandlerFunc(a.handleListFindings)))
	mux.Handle("POST /api/v1/findings/{id}/status", a.requireRole("operator", http.HandlerFunc(a.handleUpdateFindingStatus)))
	mux.Handle("POST /api/v1/findings/bulk-status", a.requireRole("operator", http.HandlerFunc(a.handleBulkUpdateFindingStatus)))

	// IDS / Fail2ban
	mux.Handle("GET /api/v1/ids/fail2ban", a.requireRole("viewer", http.HandlerFunc(a.handleGetFail2ban)))
	mux.Handle("POST /api/v1/ids/fail2ban/config", a.requireRole("admin", http.HandlerFunc(a.handleApplyFail2banConfig)))
	mux.Handle("POST /api/v1/ids/fail2ban/service", a.requireRole("admin", http.HandlerFunc(a.handleControlFail2banService)))
	mux.Handle("POST /api/v1/ids/fail2ban/ban", a.requireRole("operator", http.HandlerFunc(a.handleBanIP)))
	mux.Handle("POST /api/v1/ids/fail2ban/unban", a.requireRole("operator", http.HandlerFunc(a.handleUnbanIP)))

	// Scans & Schedules (YARA, rkhunter, port_audit)
	mux.Handle("GET /api/v1/scans/configs", a.requireRole("viewer", http.HandlerFunc(a.handleGetScanConfigs)))
	mux.Handle("POST /api/v1/scans/configs/{module}", a.requireRole("admin", http.HandlerFunc(a.handleSaveScanConfig)))
	mux.Handle("POST /api/v1/scans/run", a.requireRole("operator", http.HandlerFunc(a.handleRunScan)))
	mux.Handle("GET /api/v1/scans/active", a.requireRole("viewer", http.HandlerFunc(a.handleGetActiveJobs)))
	mux.Handle("GET /api/v1/scans/runs", a.requireRole("viewer", http.HandlerFunc(a.handleListScanRuns)))
	mux.Handle("GET /api/v1/scans/runs/{id}/stream", a.requireRole("viewer", http.HandlerFunc(a.handleStreamScanLogs)))
	mux.Handle("POST /api/v1/scans/runs/{id}/cancel", a.requireRole("operator", http.HandlerFunc(a.handleCancelScan)))
	mux.Handle("GET /api/v1/scans/runs/{id}/download", a.requireRole("viewer", http.HandlerFunc(a.handleDownloadScanLog)))
	mux.Handle("POST /api/v1/scans/rkhunter/propupd", a.requireRole("operator", http.HandlerFunc(a.handleRkhunterPropupd)))
	mux.Handle("POST /api/v1/jobs/{module}", a.requireRole("admin", http.HandlerFunc(a.handleUpdateJobSchedule)))

	// Read-Only Port & Docker-Bypass Audit
	mux.Handle("GET /api/v1/ports/audit", a.requireRole("viewer", http.HandlerFunc(a.handlePortAudit)))

	// Alerts (Shoutrrr + Apprise)
	mux.Handle("GET /api/v1/alerts/channels", a.requireRole("viewer", http.HandlerFunc(a.handleListAlertChannels)))
	mux.Handle("GET /api/v1/alerts/channels/{id}", a.requireRole("admin", http.HandlerFunc(a.handleGetAlertChannel)))
	mux.Handle("POST /api/v1/alerts/channels", a.requireRole("admin", http.HandlerFunc(a.handleCreateAlertChannel)))
	mux.Handle("PUT /api/v1/alerts/channels/{id}", a.requireRole("admin", http.HandlerFunc(a.handleUpdateAlertChannel)))
	mux.Handle("DELETE /api/v1/alerts/channels/{id}", a.requireRole("admin", http.HandlerFunc(a.handleDeleteAlertChannel)))
	mux.Handle("POST /api/v1/alerts/channels/{id}/test", a.requireRole("operator", http.HandlerFunc(a.handleTestAlertChannel)))
	mux.Handle("POST /api/v1/alerts/test-url", a.requireRole("admin", http.HandlerFunc(a.handleTestAlertURL)))
}

func (a *App) handleListFindings(w http.ResponseWriter, r *http.Request) {
	nodeID := nodeIDFromRequest(r)
	statusFilter := r.URL.Query().Get("status")
	moduleFilter := r.URL.Query().Get("module")
	queryStatus := statusFilter
	if statusFilter == "active" {
		queryStatus = ""
	}
	rows, err := a.store.Queries.ListFindingsByNode(r.Context(), nodeID, queryStatus, 1000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if statusFilter == "active" {
		active := rows[:0]
		for _, row := range rows {
			if row.Status == "open" || row.Status == "acknowledged" {
				active = append(active, row)
			}
		}
		rows = active
	}
	if moduleFilter != "" {
		filtered := rows[:0]
		for _, row := range rows {
			if row.Module == moduleFilter {
				filtered = append(filtered, row)
			}
		}
		rows = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": rows})
}

func (a *App) applyFindingStatus(r *http.Request, u authedUser, nodeID, id, status string, snoozeHours int, reason string, expiresDays int) error {
	var snoozeUntil string
	if status == "snoozed" {
		if snoozeHours <= 0 {
			snoozeHours = 24
		}
		snoozeUntil = time.Now().UTC().Add(time.Duration(snoozeHours) * time.Hour).Format(time.RFC3339Nano)
	}
	allowReason := reason
	if status == "allowlisted" && expiresDays > 0 {
		allowReason = fmt.Sprintf("%s (expires %s)", strings.TrimSpace(reason), time.Now().UTC().Add(time.Duration(expiresDays)*24*time.Hour).Format("2006-01-02"))
	}
	if err := a.store.Queries.UpdateFindingStatus(r.Context(), db.UpdateFindingStatusParams{
		Status:          status,
		SnoozeUntil:     sqlNullStr(snoozeUntil),
		AllowlistReason: allowReason,
		ID:              id,
	}); err != nil {
		return err
	}
	for _, st := range []string{"allowlisted", "open"} {
		if rows, lErr := a.store.Queries.ListFindingsByNode(r.Context(), nodeID, st, 200); lErr == nil {
			for _, f := range rows {
				if f.ID != id || f.Target == "" {
					continue
				}
				switch f.Module {
				case "hardening":
					if status == "allowlisted" {
						_, _ = a.saveRiskException(r, u, nodeSettingKey(nodeID, "hardening_exception:"), "hardening.accept_risk", f.Target, reason, expiresDays)
					} else if status == "open" {
						a.revokeRiskException(r, u, nodeSettingKey(nodeID, "hardening_exception:"), "hardening.revoke_risk", f.Target)
					}
				case "port_audit":
					if status == "allowlisted" {
						_, _ = a.saveRiskException(r, u, nodeSettingKey(nodeID, "firewall_exception:"), "firewall.accept_risk", f.Target, reason, expiresDays)
					} else if status == "open" {
						a.revokeRiskException(r, u, nodeSettingKey(nodeID, "firewall_exception:"), "firewall.revoke_risk", f.Target)
					}
				}
			}
		}
	}
	return nil
}

func (a *App) handleUpdateFindingStatus(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	id := r.PathValue("id")
	var body struct {
		Status      string `json:"status"` // "acknowledged" | "snoozed" | "allowlisted" | "resolved" | "open"
		SnoozeHours int    `json:"snooze_hours"`
		Reason      string `json:"reason"`
		ExpiresDays int    `json:"expires_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if body.Status == "allowlisted" && strings.TrimSpace(body.Reason) == "" {
		writeError(w, http.StatusBadRequest, "an audit reason is required to allowlist a finding")
		return
	}
	nodeID := nodeIDFromRequest(r)
	if err := a.applyFindingStatus(r, u, nodeID, id, body.Status, body.SnoozeHours, body.Reason, body.ExpiresDays); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "finding.status", id, body, "success")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleBulkUpdateFindingStatus(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		IDs         []string `json:"ids"`
		Status      string   `json:"status"`
		SnoozeHours int      `json:"snooze_hours"`
		Reason      string   `json:"reason"`
		ExpiresDays int      `json:"expires_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if len(body.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "ids are required")
		return
	}
	if body.Status == "allowlisted" && strings.TrimSpace(body.Reason) == "" {
		writeError(w, http.StatusBadRequest, "an audit reason is required to allowlist findings")
		return
	}
	nodeID := nodeIDFromRequest(r)
	updated := 0
	for _, id := range body.IDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if err := a.applyFindingStatus(r, u, nodeID, id, body.Status, body.SnoozeHours, body.Reason, body.ExpiresDays); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		updated++
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "finding.bulk_status", body.Status, map[string]any{"count": updated, "reason": body.Reason, "expires_days": body.ExpiresDays}, "success")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updated": updated})
}

func (a *App) handleGetFail2ban(w http.ResponseWriter, r *http.Request) {
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	st, err := pb.NewIDSServiceClient(conn).GetFail2BanStatus(ctx, &pb.GetFail2BanStatusRequest{})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	activePreset := "balanced"
	activeCfg := adapters.Fail2banPresets["balanced"]
	if mc, err := a.store.Queries.GetModuleConfigByNode(r.Context(), nodeIDFromRequest(r), "fail2ban"); err == nil {
		activePreset = mc.ActivePreset
		activeCfg = adapters.ParseFail2banConfig(mc.CustomJson)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        st,
		"active_preset": activePreset,
		"active_config": activeCfg,
		"presets":       adapters.Fail2banPresets,
	})
}

func (a *App) handleApplyFail2banConfig(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		Preset string                  `json:"preset"`
		Config adapters.Fail2banConfig `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfg := body.Config
	if p, ok := adapters.Fail2banPresets[body.Preset]; ok && body.Preset != "custom" {
		cfg = p
	}
	cfg.Preset = body.Preset
	rawCfg, _ := json.Marshal(cfg)

	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewIDSServiceClient(conn).ApplyFail2BanConfig(ctx, &pb.ApplyFail2BanConfigRequest{
		ConfigJson: string(rawCfg),
		AdminIp:    a.clientIP(r),
	})
	if err != nil || !resp.GetSuccess() {
		msg := resp.GetMessage()
		if err != nil {
			msg = err.Error()
		}
		a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "fail2ban.config", body.Preset, map[string]string{"err": msg}, "fail")
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	_ = a.store.Queries.UpsertModuleConfigByNode(r.Context(), nodeIDFromRequest(r), "fail2ban", body.Preset, string(rawCfg), time.Now().UTC().Format(time.RFC3339Nano))
	_ = a.rpc.SaveNodeModuleConfig(r.Context(), nodeIDFromRequest(r), agent.AgentModuleConfig{
		Module:       "fail2ban",
		ActivePreset: body.Preset,
		CustomJSON:   string(rawCfg),
	})
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "fail2ban.config", body.Preset, cfg, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleControlFail2banService(w http.ResponseWriter, r *http.Request) {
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
		ServiceName: "fail2ban",
		Action:      body.Action,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "fail2ban.service", body.Action, nil, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleBanIP(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		Jail string `json:"jail"`
		IP   string `json:"ip"`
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
	resp, err := pb.NewIDSServiceClient(conn).BanIP(ctx, &pb.BanIPRequest{Jail: body.Jail, Ip: body.IP})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "fail2ban.ban", body.IP, body, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleUnbanIP(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		Jail string `json:"jail"`
		IP   string `json:"ip"`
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
	resp, err := pb.NewIDSServiceClient(conn).UnbanIP(ctx, &pb.UnbanIPRequest{Jail: body.Jail, Ip: body.IP})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "fail2ban.unban", body.IP, body, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleGetScanConfigs(w http.ResponseWriter, r *http.Request) {
	nodeID := nodeIDFromRequest(r)
	yaraPreset, yaraCfg := "balanced", adapters.YARAPresets["balanced"]
	if mc, err := a.store.Queries.GetModuleConfigByNode(r.Context(), nodeID, "yara"); err == nil {
		yaraPreset = mc.ActivePreset
		yaraCfg = adapters.ParseYARAConfig(mc.CustomJson)
	}
	rkPreset, rkCfg := "balanced", adapters.RkhunterPresets["balanced"]
	if mc, err := a.store.Queries.GetModuleConfigByNode(r.Context(), nodeID, "rkhunter"); err == nil {
		rkPreset = mc.ActivePreset
		rkCfg = adapters.ParseRkhunterConfig(mc.CustomJson)
	}
	clamPreset, clamCfg := "balanced", adapters.ClamAVPresets["balanced"]
	if mc, err := a.store.Queries.GetModuleConfigByNode(r.Context(), nodeID, "clamav"); err == nil {
		clamPreset = mc.ActivePreset
		clamCfg = adapters.ParseClamAVConfig(mc.CustomJson)
	}
	aidePreset, aideCfg := "balanced", adapters.AIDEPresets["balanced"]
	if mc, err := a.store.Queries.GetModuleConfigByNode(r.Context(), nodeID, "aide"); err == nil {
		aidePreset = mc.ActivePreset
		aideCfg = adapters.ParseAIDEConfig(mc.CustomJson)
	}
	trivyPreset, trivyCfg := "balanced", adapters.TrivyPresets["balanced"]
	if mc, err := a.store.Queries.GetModuleConfigByNode(r.Context(), nodeID, "trivy"); err == nil {
		trivyPreset = mc.ActivePreset
		trivyCfg = adapters.ParseTrivyConfig(mc.CustomJson)
	}

	var baselineStale bool
	var baselineReason string
	var propupdRunning bool
	var lastPropupdErr string
	var aideBaselineStale bool
	var aideBaselineReason string
	if conn, ctx, err := a.rpc.DialNode(r.Context(), nodeID); err == nil {
		defer conn.Close()
		if resp, err := pb.NewScanServiceClient(conn).CheckAptUpgradeSinceBaseline(ctx, &pb.CheckAptUpgradeRequest{}); err == nil {
			baselineStale = resp.GetBaselineStale()
			baselineReason = resp.GetReason()
			propupdRunning = resp.GetPropupdRunning()
			lastPropupdErr = resp.GetLastPropupdError()
			aideBaselineStale = resp.GetAideBaselineStale()
			aideBaselineReason = resp.GetAideBaselineReason()
		}
	}

	var rkLastBaseline string
	if s, gErr := a.store.Queries.GetSetting(r.Context(), nodeSettingKey(nodeID, "last_baseline_at:rkhunter")); gErr == nil {
		rkLastBaseline = s.ValueText.String
	}
	var aideLastBaseline string
	if s, gErr := a.store.Queries.GetSetting(r.Context(), nodeSettingKey(nodeID, "last_baseline_at:aide")); gErr == nil {
		aideLastBaseline = s.ValueText.String
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"yara": map[string]any{
			"active_preset": yaraPreset,
			"active_config": yaraCfg,
			"presets":       adapters.YARAPresets,
		},
		"rkhunter": map[string]any{
			"active_preset":      rkPreset,
			"active_config":      rkCfg,
			"presets":            adapters.RkhunterPresets,
			"baseline_stale":     baselineStale,
			"baseline_reason":    baselineReason,
			"propupd_running":    propupdRunning,
			"last_propupd_error": lastPropupdErr,
			"last_baseline_at":   rkLastBaseline,
		},
		"clamav": map[string]any{
			"active_preset": clamPreset,
			"active_config": clamCfg,
			"presets":       adapters.ClamAVPresets,
		},
		"aide": map[string]any{
			"active_preset":    aidePreset,
			"active_config":    aideCfg,
			"presets":          adapters.AIDEPresets,
			"rendered_rules":   adapters.RenderAIDERules(aideCfg),
			"baseline_stale":   aideBaselineStale,
			"baseline_reason":  aideBaselineReason,
			"last_baseline_at": aideLastBaseline,
		},
		"trivy": map[string]any{
			"active_preset": trivyPreset,
			"active_config": trivyCfg,
			"presets":       adapters.TrivyPresets,
		},
	})
}

func (a *App) handleSaveScanConfig(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	mod := r.PathValue("module")
	if mod != "yara" && mod != "rkhunter" && mod != "clamav" && mod != "aide" && mod != "trivy" {
		writeError(w, http.StatusBadRequest, "unsupported module")
		return
	}
	var body struct {
		Preset string          `json:"preset"`
		Config json.RawMessage `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfgStr := string(body.Config)
	if mod == "yara" && body.Preset != "custom" {
		if p, ok := adapters.YARAPresets[body.Preset]; ok {
			b, _ := json.Marshal(p)
			cfgStr = string(b)
		}
	}
	if mod == "rkhunter" && body.Preset != "custom" {
		if p, ok := adapters.RkhunterPresets[body.Preset]; ok {
			b, _ := json.Marshal(p)
			cfgStr = string(b)
		}
	}
	if mod == "clamav" && body.Preset != "custom" {
		if p, ok := adapters.ClamAVPresets[body.Preset]; ok {
			b, _ := json.Marshal(p)
			cfgStr = string(b)
		}
	}
	if mod == "aide" && body.Preset != "custom" {
		if p, ok := adapters.AIDEPresets[body.Preset]; ok {
			b, _ := json.Marshal(p)
			cfgStr = string(b)
		}
	}
	if mod == "trivy" && body.Preset != "custom" {
		if p, ok := adapters.TrivyPresets[body.Preset]; ok {
			b, _ := json.Marshal(p)
			cfgStr = string(b)
		}
	}
	_ = a.store.Queries.UpsertModuleConfigByNode(r.Context(), nodeIDFromRequest(r), mod, body.Preset, cfgStr, time.Now().UTC().Format(time.RFC3339Nano))
	_ = a.rpc.SaveNodeModuleConfig(r.Context(), nodeIDFromRequest(r), agent.AgentModuleConfig{
		Module:       mod,
		ActivePreset: body.Preset,
		CustomJSON:   cfgStr,
	})
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "module.config", mod, map[string]string{"preset": body.Preset}, "success")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleRunScan(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		Module string `json:"module"`
		Force  bool   `json:"force"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	nodeID := nodeIDFromRequest(r)
	if body.Module != "port_audit" {
		if conn, ctx, dErr := a.rpc.DialNode(r.Context(), nodeID); dErr == nil {
			defer conn.Close()
			if toolsResp, tErr := pb.NewProvisionServiceClient(conn).DetectTools(ctx, &pb.DetectToolsRequest{}); tErr == nil {
				for _, t := range toolsResp.GetTools() {
					if t.GetId() == body.Module && !t.GetInstalled() {
						writeError(w, http.StatusBadRequest, fmt.Sprintf("%s is not installed — install it from Modules & Agent first", t.GetDisplayName()))
						return
					}
				}
			}
		}
	}
	jobID, err := a.scheduler.TriggerModuleForNodeOptions(r.Context(), nodeID, body.Module, "manual", body.Force)
	if err != nil {
		if strings.Contains(err.Error(), "already running") {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "scan.start", body.Module, map[string]string{"job_id": jobID}, "success")
	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": jobID})
}

func (a *App) handleGetActiveJobs(w http.ResponseWriter, r *http.Request) {
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"jobs": []any{}})
		return
	}
	defer conn.Close()
	resp, err := pb.NewScanServiceClient(conn).GetActiveJobs(ctx, &pb.GetActiveJobsRequest{})
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"jobs": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleListScanRuns(w http.ResponseWriter, r *http.Request) {
	nodeID := nodeIDFromRequest(r)
	_ = a.scheduler.SyncNodeStateFast(r.Context(), nodeID)
	runs, _ := a.store.Queries.ListJobRunsByNode(r.Context(), nodeID, 50)
	hasActiveInDB := false
	for _, run := range runs {
		if run.Module != "port_audit" && (run.Status == "running" || run.Status == "queued") {
			hasActiveInDB = true
			break
		}
	}
	if hasActiveInDB {
		if conn, ctx, err := a.rpc.DialNode(r.Context(), nodeID); err == nil {
			scanClient := pb.NewScanServiceClient(conn)
			activeResp, aErr := scanClient.GetActiveJobs(ctx, &pb.GetActiveJobsRequest{})
			if aErr == nil {
				activeIDs := make(map[string]bool, len(activeResp.GetJobs()))
				for _, j := range activeResp.GetJobs() {
					activeIDs[j.GetJobId()] = true
				}
				now := time.Now().UTC().Format(time.RFC3339Nano)
				cutoff := time.Now().UTC().Add(-15 * time.Second)
				for i, run := range runs {
					if run.Module == "port_audit" || (run.Status != "running" && run.Status != "queued") {
						continue
					}
					if activeIDs[run.ID] {
						continue
					}
					// Check GetJobStatus before assuming the agent restarted: a run that just
					// finished leaves GetActiveJobs before watchJob's 2s poll updates SQLite.
					if st, sErr := scanClient.GetJobStatus(ctx, &pb.GetJobStatusRequest{JobId: run.ID}); sErr == nil {
						if st.GetStatus() == "queued" || st.GetStatus() == "running" {
							continue
						}
						_ = a.store.Queries.UpdateJobRun(r.Context(), db.UpdateJobRunParams{
							Status:         st.GetStatus(),
							FinishedAt:     sqlNullStr(now),
							ErrorMessage:   st.GetErrorMessage(),
							LogArchivePath: st.GetLogArchivePath(),
							LogSizeBytes:   int64(st.GetLogSizeBytes()),
							LogSha256:      st.GetLogSha256(),
							ID:             run.ID,
						})
						runs[i].Status = st.GetStatus()
						runs[i].FinishedAt = sqlNullStr(now)
						runs[i].ErrorMessage = st.GetErrorMessage()
						runs[i].LogArchivePath = st.GetLogArchivePath()
						runs[i].LogSizeBytes = int64(st.GetLogSizeBytes())
						runs[i].LogSha256 = st.GetLogSha256()
						continue
					}
					if startedAt, pErr := time.Parse(time.RFC3339Nano, run.StartedAt); pErr == nil && startedAt.After(cutoff) {
						continue
					}
					const msg = "Interrupted (agent or server restarted)"
					_ = a.store.Queries.UpdateJobRun(r.Context(), db.UpdateJobRunParams{
						Status:       "failed",
						FinishedAt:   sqlNullStr(now),
						ErrorMessage: msg,
						ID:           run.ID,
					})
					_ = a.store.Queries.UpdateJobRunRetryMeta(r.Context(), run.ID, run.RetryAttempt, run.MaxRetries, "")
					runs[i].Status = "failed"
					runs[i].FinishedAt = sqlNullStr(now)
					runs[i].ErrorMessage = msg
					runs[i].NextRetryAt = ""
					if run.TriggerType != "scheduled" || run.RetryAttempt >= run.MaxRetries {
						a.scheduler.DispatchJobFailureAlert(r.Context(), nodeID, run.Module, run.ID, run.TriggerType, int(run.RetryAttempt), int(run.MaxRetries), msg)
					}
				}
			}
			_ = conn.Close()
		}
	}
	if a.reconcileBaselineRuns(r.Context(), nodeID, runs) {
		runs, _ = a.store.Queries.ListJobRunsByNode(r.Context(), nodeID, 50)
	}
	jobs, _ := a.store.Queries.ListJobsByNode(r.Context(), nodeID)
	if len(jobs) == 0 {
		a.store.Queries.SeedDefaultJobsForNode(r.Context(), nodeID)
		jobs, _ = a.store.Queries.ListJobsByNode(r.Context(), nodeID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs, "jobs": jobs})
}

func (a *App) reconcileBaselineRuns(ctx context.Context, nodeID string, runs []db.JobRun) bool {
	inserted := false
	for _, mod := range []string{"aide", "rkhunter"} {
		s, err := a.store.Queries.GetSetting(ctx, nodeSettingKey(nodeID, "last_baseline_at:"+mod))
		if err != nil || !s.ValueText.Valid || s.ValueText.String == "" {
			continue
		}
		bTime, pErr := time.Parse(time.RFC3339, s.ValueText.String)
		if pErr != nil {
			continue
		}
		var latestMod *db.JobRun
		for i := range runs {
			if runs[i].Module == mod {
				latestMod = &runs[i]
				break
			}
		}
		if latestMod != nil {
			if rTime, rErr := time.Parse(time.RFC3339Nano, latestMod.StartedAt); rErr == nil && !bTime.After(rTime) {
				continue
			}
		}
		ts := bTime.UTC().Format(time.RFC3339Nano)
		runID := uuid.NewString()
		if iErr := a.store.Queries.InsertJobRunForNode(ctx, nodeID, db.InsertJobRunParams{
			ID:          runID,
			JobID:       "baseline-" + mod,
			Module:      mod,
			TriggerType: "manual",
			Status:      "done",
			StartedAt:   ts,
		}); iErr == nil {
			_ = a.store.Queries.UpdateJobRun(ctx, db.UpdateJobRunParams{
				Status:     "done",
				FinishedAt: sqlNullStr(ts),
				ID:         runID,
			})
			inserted = true
		}
	}
	return inserted
}

func (a *App) findJobRun(ctx context.Context, id string) (db.JobRun, bool) {
	runs, _ := a.store.Queries.ListJobRuns(ctx, 100)
	for _, run := range runs {
		if run.ID == id {
			return run, true
		}
	}
	return db.JobRun{}, false
}

func (a *App) findJobLogArchive(ctx context.Context, id string) string {
	if run, ok := a.findJobRun(ctx, id); ok {
		return run.LogArchivePath
	}
	return ""
}

func (a *App) handleStreamScanLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	client := pb.NewScanServiceClient(conn)
	stream, err := client.StreamJobLogs(ctx, &pb.StreamJobLogsRequest{JobId: id})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	flusher, _ := w.(http.Flusher)
	sentAny := false
	for {
		msg, recvErr := stream.Recv()
		if recvErr == io.EOF {
			break
		}
		if recvErr != nil {
			// Agent restarted or job evicted from memory; fall back to archived zip log if present.
			if !sentAny {
				if run, ok := a.findJobRun(r.Context(), id); ok && run.LogArchivePath != "" {
					if zResp, zErr := client.FetchJobLogZip(ctx, &pb.FetchJobLogZipRequest{ArchivePath: run.LogArchivePath}); zErr == nil {
						if zr, rErr := zip.NewReader(bytes.NewReader(zResp.GetZipBytes()), int64(len(zResp.GetZipBytes()))); rErr == nil {
							for _, f := range zr.File {
								if rc, oErr := f.Open(); oErr == nil {
									_, _ = io.Copy(w, rc)
									_ = rc.Close()
								}
							}
							if flusher != nil {
								flusher.Flush()
							}
						}
					}
				} else if ok && strings.HasPrefix(run.JobID, "baseline-") {
					_, _ = fmt.Fprintf(w, "Baseline verified and accepted for %s at %s.\n", strings.ToUpper(run.Module), run.StartedAt)
					if run.Module == "rkhunter" {
						_, _ = fmt.Fprintln(w, "Full host propupd output is logged in /var/log/rkhunter.log.")
					}
					if flusher != nil {
						flusher.Flush()
					}
				}
			}
			break
		}
		if msg.GetLine() != "" {
			sentAny = true
			_, _ = fmt.Fprintln(w, msg.GetLine())
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

func (a *App) handleCancelScan(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	id := r.PathValue("id")
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewScanServiceClient(conn).CancelJob(ctx, &pb.CancelJobRequest{JobId: id})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if !resp.GetCancelled() {
		runs, _ := a.store.Queries.ListJobRuns(r.Context(), 50)
		for _, run := range runs {
			if run.ID == id && (run.Status == "running" || run.Status == "queued") {
				now := time.Now().UTC().Format(time.RFC3339Nano)
				_ = a.store.Queries.UpdateJobRun(r.Context(), db.UpdateJobRunParams{
					Status:       "cancelled",
					FinishedAt:   sqlNullStr(now),
					ErrorMessage: "Cancelled (job was no longer active)",
					ID:           id,
				})
				resp.Cancelled = true
				break
			}
		}
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "scan.cancel", id, nil, "success")
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleDownloadScanLog(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	archivePath := a.findJobLogArchive(r.Context(), id)
	if archivePath == "" {
		writeError(w, http.StatusNotFound, "log archive not found")
		return
	}
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewScanServiceClient(conn).FetchJobLogZip(ctx, &pb.FetchJobLogZipRequest{ArchivePath: archivePath})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, resp.GetFilename()))
	_, _ = w.Write(resp.GetZipBytes())
}

func (a *App) recordBaselineVerifiedRun(ctx context.Context, nodeID, module, archivePath string, logSize int64, logSHA256 string) {
	if nodeID == "" {
		nodeID = "local"
	}
	now := time.Now().UTC()
	nowRFC := now.Format(time.RFC3339)
	nowNano := now.Format(time.RFC3339Nano)
	_ = a.store.Queries.UpsertSetting(ctx, db.UpsertSettingParams{
		Key:       nodeSettingKey(nodeID, "last_baseline_at:"+module),
		ValueText: sqlNullStr(nowRFC),
		UpdatedAt: nowNano,
	})
	runID := uuid.NewString()
	if err := a.store.Queries.InsertJobRunForNode(ctx, nodeID, db.InsertJobRunParams{
		ID:          runID,
		JobID:       "baseline-" + module,
		Module:      module,
		TriggerType: "manual",
		Status:      "done",
		StartedAt:   nowNano,
	}); err == nil {
		_ = a.store.Queries.UpdateJobRun(ctx, db.UpdateJobRunParams{
			Status:         "done",
			FinishedAt:     sqlNullStr(nowNano),
			LogArchivePath: archivePath,
			LogSizeBytes:   logSize,
			LogSha256:      logSHA256,
			ID:             runID,
		})
	}
	for _, st := range []string{"open", "acknowledged", "snoozed"} {
		if findings, err := a.store.Queries.ListFindingsByNode(ctx, nodeID, st, 200); err == nil {
			for _, f := range findings {
				if f.Module == module {
					_ = a.store.Queries.UpdateFindingStatus(ctx, db.UpdateFindingStatusParams{
						Status:          "resolved",
						AllowlistReason: "Baseline accepted",
						ID:              f.ID,
					})
				}
			}
		}
	}
}

func (a *App) handleRkhunterPropupd(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	nodeID := nodeIDFromRequest(r)
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewScanServiceClient(conn).RunRkhunterPropupd(ctx, &pb.RunRkhunterPropupdRequest{})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if !resp.GetSuccess() {
		a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "rkhunter.propupd", "baseline", map[string]string{"output": resp.GetOutput()}, "fail")
		writeError(w, http.StatusBadGateway, resp.GetOutput())
		return
	}
	jobID := resp.GetOutput()
	go func(nid, jid, actor, ip string) {
		ctxWatch, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctxWatch.Done():
				return
			case <-ticker.C:
				c, rpcCtx, dErr := a.rpc.DialNode(ctxWatch, nid)
				if dErr != nil {
					continue
				}
				st, sErr := pb.NewScanServiceClient(c).GetJobStatus(rpcCtx, &pb.GetJobStatusRequest{JobId: jid})
				_ = c.Close()
				if sErr != nil {
					continue
				}
				switch st.GetStatus() {
				case "done":
					a.recordBaselineVerifiedRun(ctxWatch, nid, "rkhunter", st.GetLogArchivePath(), int64(st.GetLogSizeBytes()), st.GetLogSha256())
					_ = a.rpc.SaveNodeBaselineRun(ctxWatch, nid, agent.SaveBaselineRequest{
						Module:         "rkhunter",
						Timestamp:      time.Now().UTC().Format(time.RFC3339),
						LogArchivePath: st.GetLogArchivePath(),
						LogSizeBytes:   st.GetLogSizeBytes(),
						LogSHA256:      st.GetLogSha256(),
					})
					a.store.RecordAudit(ctxWatch, actor, ip, "rkhunter.propupd", "baseline", map[string]string{"job_id": jid, "node_id": nid}, "success")
					return
				case "failed", "cancelled":
					a.store.RecordAudit(ctxWatch, actor, ip, "rkhunter.propupd", "baseline", map[string]string{"job_id": jid, "node_id": nid, "error": st.GetErrorMessage()}, "fail")
					return
				}
			}
		}
	}(nodeID, jobID, u.Username, a.clientIP(r))
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleUpdateJobSchedule(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	mod := r.PathValue("module")
	var body struct {
		CronExpr string `json:"cron_expr"`
		Enabled  bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	body.CronExpr = strings.TrimSpace(body.CronExpr)
	if body.CronExpr == "" {
		writeError(w, http.StatusBadRequest, "cron_expr is required")
		return
	}
	if _, err := cron.ParseStandard(body.CronExpr); err != nil {
		writeError(w, http.StatusBadRequest, "invalid cron expression: "+err.Error())
		return
	}
	nodeID := nodeIDFromRequest(r)
	cfgJSON := "{}"
	if existing, err := a.store.Queries.ListJobsByNode(r.Context(), nodeID); err == nil {
		for _, j := range existing {
			if j.Module == mod && strings.TrimSpace(j.ConfigJson) != "" {
				cfgJSON = j.ConfigJson
				break
			}
		}
	}
	var en int64
	if body.Enabled {
		en = 1
	}
	_ = a.store.Queries.UpsertJobForNode(r.Context(), nodeID, db.UpsertJobParams{
		ID:         mod,
		Module:     mod,
		CronExpr:   body.CronExpr,
		Enabled:    en,
		ConfigJson: cfgJSON,
		UpdatedAt:  time.Now().UTC().Format(time.RFC3339Nano),
	})
	_ = a.rpc.SaveNodeJobSchedule(r.Context(), nodeID, agent.AgentJobSchedule{
		Module:   mod,
		CronExpr: body.CronExpr,
		Enabled:  body.Enabled,
	})
	a.scheduler.Reload(r.Context())
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "schedule.update", mod, body, "success")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handlePortAudit(w http.ResponseWriter, r *http.Request) {
	conn, ctx, err := a.rpc.DialNode(r.Context(), nodeIDFromRequest(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer conn.Close()
	resp, err := pb.NewFirewallAuditServiceClient(conn).AuditPortsAndDocker(ctx, &pb.AuditPortsAndDockerRequest{})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	type portDTO struct {
		Protocol           string `json:"protocol"`
		BindAddress        string `json:"bind_address"`
		Port               uint32 `json:"port"`
		ProcessName        string `json:"process_name"`
		Pid                uint32 `json:"pid"`
		Scope              string `json:"scope"`
		DockerExposed      bool   `json:"docker_exposed"`
		ContainerName      string `json:"container_name"`
		UfwBypassRisk      bool   `json:"ufw_bypass_risk"`
		RiskLevel          string `json:"risk_level"`
		Summary            string `json:"summary"`
		PortKey            string `json:"port_key"`
		RiskAccepted       bool   `json:"risk_accepted,omitempty"`
		ExceptionReason    string `json:"exception_reason,omitempty"`
		ExceptionBy        string `json:"exception_by,omitempty"`
		ExceptionAt        string `json:"exception_at,omitempty"`
		ExceptionExpiresAt string `json:"exception_expires_at,omitempty"`
	}
	now := time.Now().UTC()
	auditTS := now.Format(time.RFC3339Nano)
	nodeID := nodeIDFromRequest(r)
	allowlistedTargets := map[string]string{}
	if alRows, alErr := a.store.Queries.ListFindingsByNode(r.Context(), nodeID, "allowlisted", 1000); alErr == nil {
		for _, f := range alRows {
			if f.Module == "port_audit" {
				allowlistedTargets[strings.ToLower(f.Target)] = f.AllowlistReason
			}
		}
	}
	ports := make([]portDTO, 0, len(resp.GetPorts()))
	unacceptedBypass := 0
	acceptedBypass := 0
	seenBypass := map[string]bool{}
	seenExposed := map[string]bool{}
	for _, p := range resp.GetPorts() {
		target := p.GetContainerName()
		if target == "" {
			target = p.GetProcessName()
		}
		if target == "" {
			target = "unknown"
		}
		key := strings.ToLower(fmt.Sprintf("%s:%d:%s", p.GetProtocol(), p.GetPort(), strings.ReplaceAll(target, " ", "_")))
		dto := portDTO{
			Protocol:      p.GetProtocol(),
			BindAddress:   p.GetBindAddress(),
			Port:          p.GetPort(),
			ProcessName:   p.GetProcessName(),
			Pid:           p.GetPid(),
			Scope:         p.GetScope(),
			DockerExposed: p.GetDockerExposed(),
			ContainerName: p.GetContainerName(),
			UfwBypassRisk: p.GetUfwBypassRisk(),
			RiskLevel:     p.GetRiskLevel(),
			Summary:       p.GetSummary(),
			PortKey:       key,
		}
		bypassTarget := p.GetContainerName() + ":" + strconv.Itoa(int(p.GetPort()))
		if ex, ok := a.loadActiveRiskException(r.Context(), nodeSettingKey(nodeID, "firewall_exception:"), key, now); ok {
			dto.RiskAccepted = true
			dto.ExceptionReason = ex.Reason
			dto.ExceptionBy = ex.AcceptedBy
			dto.ExceptionAt = ex.AcceptedAt
			dto.ExceptionExpiresAt = ex.ExpiresAt
		} else if reason, ok := allowlistedTargets[strings.ToLower(bypassTarget)]; ok && dto.UfwBypassRisk {
			dto.RiskAccepted = true
			dto.ExceptionReason = reason
		} else if reason, ok := allowlistedTargets[key]; ok && !dto.UfwBypassRisk {
			dto.RiskAccepted = true
			dto.ExceptionReason = reason
		}
		if dto.UfwBypassRisk && !seenBypass[key] {
			seenBypass[key] = true
			if dto.RiskAccepted {
				acceptedBypass++
			} else {
				unacceptedBypass++
			}
			if !dto.RiskAccepted || allowlistedTargets[strings.ToLower(bypassTarget)] != "" {
				fp := scheduler.Fingerprint("port_audit", "docker_ufw_bypass", bypassTarget)
				_ = a.store.Queries.UpsertFindingForNode(r.Context(), nodeID, db.UpsertFindingParams{
					ID:              uuid.NewString(),
					Fingerprint:     fp,
					Module:          "port_audit",
					Severity:        "high",
					Title:           "Docker Container Bypasses Host Firewall",
					Target:          bypassTarget,
					Detail:          p.GetSummary(),
					RemediationJson: "[]",
					FirstSeen:       auditTS,
					LastSeen:        auditTS,
				})
			}
		} else if !dto.UfwBypassRisk && p.GetRiskLevel() != "low" && p.GetRiskLevel() != "" && !seenExposed[key] {
			seenExposed[key] = true
			if !dto.RiskAccepted || allowlistedTargets[key] != "" {
				fp := scheduler.Fingerprint("port_audit", "port_exposed", key)
				_ = a.store.Queries.UpsertFindingForNode(r.Context(), nodeID, db.UpsertFindingParams{
					ID:              uuid.NewString(),
					Fingerprint:     fp,
					Module:          "port_audit",
					Severity:        p.GetRiskLevel(),
					Title:           fmt.Sprintf("Exposed Port %s %d (%s)", strings.ToUpper(p.GetProtocol()), p.GetPort(), target),
					Target:          key,
					Detail:          p.GetSummary(),
					RemediationJson: "[]",
					FirstSeen:       auditTS,
					LastSeen:        auditTS,
				})
			}
		}
		ports = append(ports, dto)
	}
	_ = a.store.Queries.ResolveMissingFindingsForModuleByNode(r.Context(), nodeID, "port_audit", auditTS)
	writeJSON(w, http.StatusOK, map[string]any{
		"ufw_installed":           resp.GetUfwInstalled(),
		"ufw_active":              resp.GetUfwActive(),
		"ufw_default_incoming":    resp.GetUfwDefaultIncoming(),
		"ports":                   ports,
		"unaccepted_bypass_count": unacceptedBypass,
		"accepted_bypass_count":   acceptedBypass,
	})
}

func (a *App) handleListAlertChannels(w http.ResponseWriter, r *http.Request) {
	rules, err := a.store.Queries.ListAlertRules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	type safeChannel struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		ChannelType string `json:"channel_type"`
		MinSeverity string `json:"min_severity"`
		Enabled     bool   `json:"enabled"`
		QuietHours  string `json:"quiet_hours_json"`
		CooldownSec int64  `json:"cooldown_sec"`
	}
	out := make([]safeChannel, 0, len(rules))
	for _, r := range rules {
		out = append(out, safeChannel{
			ID:          r.ChannelID,
			Name:        r.ChannelName,
			ChannelType: r.ChannelType,
			MinSeverity: r.MinSeverity,
			Enabled:     r.Enabled == 1,
			QuietHours:  r.QuietHoursJson,
			CooldownSec: r.CooldownSec,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": out})
}

func (a *App) handleCreateAlertChannel(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	var body struct {
		Name        string            `json:"name"`
		ChannelType string            `json:"channel_type"` // "shoutrrr" | "apprise"
		URL         string            `json:"url"`
		MinSeverity string            `json:"min_severity"`
		QuietHours  notify.QuietHours `json:"quiet_hours"`
		CooldownSec int64             `json:"cooldown_sec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if strings.TrimSpace(body.Name) == "" || strings.TrimSpace(body.URL) == "" {
		writeError(w, http.StatusBadRequest, "name and URL are required")
		return
	}
	cfgBytes, _ := json.Marshal(notify.ChannelConfig{URL: strings.TrimSpace(body.URL)})
	enc, err := a.cipher.Encrypt(cfgBytes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	chID := uuid.NewString()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = a.store.Queries.InsertAlertChannel(r.Context(), db.InsertAlertChannelParams{
		ID:          chID,
		Name:        strings.TrimSpace(body.Name),
		ChannelType: body.ChannelType,
		ConfigEnc:   enc,
		Enabled:     1,
		CreatedAt:   now,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	qhBytes, _ := json.Marshal(body.QuietHours)
	if body.MinSeverity == "" {
		body.MinSeverity = "medium"
	}
	if body.CooldownSec <= 0 {
		body.CooldownSec = 3600
	}
	_ = a.store.Queries.UpsertAlertRule(r.Context(), db.UpsertAlertRuleParams{
		ID:             uuid.NewString(),
		ChannelID:      chID,
		MinSeverity:    body.MinSeverity,
		QuietHoursJson: string(qhBytes),
		CooldownSec:    body.CooldownSec,
	})
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "alert.channel_create", body.Name, map[string]string{"type": body.ChannelType}, "success")
	writeJSON(w, http.StatusCreated, map[string]string{"id": chID})
}

func (a *App) handleGetAlertChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ch, err := a.store.Queries.GetAlertChannel(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "alert channel not found")
		return
	}
	var cfg notify.ChannelConfig
	if len(ch.ConfigEnc) > 0 {
		plain, err := a.cipher.Decrypt(ch.ConfigEnc)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to decrypt channel URL")
			return
		}
		_ = json.Unmarshal(plain, &cfg)
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"id":  ch.ID,
		"url": cfg.URL,
	})
}

func (a *App) handleUpdateAlertChannel(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	id := r.PathValue("id")
	existing, err := a.store.Queries.GetAlertChannel(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "alert channel not found")
		return
	}
	var body struct {
		Name        string            `json:"name"`
		ChannelType string            `json:"channel_type"`
		URL         string            `json:"url"`
		MinSeverity string            `json:"min_severity"`
		QuietHours  notify.QuietHours `json:"quiet_hours"`
		CooldownSec int64             `json:"cooldown_sec"`
		Enabled     *bool             `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	chType := strings.TrimSpace(body.ChannelType)
	if chType == "" {
		chType = existing.ChannelType
	}
	enabled := existing.Enabled
	if body.Enabled != nil {
		if *body.Enabled {
			enabled = 1
		} else {
			enabled = 0
		}
	}
	var enc []byte
	updateCfg := false
	if rawURL := strings.TrimSpace(body.URL); rawURL != "" {
		cfgBytes, _ := json.Marshal(notify.ChannelConfig{URL: rawURL})
		enc, err = a.cipher.Encrypt(cfgBytes)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		updateCfg = true
	}
	if err := a.store.Queries.UpdateAlertChannel(r.Context(), id, name, chType, enc, enabled, updateCfg); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if body.MinSeverity == "" {
		body.MinSeverity = "medium"
	}
	if body.CooldownSec <= 0 {
		body.CooldownSec = 3600
	}
	qhBytes, _ := json.Marshal(body.QuietHours)
	if err := a.store.Queries.UpdateAlertRuleByChannelID(r.Context(), id, body.MinSeverity, string(qhBytes), body.CooldownSec); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "alert.channel_update", name, map[string]string{"id": id, "type": chType}, "success")
	writeJSON(w, http.StatusOK, map[string]string{"id": id})
}

func (a *App) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	id := r.PathValue("id")
	_ = a.store.Queries.DeleteAlertChannel(r.Context(), id)
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "alert.channel_delete", id, nil, "success")
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) handleTestAlertURL(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChannelType string `json:"channel_type"`
		URL         string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	body.URL = strings.TrimSpace(body.URL)
	if body.URL == "" {
		writeError(w, http.StatusBadRequest, "url is required")
		return
	}
	if body.ChannelType == "" {
		body.ChannelType = "shoutrrr"
	}
	if err := notify.DeliverTestURL(body.ChannelType, body.URL); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleTestAlertChannel(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value(userCtxKey).(authedUser)
	id := r.PathValue("id")
	if err := a.alerts.SendTest(r.Context(), id); err != nil {
		a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "alert.test", id, map[string]string{"err": err.Error()}, "fail")
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.store.RecordAudit(r.Context(), u.Username, a.clientIP(r), "alert.test", id, nil, "success")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

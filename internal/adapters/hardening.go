package adapters

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
)

const (
	sshdHardeningDropIn = "/etc/ssh/sshd_config.d/99-cairnwall.conf"
)

type HardeningManager struct {
	mu           sync.Mutex
	sshPending   bool
	sshPrevBytes []byte
	hadPrevSSH   bool
	cancelTimer  chan struct{}
}

func NewHardeningManager() *HardeningManager {
	return &HardeningManager{}
}

// ParseLynisReport reads /var/log/lynis-report.dat for hardening score & findings.
func ParseLynisReport(raw string) (score uint32, findings []*pb.ScanFinding) {
	var vulnPkgs, nameservers []string
	seenPkg := map[string]bool{}
	seenNS := map[string]bool{}
	type rawEntry struct {
		ruleID       string
		severity     string
		defaultTitle string
		val          string
	}
	var entries []rawEntry

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "hardening_index="):
			if n, err := strconv.Atoi(strings.TrimPrefix(line, "hardening_index=")); err == nil {
				score = uint32(n)
			}
		case strings.HasPrefix(line, "vulnerable_package[]="):
			pkg := strings.TrimSpace(strings.TrimPrefix(line, "vulnerable_package[]="))
			if pkg != "" && !seenPkg[pkg] {
				seenPkg[pkg] = true
				vulnPkgs = append(vulnPkgs, pkg)
			}
		case strings.HasPrefix(line, "nameserver[]="):
			ns := strings.TrimSpace(strings.TrimPrefix(line, "nameserver[]="))
			if ns != "" && !seenNS[ns] {
				seenNS[ns] = true
				nameservers = append(nameservers, ns)
			}
		case strings.HasPrefix(line, "warning[]="):
			entries = append(entries, rawEntry{
				ruleID:       "lynis_warning",
				severity:     "high",
				defaultTitle: "Lynis Hardening Warning",
				val:          strings.TrimPrefix(line, "warning[]="),
			})
		case strings.HasPrefix(line, "suggestion[]="):
			entries = append(entries, rawEntry{
				ruleID:       "lynis_suggestion",
				severity:     "low",
				defaultTitle: "Lynis Hardening Suggestion",
				val:          strings.TrimPrefix(line, "suggestion[]="),
			})
		}
	}

	for _, e := range entries {
		findings = append(findings, buildLynisFinding(e.val, e.defaultTitle, e.severity, e.ruleID, vulnPkgs, nameservers))
	}
	return score, findings
}

func buildLynisFinding(val, defaultTitle, severity, ruleID string, vulnPkgs, nameservers []string) *pb.ScanFinding {
	parts := strings.Split(val, "|")
	if len(parts) < 2 {
		return &pb.ScanFinding{
			RuleId:   ruleID,
			Severity: severity,
			Title:    defaultTitle,
			Target:   val,
			Detail:   val,
		}
	}
	testID := strings.TrimSpace(parts[0])
	summary := strings.TrimSpace(parts[1])
	title := defaultTitle
	if testID != "" && summary != "" {
		title = fmt.Sprintf("%s: %s", testID, summary)
	} else if summary != "" {
		title = summary
	}

	var details []string
	if len(parts) >= 3 {
		if extra := strings.TrimSpace(parts[2]); extra != "" && extra != "-" {
			details = append(details, extra)
		}
	}
	if len(parts) >= 4 {
		if sol := strings.TrimSpace(parts[3]); sol != "" && sol != "-" {
			details = append(details, "Suggestion: "+sol)
		}
	}
	switch testID {
	case "PKGS-7392":
		if len(vulnPkgs) > 0 {
			details = append(details, "Vulnerable packages: "+strings.Join(vulnPkgs, ", "))
		} else {
			details = append(details, "Run 'apt update && apt list --upgradable' on the host to view upgradable security packages.")
		}
	case "NETW-2705":
		if len(nameservers) > 0 {
			details = append(details, fmt.Sprintf("Configured nameservers (/etc/resolv.conf): %s (Lynis recommends at least 2 responsive DNS servers).", strings.Join(nameservers, ", ")))
		} else {
			details = append(details, "Lynis recommends configuring at least 2 responsive DNS nameservers in /etc/resolv.conf.")
		}
	}
	if len(details) == 0 && summary != "" {
		details = append(details, summary)
	}
	target := testID
	if target == "" {
		target = val
	}
	return &pb.ScanFinding{
		RuleId:   ruleID,
		Severity: severity,
		Title:    title,
		Target:   target,
		Detail:   strings.Join(details, " · "),
	}
}

func (h *HardeningManager) GetSummary() *pb.GetHardeningSummaryResponse {
	_, lynisErr := exec.LookPath("lynis")
	var score uint32
	if raw, err := os.ReadFile("/var/log/lynis-report.dat"); err == nil {
		score, _ = ParseLynisReport(string(raw))
	}

	hasKeys := HasAnySSHAuthorizedKeys()
	sshPwDisabled := isSSHPasswordAuthDisabled()
	sshStatus := "action_needed"
	sshBlock := ""
	if sshPwDisabled {
		sshStatus = "pass"
	} else if !hasKeys {
		sshStatus = "blocked"
		sshBlock = "No SSH public keys found in authorized_keys — add an SSH key before disabling password logins"
	}

	unattendedOK := false
	if _, err := os.Stat("/etc/apt/apt.conf.d/20auto-upgrades"); err == nil {
		unattendedOK = true
	}
	uaStatus := "action_needed"
	if unattendedOK {
		uaStatus = "pass"
	}

	h.mu.Lock()
	pending := h.sshPending
	h.mu.Unlock()

	return &pb.GetHardeningSummaryResponse{
		LynisScore:        score,
		LynisInstalled:    lynisErr == nil,
		SshConfirmPending: pending,
		Checks: []*pb.HardeningCheck{
			{
				Id:              "ssh_disable_password_auth",
				Title:           "Disable SSH Password Logins",
				Description:     "Require SSH keys instead of passwords to stop brute-force attacks.",
				Status:          sshStatus,
				BlockReason:     sshBlock,
				FixSupported:    true,
				RequiresConfirm: true,
			},
			{
				Id:           "enable_unattended_upgrades",
				Title:        "Automatic Security Updates",
				Description:  "Automatically install critical Debian/Ubuntu security patches overnight.",
				Status:       uaStatus,
				FixSupported: true,
			},
		},
	}
}

func (h *HardeningManager) ApplyFix(fixID string) *pb.ApplyHardeningFixResponse {
	switch fixID {
	case "enable_unattended_upgrades":
		cmd := exec.Command("apt-get", "install", "-y", "--no-install-recommends", "unattended-upgrades")
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		if out, err := cmd.CombinedOutput(); err != nil {
			return &pb.ApplyHardeningFixResponse{Success: false, Message: strings.TrimSpace(string(out))}
		}
		const cfg = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"
		if err := os.WriteFile("/etc/apt/apt.conf.d/20auto-upgrades", []byte(cfg), 0o644); err != nil {
			return &pb.ApplyHardeningFixResponse{Success: false, Message: err.Error()}
		}
		return &pb.ApplyHardeningFixResponse{Success: true, Message: "Automatic security updates enabled."}

	case "ssh_disable_password_auth":
		if !HasAnySSHAuthorizedKeys() {
			return &pb.ApplyHardeningFixResponse{
				Success: false,
				Message: "Blocked for your safety: no SSH public keys found in authorized_keys.",
			}
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.cancelTimer != nil {
			close(h.cancelTimer)
		}
		if prev, err := os.ReadFile(sshdHardeningDropIn); err == nil {
			h.sshPrevBytes = prev
			h.hadPrevSSH = true
		} else {
			h.hadPrevSSH = false
		}
		_ = os.MkdirAll(filepath.Dir(sshdHardeningDropIn), 0o755)
		const content = "# Managed by Cairnwall\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
		if err := os.WriteFile(sshdHardeningDropIn, []byte(content), 0o644); err != nil {
			return &pb.ApplyHardeningFixResponse{Success: false, Message: err.Error()}
		}
		if out, err := exec.Command("sshd", "-t").CombinedOutput(); err != nil {
			h.rollbackSSHLocked()
			return &pb.ApplyHardeningFixResponse{Success: false, Message: fmt.Sprintf("sshd -t failed (rolled back): %s", strings.TrimSpace(string(out)))}
		}
		_ = exec.Command("systemctl", "reload-or-restart", "ssh").Run()
		h.sshPending = true
		stopCh := make(chan struct{})
		h.cancelTimer = stopCh
		go func() {
			select {
			case <-time.After(60 * time.Second):
				h.mu.Lock()
				h.rollbackSSHLocked()
				h.sshPending = false
				h.cancelTimer = nil
				h.mu.Unlock()
			case <-stopCh:
			}
		}()
		return &pb.ApplyHardeningFixResponse{
			Success:           true,
			Message:           "SSH password logins disabled. Confirm within 60 seconds or Cairnwall will roll back.",
			NeedsConfirmation: true,
		}
	}
	return &pb.ApplyHardeningFixResponse{Success: false, Message: "unknown fix_id"}
}

func (h *HardeningManager) ConfirmSSH() *pb.ConfirmHardeningChangeResponse {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cancelTimer != nil {
		close(h.cancelTimer)
		h.cancelTimer = nil
		h.sshPending = false
		return &pb.ConfirmHardeningChangeResponse{Confirmed: true, Message: "SSH hardening confirmed."}
	}
	return &pb.ConfirmHardeningChangeResponse{Confirmed: false, Message: "No pending SSH rollback."}
}

func (h *HardeningManager) rollbackSSHLocked() {
	if h.hadPrevSSH {
		_ = os.WriteFile(sshdHardeningDropIn, h.sshPrevBytes, 0o644)
	} else {
		_ = os.Remove(sshdHardeningDropIn)
	}
	_ = exec.Command("systemctl", "reload-or-restart", "ssh").Run()
}

func HasAnySSHAuthorizedKeys() bool {
	candidates := []string{"/root/.ssh/authorized_keys"}
	if matches, err := filepath.Glob("/home/*/.ssh/authorized_keys"); err == nil {
		candidates = append(candidates, matches...)
	}
	for _, p := range candidates {
		if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), "ssh-") {
			return true
		}
	}
	return false
}

func isSSHPasswordAuthDisabled() bool {
	if b, err := os.ReadFile(sshdHardeningDropIn); err == nil {
		return strings.Contains(string(b), "PasswordAuthentication no")
	}
	return false
}

package adapters

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
)

const (
	ufwBackupDir      = "/var/lib/cairnwall/ufw-backup"
	ufwAfterRulesPath = "/etc/ufw/after.rules"
)

type FirewallManager struct {
	mu               sync.Mutex
	ownershipMode    string // "readonly" | "managed" | "disabled"
	dockerUser       bool
	rules            []*pb.FirewallRule
	rollbackDeadline time.Time
	cancelTimer      chan struct{}
}

func NewFirewallManager() *FirewallManager {
	return &FirewallManager{
		ownershipMode: "readonly",
	}
}

func (m *FirewallManager) GetConfig() *pb.GetFirewallConfigResponse {
	m.mu.Lock()
	defer m.mu.Unlock()

	_, ufwErr := exec.LookPath("ufw")
	active := false
	if ufwErr == nil {
		if out, err := exec.Command("ufw", "status").CombinedOutput(); err == nil {
			active = strings.Contains(string(out), "Status: active")
		}
	}
	pending := !m.rollbackDeadline.IsZero() && time.Now().Before(m.rollbackDeadline)
	secsLeft := int32(0)
	if pending {
		secsLeft = int32(time.Until(m.rollbackDeadline).Seconds())
	}
	return &pb.GetFirewallConfigResponse{
		OwnershipMode:       m.ownershipMode,
		UfwInstalled:        ufwErr == nil,
		UfwActive:           active,
		DockerUserEnforced:  m.dockerUser,
		Rules:               m.rules,
		RollbackPending:     pending,
		RollbackSecondsLeft: secsLeft,
	}
}

func (m *FirewallManager) Apply(req *pb.ApplyFirewallRulesetRequest) *pb.ApplyFirewallRulesetResponse {
	m.mu.Lock()
	defer m.mu.Unlock()

	mode := req.GetOwnershipMode()
	if mode != "readonly" && mode != "managed" && mode != "disabled" {
		return &pb.ApplyFirewallRulesetResponse{Success: false, Message: "invalid ownership mode"}
	}
	if mode != "managed" {
		m.ownershipMode = mode
		m.dockerUser = false
		return &pb.ApplyFirewallRulesetResponse{
			Success: true,
			Message: "Firewall mode set to " + mode + " (existing host rules left untouched)",
		}
	}

	if _, err := exec.LookPath("ufw"); err != nil {
		return &pb.ApplyFirewallRulesetResponse{Success: false, Message: "ufw is not installed on host"}
	}

	// Cancel any previous rollback timer
	if m.cancelTimer != nil {
		close(m.cancelTimer)
		m.cancelTimer = nil
	}

	// Snapshot current /etc/ufw/ before applying
	_ = snapshotUFW()

	webPort := req.GetWebPort()
	if webPort == 0 {
		webPort = 8443
	}

	// Always preserve SSH (22), Cairnwall Web UI port, and Agent mTLS port (9443)
	cmds := [][]string{
		{"ufw", "--force", "reset"},
		{"ufw", "default", "deny", "incoming"},
		{"ufw", "default", "allow", "outgoing"},
		{"ufw", "allow", "22/tcp", "comment", "Cairnwall SSH safety"},
		{"ufw", "allow", fmt.Sprintf("%d/tcp", webPort), "comment", "Cairnwall Web UI safety"},
		{"ufw", "allow", "9443/tcp", "comment", "Cairnwall Agent mTLS safety"},
	}
	for _, r := range req.GetRules() {
		if r.GetPort() == 0 || r.GetPort() > 65535 {
			continue
		}
		proto := strings.ToLower(r.GetProtocol())
		if proto != "tcp" && proto != "udp" {
			proto = "tcp"
		}
		act := "allow"
		if r.GetAction() == "deny" {
			act = "deny"
		}
		from := strings.TrimSpace(r.GetFromCidr())
		if from == "" || from == "any" {
			cmds = append(cmds, []string{"ufw", act, fmt.Sprintf("%d/%s", r.GetPort(), proto)})
		} else if _, _, err := net.ParseCIDR(from); err == nil {
			cmds = append(cmds, []string{"ufw", act, "from", from, "to", "any", "port", fmt.Sprintf("%d", r.GetPort()), "proto", proto})
		} else if ip := net.ParseIP(from); ip != nil {
			cmds = append(cmds, []string{"ufw", act, "from", ip.String(), "to", "any", "port", fmt.Sprintf("%d", r.GetPort()), "proto", proto})
		}
	}
	cmds = append(cmds, []string{"ufw", "--force", "enable"})

	for _, c := range cmds {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			_ = restoreUFWSnapshot()
			return &pb.ApplyFirewallRulesetResponse{
				Success: false,
				Message: fmt.Sprintf("ufw command %v failed (rolled back): %s", c, strings.TrimSpace(string(out))),
			}
		}
	}

	if err := syncDockerUserChain(req.GetDockerUserEnforced(), req.GetRules()); err != nil {
		_ = restoreUFWSnapshot()
		return &pb.ApplyFirewallRulesetResponse{Success: false, Message: err.Error()}
	}

	m.ownershipMode = "managed"
	m.dockerUser = req.GetDockerUserEnforced()
	m.rules = req.GetRules()
	m.rollbackDeadline = time.Now().Add(60 * time.Second)
	stopCh := make(chan struct{})
	m.cancelTimer = stopCh

	go func() {
		select {
		case <-time.After(60 * time.Second):
			m.mu.Lock()
			_ = restoreUFWSnapshot()
			m.rollbackDeadline = time.Time{}
			m.cancelTimer = nil
			m.mu.Unlock()
		case <-stopCh:
		}
	}()

	return &pb.ApplyFirewallRulesetResponse{
		Success:               true,
		Message:               "Firewall rules applied. Confirm within 60 seconds or Cairnwall will automatically roll back.",
		NeedsConfirmation:     true,
		ConfirmTimeoutSeconds: 60,
	}
}

func (m *FirewallManager) Confirm() *pb.ConfirmFirewallRulesetResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancelTimer != nil {
		close(m.cancelTimer)
		m.cancelTimer = nil
		m.rollbackDeadline = time.Time{}
		return &pb.ConfirmFirewallRulesetResponse{Confirmed: true, Message: "Firewall ruleset confirmed."}
	}
	return &pb.ConfirmFirewallRulesetResponse{Confirmed: false, Message: "No pending rollback timer."}
}

// RenderDockerUserBlock builds the iptables DOCKER-USER ruleset for UFW after.rules.
func RenderDockerUserBlock(enforce bool, rules []*pb.FirewallRule) string {
	if !enforce {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("# BEGIN CAIRNWALL DOCKER-USER\n*filter\n:DOCKER-USER - [0:0]\n")
	sb.WriteString("-A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n")
	sb.WriteString("-A DOCKER-USER -s 127.0.0.0/8 -j RETURN\n")
	sb.WriteString("-A DOCKER-USER -s 10.0.0.0/8 -j RETURN\n")
	sb.WriteString("-A DOCKER-USER -s 172.16.0.0/12 -j RETURN\n")
	sb.WriteString("-A DOCKER-USER -s 192.168.0.0/16 -j RETURN\n")
	for _, r := range rules {
		if r.GetAction() == "allow" && r.GetPort() > 0 {
			proto := r.GetProtocol()
			if proto != "tcp" && proto != "udp" {
				proto = "tcp"
			}
			sb.WriteString(fmt.Sprintf("-A DOCKER-USER -p %s --dport %d -j RETURN\n", proto, r.GetPort()))
		}
	}
	sb.WriteString("-A DOCKER-USER -j DROP\nCOMMIT\n# END CAIRNWALL DOCKER-USER\n")
	return sb.String()
}

func syncDockerUserChain(enforce bool, rules []*pb.FirewallRule) error {
	raw, err := os.ReadFile(ufwAfterRulesPath)
	if err != nil {
		return nil // non-fatal if file missing in test env
	}
	content := string(raw)
	start := strings.Index(content, "# BEGIN CAIRNWALL DOCKER-USER")
	end := strings.Index(content, "# END CAIRNWALL DOCKER-USER")
	if start >= 0 && end > start {
		afterEnd := end + len("# END CAIRNWALL DOCKER-USER")
		if afterEnd < len(content) && content[afterEnd] == '\n' {
			afterEnd++
		}
		content = content[:start] + content[afterEnd:]
	}
	block := RenderDockerUserBlock(enforce, rules)
	if block != "" {
		if !strings.HasSuffix(content, "\n") {
			content += "\n"
		}
		content += block
	}
	if err := os.WriteFile(ufwAfterRulesPath, []byte(content), 0o640); err != nil {
		return err
	}
	_ = exec.Command("ufw", "reload").Run()
	return nil
}

func snapshotUFW() error {
	_ = os.RemoveAll(ufwBackupDir)
	if err := os.MkdirAll(ufwBackupDir, 0o700); err != nil {
		return err
	}
	for _, name := range []string{"user.rules", "user6.rules", "after.rules", "ufw.conf"} {
		src := filepath.Join("/etc/ufw", name)
		if b, err := os.ReadFile(src); err == nil {
			_ = os.WriteFile(filepath.Join(ufwBackupDir, name), b, 0o640)
		}
	}
	return nil
}

func restoreUFWSnapshot() error {
	for _, name := range []string{"user.rules", "user6.rules", "after.rules", "ufw.conf"} {
		bak := filepath.Join(ufwBackupDir, name)
		if b, err := os.ReadFile(bak); err == nil {
			_ = os.WriteFile(filepath.Join("/etc/ufw", name), b, 0o640)
		}
	}
	if conf, err := os.ReadFile("/etc/ufw/ufw.conf"); err == nil && !strings.Contains(string(conf), "ENABLED=yes") {
		return exec.Command("ufw", "--force", "disable").Run()
	}
	return exec.Command("ufw", "reload").Run()
}

// UFWOutputAllowsPort reports whether `ufw status` output has an ALLOW rule for the given TCP port.
func UFWOutputAllowsPort(out string, port int) bool {
	portStr := fmt.Sprintf("%d", port)
	tcpStr := fmt.Sprintf("%d/tcp", port)
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "Status:") || strings.HasPrefix(trimmed, "To ") || strings.HasPrefix(trimmed, "--") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		target := fields[0]
		if target != tcpStr && target != portStr {
			continue
		}
		for _, f := range fields[1:] {
			if strings.EqualFold(f, "ALLOW") {
				return true
			}
			if strings.EqualFold(f, "DENY") || strings.EqualFold(f, "REJECT") {
				return false
			}
		}
	}
	return false
}

// EnsureAgentUFWPortAllowed checks if UFW is active and ensures the agent mTLS port is allowed.
func EnsureAgentUFWPortAllowed(port int) (bool, error) {
	if port <= 0 || port > 65535 {
		port = 9443
	}
	if _, err := exec.LookPath("ufw"); err != nil {
		return false, nil
	}
	out, err := exec.Command("ufw", "status").CombinedOutput()
	if err != nil {
		return false, err
	}
	statusStr := string(out)
	if !strings.Contains(statusStr, "Status: active") {
		return false, nil
	}
	if UFWOutputAllowsPort(statusStr, port) {
		// Also heal split-brain state where kernel UFW is active but /etc/ufw/ufw.conf still has ENABLED=no.
		if conf, err := os.ReadFile("/etc/ufw/ufw.conf"); err == nil && !strings.Contains(string(conf), "ENABLED=yes") {
			_ = exec.Command("ufw", "--force", "enable").Run()
			_ = exec.Command("ufw", "reload").Run()
			return true, nil
		}
		return false, nil
	}
	rule := fmt.Sprintf("%d/tcp", port)
	if addOut, addErr := exec.Command("ufw", "allow", rule, "comment", "Cairnwall Agent mTLS").CombinedOutput(); addErr != nil {
		return false, fmt.Errorf("ufw allow %s: %s (%w)", rule, strings.TrimSpace(string(addOut)), addErr)
	}
	if conf, err := os.ReadFile("/etc/ufw/ufw.conf"); err == nil && !strings.Contains(string(conf), "ENABLED=yes") {
		_ = exec.Command("ufw", "--force", "enable").Run()
		_ = exec.Command("ufw", "reload").Run()
	}
	return true, nil
}

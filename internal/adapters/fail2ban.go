package adapters

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
)

const Fail2banLocalPath = "/etc/fail2ban/jail.d/cairnwall.local"

// RenderFail2banConfig generates a safe jail.d/cairnwall.local configuration
// with automatic RFC1918 + Admin IP + default gateway allowlisting.
func RenderFail2banConfig(cfg Fail2banConfig, adminIP, gatewayIP string) string {
	var ignore []string
	ignore = append(ignore, "127.0.0.1/8", "::1")
	if cfg.AutoAllowlistLAN {
		ignore = append(ignore, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
	}
	if ip := net.ParseIP(strings.TrimSpace(adminIP)); ip != nil {
		ignore = append(ignore, ip.String())
	}
	if ip := net.ParseIP(strings.TrimSpace(gatewayIP)); ip != nil {
		ignore = append(ignore, ip.String())
	}
	for _, extra := range cfg.ExtraAllowlistIPs {
		trimmed := strings.TrimSpace(extra)
		if trimmed == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(trimmed); err == nil {
			ignore = append(ignore, trimmed)
		} else if ip := net.ParseIP(trimmed); ip != nil {
			ignore = append(ignore, ip.String())
		}
	}

	return fmt.Sprintf(`# Managed by Cairnwall — do not edit manually
[DEFAULT]
ignoreip = %s
findtime = %dm
bantime = %dm
maxretry = %d

[sshd]
enabled = %t
`, strings.Join(dedupeStrings(ignore), " "), cfg.FindTimeMinutes, cfg.BanTimeMinutes, cfg.MaxRetry, cfg.SSHDEnabled)
}

func ApplyFail2banConfig(cfg Fail2banConfig, adminIP string) error {
	if err := os.MkdirAll(filepath.Dir(Fail2banLocalPath), 0o755); err != nil {
		return err
	}
	gw := detectDefaultGateway()
	rendered := RenderFail2banConfig(cfg, adminIP, gw)
	var prev []byte
	hadPrev := false
	if b, err := os.ReadFile(Fail2banLocalPath); err == nil {
		prev = b
		hadPrev = true
	}
	if err := os.WriteFile(Fail2banLocalPath, []byte(rendered), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("fail2ban-client", "-t").CombinedOutput(); err != nil {
		if hadPrev {
			_ = os.WriteFile(Fail2banLocalPath, prev, 0o644)
		} else {
			_ = os.Remove(Fail2banLocalPath)
		}
		return fmt.Errorf("fail2ban config validation failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	_ = exec.Command("systemctl", "reload-or-restart", "fail2ban").Run()
	return nil
}

func GetFail2banStatus() *pb.GetFail2BanStatusResponse {
	resp := &pb.GetFail2BanStatusResponse{}
	if _, err := exec.LookPath("fail2ban-client"); err != nil {
		return resp
	}
	resp.Installed = true
	resp.ServiceActive = exec.Command("systemctl", "is-active", "--quiet", "fail2ban").Run() == nil
	_, err := os.Stat(Fail2banLocalPath)
	resp.ConfiguredByCairnwall = err == nil

	if resp.ServiceActive {
		if out, err := exec.Command("fail2ban-client", "status").CombinedOutput(); err == nil {
			jails := parseJailList(string(out))
			for _, j := range jails {
				if jOut, err := exec.Command("fail2ban-client", "status", j).CombinedOutput(); err == nil {
					resp.Jails = append(resp.Jails, ParseJailStatus(j, string(jOut)))
				}
			}
		}
	}

	if raw, err := os.ReadFile("/var/log/fail2ban.log"); err == nil {
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) > 40 {
			lines = lines[len(lines)-40:]
		}
		resp.RecentLogs = lines
	}
	return resp
}

var (
	reCurrentlyBanned = regexp.MustCompile(`Currently banned:\s*(\d+)`)
	reTotalBanned     = regexp.MustCompile(`Total banned:\s*(\d+)`)
	reBannedIPList    = regexp.MustCompile(`Banned IP list:\s*(.*)`)
)

func parseJailList(out string) []string {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Jail list:") {
			_, rhs, _ := strings.Cut(line, ":")
			var jails []string
			for _, part := range strings.Split(rhs, ",") {
				if j := strings.TrimSpace(part); j != "" {
					jails = append(jails, j)
				}
			}
			return jails
		}
	}
	return nil
}

func ParseJailStatus(name, out string) *pb.JailInfo {
	ji := &pb.JailInfo{Name: name, Enabled: true}
	if m := reCurrentlyBanned.FindStringSubmatch(out); len(m) == 2 {
		n, _ := strconv.Atoi(m[1])
		ji.CurrentlyBanned = uint32(n)
	}
	if m := reTotalBanned.FindStringSubmatch(out); len(m) == 2 {
		n, _ := strconv.Atoi(m[1])
		ji.TotalBanned = uint32(n)
	}
	if m := reBannedIPList.FindStringSubmatch(out); len(m) == 2 {
		for _, ip := range strings.Fields(m[1]) {
			ji.BannedIps = append(ji.BannedIps, ip)
		}
	}
	return ji
}

func BanIP(jail, ip string) error {
	if net.ParseIP(strings.TrimSpace(ip)) == nil {
		return fmt.Errorf("invalid IP address: %q", ip)
	}
	if jail == "" {
		jail = "sshd"
	}
	out, err := exec.Command("fail2ban-client", "set", jail, "banip", strings.TrimSpace(ip)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func UnbanIP(jail, ip string) error {
	if net.ParseIP(strings.TrimSpace(ip)) == nil {
		return fmt.Errorf("invalid IP address: %q", ip)
	}
	if jail == "" {
		jail = "sshd"
	}
	out, err := exec.Command("fail2ban-client", "set", jail, "unbanip", strings.TrimSpace(ip)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func ControlSystemdService(serviceName, action string) (bool, error) {
	switch serviceName {
	case "fail2ban", "crowdsec", "crowdsec-firewall-bouncer":
	default:
		return false, fmt.Errorf("service %q not allowlisted", serviceName)
	}
	switch action {
	case "start", "stop", "restart":
	default:
		return false, fmt.Errorf("action %q not allowlisted", action)
	}
	if out, err := exec.Command("systemctl", action, serviceName).CombinedOutput(); err != nil {
		return false, fmt.Errorf("%s: %w", strings.TrimSpace(string(out)), err)
	}
	active := exec.Command("systemctl", "is-active", "--quiet", serviceName).Run() == nil
	return active, nil
}

func detectDefaultGateway() string {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "via" {
			return fields[i+1]
		}
	}
	return ""
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

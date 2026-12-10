package adapters

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"

	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
)

const AideCairnwallConf = "/etc/aide/aide.conf.d/99_cairnwall"

// EnsureFocusedAIDEConfig keeps AIDE fast & low-noise on Raspberry Pi / N100 hardware.
func EnsureFocusedAIDEConfig() error {
	return EnsureAIDEConfig(AIDEPresets["balanced"])
}

// EnsureAIDEConfig writes the active preset or custom AIDE rules to /etc/aide/aide.conf.d/99_cairnwall.
func EnsureAIDEConfig(cfg AIDEConfig) error {
	_ = os.MkdirAll("/etc/aide/aide.conf.d", 0o755)
	_ = os.MkdirAll("/var/lib/aide", 0o700)
	if err := ensureCairnwallAideBaseConf(); err != nil {
		return err
	}
	return os.WriteFile(AideCairnwallConf, []byte(RenderAIDERules(cfg)), 0o644)
}

func ensureCairnwallAideBaseConf() error {
	const baseConf = `# Managed by Cairnwall — standalone AIDE config
database_in=file:/var/lib/aide/aide.db
database_out=file:/var/lib/aide/aide.db.new
database_new=file:/var/lib/aide/aide.db.new
gzip_dbout=no
@@include /etc/aide/aide.conf.d/99_cairnwall
`
	existing, err := os.ReadFile("/etc/aide/aide.conf")
	if err != nil || strings.Contains(string(existing), "Managed by Cairnwall") || !strings.Contains(string(existing), "99_cairnwall") {
		if err == nil && !strings.Contains(string(existing), "Managed by Cairnwall") {
			if _, bakErr := os.Stat("/etc/aide/aide.conf.cairnwall-bak"); bakErr != nil {
				_ = os.WriteFile("/etc/aide/aide.conf.cairnwall-bak", existing, 0o644)
			}
		}
		return os.WriteFile("/etc/aide/aide.conf", []byte(baseConf), 0o644)
	}
	return nil
}

func ParseAIDEOutput(output string) []*pb.ScanFinding {
	var findings []*pb.ScanFinding
	section := ""
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		switch trimmed {
		case "Added entries:":
			section = "added"
			continue
		case "Removed entries:":
			section = "removed"
			continue
		case "Changed entries:":
			section = "changed"
			continue
		case "Detailed information about changes:", "The attributes of the (uncompressed) database(s):":
			section = ""
			continue
		}
		if section != "" {
			if trimmed == "" || strings.HasPrefix(trimmed, "---") {
				continue
			}
			if idx := strings.Index(trimmed, ": "); idx > 0 {
				path := strings.TrimSpace(trimmed[idx+2:])
				if path != "" {
					findings = append(findings, &pb.ScanFinding{
						RuleId:   "aide_file_change",
						Severity: "medium",
						Title:    "File Integrity Change Detected",
						Target:   path,
						Detail:   fmt.Sprintf("%s: %s (%s)", section, path, strings.TrimSpace(trimmed[:idx])),
					})
				}
			}
			continue
		}
		if strings.HasPrefix(trimmed, "added:") || strings.HasPrefix(trimmed, "removed:") || strings.HasPrefix(trimmed, "changed:") {
			findings = append(findings, &pb.ScanFinding{
				RuleId:   "aide_file_change",
				Severity: "medium",
				Title:    "File Integrity Change Detected",
				Target:   trimmed,
				Detail:   trimmed,
			})
		}
	}
	return findings
}

func AcceptAideBaseline() (string, error) {
	if _, err := os.Stat(AideCairnwallConf); err != nil {
		_ = EnsureFocusedAIDEConfig()
	} else {
		_ = os.MkdirAll("/var/lib/aide", 0o700)
		_ = ensureCairnwallAideBaseConf()
	}
	if _, err := os.Stat("/var/lib/aide/aide.db"); err != nil {
		_ = os.Remove("/var/lib/aide/aide.db.new")
		out, err := exec.Command("aide", "--init", "-c", "/etc/aide/aide.conf").CombinedOutput()
		if err != nil {
			return string(out), err
		}
		if rnErr := os.Rename("/var/lib/aide/aide.db.new", "/var/lib/aide/aide.db"); rnErr != nil {
			return string(out), rnErr
		}
		return string(out), nil
	}
	_ = os.Remove("/var/lib/aide/aide.db.new")
	cmd := exec.Command("aide", "--update", "-c", "/etc/aide/aide.conf")
	outBytes, err := cmd.CombinedOutput()
	out := string(outBytes)
	// AIDE returns exit codes 1-7 when file differences are detected while still writing aide.db.new.
	exitCode := 0
	if cmd.ProcessState != nil {
		exitCode = cmd.ProcessState.ExitCode()
	}
	if err != nil && exitCode > 7 {
		return out, err
	}
	if st, statErr := os.Stat("/var/lib/aide/aide.db.new"); statErr != nil || st.Size() == 0 {
		if err != nil {
			return out, err
		}
		return out, os.ErrNotExist
	}
	if rnErr := os.Rename("/var/lib/aide/aide.db.new", "/var/lib/aide/aide.db"); rnErr != nil {
		return out, rnErr
	}
	return out, nil
}

// CrowdSec adapter
const (
	crowdsecConfigPath     = "/etc/crowdsec/config.yaml"
	crowdsecCredsPath      = "/etc/crowdsec/local_api_credentials.yaml"
	crowdsecBouncerPath        = "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
	crowdsecBouncerLocalPath   = "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local"
	crowdsecPendingRegPath     = "/var/lib/crowdsec/pending-registration"
	crowdsecPortNotePath       = "/etc/cairnwall/crowdsec-port-note"
	crowdsecBouncerErrPath = "/etc/cairnwall/crowdsec-bouncer-error"
)

var (
	reCrowdSecListenURI = regexp.MustCompile(`(?m)^\s*listen_uri:\s*([^\s#]+)`)
	reCredsURL          = regexp.MustCompile(`(?m)^(\s*url:\s*)([^\s#]+)`)
	reBouncerAPIURL     = regexp.MustCompile(`(?m)^(\s*api_url:\s*)([^\s#]+)`)
	reBouncerAPIKey     = regexp.MustCompile(`(?m)^(\s*api_key:\s*)([^\s#]+)`)
)

func syncYAMLField(path string, re *regexp.Regexp, want string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if !re.Match(raw) {
		return false, nil
	}
	updated := re.ReplaceAllString(string(raw), "${1}"+want)
	if updated == string(raw) {
		return false, nil
	}
	return true, os.WriteFile(path, []byte(updated), 0o600)
}

func syncCrowdSecPortConfigs(listenURI string) (bool, error) {
	if listenURI == "" {
		return false, nil
	}
	c1, err := syncYAMLField(crowdsecCredsPath, reCredsURL, "http://"+listenURI)
	if err != nil {
		return false, err
	}
	c2, err := syncYAMLField(crowdsecBouncerPath, reBouncerAPIURL, "http://"+listenURI+"/")
	if err != nil {
		return c1, err
	}
	c3, err := syncYAMLField(crowdsecBouncerLocalPath, reBouncerAPIURL, "http://"+listenURI+"/")
	if err != nil {
		return c1 || c2, err
	}
	return c1 || c2 || c3, nil
}

func readCrowdSecListenURI() string {
	raw, err := os.ReadFile(crowdsecConfigPath)
	if err != nil {
		return "127.0.0.1:8080"
	}
	if m := reCrowdSecListenURI.FindSubmatch(raw); len(m) == 2 {
		return strings.Trim(strings.TrimSpace(string(m[1])), `"'`)
	}
	return "127.0.0.1:8080"
}

func readCrowdSecPortNote(listenURI string) string {
	if listenURI == "" || listenURI == "127.0.0.1:8080" {
		return ""
	}
	if raw, err := os.ReadFile(crowdsecPortNotePath); err == nil {
		if note := strings.TrimSpace(string(raw)); note != "" {
			return note
		}
	}
	return fmt.Sprintf("CrowdSec LAPI is configured on %s (changed from default 127.0.0.1:8080).", listenURI)
}

func isTCPAddrAvailable(addr string) bool {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func replaceInFileIfPresent(path, oldStr, newStr string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	updated := strings.ReplaceAll(string(raw), oldStr, newStr)
	if updated == string(raw) {
		return nil
	}
	return os.WriteFile(path, []byte(updated), 0o600)
}

// EnsureCrowdSecBouncer ensures crowdsec-firewall-bouncer points to the active
// LAPI listen_uri, is running, and has a valid registered API key if needed.
func EnsureCrowdSecBouncer() (bool, error) {
	if _, err := exec.LookPath("cscli"); err != nil {
		return false, nil
	}
	if exec.Command("systemctl", "is-active", "--quiet", "crowdsec").Run() != nil {
		return false, nil
	}
	listenURI := readCrowdSecListenURI()
	healed, sErr := syncCrowdSecPortConfigs(listenURI)
	if sErr != nil {
		return false, sErr
	}

	if exec.Command("systemctl", "is-active", "--quiet", "crowdsec-firewall-bouncer").Run() == nil && !healed {
		_ = os.Remove(crowdsecBouncerErrPath)
		return false, nil
	}

	// Debian/Ubuntu packages create /var/lib/crowdsec/pending-registration when
	// crowdsec LAPI was unreachable during apt install, which causes systemd's
	// ConditionPathExists=!/var/lib/crowdsec/pending-registration to skip startup.
	if _, statErr := os.Stat(crowdsecPendingRegPath); statErr == nil {
		if raw, rErr := os.ReadFile(crowdsecBouncerPath); rErr == nil {
			if m := reBouncerAPIKey.FindSubmatch(raw); len(m) == 3 {
				k := strings.Trim(strings.TrimSpace(string(m[2])), `"'`)
				if k != "" && !strings.Contains(k, "${") && !strings.Contains(strings.ToLower(k), "api_key") {
					_ = os.Remove(crowdsecPendingRegPath)
					healed = true
				}
			}
		}
	}

	_ = exec.Command("systemctl", "restart", "crowdsec-firewall-bouncer").Run()
	if exec.Command("systemctl", "is-active", "--quiet", "crowdsec-firewall-bouncer").Run() == nil {
		_ = os.Remove(crowdsecBouncerErrPath)
		return true, nil
	}

	// If the bouncer still fails to stay up (e.g. installed while LAPI was down),
	// check for missing/invalid API key and auto-register a bouncer key.
	needsKey := false
	if raw, err := os.ReadFile(crowdsecBouncerPath); err == nil {
		if m := reBouncerAPIKey.FindSubmatch(raw); len(m) == 3 {
			k := strings.Trim(strings.TrimSpace(string(m[2])), `"'`)
			if k == "" || strings.Contains(k, "${") || strings.Contains(strings.ToLower(k), "api_key") {
				needsKey = true
			}
		} else {
			needsKey = true
		}
	}
	if !needsKey {
		bLogs := readServiceLogs("/var/log/crowdsec-firewall-bouncer.log", "crowdsec-firewall-bouncer", true)
		jOut, _ := exec.Command("journalctl", "-u", "crowdsec-firewall-bouncer", "-n", "20", "--no-pager").CombinedOutput()
		low := strings.ToLower(strings.Join(bLogs, "\n") + "\n" + string(jOut))
		if strings.Contains(low, "403") || strings.Contains(low, "401") || strings.Contains(low, "unauthorized") ||
			strings.Contains(low, "access forbidden") || strings.Contains(low, "forbidden") ||
			strings.Contains(low, "api key") || strings.Contains(low, "apikey") || strings.Contains(low, "api_key") {
			needsKey = true
		}
	}
	if needsKey {
		_ = exec.Command("cscli", "bouncers", "delete", "cairnwall-firewall-bouncer").Run()
		if keyOut, kErr := exec.Command("cscli", "bouncers", "add", "cairnwall-firewall-bouncer", "-o", "raw").Output(); kErr == nil {
			key := strings.TrimSpace(string(keyOut))
			if key != "" {
				for _, bPath := range []string{crowdsecBouncerPath, crowdsecBouncerLocalPath} {
					if raw, rErr := os.ReadFile(bPath); rErr == nil {
						var updated string
						if reBouncerAPIKey.Match(raw) {
							updated = reBouncerAPIKey.ReplaceAllString(string(raw), "${1}"+key)
						} else if bPath == crowdsecBouncerPath {
							updated = string(raw) + "\napi_key: " + key + "\n"
						} else {
							continue
						}
						_ = os.WriteFile(bPath, []byte(updated), 0o600)
					}
				}
				_ = os.Remove(crowdsecPendingRegPath)
				_ = exec.Command("systemctl", "restart", "crowdsec-firewall-bouncer").Run()
			}
		}
	}

	if exec.Command("systemctl", "is-active", "--quiet", "crowdsec-firewall-bouncer").Run() != nil {
		errMsg := "crowdsec-firewall-bouncer is not active"
		bLogs := readServiceLogs("/var/log/crowdsec-firewall-bouncer.log", "crowdsec-firewall-bouncer", true)
		for i := len(bLogs) - 1; i >= 0; i-- {
			l := strings.TrimSpace(bLogs[i])
			if strings.Contains(l, "level=fatal") || strings.Contains(l, "level=error") {
				errMsg = l
				break
			}
		}
		if errMsg == "crowdsec-firewall-bouncer is not active" {
			for i := len(bLogs) - 1; i >= 0; i-- {
				l := strings.TrimSpace(bLogs[i])
				if l != "" && !strings.Contains(l, "systemd[1]:") && !strings.Contains(l, "removing 'crowdsec") {
					errMsg = l
					break
				}
			}
		}
		if errMsg == "crowdsec-firewall-bouncer is not active" {
			if jOut, jErr := exec.Command("journalctl", "-u", "crowdsec-firewall-bouncer", "-n", "10", "--no-pager").CombinedOutput(); jErr == nil {
				lines := strings.Split(strings.TrimSpace(string(jOut)), "\n")
				for i := len(lines) - 1; i >= 0; i-- {
					l := strings.TrimSpace(lines[i])
					if l != "" && !strings.Contains(l, "systemd[1]:") {
						errMsg = l
						break
					}
				}
				if errMsg == "crowdsec-firewall-bouncer is not active" && len(lines) > 0 {
					errMsg = strings.TrimSpace(lines[len(lines)-1])
				}
			}
		}
		_ = os.MkdirAll("/etc/cairnwall", 0o755)
		_ = os.WriteFile(crowdsecBouncerErrPath, []byte(errMsg+"\n"), 0o644)
		return healed, fmt.Errorf("%s", errMsg)
	}
	_ = os.Remove(crowdsecBouncerErrPath)
	return true, nil
}

// EnsureCrowdSecLAPIPort checks whether CrowdSec's configured LAPI port is
// occupied while the service is stopped, and always keeps local_api_credentials.yaml
// and crowdsec-firewall-bouncer.yaml synced with config.yaml's listen_uri.
func EnsureCrowdSecLAPIPort() (bool, string, string, error) {
	if _, err := exec.LookPath("cscli"); err != nil {
		return false, "", "", nil
	}
	curURI := readCrowdSecListenURI()
	if exec.Command("systemctl", "is-active", "--quiet", "crowdsec").Run() == nil {
		bHealed, _ := EnsureCrowdSecBouncer()
		return bHealed, curURI, readCrowdSecPortNote(curURI), nil
	}
	if curURI != "" && isTCPAddrAvailable(curURI) {
		synced, _ := syncCrowdSecPortConfigs(curURI)
		return synced, curURI, readCrowdSecPortNote(curURI), nil
	}

	for port := 8085; port <= 8099; port++ {
		candidate := fmt.Sprintf("127.0.0.1:%d", port)
		if !isTCPAddrAvailable(candidate) {
			continue
		}
		for _, path := range []string{crowdsecConfigPath, crowdsecCredsPath, crowdsecBouncerPath} {
			if err := replaceInFileIfPresent(path, curURI, candidate); err != nil {
				return false, curURI, "", fmt.Errorf("update %s: %w", path, err)
			}
		}
		note := fmt.Sprintf("CrowdSec LAPI was automatically moved from %s to %s because %s was already in use.", curURI, candidate, curURI)
		_ = os.MkdirAll("/etc/cairnwall", 0o755)
		_ = os.WriteFile(crowdsecPortNotePath, []byte(note+"\n"), 0o644)
		_ = exec.Command("systemctl", "restart", "crowdsec").Run()
		_, _ = EnsureCrowdSecBouncer()
		return true, candidate, note, nil
	}
	return false, curURI, "", fmt.Errorf("no free LAPI port found in 8085-8099 while %s is in use", curURI)
}

func GetCrowdSecStatus() *pb.GetCrowdSecStatusResponse {
	resp := &pb.GetCrowdSecStatusResponse{}
	if _, err := exec.LookPath("cscli"); err != nil {
		return resp
	}
	resp.Installed = true
	resp.ServiceActive = exec.Command("systemctl", "is-active", "--quiet", "crowdsec").Run() == nil
	resp.BouncerActive = exec.Command("systemctl", "is-active", "--quiet", "crowdsec-firewall-bouncer").Run() == nil
	resp.LapiListenUri = readCrowdSecListenURI()
	resp.PortReassignedNote = readCrowdSecPortNote(resp.LapiListenUri)
	if !resp.BouncerActive {
		if raw, err := os.ReadFile(crowdsecBouncerErrPath); err == nil {
			resp.BouncerError = strings.TrimSpace(string(raw))
		}
	}

	if out, err := exec.Command("cscli", "decisions", "list", "-o", "json").Output(); err == nil {
		var raw []struct {
			ID        int64  `json:"id"`
			Value     string `json:"value"`
			Type      string `json:"type"`
			Scenario  string `json:"scenario"`
			Duration  string `json:"duration"`
		}
		if json.Unmarshal(out, &raw) == nil {
			for _, d := range raw {
				resp.Decisions = append(resp.Decisions, &pb.CrowdSecDecision{
					Id:       d.ID,
					Value:    d.Value,
					Type:     d.Type,
					Scenario: d.Scenario,
					Duration: d.Duration,
				})
			}
		}
	}
	resp.RecentLogs = readServiceLogs("/var/log/crowdsec.log", "crowdsec", resp.ServiceActive)
	resp.BouncerLogs = readServiceLogs("/var/log/crowdsec-firewall-bouncer.log", "crowdsec-firewall-bouncer", true)
	return resp
}

func readServiceLogs(logPath, unit string, preferFile bool) []string {
	if preferFile && logPath != "" {
		if raw, err := os.ReadFile(logPath); err == nil {
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(lines) > 40 {
				lines = lines[len(lines)-40:]
			}
			if len(lines) > 0 && lines[0] != "" {
				return lines
			}
		}
	}
	if out, err := exec.Command("journalctl", "-u", unit, "-n", "40", "--no-pager").CombinedOutput(); err == nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) > 0 && lines[0] != "" {
			return lines
		}
	}
	return nil
}

func CrowdSecBanIP(ip, duration, reason string) error {
	if duration == "" {
		duration = "4h"
	}
	if reason == "" {
		reason = "manual ban via Cairnwall"
	}
	return exec.Command("cscli", "decisions", "add", "-i", ip, "-d", duration, "-r", reason).Run()
}

func CrowdSecUnbanIP(ip string) error {
	return exec.Command("cscli", "decisions", "delete", "-i", ip).Run()
}

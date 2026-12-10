package adapters

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
)

// ParseAptSimulatedUpgrade parses `apt-get -s -q upgrade` output for `Inst <pkg>` lines.
func ParseAptSimulatedUpgrade(out string) []string {
	var pkgs []string
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && !seen[fields[1]] {
			seen[fields[1]] = true
			pkgs = append(pkgs, fields[1])
		}
	}
	return pkgs
}

// ParseCrowdSecHubList parses `cscli hub list -o json` for outdated hub items.
func ParseCrowdSecHubList(raw []byte) []string {
	var data map[string][]struct {
		Name         string `json:"name"`
		Status       string `json:"status"`
		LocalVersion string `json:"local_version"`
		Version      string `json:"version"`
	}
	if json.Unmarshal(raw, &data) != nil {
		return nil
	}
	var outdated []string
	seen := map[string]bool{}
	for kind, items := range data {
		for _, it := range items {
			st := strings.ToLower(it.Status)
			if strings.Contains(st, "update") || strings.Contains(st, "outdated") ||
				(it.LocalVersion != "" && it.Version != "" && it.LocalVersion != it.Version && strings.Contains(st, "enabled")) {
				label := fmt.Sprintf("%s:%s", kind, it.Name)
				if !seen[label] {
					seen[label] = true
					outdated = append(outdated, label)
				}
			}
		}
	}
	return outdated
}

// GetHostMaintenanceStatus inspects reboot-required, apt upgrades, CrowdSec hub, and ClamAV DB age.
func GetHostMaintenanceStatus() *pb.GetHostMaintenanceStatusResponse {
	resp := &pb.GetHostMaintenanceStatusResponse{}

	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		resp.RebootRequired = true
		if raw, rErr := os.ReadFile("/var/run/reboot-required.pkgs"); rErr == nil {
			seen := map[string]bool{}
			for _, line := range strings.Split(string(raw), "\n") {
				pkg := strings.TrimSpace(line)
				if pkg != "" && !seen[pkg] {
					seen[pkg] = true
					resp.RebootPkgs = append(resp.RebootPkgs, pkg)
				}
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(4)

	go func() {
		defer wg.Done()
		if out, err := exec.CommandContext(ctx, "apt-get", "-s", "-q", "upgrade").Output(); err == nil {
			pkgs := ParseAptSimulatedUpgrade(string(out))
			resp.OsUpdatesCount = uint32(len(pkgs))
			if len(pkgs) > 30 {
				resp.OsUpdatePkgs = pkgs[:30]
			} else {
				resp.OsUpdatePkgs = pkgs
			}
		}
	}()

	go func() {
		defer wg.Done()
		if _, err := exec.LookPath("cscli"); err == nil {
			if out, err := exec.CommandContext(ctx, "cscli", "hub", "list", "-o", "json").Output(); err == nil {
				outdated := ParseCrowdSecHubList(out)
				resp.CrowdsecHubOutdatedCount = uint32(len(outdated))
				if len(outdated) > 20 {
					resp.CrowdsecHubOutdated = outdated[:20]
				} else {
					resp.CrowdsecHubOutdated = outdated
				}
			}
		}
	}()

	go func() {
		defer wg.Done()
		if _, err := exec.LookPath("clamdscan"); err == nil {
			if out, err := exec.CommandContext(ctx, "clamdscan", "--version").CombinedOutput(); err == nil {
				if _, stale, age := ParseClamAVDBAge(string(out)); stale {
					resp.ClamavDbOutdated = true
					resp.ClamavDbAge = age
				}
			}
		}
	}()

	go func() {
		defer wg.Done()
		if _, trivyStale, trivyAge := CheckTrivyDBAge(); trivyStale {
			resp.TrivyDbOutdated = true
			resp.TrivyDbAge = trivyAge
		}
	}()

	wg.Wait()
	return resp
}

// StreamCommand runs a command, merging stdout and stderr and invoking onLine for
// each line as it arrives, while returning the full combined output for archiving.
func StreamCommand(ctx context.Context, env []string, onLine func(string), name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = env
	}
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return "", err
	}
	waitCh := make(chan error, 1)
	go func() {
		wErr := cmd.Wait()
		_ = pw.Close()
		waitCh <- wErr
	}()

	var lines []string
	rd := bufio.NewReaderSize(pr, 64*1024)
	for {
		raw, rErr := rd.ReadString('\n')
		if raw != "" {
			line := strings.TrimRight(raw, "\r\n")
			lines = append(lines, line)
			if onLine != nil && strings.TrimSpace(line) != "" {
				onLine(line)
			}
		}
		if rErr != nil {
			break
		}
	}
	_ = pr.Close()
	err := <-waitCh
	return strings.TrimSpace(strings.Join(lines, "\n")), err
}

// UpdateCrowdSecHub runs `cscli hub update && cscli hub upgrade` and reloads crowdsec.
func UpdateCrowdSecHub(ctx context.Context) (string, error) {
	return UpdateCrowdSecHubStream(ctx, nil)
}

// UpdateCrowdSecHubStream runs `cscli hub update && cscli hub upgrade` with live line streaming.
func UpdateCrowdSecHubStream(ctx context.Context, onLine func(string)) (string, error) {
	uOut, err := StreamCommand(ctx, nil, onLine, "cscli", "hub", "update")
	if err != nil {
		return uOut, err
	}
	gOut, err := StreamCommand(ctx, nil, onLine, "cscli", "hub", "upgrade")
	if err != nil {
		return gOut, err
	}
	_ = exec.CommandContext(ctx, "systemctl", "reload", "crowdsec").Run()
	combined := strings.TrimSpace(uOut + "\n" + gOut)
	if combined == "" {
		combined = "CrowdSec Hub updated and upgraded."
		if onLine != nil {
			onLine(combined)
		}
	}
	return combined, nil
}

// ApplyOSUpdates runs non-interactive `apt-get update && apt-get upgrade -y`.
func ApplyOSUpdates(ctx context.Context) (string, error) {
	return ApplyOSUpdatesStream(ctx, nil)
}

// ApplyOSUpdatesStream runs non-interactive `apt-get update && apt-get upgrade -y` with live streaming.
func ApplyOSUpdatesStream(ctx context.Context, onLine func(string)) (string, error) {
	env := append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	uOut, err := StreamCommand(ctx, env, onLine, "apt-get", "update")
	if err != nil {
		return uOut, err
	}
	gOut, err := StreamCommand(ctx, env, onLine, "apt-get", "-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "upgrade")
	return strings.TrimSpace(uOut + "\n" + gOut), err
}

// RotateAgentCertificates writes new mTLS certificates to /etc/cairnwall.
func RotateAgentCertificates(caPEM, certPEM, keyPEM []byte) error {
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return fmt.Errorf("empty certificate or key payload")
	}
	if len(caPEM) > 0 {
		if err := os.WriteFile("/etc/cairnwall/ca.crt", caPEM, 0o644); err != nil {
			return err
		}
	}
	if err := os.WriteFile("/etc/cairnwall/agent.crt", certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile("/etc/cairnwall/agent.key", keyPEM, 0o600)
}

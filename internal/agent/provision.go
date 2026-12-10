package agent

import (
	"os/exec"
	"strings"
)

// ToolSpec defines an allowlisted OSS security tool that Cairnwall can detect and optionally install.
type ToolSpec struct {
	ID               string
	DisplayName      string
	Description      string
	BinaryName       string
	SystemdUnit      string
	AptPackages      []string
	EstIdleRAMMB     uint32
	EstPeakRAMMB     uint32
	Stage            uint32
	InstallSupported bool
	VersionArgs      []string
}

// AllowlistedTools is the strictly bounded catalog of OSS tools Cairnwall manages.
// No arbitrary package names can ever be passed to apt-get.
var AllowlistedTools = []ToolSpec{
	{
		ID:               "fail2ban",
		DisplayName:      "Fail2ban",
		Description:      "Offline log-based intrusion prevention (blocks SSH/service brute-force).",
		BinaryName:       "fail2ban-client",
		SystemdUnit:      "fail2ban",
		AptPackages:      []string{"fail2ban"},
		EstIdleRAMMB:     60,
		EstPeakRAMMB:     120,
		Stage:            1,
		InstallSupported: true,
		VersionArgs:      []string{"--version"},
	},
	{
		ID:               "yara",
		DisplayName:      "YARA",
		Description:      "Lightweight pattern-matching malware scanner for webshells, miners, and ELF threats.",
		BinaryName:       "yara",
		AptPackages:      []string{"yara"},
		EstIdleRAMMB:     0,
		EstPeakRAMMB:     35,
		Stage:            1,
		InstallSupported: true,
		VersionArgs:      []string{"--version"},
	},
	{
		ID:               "rkhunter",
		DisplayName:      "rkhunter",
		Description:      "Rootkit, backdoor, and local system binary property checker.",
		BinaryName:       "rkhunter",
		AptPackages:      []string{"rkhunter"},
		EstIdleRAMMB:     0,
		EstPeakRAMMB:     30,
		Stage:            1,
		InstallSupported: true,
		VersionArgs:      []string{"--version"},
	},
	{
		ID:               "ufw",
		DisplayName:      "UFW Firewall",
		Description:      "Uncomplicated Firewall frontend for host port rules.",
		BinaryName:       "ufw",
		SystemdUnit:      "ufw",
		AptPackages:      []string{"ufw"},
		EstIdleRAMMB:     0,
		EstPeakRAMMB:     10,
		Stage:            1,
		InstallSupported: true,
		VersionArgs:      []string{"version"},
	},
	{
		ID:               "lynis",
		DisplayName:      "Lynis",
		Description:      "Host security auditing and hardening advisor.",
		BinaryName:       "lynis",
		AptPackages:      []string{"lynis"},
		EstIdleRAMMB:     0,
		EstPeakRAMMB:     45,
		Stage:            2,
		InstallSupported: true,
		VersionArgs:      []string{"--version"},
	},
	{
		ID:               "aide",
		DisplayName:      "AIDE",
		Description:      "File Integrity Monitoring (FIM) for critical system binaries and configs.",
		BinaryName:       "aide",
		AptPackages:      []string{"aide", "aide-common"},
		EstIdleRAMMB:     0,
		EstPeakRAMMB:     40,
		Stage:            2,
		InstallSupported: true,
		VersionArgs:      []string{"--version"},
	},
	{
		ID:               "clamav",
		DisplayName:      "ClamAV",
		Description:      "Full signature antivirus (runs in Wake-Scan-Sleep mode; requires >= 1.2 GB free RAM).",
		BinaryName:       "clamdscan",
		SystemdUnit:      "clamav-daemon",
		AptPackages:      []string{"clamav", "clamav-daemon", "clamdscan"},
		EstIdleRAMMB:     0,
		EstPeakRAMMB:     1100,
		Stage:            2,
		InstallSupported: true,
		VersionArgs:      []string{"--version"},
	},
	{
		ID:               "crowdsec",
		DisplayName:      "CrowdSec",
		Description:      "Collaborative intrusion prevention with community threat intelligence.",
		BinaryName:       "cscli",
		SystemdUnit:      "crowdsec",
		AptPackages:      []string{"crowdsec", "crowdsec-firewall-bouncer"},
		EstIdleRAMMB:     90,
		EstPeakRAMMB:     220,
		Stage:            2,
		InstallSupported: true,
		VersionArgs:      []string{"version"},
	},
	{
		ID:               "trivy",
		DisplayName:      "Trivy Container CVEs",
		Description:      "On-demand CLI scanner checking running Docker container images for Critical/High CVEs in rotating batches.",
		BinaryName:       "trivy",
		SystemdUnit:      "",
		AptPackages:      []string{"trivy"},
		EstIdleRAMMB:     0,
		EstPeakRAMMB:     300,
		Stage:            2,
		InstallSupported: true,
		VersionArgs:      []string{"--version"},
	},
}

func FindToolSpec(id string) (ToolSpec, bool) {
	for _, t := range AllowlistedTools {
		if t.ID == id {
			return t, true
		}
	}
	return ToolSpec{}, false
}

func CheckToolInstalled(spec ToolSpec) (installed bool, active bool, ver string) {
	path, err := exec.LookPath(spec.BinaryName)
	if err != nil || path == "" {
		return false, false, ""
	}
	installed = true
	if len(spec.VersionArgs) > 0 {
		verBin := path
		if spec.ID == "clamav" {
			if csPath, csErr := exec.LookPath("clamscan"); csErr == nil {
				verBin = csPath
			}
		}
		out, err := exec.Command(verBin, spec.VersionArgs...).CombinedOutput()
		if err == nil {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if len(lines) > 0 && !strings.HasPrefix(lines[0], "ERROR:") {
				ver = strings.TrimSpace(lines[0])
			}
		}
	}
	if spec.SystemdUnit != "" {
		err := exec.Command("systemctl", "is-active", "--quiet", spec.SystemdUnit).Run()
		active = err == nil
		if active && spec.ID == "crowdsec" {
			active = exec.Command("systemctl", "is-active", "--quiet", "crowdsec-firewall-bouncer").Run() == nil
		}
	}
	return installed, active, ver
}

package adapters

import (
	"os"
	"os/exec"
	"strings"

	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
)

const rkhunterDBPath = "/var/lib/rkhunter/db/rkhunter.dat"

// ParseRkhunterOutput extracts Warning lines from rkhunter output.
func ParseRkhunterOutput(output string) []*pb.ScanFinding {
	var findings []*pb.ScanFinding
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.Contains(trimmed, "Warning:") {
			continue
		}
		findings = append(findings, &pb.ScanFinding{
			RuleId:   "rkhunter_warning",
			Severity: "medium",
			Title:    "rkhunter Integrity / Rootkit Warning",
			Target:   trimmed,
			Detail:   trimmed,
		})
	}
	return findings
}

func checkBaselineStale(dbPath, missingMsg, upgradedMsg string) (bool, string) {
	dbStat, err := os.Stat(dbPath)
	if err != nil {
		return true, missingMsg
	}
	for _, marker := range []string{"/var/lib/dpkg/status", "/var/log/dpkg.log"} {
		if st, sErr := os.Stat(marker); sErr == nil && st.ModTime().After(dbStat.ModTime()) {
			return true, upgradedMsg
		}
	}
	return false, ""
}

// CheckRkhunterBaselineStale compares dpkg status/log mtimes against rkhunter.dat.
func CheckRkhunterBaselineStale() (bool, string) {
	if _, err := exec.LookPath("rkhunter"); err != nil {
		return false, ""
	}
	return checkBaselineStale(
		rkhunterDBPath,
		"rkhunter baseline has not been initialized yet",
		"System packages were upgraded after the last rkhunter baseline",
	)
}

// CheckAIDEBaselineStale compares dpkg status/log mtimes against aide.db.
func CheckAIDEBaselineStale() (bool, string) {
	if _, err := exec.LookPath("aide"); err != nil {
		return false, ""
	}
	return checkBaselineStale(
		"/var/lib/aide/aide.db",
		"AIDE baseline has not been initialized yet",
		"System packages were upgraded after the last AIDE baseline",
	)
}

// RunRkhunterPropupd updates the rkhunter file properties baseline.
func RunRkhunterPropupd() (string, error) {
	out, err := exec.Command("rkhunter", "--propupd").CombinedOutput()
	return string(out), err
}

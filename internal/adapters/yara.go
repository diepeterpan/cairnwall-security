package adapters

import (
	"os"
	"path/filepath"
	"strings"

	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
)

const YARARulesDir = "/etc/cairnwall/yara"

// StarterYARARules is Cairnwall's curated, low-noise Linux starter pack (ADR-15).
const StarterYARARules = `
rule Cairnwall_Linux_Webshell_Generic {
    meta:
        description = "Detects common PHP/JSP webshell eval/exec patterns"
        severity = "high"
    strings:
        $a1 = "eval(base64_decode(" nocase
        $a2 = "shell_exec($_" nocase
        $a3 = "passthru($_" nocase
        $a4 = "system($_GET[" nocase
        $a5 = "system($_POST[" nocase
    condition:
        any of them
}

rule Cairnwall_Linux_Cryptominer_Stratum {
    meta:
        description = "Detects Stratum mining pool protocol strings or XMRig markers"
        severity = "high"
    strings:
        $s1 = "stratum+tcp://" nocase
        $s2 = "stratum+ssl://" nocase
        $s3 = "randomx" nocase
        $s4 = "xmrig" nocase
    condition:
        2 of them
}

rule Cairnwall_Linux_ReverseShell_Script {
    meta:
        description = "Detects common bash/python reverse shell one-liners"
        severity = "high"
    strings:
        $r1 = "/dev/tcp/"
        $r2 = "bash -i >& /dev/tcp"
        $r3 = "pty.spawn(\"/bin/sh\")"
        $r4 = "nc -e /bin/sh"
    condition:
        any of them
}
`

// EnsureStarterYARARules writes the curated starter pack to /etc/cairnwall/yara/starter.yar.
func EnsureStarterYARARules() (string, error) {
	if err := os.MkdirAll(YARARulesDir, 0o755); err != nil {
		return "", err
	}
	p := filepath.Join(YARARulesDir, "starter.yar")
	if err := os.WriteFile(p, []byte(strings.TrimSpace(StarterYARARules)+"\n"), 0o644); err != nil {
		return "", err
	}
	return p, nil
}

// ParseYARAOutput parses standard `yara <rule_name> <file_path>` output lines.
func ParseYARAOutput(output string) []*pb.ScanFinding {
	var findings []*pb.ScanFinding
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "warning:") || strings.HasPrefix(line, "error ") || strings.Contains(line, ": error:") {
			continue
		}
		rule, target, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		target = strings.TrimSpace(target)
		// Real YARA match lines are strictly "<rule_identifier> </absolute/file/path>".
		if !strings.HasPrefix(target, "/") || strings.ContainsAny(rule, ":/()") || rule == "Scanning" || rule == "Applying" {
			continue
		}
		findings = append(findings, &pb.ScanFinding{
			RuleId:   rule,
			Severity: "high",
			Title:    "YARA Malware Pattern Match: " + rule,
			Target:   target,
			Detail:   "Matched curated YARA rule " + rule,
		})
	}
	return findings
}

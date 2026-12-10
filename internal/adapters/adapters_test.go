package adapters_test

import (
	"strings"
	"testing"

	"github.com/diepeterpan/cairnwall/internal/adapters"
)

func TestRenderFail2banConfigIncludesSafetyAllowlist(t *testing.T) {
	cfg := adapters.Fail2banPresets["balanced"]
	out := adapters.RenderFail2banConfig(cfg, "10.0.0.50", "10.0.0.1")
	for _, want := range []string{"127.0.0.1/8", "192.168.0.0/16", "10.0.0.50", "10.0.0.1", "maxretry = 5", "bantime = 60m"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in rendered fail2ban config:\n%s", want, out)
		}
	}
}

func TestParseJailStatus(t *testing.T) {
	raw := `Status for the jail: sshd
|- Filter
|  |- Currently failed:	2
` + "`- Actions\n" + `   |- Currently banned:	2
   |- Total banned:	7
   ` + "`- Banned IP list:\t203.0.113.10 198.51.100.42"
	ji := adapters.ParseJailStatus("sshd", raw)
	if ji.CurrentlyBanned != 2 || ji.TotalBanned != 7 || len(ji.BannedIps) != 2 {
		t.Fatalf("unexpected jail parse: %+v", ji)
	}
}

func TestParseYARAAndRkhunterOutput(t *testing.T) {
	y := adapters.ParseYARAOutput("Cairnwall_Linux_Webshell_Generic /var/www/shell.php\n")
	if len(y) != 1 || y[0].RuleId != "Cairnwall_Linux_Webshell_Generic" || y[0].Target != "/var/www/shell.php" {
		t.Fatalf("unexpected yara findings: %+v", y)
	}

	rk := adapters.ParseRkhunterOutput("Info: Checking...\nWarning: The file properties have changed:\n")
	if len(rk) != 1 || rk[0].Severity != "medium" {
		t.Fatalf("unexpected rkhunter findings: %+v", rk)
	}
}

func TestParseSSOutputDetectsDockerUFWBypass(t *testing.T) {
	ssOut := `tcp LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("docker-proxy",pid=1234,fd=4))
tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=555,fd=3))`
	ports := adapters.ParseSSOutput(ssOut, map[uint32]string{8443: "cairnwall"}, true)
	if len(ports) != 2 {
		t.Fatalf("expected 2 ports, got %d", len(ports))
	}
	if !ports[0].UfwBypassRisk || ports[0].ContainerName != "cairnwall" || ports[0].RiskLevel != "high" {
		t.Fatalf("expected high-risk UFW bypass for 8443, got %+v", ports[0])
	}
	if ports[1].Scope != "localhost" || ports[1].UfwBypassRisk {
		t.Fatalf("expected localhost low-risk for 5432, got %+v", ports[1])
	}
}

func TestParseAIDE019Output(t *testing.T) {
	sample := `
Added entries:
---------------------------------------------------

f++++++++++++++++++: /etc/ld.so.cache
l++++++++++++++++++: /etc/mtab

Changed entries:
---------------------------------------------------

f < ...   ..H      : /etc/aide/aide.conf.d/99_cairnwall
f > ...   i.H      : /usr/local/bin/cairnwall-agent

Detailed information about changes:
---------------------------------------------------
File: /etc/aide/aide.conf.d/99_cairnwall
`
	findings := adapters.ParseAIDEOutput(sample)
	if len(findings) != 4 {
		t.Fatalf("expected 4 AIDE findings, got %d: %+v", len(findings), findings)
	}
	if findings[0].Target != "/etc/ld.so.cache" || findings[3].Target != "/usr/local/bin/cairnwall-agent" {
		t.Fatalf("unexpected AIDE targets: %+v", findings)
	}
}

func TestUFWOutputAllowsPort(t *testing.T) {
	inactiveOrEmpty := `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), deny (routed)
`
	if adapters.UFWOutputAllowsPort(inactiveOrEmpty, 9443) {
		t.Fatalf("expected 9443 not allowed in empty rules")
	}

	withAllow := `Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
9443/tcp                   ALLOW       Anywhere                   # Cairnwall Agent mTLS
`
	if !adapters.UFWOutputAllowsPort(withAllow, 9443) {
		t.Fatalf("expected 9443/tcp ALLOW to be detected")
	}
	if adapters.UFWOutputAllowsPort(withAllow, 8443) {
		t.Fatalf("expected 8443 not allowed")
	}
}

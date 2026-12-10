package adapters_test

import (
	"strings"
	"testing"

	"github.com/diepeterpan/cairnwall/internal/adapters"
	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
)

func TestPriorityTiers(t *testing.T) {
	p := adapters.ResolvePriority("unknown")
	if p.Key != "medium" || p.Percent != 60 || p.CPUQuota != "60%" {
		t.Fatalf("expected default medium 60%%, got %+v", p)
	}
	if adapters.ResolvePriority("ultra_low").Percent != 20 {
		t.Fatal("expected ultra_low 20%")
	}
	if adapters.ResolvePriority("high").Percent != 100 {
		t.Fatal("expected high 100%")
	}
}

func TestRenderDockerUserBlock(t *testing.T) {
	block := adapters.RenderDockerUserBlock(true, []*pb.FirewallRule{
		{Port: 443, Protocol: "tcp", Action: "allow"},
	})
	for _, want := range []string{":DOCKER-USER", "192.168.0.0/16", "--dport 443", "-A DOCKER-USER -j DROP"} {
		if !strings.Contains(block, want) {
			t.Fatalf("expected %q in DOCKER-USER block:\n%s", want, block)
		}
	}
	if adapters.RenderDockerUserBlock(false, nil) != "" {
		t.Fatal("expected empty DOCKER-USER block when disabled")
	}
}

func TestParseStage2Outputs(t *testing.T) {
	clam := adapters.ParseClamAVOutput("/tmp/eicar.com: Win.Test.EICAR_HDB-1 FOUND\n")
	if len(clam) != 1 || clam[0].Severity != "critical" {
		t.Fatalf("unexpected clamav parse: %+v", clam)
	}

	score, lyn := adapters.ParseLynisReport("hardening_index=74\nwarning[]=SSH root login allowed\nsuggestion[]=Enable UFW\n")
	if score != 74 || len(lyn) != 2 {
		t.Fatalf("unexpected lynis parse: score=%d findings=%+v", score, lyn)
	}

	_, lynEnriched := adapters.ParseLynisReport(
		"hardening_index=70\n" +
			"vulnerable_package[]=openssl\n" +
			"vulnerable_package[]=curl\n" +
			"nameserver[]=1.1.1.1\n" +
			"warning[]=PKGS-7392|Found one or more vulnerable packages.|-|-|\n" +
			"warning[]=NETW-2705|Couldn't find 2 responsive nameservers|-|-|\n",
	)
	if len(lynEnriched) != 2 {
		t.Fatalf("expected 2 enriched lynis findings, got %d", len(lynEnriched))
	}
	if lynEnriched[0].Target != "PKGS-7392" || !strings.Contains(lynEnriched[0].Detail, "openssl, curl") {
		t.Fatalf("expected PKGS-7392 enriched with packages, got %+v", lynEnriched[0])
	}
	if lynEnriched[1].Target != "NETW-2705" || !strings.Contains(lynEnriched[1].Detail, "1.1.1.1") {
		t.Fatalf("expected NETW-2705 enriched with nameservers, got %+v", lynEnriched[1])
	}

	aide := adapters.ParseAIDEOutput("changed: /etc/ssh/sshd_config\nadded: /etc/cron.d/evil\n")
	if len(aide) != 2 {
		t.Fatalf("unexpected aide parse: %+v", aide)
	}

	aptPkgs := adapters.ParseAptSimulatedUpgrade("Reading package lists...\nInst openssl [3.5.7] (3.5.10 Debian)\nInst curl [8.14.1] (8.14.2 Debian)\nConf openssl\n")
	if len(aptPkgs) != 2 || aptPkgs[0] != "openssl" || aptPkgs[1] != "curl" {
		t.Fatalf("unexpected apt simulated upgrade parse: %+v", aptPkgs)
	}

	hubOut := adapters.ParseCrowdSecHubList([]byte(`{"collections":[{"name":"crowdsecurity/linux","status":"enabled,update-available","local_version":"0.1","version":"0.2"}]}`))
	if len(hubOut) != 1 || hubOut[0] != "collections:crowdsecurity/linux" {
		t.Fatalf("unexpected crowdsec hub parse: %+v", hubOut)
	}

	dockItems, err := adapters.ParseDockerInspect([]byte(`[{"Id":"abc123456789","Name":"/portainer","Created":"2026-01-01T00:00:00Z","Image":"sha256:1","Config":{"Image":"portainer/portainer-ce:latest","User":""},"HostConfig":{"Privileged":false,"NetworkMode":"bridge","PidMode":""},"Mounts":[{"Source":"/var/run/docker.sock","Destination":"/var/run/docker.sock"}]}]`))
	if err != nil || len(dockItems) != 1 || !dockItems[0].DockerSockMount || dockItems[0].RiskLevel != "high" {
		t.Fatalf("unexpected docker inspect parse: %+v err=%v", dockItems, err)
	}
	dockFindings := adapters.DockerPostureFindings(dockItems)
	if len(dockFindings) != 1 || dockFindings[0].Severity != "high" {
		t.Fatalf("unexpected docker posture findings: %+v", dockFindings)
	}

	trivyFinding, _, tErr := adapters.ParseTrivyJSON("nginx:1.25", []byte(`{"Results":[{"Target":"nginx:1.25","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"openssl","InstalledVersion":"3.0","FixedVersion":"3.0.1","Severity":"CRITICAL"},{"VulnerabilityID":"CVE-2026-0002","PkgName":"curl","InstalledVersion":"8.0","FixedVersion":"8.1","Severity":"HIGH"}]}]}`))
	if tErr != nil || trivyFinding == nil || trivyFinding.Severity != "critical" || trivyFinding.Target != "nginx:1.25" {
		t.Fatalf("unexpected trivy finding: %+v err=%v", trivyFinding, tErr)
	}

	var streamed []string
	out, sErr := adapters.StreamCommand(t.Context(), nil, func(line string) {
		streamed = append(streamed, line)
	}, "sh", "-c", "echo line1; echo line2 >&2; sleep 0.05; echo line3")
	if sErr != nil {
		t.Fatalf("StreamCommand failed: %v (out=%q)", sErr, out)
	}
	if len(streamed) != 3 || streamed[0] != "line1" || streamed[1] != "line2" || streamed[2] != "line3" {
		t.Fatalf("unexpected streamed lines: %+v", streamed)
	}
}

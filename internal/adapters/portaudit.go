package adapters

import (
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
)

var (
	reSSProc = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)
)

// AuditPortsAndDocker inspects listening TCP/UDP sockets, UFW status, and Docker port bindings.
func AuditPortsAndDocker() *pb.AuditPortsAndDockerResponse {
	resp := &pb.AuditPortsAndDockerResponse{}

	if _, err := exec.LookPath("ufw"); err == nil {
		resp.UfwInstalled = true
		if out, err := exec.Command("ufw", "status", "verbose").CombinedOutput(); err == nil {
			s := string(out)
			resp.UfwActive = strings.Contains(s, "Status: active")
			for _, line := range strings.Split(s, "\n") {
				if strings.HasPrefix(line, "Default:") {
					resp.UfwDefaultIncoming = strings.TrimSpace(line)
				}
			}
		}
	}

	dockerPorts := readDockerPublishedPorts()
	if out, err := exec.Command("ss", "-tulnpH").Output(); err == nil {
		resp.Ports = ParseSSOutput(string(out), dockerPorts, resp.UfwActive)
	}
	return resp
}

func readDockerPublishedPorts() map[uint32]string {
	m := make(map[uint32]string)
	out, err := exec.Command("docker", "ps", "--format", "{{.Names}}\t{{.Ports}}").Output()
	if err != nil {
		return m
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		name, portsStr, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		for _, seg := range strings.Split(portsStr, ",") {
			// e.g. 0.0.0.0:8443->8443/tcp
			if idx := strings.Index(seg, "->"); idx > 0 {
				lhs := strings.TrimSpace(seg[:idx])
				if colon := strings.LastIndex(lhs, ":"); colon >= 0 {
					if p, err := strconv.Atoi(lhs[colon+1:]); err == nil {
						m[uint32(p)] = name
					}
				}
			}
		}
	}
	return m
}

// ParseSSOutput parses `ss -tulnpH` lines into plain-English ListeningPort entries.
func ParseSSOutput(out string, dockerPorts map[uint32]string, ufwActive bool) []*pb.ListeningPort {
	var ports []*pb.ListeningPort
	seen := make(map[string]bool)

	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		proto := strings.ToLower(fields[0])
		localAddr := fields[4]

		colon := strings.LastIndex(localAddr, ":")
		if colon < 0 {
			continue
		}
		bindAddr := strings.Trim(localAddr[:colon], "[]")
		portNum, err := strconv.Atoi(localAddr[colon+1:])
		if err != nil || portNum <= 0 {
			continue
		}

		key := proto + ":" + bindAddr + ":" + strconv.Itoa(portNum)
		if seen[key] {
			continue
		}
		seen[key] = true

		procName := ""
		var pid uint32
		if m := reSSProc.FindStringSubmatch(line); len(m) == 3 {
			procName = m[1]
			p, _ := strconv.Atoi(m[2])
			pid = uint32(p)
		}

		scope := "lan_or_public"
		if bindAddr == "127.0.0.1" || bindAddr == "::1" {
			scope = "localhost"
		}

		container := dockerPorts[uint32(portNum)]
		dockerExposed := container != "" || strings.Contains(procName, "docker-proxy")
		ufwBypass := dockerExposed && scope == "lan_or_public" && ufwActive

		risk := "low"
		summary := "Local-only service"
		if scope == "lan_or_public" {
			if ufwBypass {
				risk = "high"
				summary = "Docker exposes this port directly, bypassing UFW host rules"
			} else if !ufwActive {
				risk = "medium"
				summary = "Accessible on LAN/network (host firewall is inactive)"
			} else {
				risk = "low"
				summary = "Accessible on LAN/network (governed by UFW)"
			}
		}

		ports = append(ports, &pb.ListeningPort{
			Protocol:      proto,
			BindAddress:   bindAddr,
			Port:          uint32(portNum),
			ProcessName:   procName,
			Pid:           pid,
			Scope:         scope,
			DockerExposed: dockerExposed,
			ContainerName: container,
			UfwBypassRisk: ufwBypass,
			RiskLevel:     risk,
			Summary:       summary,
		})
	}
	return ports
}

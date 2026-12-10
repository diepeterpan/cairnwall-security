package adapters

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"

	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
)

type dockerInspectEntry struct {
	ID      string `json:"Id"`
	Name    string `json:"Name"`
	Created string `json:"Created"`
	Image   string `json:"Image"`
	Config  struct {
		Image string `json:"Image"`
		User  string `json:"User"`
	} `json:"Config"`
	HostConfig struct {
		Privileged  bool     `json:"Privileged"`
		NetworkMode string   `json:"NetworkMode"`
		PidMode     string   `json:"PidMode"`
		CapAdd      []string `json:"CapAdd"`
	} `json:"HostConfig"`
	Mounts []struct {
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
	} `json:"Mounts"`
}

var dangerousDockerCaps = map[string]bool{
	"ALL":        true,
	"CAP_ALL":    true,
	"SYS_ADMIN":  true,
	"SYS_PTRACE": true,
	"SYS_MODULE": true,
	"NET_ADMIN":  true,
}

// InspectRunningDockerContainers runs `docker ps -q` + `docker inspect` and returns posture items.
func InspectRunningDockerContainers() (bool, []*pb.ContainerPostureItem, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return false, nil, nil
	}
	psOut, err := exec.Command("docker", "ps", "-q").Output()
	if err != nil {
		return true, nil, err
	}
	ids := strings.Fields(strings.TrimSpace(string(psOut)))
	if len(ids) == 0 {
		return true, nil, nil
	}
	args := append([]string{"inspect"}, ids...)
	inspOut, err := exec.Command("docker", args...).Output()
	if err != nil {
		return true, nil, err
	}
	items, err := ParseDockerInspect(inspOut)
	return true, items, err
}

// ParseDockerInspect parses `docker inspect` JSON output into ContainerPostureItem entries.
func ParseDockerInspect(raw []byte) ([]*pb.ContainerPostureItem, error) {
	var entries []dockerInspectEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	items := make([]*pb.ContainerPostureItem, 0, len(entries))
	for _, e := range entries {
		name := strings.TrimPrefix(e.Name, "/")
		if name == "" && len(e.ID) >= 12 {
			name = e.ID[:12]
		}
		sockMount := false
		for _, m := range e.Mounts {
			if strings.Contains(m.Source, "docker.sock") || strings.Contains(m.Destination, "docker.sock") {
				sockMount = true
				break
			}
		}
		var badCaps []string
		for _, c := range e.HostConfig.CapAdd {
			up := strings.ToUpper(strings.TrimSpace(c))
			if dangerousDockerCaps[up] {
				badCaps = append(badCaps, up)
			}
		}
		hostNet := strings.EqualFold(e.HostConfig.NetworkMode, "host")
		hostPid := strings.EqualFold(e.HostConfig.PidMode, "host")
		u := strings.TrimSpace(e.Config.User)
		rootUser := u == "" || u == "0" || strings.EqualFold(u, "root") || strings.HasPrefix(u, "0:")

		risk := "ok"
		if e.HostConfig.Privileged || sockMount {
			risk = "high"
		} else if hostNet || hostPid || len(badCaps) > 0 {
			risk = "medium"
		} else if rootUser {
			risk = "low"
		}

		items = append(items, &pb.ContainerPostureItem{
			Id:              e.ID,
			Name:            name,
			Image:           e.Config.Image,
			ImageId:         e.Image,
			CreatedAt:       e.Created,
			CustomImage:     isCustomDockerImage(e.Config.Image),
			Privileged:      e.HostConfig.Privileged,
			DockerSockMount: sockMount,
			HostNetwork:     hostNet,
			HostPid:         hostPid,
			RootUser:        rootUser,
			DangerousCaps:   badCaps,
			RiskLevel:       risk,
		})
	}
	return items, nil
}

func isCustomDockerImage(image string) bool {
	if image == "" {
		return false
	}
	// Local/custom images typically have no registry domain/slash or carry local prefixes.
	if !strings.Contains(image, "/") {
		// e.g. "cairnwall:stage0" or "myapp:latest" vs official library image; treat tagged local/custom or localhost/ as custom.
		return strings.Contains(image, "cairnwall") || strings.Contains(image, "local") || strings.Contains(image, "dev")
	}
	first := strings.SplitN(image, "/", 2)[0]
	return first == "localhost" || strings.HasPrefix(first, "127.") || strings.HasPrefix(first, "192.168.") || strings.HasPrefix(first, "10.")
}

// DockerPostureFindings converts inspected containers into unified ScanFindings.
func DockerPostureFindings(items []*pb.ContainerPostureItem) []*pb.ScanFinding {
	var out []*pb.ScanFinding
	for _, c := range items {
		if c.GetPrivileged() {
			out = append(out, &pb.ScanFinding{
				RuleId:   "docker_privileged",
				Severity: "high",
				Title:    fmt.Sprintf("Container Running Privileged: %s", c.GetName()),
				Target:   c.GetName(),
				Detail:   fmt.Sprintf("Container %s (%s) is running with --privileged (full host kernel/device access).", c.GetName(), c.GetImage()),
			})
		}
		if c.GetDockerSockMount() {
			out = append(out, &pb.ScanFinding{
				RuleId:   "docker_sock_mount",
				Severity: "high",
				Title:    fmt.Sprintf("Docker Socket Mounted: %s", c.GetName()),
				Target:   c.GetName(),
				Detail:   fmt.Sprintf("Container %s (%s) mounts docker.sock, granting root-equivalent control over the Docker daemon.", c.GetName(), c.GetImage()),
			})
		}
		if c.GetHostNetwork() || c.GetHostPid() {
			var ns []string
			if c.GetHostNetwork() {
				ns = append(ns, "network=host")
			}
			if c.GetHostPid() {
				ns = append(ns, "pid=host")
			}
			out = append(out, &pb.ScanFinding{
				RuleId:   "docker_host_ns",
				Severity: "medium",
				Title:    fmt.Sprintf("Host Namespace Shared: %s", c.GetName()),
				Target:   c.GetName(),
				Detail:   fmt.Sprintf("Container %s (%s) shares host namespace (%s).", c.GetName(), c.GetImage(), strings.Join(ns, ", ")),
			})
		}
		if len(c.GetDangerousCaps()) > 0 {
			out = append(out, &pb.ScanFinding{
				RuleId:   "docker_dangerous_cap",
				Severity: "medium",
				Title:    fmt.Sprintf("Elevated Capabilities: %s", c.GetName()),
				Target:   c.GetName(),
				Detail:   fmt.Sprintf("Container %s (%s) has capabilities: %s.", c.GetName(), c.GetImage(), strings.Join(c.GetDangerousCaps(), ", ")),
			})
		}
	}
	return out
}

// RunDockerAudit executes `docker inspect` on running containers and returns findings + raw summary.
func RunDockerAudit() ([]*pb.ScanFinding, string, error) {
	installed, items, err := InspectRunningDockerContainers()
	if !installed {
		return nil, "Docker CLI not installed on this host.", nil
	}
	if err != nil {
		return nil, "", err
	}
	findings := DockerPostureFindings(items)
	var b strings.Builder
	fmt.Fprintf(&b, "Inspected %d running container(s), %d posture finding(s).\n", len(items), len(findings))
	for _, c := range items {
		fmt.Fprintf(&b, "- %s (%s): risk=%s privileged=%v sock=%v hostNet=%v hostPid=%v root=%v caps=%v\n",
			c.GetName(), c.GetImage(), c.GetRiskLevel(), c.GetPrivileged(), c.GetDockerSockMount(), c.GetHostNetwork(), c.GetHostPid(), c.GetRootUser(), c.GetDangerousCaps())
	}
	return findings, b.String(), nil
}

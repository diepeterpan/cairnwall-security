package agent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/diepeterpan/cairnwall/internal/adapters"
	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"github.com/diepeterpan/cairnwall/internal/version"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type Server struct {
	pb.UnimplementedAgentServiceServer
	pb.UnimplementedProvisionServiceServer
	pb.UnimplementedTelemetryServiceServer
	pb.UnimplementedScanServiceServer
	pb.UnimplementedIDSServiceServer
	pb.UnimplementedFirewallAuditServiceServer
	pb.UnimplementedQuarantineServiceServer
	pb.UnimplementedHardeningServiceServer

	StartedAt      time.Time
	BinaryPath     string
	runner         *JobRunner
	state          *StateStore
	Scheduler      *AgentScheduler
	fw             *adapters.FirewallManager
	hardening      *adapters.HardeningManager
	provMu         sync.Mutex
	provStateMu    sync.Mutex
	provActiveMod  string
	provAction     string
	provStartedAt  time.Time
	provLines      []string
	propupdMu      sync.Mutex
	propupdRunning bool
	propupdLastErr string
}

func NewServer(binaryPath string) *Server {
	st := NewStateStore(DefaultStatePath)
	r := NewJobRunner()
	return &Server{
		StartedAt:  time.Now().UTC(),
		BinaryPath: binaryPath,
		runner:     r,
		state:      st,
		Scheduler:  NewAgentScheduler(st, r),
		fw:         adapters.NewFirewallManager(),
		hardening:  adapters.NewHardeningManager(),
	}
}

func (s *Server) Handshake(_ context.Context, req *pb.HandshakeRequest) (*pb.HandshakeResponse, error) {
	info := CollectHostInfo()
	upgradeRec := req.GetServerVersion() != "" && req.GetServerVersion() != version.Version
	return &pb.HandshakeResponse{
		AgentVersion:      version.Version,
		ProtocolVersion:   version.ProtocolVersion,
		Hostname:          info.Hostname,
		OsId:              info.OSID,
		Arch:              info.Arch,
		UpgradeRecommended: upgradeRec,
		StartedAt:         timestamppb.New(s.StartedAt),
	}, nil
}

func (s *Server) GetHostInventory(_ context.Context, _ *pb.GetHostInventoryRequest) (*pb.GetHostInventoryResponse, error) {
	info := CollectHostInfo()
	return &pb.GetHostInventoryResponse{
		Hostname:           info.Hostname,
		OsName:             info.OSName,
		OsVersion:          info.OSVersion,
		KernelVersion:      info.KernelVersion,
		Arch:               info.Arch,
		CpuCores:           info.CPUCores,
		TotalRamBytes:      info.TotalRAMBytes,
		AvailableRamBytes:  info.AvailableRAMBytes,
		RootDiskTotalBytes: info.RootDiskTotalBytes,
		RootDiskFreeBytes:  info.RootDiskFreeBytes,
		UptimeSeconds:      info.UptimeSeconds,
		AgentVersion:       version.Version,
		RamProfile:         info.RAMProfile,
	}, nil
}

func (s *Server) GetHostMaintenanceStatus(_ context.Context, _ *pb.GetHostMaintenanceStatusRequest) (*pb.GetHostMaintenanceStatusResponse, error) {
	return adapters.GetHostMaintenanceStatus(), nil
}

func (s *Server) UpdateCrowdSecHub(ctx context.Context, _ *pb.UpdateCrowdSecHubRequest) (*pb.MaintenanceActionResponse, error) {
	out, err := adapters.UpdateCrowdSecHub(ctx)
	if err != nil {
		return &pb.MaintenanceActionResponse{Success: false, Message: out + ": " + err.Error()}, nil
	}
	return &pb.MaintenanceActionResponse{Success: true, Message: out}, nil
}

func (s *Server) ApplyOSUpdates(ctx context.Context, _ *pb.ApplyOSUpdatesRequest) (*pb.MaintenanceActionResponse, error) {
	upCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	out, err := adapters.ApplyOSUpdates(upCtx)
	if err != nil {
		return &pb.MaintenanceActionResponse{Success: false, Message: err.Error() + "\n" + out}, nil
	}
	return &pb.MaintenanceActionResponse{Success: true, Message: "OS packages upgraded successfully."}, nil
}

func (s *Server) RebootHost(_ context.Context, _ *pb.RebootHostRequest) (*pb.MaintenanceActionResponse, error) {
	go func() {
		time.Sleep(2 * time.Second)
		_ = exec.Command("systemctl", "reboot").Run()
	}()
	return &pb.MaintenanceActionResponse{Success: true, Message: "Host reboot scheduled in 2 seconds."}, nil
}

func (s *Server) RotateNodeCert(_ context.Context, req *pb.RotateNodeCertRequest) (*pb.MaintenanceActionResponse, error) {
	if err := adapters.RotateAgentCertificates(req.GetCaCertPem(), req.GetNodeCertPem(), req.GetNodeKeyPem()); err != nil {
		return &pb.MaintenanceActionResponse{Success: false, Message: err.Error()}, nil
	}
	go func() {
		time.Sleep(1 * time.Second)
		os.Exit(0)
	}()
	return &pb.MaintenanceActionResponse{Success: true, Message: "Agent mTLS certificate rotated; restarting agent."}, nil
}

func (s *Server) UpdateTrivyDB(ctx context.Context, _ *pb.UpdateTrivyDBRequest) (*pb.MaintenanceActionResponse, error) {
	upCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := adapters.UpdateTrivyDB(upCtx)
	if err != nil {
		return &pb.MaintenanceActionResponse{Success: false, Message: out + ": " + err.Error()}, nil
	}
	return &pb.MaintenanceActionResponse{Success: true, Message: "Trivy CVE database updated."}, nil
}

func (s *Server) GetContainerSecurity(ctx context.Context, req *pb.GetContainerSecurityRequest) (*pb.GetContainerSecurityResponse, error) {
	resp := &pb.GetContainerSecurityResponse{}
	_, trivyErr := exec.LookPath("trivy")
	resp.TrivyInstalled = trivyErr == nil
	resp.TrivyDbUpdatedAt, resp.TrivyDbOutdated, resp.TrivyDbAge = adapters.CheckTrivyDBAge()

	dockerInstalled, items, err := adapters.InspectRunningDockerContainers()
	resp.DockerInstalled = dockerInstalled
	if err != nil || len(items) == 0 {
		return resp, nil
	}

	st := adapters.LoadTrivyState(adapters.TrivyStatePath)
	localTagIDs := adapters.LocalTagImageIDs(ctx)

	if req.GetCheckRegistry() {
		checked := map[string]bool{}
		now := time.Now().UTC().Format(time.RFC3339)
		for _, c := range items {
			img := c.GetImage()
			if c.GetCustomImage() || img == "" || checked[img] {
				continue
			}
			checked[img] = true
			imgCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
			avail, ok := adapters.CheckRemoteImageUpdate(imgCtx, img)
			cancel()
			if ok {
				st.RemoteUpdates[img] = adapters.RemoteUpdateStatus{
					UpdateAvailable: avail,
					CheckedAt:       now,
				}
			}
		}
		_ = adapters.SaveTrivyState(adapters.TrivyStatePath, st)
	}

	mc, _ := s.state.GetModuleConfig("trivy")
	cfg := adapters.ParseTrivyConfig(mc.CustomJSON)
	nextBatch := adapters.SelectTrivyBatch(items, st, cfg, resp.TrivyDbUpdatedAt, false)
	inBatch := map[string]bool{}
	for _, b := range nextBatch {
		inBatch[b.GetId()] = true
	}
	for _, c := range items {
		rec, hasRec := adapters.LastRecordForImage(st, c.GetImage())
		c.LastTrivyScanAt = rec.ScannedAt
		c.InNextBatch = inBatch[c.GetId()]
		c.ScanSkippedUnchanged = adapters.IsImageUnchanged(c, st, resp.TrivyDbUpdatedAt)
		c.ImageChanged = !hasRec || (rec.ImageID != "" && c.GetImageId() != "" && rec.ImageID != c.GetImageId())
		if tagID := localTagIDs[c.GetImage()]; tagID != "" && c.GetImageId() != "" && tagID != c.GetImageId() {
			c.RestartPending = true
		}
		if ru, ok := st.RemoteUpdates[c.GetImage()]; ok {
			c.RemoteUpdateAvailable = ru.UpdateAvailable
			c.RemoteUpdateCheckedAt = ru.CheckedAt
		}
	}
	resp.Containers = items
	return resp, nil
}

func (s *Server) UpgradeAgent(req *pb.UpgradeAgentRequest, stream pb.AgentService_UpgradeAgentServer) error {
	if s.BinaryPath == "" {
		return status.Error(codes.FailedPrecondition, "agent binary path not configured")
	}
	if len(req.GetBinaryPayload()) == 0 {
		return status.Error(codes.InvalidArgument, "empty binary payload")
	}

	_ = stream.Send(&pb.UpgradeAgentProgress{Stage: "verifying", Message: "Verifying SHA-256 checksum..."})
	sum := sha256.Sum256(req.GetBinaryPayload())
	gotHex := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotHex, strings.TrimSpace(req.GetExpectedSha256())) {
		return stream.Send(&pb.UpgradeAgentProgress{
			Stage:   "failed",
			Message: fmt.Sprintf("checksum mismatch: got %s, want %s", gotHex, req.GetExpectedSha256()),
			Done:    true,
			Success: false,
		})
	}

	_ = stream.Send(&pb.UpgradeAgentProgress{Stage: "swapping", Message: "Staging verified binary and backing up previous version..."})
	tmpPath := s.BinaryPath + ".new"
	prevPath := s.BinaryPath + ".prev"
	if err := os.WriteFile(tmpPath, req.GetBinaryPayload(), 0o755); err != nil {
		return status.Errorf(codes.Internal, "write staged binary: %v", err)
	}
	if _, err := os.Stat(s.BinaryPath); err == nil {
		if data, err := os.ReadFile(s.BinaryPath); err == nil {
			_ = os.WriteFile(prevPath, data, 0o755)
		}
	}
	if err := os.Rename(tmpPath, s.BinaryPath); err != nil {
		return status.Errorf(codes.Internal, "atomic swap failed: %v", err)
	}

	_ = stream.Send(&pb.UpgradeAgentProgress{Stage: "restarting", Message: "Restarting cairnwall-agent.service...", Done: true, Success: true})
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = exec.Command("systemctl", "restart", "cairnwall-agent").Run()
	}()
	return nil
}

func (s *Server) DetectTools(_ context.Context, _ *pb.DetectToolsRequest) (*pb.DetectToolsResponse, error) {
	out := make([]*pb.ToolStatus, 0, len(AllowlistedTools))
	for _, spec := range AllowlistedTools {
		installed, active, ver := CheckToolInstalled(spec)
		out = append(out, &pb.ToolStatus{
			Id:                 spec.ID,
			DisplayName:        spec.DisplayName,
			Description:        spec.Description,
			Installed:          installed,
			ServiceActive:      active,
			Version:            ver,
			AptPackages:        spec.AptPackages,
			EstimatedIdleRamMb: spec.EstIdleRAMMB,
			EstimatedPeakRamMb: spec.EstPeakRAMMB,
			Stage:              spec.Stage,
			InstallSupported:   spec.InstallSupported,
		})
	}
	return &pb.DetectToolsResponse{Tools: out}, nil
}

func (s *Server) setProvActive(action, mod string) {
	s.provStateMu.Lock()
	defer s.provStateMu.Unlock()
	s.provAction = action
	s.provActiveMod = mod
	s.provStartedAt = time.Now().UTC()
	s.provLines = []string{fmt.Sprintf("Starting %s for %s...", action, mod)}
}

func (s *Server) appendProvLine(line string) {
	s.provStateMu.Lock()
	defer s.provStateMu.Unlock()
	s.provLines = append(s.provLines, line)
	if len(s.provLines) > 30 {
		s.provLines = s.provLines[len(s.provLines)-30:]
	}
}

func (s *Server) clearProvActive() {
	s.provStateMu.Lock()
	defer s.provStateMu.Unlock()
	s.provActiveMod = ""
	s.provAction = ""
	s.provLines = nil
}

func (s *Server) activeProvJob() *pb.ActiveJobInfo {
	s.provStateMu.Lock()
	defer s.provStateMu.Unlock()
	if s.provActiveMod == "" {
		return nil
	}
	peekStart := 0
	if len(s.provLines) > 5 {
		peekStart = len(s.provLines) - 5
	}
	peek := append([]string(nil), s.provLines[peekStart:]...)
	return &pb.ActiveJobInfo{
		JobId:          "prov-" + s.provActiveMod,
		Module:         s.provAction + ":" + s.provActiveMod,
		Status:         "running",
		ElapsedSeconds: int64(time.Since(s.provStartedAt).Seconds()),
		LogPeek:        peek,
	}
}

func (s *Server) InstallApprovedModule(req *pb.InstallApprovedModuleRequest, stream pb.ProvisionService_InstallApprovedModuleServer) error {
	if !req.GetAdminApproved() {
		return status.Error(codes.PermissionDenied, "explicit admin approval is required")
	}
	rawID := req.GetModuleId()
	mode := "install"
	if strings.HasPrefix(rawID, "uninstall:") {
		mode = "remove"
		rawID = strings.TrimPrefix(rawID, "uninstall:")
	} else if strings.HasPrefix(rawID, "purge:") {
		mode = "purge"
		rawID = strings.TrimPrefix(rawID, "purge:")
	}

	spec, ok := FindToolSpec(rawID)
	if !ok || !spec.InstallSupported {
		return status.Errorf(codes.InvalidArgument, "module %q is not allowlisted for provisioning", rawID)
	}

	s.provMu.Lock()
	defer s.provMu.Unlock()

	s.setProvActive(mode, rawID)
	defer s.clearProvActive()

	// Detach command context from browser HTTP stream so navigating away never aborts apt-get mid-dpkg.
	ctx := context.Background()
	if spec.ID == "trivy" {
		if mode == "remove" || mode == "purge" {
			_ = os.Remove("/usr/local/bin/trivy")
			_ = exec.Command("apt-get", mode, "-y", "trivy").Run()
			if mode == "purge" {
				_ = os.RemoveAll(adapters.TrivyCacheDir)
				_ = os.Remove(adapters.TrivyStatePath)
			}
			_ = stream.Send(&pb.InstallProgress{
				Line:    fmt.Sprintf("Successfully removed %s", spec.DisplayName),
				Done:    true,
				Success: true,
			})
			return nil
		}
		if err := s.runCmdStream(ctx, stream, "sh", "-c", "curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin"); err != nil {
			_ = stream.Send(&pb.InstallProgress{Done: true, Success: false, ErrorMessage: err.Error()})
			return nil
		}
		_ = stream.Send(&pb.InstallProgress{
			Line:    fmt.Sprintf("Successfully installed %s", spec.DisplayName),
			Done:    true,
			Success: true,
		})
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	if mode == "remove" || mode == "purge" {
		if spec.SystemdUnit != "" {
			msg := "Stopping systemd unit " + spec.SystemdUnit + "..."
			s.appendProvLine(msg)
			_ = stream.Send(&pb.InstallProgress{Line: msg})
			_ = exec.CommandContext(ctx, "systemctl", "stop", spec.SystemdUnit).Run()
		}
		args := append([]string{mode, "-y"}, spec.AptPackages...)
		if err := s.runCmdStream(ctx, stream, "apt-get", args...); err != nil {
			_ = stream.Send(&pb.InstallProgress{Done: true, Success: false, ErrorMessage: err.Error()})
			return nil
		}
		if mode == "purge" {
			_ = s.runCmdStream(ctx, stream, "apt-get", "autoremove", "-y")
		}
		_ = stream.Send(&pb.InstallProgress{
			Line:    fmt.Sprintf("Successfully uninstalled %s (%s)", spec.DisplayName, mode),
			Done:    true,
			Success: true,
		})
		return nil
	}

	if err := s.runCmdStream(ctx, stream, "apt-get", "update"); err != nil {
		_ = stream.Send(&pb.InstallProgress{Done: true, Success: false, ErrorMessage: err.Error()})
		return nil
	}
	args := append([]string{"install", "-y", "--no-install-recommends"}, spec.AptPackages...)
	if err := s.runCmdStream(ctx, stream, "apt-get", args...); err != nil {
		_ = stream.Send(&pb.InstallProgress{Done: true, Success: false, ErrorMessage: err.Error()})
		return nil
	}
	if spec.ID == "crowdsec" {
		if reassigned, _, note, hErr := adapters.EnsureCrowdSecLAPIPort(); hErr != nil {
			_ = stream.Send(&pb.InstallProgress{Line: "[cairnwall] CrowdSec LAPI port check warning: " + hErr.Error()})
		} else if reassigned {
			_ = stream.Send(&pb.InstallProgress{Line: "[cairnwall] " + note})
		}
	}
	_ = stream.Send(&pb.InstallProgress{
		Line:    fmt.Sprintf("Successfully installed %s", spec.DisplayName),
		Done:    true,
		Success: true,
	})
	return nil
}

func (s *Server) runCmdStream(ctx context.Context, stream pb.ProvisionService_InstallApprovedModuleServer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	var wg sync.WaitGroup
	var sendMu sync.Mutex
	pipeLines := func(r io.Reader, isErr bool) {
		defer wg.Done()
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line := sc.Text()
			s.appendProvLine(line)
			sendMu.Lock()
			_ = stream.Send(&pb.InstallProgress{Line: line, IsStderr: isErr})
			sendMu.Unlock()
		}
	}
	wg.Add(2)
	go pipeLines(stdout, false)
	go pipeLines(stderr, true)
	wg.Wait()
	return cmd.Wait()
}

func (s *Server) GetAuthTimeline(_ context.Context, req *pb.GetAuthTimelineRequest) (*pb.GetAuthTimelineResponse, error) {
	events, src := ReadAuthTimeline(int(req.GetLimit()))
	pbEvents := make([]*pb.AuthEvent, 0, len(events))
	for _, ev := range events {
		pbEvents = append(pbEvents, &pb.AuthEvent{
			Timestamp: timestamppb.New(ev.Timestamp),
			Source:    ev.Source,
			EventType: ev.EventType,
			Username:  ev.Username,
			SourceIp:  ev.SourceIP,
			Summary:   ev.Summary,
		})
	}
	return &pb.GetAuthTimelineResponse{
		Events:    pbEvents,
		LogSource: src,
	}, nil
}

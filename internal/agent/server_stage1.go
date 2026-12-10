package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/diepeterpan/cairnwall/internal/adapters"
	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *Server) StartScan(_ context.Context, req *pb.StartScanRequest) (*pb.StartScanResponse, error) {
	id, err := s.runner.StartWithOptions(req.GetModule(), req.GetConfigJson(), req.GetResourcePriority(), req.GetForce())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return &pb.StartScanResponse{JobId: id}, nil
}

func (s *Server) GetJobStatus(_ context.Context, req *pb.GetJobStatusRequest) (*pb.GetJobStatusResponse, error) {
	job, ok := s.runner.Get(req.GetJobId())
	if !ok {
		return nil, status.Error(codes.NotFound, "job not found")
	}
	resp := &pb.GetJobStatusResponse{
		JobId:          job.ID,
		Module:         job.Module,
		Status:         job.Status,
		StartedAt:      timestamppb.New(job.StartedAt),
		ErrorMessage:   job.ErrorMessage,
		LogArchivePath: job.LogArchivePath,
		LogSizeBytes:   job.LogSizeBytes,
		LogSha256:      job.LogSHA256,
		Findings:       job.Findings,
	}
	if !job.FinishedAt.IsZero() {
		resp.FinishedAt = timestamppb.New(job.FinishedAt)
	}
	return resp, nil
}

func (s *Server) StreamJobLogs(req *pb.StreamJobLogsRequest, stream pb.ScanService_StreamJobLogsServer) error {
	job, ok := s.runner.Get(req.GetJobId())
	if !ok {
		return status.Error(codes.NotFound, "job not found")
	}
	ch := make(chan string, 128)
	job.mu.Lock()
	existing := append([]string(nil), job.lines...)
	finished := job.Status == "done" || job.Status == "failed" || job.Status == "cancelled"
	if !finished {
		job.subscribers = append(job.subscribers, ch)
	}
	job.mu.Unlock()

	for _, l := range existing {
		if err := stream.Send(&pb.JobLogLine{Line: l}); err != nil {
			return err
		}
	}
	if finished {
		return stream.Send(&pb.JobLogLine{Done: true})
	}
	for {
		select {
		case <-stream.Context().Done():
			return nil
		case l, open := <-ch:
			if !open {
				return stream.Send(&pb.JobLogLine{Done: true})
			}
			if err := stream.Send(&pb.JobLogLine{Line: l}); err != nil {
				return err
			}
		}
	}
}

func (s *Server) CancelJob(_ context.Context, req *pb.CancelJobRequest) (*pb.CancelJobResponse, error) {
	return &pb.CancelJobResponse{Cancelled: s.runner.Cancel(req.GetJobId())}, nil
}

func (s *Server) FetchJobLogZip(_ context.Context, req *pb.FetchJobLogZipRequest) (*pb.FetchJobLogZipResponse, error) {
	p := filepath.Clean(req.GetArchivePath())
	if !strings.HasPrefix(p, LogsBaseDir) {
		return nil, status.Error(codes.PermissionDenied, "invalid log archive path")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, status.Errorf(codes.NotFound, "read archive: %v", err)
	}
	return &pb.FetchJobLogZipResponse{
		ZipBytes: b,
		Filename: filepath.Base(p),
	}, nil
}

func (s *Server) GetActiveJobs(_ context.Context, _ *pb.GetActiveJobsRequest) (*pb.GetActiveJobsResponse, error) {
	jobs := s.runner.ActiveJobs()
	if pj := s.activeProvJob(); pj != nil {
		jobs = append(jobs, pj)
	}
	return &pb.GetActiveJobsResponse{Jobs: jobs}, nil
}

func (s *Server) RunRkhunterPropupd(_ context.Context, _ *pb.RunRkhunterPropupdRequest) (*pb.RunRkhunterPropupdResponse, error) {
	id, err := s.runner.Start("rkhunter_propupd", "{}", "medium")
	if err != nil {
		return &pb.RunRkhunterPropupdResponse{Success: false, Output: err.Error()}, nil
	}
	return &pb.RunRkhunterPropupdResponse{Success: true, Output: id}, nil
}

func (s *Server) UpdateClamAVSignatures(_ context.Context, _ *pb.UpdateClamAVSignaturesRequest) (*pb.UpdateClamAVSignaturesResponse, error) {
	out, err := adapters.UpdateClamAVSignatures()
	if err != nil {
		return &pb.UpdateClamAVSignaturesResponse{Success: false, Output: out + ": " + err.Error()}, nil
	}
	return &pb.UpdateClamAVSignaturesResponse{Success: true, Output: out}, nil
}

func (s *Server) CheckAptUpgradeSinceBaseline(_ context.Context, _ *pb.CheckAptUpgradeRequest) (*pb.CheckAptUpgradeResponse, error) {
	stale, reason := adapters.CheckRkhunterBaselineStale()
	aideStale, aideReason := adapters.CheckAIDEBaselineStale()
	running := false
	for _, j := range s.runner.ActiveJobs() {
		if j.GetModule() == "rkhunter_propupd" {
			running = true
			break
		}
	}
	return &pb.CheckAptUpgradeResponse{
		BaselineStale:      stale,
		Reason:             reason,
		PropupdRunning:     running,
		AideBaselineStale:  aideStale,
		AideBaselineReason: aideReason,
	}, nil
}

// IDSService (Fail2ban)
func (s *Server) GetFail2BanStatus(_ context.Context, _ *pb.GetFail2BanStatusRequest) (*pb.GetFail2BanStatusResponse, error) {
	return adapters.GetFail2banStatus(), nil
}

func (s *Server) ApplyFail2BanConfig(_ context.Context, req *pb.ApplyFail2BanConfigRequest) (*pb.ApplyFail2BanConfigResponse, error) {
	cfg := adapters.ParseFail2banConfig(req.GetConfigJson())
	if err := adapters.ApplyFail2banConfig(cfg, req.GetAdminIp()); err != nil {
		return &pb.ApplyFail2BanConfigResponse{Success: false, Message: err.Error()}, nil
	}
	return &pb.ApplyFail2BanConfigResponse{Success: true, Message: "Fail2ban configuration validated and reloaded"}, nil
}

func (s *Server) ControlService(_ context.Context, req *pb.ControlServiceRequest) (*pb.ControlServiceResponse, error) {
	if req.GetServiceName() == "crowdsec" && (req.GetAction() == "start" || req.GetAction() == "restart") {
		_, _, _, _ = adapters.EnsureCrowdSecLAPIPort()
	}
	active, err := adapters.ControlSystemdService(req.GetServiceName(), req.GetAction())
	if err != nil {
		return &pb.ControlServiceResponse{Success: false, Active: active, Message: err.Error()}, nil
	}
	if req.GetServiceName() == "crowdsec" && (req.GetAction() == "start" || req.GetAction() == "restart") {
		if _, bErr := adapters.EnsureCrowdSecBouncer(); bErr != nil {
			return &pb.ControlServiceResponse{Success: false, Active: false, Message: "crowdsec started, but firewall bouncer failed: " + bErr.Error()}, nil
		}
	}
	return &pb.ControlServiceResponse{Success: true, Active: active, Message: "Service " + req.GetAction() + " succeeded"}, nil
}

func (s *Server) ListBans(_ context.Context, _ *pb.ListBansRequest) (*pb.ListBansResponse, error) {
	st := adapters.GetFail2banStatus()
	var bans []*pb.BanEntry
	for _, j := range st.GetJails() {
		for _, ip := range j.GetBannedIps() {
			bans = append(bans, &pb.BanEntry{Jail: j.GetName(), Ip: ip})
		}
	}
	return &pb.ListBansResponse{Bans: bans}, nil
}

func (s *Server) BanIP(_ context.Context, req *pb.BanIPRequest) (*pb.BanIPResponse, error) {
	if err := adapters.BanIP(req.GetJail(), req.GetIp()); err != nil {
		return &pb.BanIPResponse{Success: false, Message: err.Error()}, nil
	}
	return &pb.BanIPResponse{Success: true, Message: "Banned " + req.GetIp()}, nil
}

func (s *Server) UnbanIP(_ context.Context, req *pb.UnbanIPRequest) (*pb.UnbanIPResponse, error) {
	if err := adapters.UnbanIP(req.GetJail(), req.GetIp()); err != nil {
		return &pb.UnbanIPResponse{Success: false, Message: err.Error()}, nil
	}
	return &pb.UnbanIPResponse{Success: true, Message: "Unbanned " + req.GetIp()}, nil
}

// FirewallAuditService
func (s *Server) AuditPortsAndDocker(_ context.Context, _ *pb.AuditPortsAndDockerRequest) (*pb.AuditPortsAndDockerResponse, error) {
	return adapters.AuditPortsAndDocker(), nil
}

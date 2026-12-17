package agent

import (
	"context"
	"time"

	"github.com/diepeterpan/cairnwall/internal/adapters"
	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"github.com/google/uuid"
)

func (s *Server) AcceptAideBaseline(_ context.Context, _ *pb.AcceptAideBaselineRequest) (*pb.AcceptAideBaselineResponse, error) {
	out, err := adapters.AcceptAideBaseline()
	if err != nil {
		return &pb.AcceptAideBaselineResponse{Success: false, Output: out + "\n" + err.Error()}, nil
	}
	var zipPath string
	var size uint64
	var sum string
	if zp, sz, sh, zErr := ArchiveJobLog("aide", uuid.NewString(), out); zErr == nil && zp != "" {
		zipPath, size, sum = zp, sz, sh
		out += "\nCAIRNWALL_LOG_ARCHIVE:" + zipPath
	}
	now := time.Now().UTC()
	_ = s.state.SetBaseline("aide", now.Format(time.RFC3339))
	_ = s.state.RecordJobRun(AgentJobRun{
		ID:             uuid.NewString(),
		JobID:          "baseline-aide",
		Module:         "aide",
		TriggerType:    "manual",
		Status:         "done",
		StartedAt:      now.Format(time.RFC3339Nano),
		FinishedAt:     now.Format(time.RFC3339Nano),
		LogArchivePath: zipPath,
		LogSizeBytes:   size,
		LogSHA256:      sum,
	})
	return &pb.AcceptAideBaselineResponse{Success: true, Output: out}, nil
}

func (s *Server) GetFirewallConfig(_ context.Context, _ *pb.GetFirewallConfigRequest) (*pb.GetFirewallConfigResponse, error) {
	return s.fw.GetConfig(), nil
}

func (s *Server) ApplyFirewallRuleset(_ context.Context, req *pb.ApplyFirewallRulesetRequest) (*pb.ApplyFirewallRulesetResponse, error) {
	return s.fw.Apply(req), nil
}

func (s *Server) ConfirmFirewallRuleset(_ context.Context, _ *pb.ConfirmFirewallRulesetRequest) (*pb.ConfirmFirewallRulesetResponse, error) {
	return s.fw.Confirm(), nil
}

func (s *Server) QuarantineFile(_ context.Context, req *pb.QuarantineFileRequest) (*pb.QuarantineFileResponse, error) {
	item, err := adapters.QuarantineFile(req.GetPath(), req.GetReason())
	if err != nil {
		return &pb.QuarantineFileResponse{Success: false, Message: err.Error()}, nil
	}
	return &pb.QuarantineFileResponse{Success: true, Id: item.GetId(), Message: "File moved to quarantine vault"}, nil
}

func (s *Server) ListQuarantine(_ context.Context, _ *pb.ListQuarantineRequest) (*pb.ListQuarantineResponse, error) {
	items, err := adapters.ListQuarantineItems()
	if err != nil {
		return nil, err
	}
	return &pb.ListQuarantineResponse{Items: items}, nil
}

func (s *Server) RestoreQuarantineFile(_ context.Context, req *pb.RestoreQuarantineFileRequest) (*pb.RestoreQuarantineFileResponse, error) {
	if err := adapters.RestoreQuarantineItem(req.GetId()); err != nil {
		return &pb.RestoreQuarantineFileResponse{Success: false, Message: err.Error()}, nil
	}
	return &pb.RestoreQuarantineFileResponse{Success: true, Message: "File restored"}, nil
}

func (s *Server) DeleteQuarantineFile(_ context.Context, req *pb.DeleteQuarantineFileRequest) (*pb.DeleteQuarantineFileResponse, error) {
	if err := adapters.DeleteQuarantineItem(req.GetId()); err != nil {
		return &pb.DeleteQuarantineFileResponse{Success: false, Message: err.Error()}, nil
	}
	return &pb.DeleteQuarantineFileResponse{Success: true, Message: "File permanently deleted"}, nil
}

func (s *Server) GetHardeningSummary(_ context.Context, _ *pb.GetHardeningSummaryRequest) (*pb.GetHardeningSummaryResponse, error) {
	return s.hardening.GetSummary(), nil
}

func (s *Server) ApplyHardeningFix(_ context.Context, req *pb.ApplyHardeningFixRequest) (*pb.ApplyHardeningFixResponse, error) {
	return s.hardening.ApplyFix(req.GetFixId()), nil
}

func (s *Server) ConfirmHardeningChange(_ context.Context, _ *pb.ConfirmHardeningChangeRequest) (*pb.ConfirmHardeningChangeResponse, error) {
	return s.hardening.ConfirmSSH(), nil
}

func (s *Server) GetCrowdSecStatus(_ context.Context, _ *pb.GetCrowdSecStatusRequest) (*pb.GetCrowdSecStatusResponse, error) {
	return adapters.GetCrowdSecStatus(), nil
}

func (s *Server) CrowdSecBanIP(_ context.Context, req *pb.CrowdSecBanIPRequest) (*pb.BanIPResponse, error) {
	if err := adapters.CrowdSecBanIP(req.GetIp(), req.GetDuration(), req.GetReason()); err != nil {
		return &pb.BanIPResponse{Success: false, Message: err.Error()}, nil
	}
	return &pb.BanIPResponse{Success: true, Message: "Banned via CrowdSec"}, nil
}

func (s *Server) CrowdSecUnbanIP(_ context.Context, req *pb.CrowdSecUnbanIPRequest) (*pb.UnbanIPResponse, error) {
	if err := adapters.CrowdSecUnbanIP(req.GetIp()); err != nil {
		return &pb.UnbanIPResponse{Success: false, Message: err.Error()}, nil
	}
	return &pb.UnbanIPResponse{Success: true, Message: "Unbanned via CrowdSec"}, nil
}

func (s *Server) SetCrowdSecLAPI(_ context.Context, req *pb.SetCrowdSecLAPIConfigRequest) (*pb.SetCrowdSecLAPIConfigResponse, error) {
	uri, err := adapters.SetCrowdSecLAPI(req.GetBindAddress(), req.GetPort())
	if err != nil {
		return &pb.SetCrowdSecLAPIConfigResponse{Success: false, ListenUri: uri, Message: err.Error()}, nil
	}
	return &pb.SetCrowdSecLAPIConfigResponse{Success: true, ListenUri: uri, Message: "CrowdSec LAPI updated to " + uri}, nil
}

func (s *Server) AddCrowdSecBouncer(_ context.Context, req *pb.AddCrowdSecBouncerRequest) (*pb.AddCrowdSecBouncerResponse, error) {
	key, err := adapters.AddCrowdSecBouncer(req.GetName())
	if err != nil {
		return &pb.AddCrowdSecBouncerResponse{Success: false, Name: req.GetName(), Message: err.Error()}, nil
	}
	return &pb.AddCrowdSecBouncerResponse{Success: true, Name: req.GetName(), ApiKey: key, Message: "Bouncer registered"}, nil
}

func (s *Server) DeleteCrowdSecBouncer(_ context.Context, req *pb.DeleteCrowdSecBouncerRequest) (*pb.DeleteCrowdSecBouncerResponse, error) {
	if err := adapters.DeleteCrowdSecBouncer(req.GetName()); err != nil {
		return &pb.DeleteCrowdSecBouncerResponse{Success: false, Message: err.Error()}, nil
	}
	return &pb.DeleteCrowdSecBouncerResponse{Success: true, Message: "Bouncer revoked"}, nil
}

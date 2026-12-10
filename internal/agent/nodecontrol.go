package agent

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/encoding"
)

const (
	DefaultAgentConfigDir   = "/etc/cairnwall"
	NodeControlUnenroll     = "/cairnwall.v1.NodeControlService/Unenroll"
	NodeControlRotateCert   = "/cairnwall.v1.NodeControlService/RotateCert"
	NodeControlGetState     = "/cairnwall.v1.NodeControlService/GetNodeState"
	NodeControlSaveJob      = "/cairnwall.v1.NodeControlService/SaveJobSchedule"
	NodeControlSaveConfig   = "/cairnwall.v1.NodeControlService/SaveModuleConfig"
	NodeControlSaveBaseline = "/cairnwall.v1.NodeControlService/SaveBaselineRun"
	NodeControlSaveEx       = "/cairnwall.v1.NodeControlService/SaveRiskException"
	NodeControlDeleteEx     = "/cairnwall.v1.NodeControlService/DeleteRiskException"
)

func init() {
	encoding.RegisterCodec(jsonCodec{})
}

type jsonCodec struct{}

func (jsonCodec) Name() string { return "cairnwall-json" }
func (jsonCodec) Marshal(v any) ([]byte, error) {
	return json.Marshal(v)
}
func (jsonCodec) Unmarshal(data []byte, v any) error {
	return json.Unmarshal(data, v)
}

type UnenrollRequest struct {
	StopService bool `json:"stop_service"`
}

type UnenrollResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
}

type RotateCertRequest struct {
	CACertPEM string `json:"ca_cert_pem"`
	CertPEM   string `json:"cert_pem"`
	KeyPEM    string `json:"key_pem"`
}

type RotateCertResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
}

// ResetPairingFiles removes Hub pairing credentials (mTLS certs + Bearer token)
// while preserving the cairnwall-agent binary, security tools, and local logs/quarantine.
func ResetPairingFiles(configDir string) error {
	if configDir == "" {
		configDir = DefaultAgentConfigDir
	}
	for _, name := range []string{"ca.crt", "agent.crt", "agent.key", "agent.token"} {
		p := filepath.Join(configDir, name)
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// RegisterAllServices registers every Cairnwall gRPC service onto a gRPC server.
func RegisterAllServices(grpcSrv *grpc.Server, srv *Server) {
	pb.RegisterAgentServiceServer(grpcSrv, srv)
	pb.RegisterProvisionServiceServer(grpcSrv, srv)
	pb.RegisterTelemetryServiceServer(grpcSrv, srv)
	pb.RegisterScanServiceServer(grpcSrv, srv)
	pb.RegisterIDSServiceServer(grpcSrv, srv)
	pb.RegisterFirewallAuditServiceServer(grpcSrv, srv)
	pb.RegisterQuarantineServiceServer(grpcSrv, srv)
	pb.RegisterHardeningServiceServer(grpcSrv, srv)
	grpcSrv.RegisterService(&nodeControlServiceDesc, srv)
}

var nodeControlServiceDesc = grpc.ServiceDesc{
	ServiceName: "cairnwall.v1.NodeControlService",
	HandlerType: (*any)(nil),
	Methods: []grpc.MethodDesc{
		{MethodName: "Unenroll", Handler: handleUnenrollRPC},
		{MethodName: "RotateCert", Handler: handleRotateCertRPC},
		{MethodName: "GetNodeState", Handler: handleGetNodeStateRPC},
		{MethodName: "SaveJobSchedule", Handler: handleSaveJobScheduleRPC},
		{MethodName: "SaveModuleConfig", Handler: handleSaveModuleConfigRPC},
		{MethodName: "SaveBaselineRun", Handler: handleSaveBaselineRunRPC},
		{MethodName: "SaveRiskException", Handler: handleSaveRiskExceptionRPC},
		{MethodName: "DeleteRiskException", Handler: handleDeleteRiskExceptionRPC},
	},
	Streams:  []grpc.StreamDesc{},
	Metadata: "node_control",
}

type EmptyControlRequest struct{}

type ControlAckResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
}

type SaveBaselineRequest struct {
	Module         string `json:"module"`
	Timestamp      string `json:"timestamp"`
	LogArchivePath string `json:"log_archive_path,omitempty"`
	LogSizeBytes   uint64 `json:"log_size_bytes,omitempty"`
	LogSHA256      string `json:"log_sha256,omitempty"`
}

type DeleteExceptionRequest struct {
	Key string `json:"key"`
}

func handleControlUnary[Req any, Resp any](
	srv any,
	ctx context.Context,
	dec func(any) error,
	interceptor grpc.UnaryServerInterceptor,
	fullMethod string,
	fn func(s *Server, req *Req) (*Resp, error),
) (any, error) {
	req := new(Req)
	if err := dec(req); err != nil {
		return nil, err
	}
	s := srv.(*Server)
	h := func(_ context.Context, in any) (any, error) {
		return fn(s, in.(*Req))
	}
	if interceptor == nil {
		return h(ctx, req)
	}
	return interceptor(ctx, req, &grpc.UnaryServerInfo{Server: s, FullMethod: fullMethod}, h)
}

func handleGetNodeStateRPC(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	return handleControlUnary(srv, ctx, dec, interceptor, NodeControlGetState, func(s *Server, _ *EmptyControlRequest) (*AgentState, error) {
		snap := s.state.Snapshot()
		snap.CPUPercent = SampleCPUPercent()
		return &snap, nil
	})
}

func handleSaveJobScheduleRPC(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	return handleControlUnary(srv, ctx, dec, interceptor, NodeControlSaveJob, func(s *Server, req *AgentJobSchedule) (*ControlAckResponse, error) {
		if err := s.state.UpsertJob(*req); err != nil {
			return &ControlAckResponse{Success: false, Message: err.Error()}, nil
		}
		s.Scheduler.Reload()
		return &ControlAckResponse{Success: true}, nil
	})
}

func handleSaveModuleConfigRPC(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	return handleControlUnary(srv, ctx, dec, interceptor, NodeControlSaveConfig, func(s *Server, req *AgentModuleConfig) (*ControlAckResponse, error) {
		if err := s.state.UpsertModuleConfig(*req); err != nil {
			return &ControlAckResponse{Success: false, Message: err.Error()}, nil
		}
		return &ControlAckResponse{Success: true}, nil
	})
}

func handleSaveBaselineRunRPC(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	return handleControlUnary(srv, ctx, dec, interceptor, NodeControlSaveBaseline, func(s *Server, req *SaveBaselineRequest) (*ControlAckResponse, error) {
		ts := req.Timestamp
		if ts == "" {
			ts = time.Now().UTC().Format(time.RFC3339)
		}
		_ = s.state.SetBaseline(req.Module, ts)
		_ = s.state.RecordJobRun(AgentJobRun{
			ID:             uuid.NewString(),
			JobID:          "baseline-" + req.Module,
			Module:         req.Module,
			TriggerType:    "manual",
			Status:         "done",
			StartedAt:      ts,
			FinishedAt:     ts,
			LogArchivePath: req.LogArchivePath,
			LogSizeBytes:   req.LogSizeBytes,
			LogSHA256:      req.LogSHA256,
		})
		return &ControlAckResponse{Success: true}, nil
	})
}

func handleSaveRiskExceptionRPC(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	return handleControlUnary(srv, ctx, dec, interceptor, NodeControlSaveEx, func(s *Server, req *AgentRiskException) (*ControlAckResponse, error) {
		if err := s.state.SetRiskException(*req); err != nil {
			return &ControlAckResponse{Success: false, Message: err.Error()}, nil
		}
		return &ControlAckResponse{Success: true}, nil
	})
}

func handleDeleteRiskExceptionRPC(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	return handleControlUnary(srv, ctx, dec, interceptor, NodeControlDeleteEx, func(s *Server, req *DeleteExceptionRequest) (*ControlAckResponse, error) {
		if err := s.state.DeleteRiskException(req.Key); err != nil {
			return &ControlAckResponse{Success: false, Message: err.Error()}, nil
		}
		return &ControlAckResponse{Success: true}, nil
	})
}

func handleUnenrollRPC(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	req := new(UnenrollRequest)
	if err := dec(req); err != nil {
		return nil, err
	}
	s := srv.(*Server)
	h := func(ctx context.Context, in any) (any, error) {
		r := in.(*UnenrollRequest)
		if err := ResetPairingFiles(DefaultAgentConfigDir); err != nil {
			return &UnenrollResponse{Success: false, Message: err.Error()}, nil
		}
		if r.StopService {
			go func() {
				_ = exec.Command("systemctl", "stop", "cairnwall-agent.service").Run()
			}()
		}
		return &UnenrollResponse{Success: true, Message: "Agent pairing credentials cleared; ready to pair with a new console."}, nil
	}
	if interceptor == nil {
		return h(ctx, req)
	}
	return interceptor(ctx, req, &grpc.UnaryServerInfo{Server: s, FullMethod: NodeControlUnenroll}, h)
}

func handleRotateCertRPC(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	req := new(RotateCertRequest)
	if err := dec(req); err != nil {
		return nil, err
	}
	s := srv.(*Server)
	h := func(ctx context.Context, in any) (any, error) {
		r := in.(*RotateCertRequest)
		if err := os.MkdirAll(DefaultAgentConfigDir, 0o700); err != nil {
			return &RotateCertResponse{Success: false, Message: err.Error()}, nil
		}
		if r.CACertPEM != "" {
			if err := os.WriteFile(filepath.Join(DefaultAgentConfigDir, "ca.crt"), []byte(r.CACertPEM), 0o644); err != nil {
				return &RotateCertResponse{Success: false, Message: err.Error()}, nil
			}
		}
		if err := os.WriteFile(filepath.Join(DefaultAgentConfigDir, "agent.crt"), []byte(r.CertPEM), 0o600); err != nil {
			return &RotateCertResponse{Success: false, Message: err.Error()}, nil
		}
		if err := os.WriteFile(filepath.Join(DefaultAgentConfigDir, "agent.key"), []byte(r.KeyPEM), 0o600); err != nil {
			return &RotateCertResponse{Success: false, Message: err.Error()}, nil
		}
		go func() {
			_ = exec.Command("systemctl", "restart", "cairnwall-agent.service").Run()
		}()
		return &RotateCertResponse{Success: true, Message: "Certificate rotated; restarting agent."}, nil
	}
	if interceptor == nil {
		return h(ctx, req)
	}
	return interceptor(ctx, req, &grpc.UnaryServerInfo{Server: s, FullMethod: NodeControlRotateCert}, h)
}

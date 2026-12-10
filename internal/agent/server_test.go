package agent_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/diepeterpan/cairnwall/internal/agent"
	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestUnixSocketSO_PEERCREDAndBearerAuth(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "agent.sock")
	lis, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	const validToken = "test-secret-token-123"
	grpcSrv := grpc.NewServer(
		grpc.Creds(agent.PeerCreds{AllowedUID: os.Getuid(), AllowedGID: os.Getgid()}),
		grpc.UnaryInterceptor(agent.TokenUnaryInterceptor(validToken)),
		grpc.StreamInterceptor(agent.TokenStreamInterceptor(validToken)),
	)
	pb.RegisterAgentServiceServer(grpcSrv, agent.NewServer(""))
	pb.RegisterProvisionServiceServer(grpcSrv, agent.NewServer(""))
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	conn, err := grpc.NewClient(
		"unix://"+sock,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	client := pb.NewAgentServiceClient(conn)

	// 1. Missing token must fail Unauthenticated
	_, err = client.Handshake(context.Background(), &pb.HandshakeRequest{ServerVersion: "0.1.0"})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated without token, got %v", err)
	}

	// 2. Valid token succeeds
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+validToken)
	resp, err := client.Handshake(ctx, &pb.HandshakeRequest{ServerVersion: "0.1.0"})
	if err != nil {
		t.Fatalf("Handshake with valid token failed: %v", err)
	}
	if resp.GetHostname() == "" || resp.GetArch() == "" {
		t.Fatalf("unexpected empty handshake fields: %+v", resp)
	}

	// 3. DetectTools returns allowlisted catalog
	provClient := pb.NewProvisionServiceClient(conn)
	tools, err := provClient.DetectTools(ctx, &pb.DetectToolsRequest{})
	if err != nil || len(tools.GetTools()) == 0 {
		t.Fatalf("DetectTools failed: tools=%v err=%v", tools, err)
	}
}

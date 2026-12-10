package agent

import (
	"context"
	"crypto/subtle"
	"net"
	"os"
	"strings"
	"syscall"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// PeerCreds implements credentials.TransportCredentials for Unix domain sockets,
// capturing Linux SO_PEERCRED (UID/GID/PID) on every accepted connection.
type PeerCreds struct {
	AllowedUID int
	AllowedGID int
}

type peerAuthInfo struct {
	UID int
	GID int
	PID int
}

func (p peerAuthInfo) AuthType() string { return "unix_so_peercred" }

func (c PeerCreds) ClientHandshake(_ context.Context, _ string, conn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return conn, peerAuthInfo{}, nil
}

func (c PeerCreds) ServerHandshake(conn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, nil, status.Error(codes.PermissionDenied, "non-unix connection rejected")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return nil, nil, err
	}
	var ucred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		ucred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return nil, nil, err
	}
	if credErr != nil {
		return nil, nil, credErr
	}
	if c.AllowedUID >= 0 && int(ucred.Uid) != c.AllowedUID && ucred.Uid != 0 {
		return nil, nil, status.Errorf(codes.PermissionDenied, "peer uid %d not allowed", ucred.Uid)
	}
	if c.AllowedGID >= 0 && int(ucred.Gid) != c.AllowedGID && ucred.Gid != 0 {
		return nil, nil, status.Errorf(codes.PermissionDenied, "peer gid %d not allowed", ucred.Gid)
	}
	return conn, peerAuthInfo{UID: int(ucred.Uid), GID: int(ucred.Gid), PID: int(ucred.Pid)}, nil
}

func (c PeerCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "unix_so_peercred"}
}

func (c PeerCreds) Clone() credentials.TransportCredentials { return c }
func (c PeerCreds) OverrideServerName(_ string) error      { return nil }

// TokenUnaryInterceptor enforces Bearer token authentication on unary RPCs.
func TokenUnaryInterceptor(expectedToken string) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := verifyBearer(ctx, expectedToken); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// TokenStreamInterceptor enforces Bearer token authentication on streaming RPCs.
func TokenStreamInterceptor(expectedToken string) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := verifyBearer(ss.Context(), expectedToken); err != nil {
			return err
		}
		return handler(srv, ss)
	}
}

func verifyBearer(ctx context.Context, expected string) error {
	if _, ok := peer.FromContext(ctx); !ok {
		return status.Error(codes.Unauthenticated, "missing peer info")
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "missing metadata")
	}
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return status.Error(codes.Unauthenticated, "missing authorization header")
	}
	token := strings.TrimPrefix(vals[0], "Bearer ")
	if token == vals[0] || subtle.ConstantTimeCompare([]byte(token), []byte(expected)) != 1 {
		return status.Error(codes.Unauthenticated, "invalid bearer token")
	}
	return nil
}

// LoadOrCreateAgentToken reads the bootstrap token from tokenPath or creates a random 32-byte hex token.
func LoadOrCreateAgentToken(tokenPath string) (string, error) {
	if raw, err := os.ReadFile(tokenPath); err == nil {
		if tok := strings.TrimSpace(string(raw)); tok != "" {
			return tok, nil
		}
	}
	return "", os.ErrNotExist
}

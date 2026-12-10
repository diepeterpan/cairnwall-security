package rpcclient

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/diepeterpan/cairnwall/internal/agent"
	"github.com/diepeterpan/cairnwall/internal/crypto"
	pb "github.com/diepeterpan/cairnwall/internal/gen/cairnwall/v1"
	"github.com/diepeterpan/cairnwall/internal/store"
	"github.com/diepeterpan/cairnwall/internal/store/db"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

// Client wraps typed gRPC connections to local (Unix socket) and remote (mTLS) cairnwall-agent nodes.
type Client struct {
	st     *store.Store
	cipher *crypto.Cipher
	caMu   sync.Mutex
}

func New(st *store.Store, c *crypto.Cipher) *Client {
	return &Client{st: st, cipher: c}
}

type InternalCABundle struct {
	CACertPEM  []byte
	CAKeyPEM   []byte
	HubCertPEM []byte
	HubKeyPEM  []byte
}

// EnsureInternalCA loads or lazily generates the Hub's internal mTLS Root CA and Hub client cert.
func (c *Client) EnsureInternalCA(ctx context.Context) (*InternalCABundle, error) {
	c.caMu.Lock()
	defer c.caMu.Unlock()

	getStr := func(k string) (string, bool) {
		s, err := c.st.Queries.GetSetting(ctx, k)
		if err != nil || !s.ValueText.Valid || s.ValueText.String == "" {
			return "", false
		}
		return s.ValueText.String, true
	}
	getEnc := func(k string) ([]byte, bool) {
		s, err := c.st.Queries.GetSetting(ctx, k)
		if err != nil || len(s.ValueEnc) == 0 {
			return nil, false
		}
		b, err := c.cipher.Decrypt(s.ValueEnc)
		if err != nil {
			return nil, false
		}
		return b, true
	}

	caCert, ok1 := getStr("mtls_ca_cert")
	caKey, ok2 := getEnc("mtls_ca_key_enc")
	hubCert, ok3 := getStr("mtls_hub_cert")
	hubKey, ok4 := getEnc("mtls_hub_key_enc")
	if ok1 && ok2 && ok3 && ok4 {
		return &InternalCABundle{
			CACertPEM:  []byte(caCert),
			CAKeyPEM:   caKey,
			HubCertPEM: []byte(hubCert),
			HubKeyPEM:  hubKey,
		}, nil
	}

	caC, caK, err := crypto.GenerateRootCA()
	if err != nil {
		return nil, fmt.Errorf("generate internal CA: %w", err)
	}
	hubC, hubK, err := crypto.IssueHubClientCert(caC, caK)
	if err != nil {
		return nil, fmt.Errorf("issue hub client cert: %w", err)
	}
	caKEnc, err := c.cipher.Encrypt(caK)
	if err != nil {
		return nil, err
	}
	hubKEnc, err := c.cipher.Encrypt(hubK)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	put := func(k, txt string, blob []byte) error {
		return c.st.Queries.UpsertSetting(ctx, db.UpsertSettingParams{
			Key:       k,
			ValueText: sql.NullString{String: txt, Valid: txt != ""},
			ValueEnc: blob,
			UpdatedAt: now,
		})
	}
	if err := put("mtls_ca_cert", string(caC), nil); err != nil {
		return nil, err
	}
	if err := put("mtls_ca_key_enc", "", caKEnc); err != nil {
		return nil, err
	}
	if err := put("mtls_hub_cert", string(hubC), nil); err != nil {
		return nil, err
	}
	if err := put("mtls_hub_key_enc", "", hubKEnc); err != nil {
		return nil, err
	}
	return &InternalCABundle{
		CACertPEM:  caC,
		CAKeyPEM:   caK,
		HubCertPEM: hubC,
		HubKeyPEM:  hubK,
	}, nil
}

func (c *Client) Dial(ctx context.Context) (*grpc.ClientConn, context.Context, error) {
	return c.DialNode(ctx, "local")
}

func (c *Client) DialNode(ctx context.Context, nodeID string) (*grpc.ClientConn, context.Context, error) {
	if nodeID == "" {
		nodeID = "local"
	}
	node, err := c.st.Queries.GetNode(ctx, nodeID)
	if err != nil && nodeID == "local" {
		// Fallback for pre-migration or bootstrap-in-progress local state.
		state, sErr := c.st.Queries.GetAgentState(ctx)
		if sErr != nil {
			return nil, ctx, fmt.Errorf("agent not paired yet: %w", sErr)
		}
		node = db.Node{
			ID:         "local",
			Kind:       "local",
			SocketPath: state.SocketPath,
			TokenEnc:   state.TokenEnc,
		}
	} else if err != nil {
		return nil, ctx, fmt.Errorf("node %q not paired: %w", nodeID, err)
	}

	tokenBytes, err := c.cipher.Decrypt(node.TokenEnc)
	if err != nil {
		return nil, ctx, fmt.Errorf("decrypt agent token: %w", err)
	}

	var conn *grpc.ClientConn
	if node.Kind == "remote" {
		ca, caErr := c.EnsureInternalCA(ctx)
		if caErr != nil {
			return nil, ctx, caErr
		}
		host := node.Address
		if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
			host = h
		}
		tlsCfg, tlsErr := crypto.BuildHubMTLSConfig(ca.CACertPEM, ca.HubCertPEM, ca.HubKeyPEM, host)
		if tlsErr != nil {
			return nil, ctx, fmt.Errorf("build hub mTLS config: %w", tlsErr)
		}
		conn, err = grpc.NewClient(
			node.Address,
			grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
			grpc.WithDefaultCallOptions(
				grpc.MaxCallSendMsgSize(32*1024*1024),
				grpc.MaxCallRecvMsgSize(32*1024*1024),
			),
		)
	} else {
		conn, err = grpc.NewClient(
			"unix://"+node.SocketPath,
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithDefaultCallOptions(
				grpc.MaxCallSendMsgSize(32*1024*1024),
				grpc.MaxCallRecvMsgSize(32*1024*1024),
			),
		)
	}
	if err != nil {
		return nil, ctx, fmt.Errorf("dial node %s: %w", nodeID, err)
	}
	authCtx := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+string(tokenBytes))
	return conn, authCtx, nil
}

// HandshakeWithToken tests a direct Unix socket handshake using a plaintext token during bootstrap.
func HandshakeWithToken(ctx context.Context, sockPath, token, serverVer string) (*pb.HandshakeResponse, error) {
	conn, err := grpc.NewClient(
		"unix://"+sockPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	authCtx := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	return pb.NewAgentServiceClient(conn).Handshake(authCtx, &pb.HandshakeRequest{
		ServerVersion: serverVer,
	})
}

// HandshakeRemoteWithToken tests a remote gRPC + mTLS handshake during remote node pairing.
func (c *Client) HandshakeRemoteWithToken(ctx context.Context, address, token, serverVer string) (*pb.HandshakeResponse, error) {
	ca, err := c.EnsureInternalCA(ctx)
	if err != nil {
		return nil, err
	}
	host := address
	if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = h
	}
	tlsCfg, err := crypto.BuildHubMTLSConfig(ca.CACertPEM, ca.HubCertPEM, ca.HubKeyPEM, host)
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	authCtx := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	return pb.NewAgentServiceClient(conn).Handshake(authCtx, &pb.HandshakeRequest{
		ServerVersion: serverVer,
	})
}

// UnenrollNode asks the agent to clear its pairing credentials so it can pair with another console.
func (c *Client) UnenrollNode(ctx context.Context, nodeID string, stopService bool) error {
	conn, rpcCtx, err := c.DialNode(ctx, nodeID)
	if err != nil {
		return err
	}
	defer conn.Close()
	var resp agent.UnenrollResponse
	err = conn.Invoke(
		rpcCtx,
		agent.NodeControlUnenroll,
		&agent.UnenrollRequest{StopService: stopService},
		&resp,
		grpc.CallContentSubtype("cairnwall-json"),
	)
	if err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("%s", resp.Message)
	}
	return nil
}

// RotateNodeCert pushes a refreshed mTLS leaf cert + key to a remote agent.
func (c *Client) RotateNodeCert(ctx context.Context, nodeID string, caPEM, certPEM, keyPEM []byte) error {
	conn, rpcCtx, err := c.DialNode(ctx, nodeID)
	if err != nil {
		return err
	}
	defer conn.Close()
	var resp agent.RotateCertResponse
	err = conn.Invoke(
		rpcCtx,
		agent.NodeControlRotateCert,
		&agent.RotateCertRequest{
			CACertPEM: string(caPEM),
			CertPEM:   string(certPEM),
			KeyPEM:    string(keyPEM),
		},
		&resp,
		grpc.CallContentSubtype("cairnwall-json"),
	)
	if err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("%s", resp.Message)
	}
	return nil
}

func invokeControl[Req any, Resp any](c *Client, ctx context.Context, nodeID, method string, req *Req) (*Resp, error) {
	conn, rpcCtx, err := c.DialNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	resp := new(Resp)
	if err := conn.Invoke(rpcCtx, method, req, resp, grpc.CallContentSubtype("cairnwall-json")); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) GetNodeState(ctx context.Context, nodeID string) (*agent.AgentState, error) {
	return invokeControl[agent.EmptyControlRequest, agent.AgentState](c, ctx, nodeID, agent.NodeControlGetState, &agent.EmptyControlRequest{})
}

func (c *Client) SaveNodeJobSchedule(ctx context.Context, nodeID string, job agent.AgentJobSchedule) error {
	resp, err := invokeControl[agent.AgentJobSchedule, agent.ControlAckResponse](c, ctx, nodeID, agent.NodeControlSaveJob, &job)
	if err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("%s", resp.Message)
	}
	return nil
}

func (c *Client) SaveNodeModuleConfig(ctx context.Context, nodeID string, cfg agent.AgentModuleConfig) error {
	resp, err := invokeControl[agent.AgentModuleConfig, agent.ControlAckResponse](c, ctx, nodeID, agent.NodeControlSaveConfig, &cfg)
	if err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("%s", resp.Message)
	}
	return nil
}

func (c *Client) SaveNodeBaselineRun(ctx context.Context, nodeID string, req agent.SaveBaselineRequest) error {
	resp, err := invokeControl[agent.SaveBaselineRequest, agent.ControlAckResponse](c, ctx, nodeID, agent.NodeControlSaveBaseline, &req)
	if err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("%s", resp.Message)
	}
	return nil
}

func (c *Client) SaveNodeRiskException(ctx context.Context, nodeID string, ex agent.AgentRiskException) error {
	resp, err := invokeControl[agent.AgentRiskException, agent.ControlAckResponse](c, ctx, nodeID, agent.NodeControlSaveEx, &ex)
	if err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("%s", resp.Message)
	}
	return nil
}

func (c *Client) DeleteNodeRiskException(ctx context.Context, nodeID, key string) error {
	resp, err := invokeControl[agent.DeleteExceptionRequest, agent.ControlAckResponse](c, ctx, nodeID, agent.NodeControlDeleteEx, &agent.DeleteExceptionRequest{Key: key})
	if err != nil {
		return err
	}
	if !resp.Success {
		return fmt.Errorf("%s", resp.Message)
	}
	return nil
}

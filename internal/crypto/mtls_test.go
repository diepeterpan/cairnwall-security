package crypto

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

func TestInternalCAAndMTLSMutualVerification(t *testing.T) {
	caCert, caKey, err := GenerateRootCA()
	if err != nil {
		t.Fatalf("GenerateRootCA: %v", err)
	}
	hubCert, hubKey, err := IssueHubClientCert(caCert, caKey)
	if err != nil {
		t.Fatalf("IssueHubClientCert: %v", err)
	}
	nodeCert, nodeKey, exp, err := IssueNodeCert(caCert, caKey, "pi-nas", "127.0.0.1")
	if err != nil || exp.IsZero() {
		t.Fatalf("IssueNodeCert: %v", err)
	}

	srvTLS, err := BuildAgentMTLSConfig(caCert, nodeCert, nodeKey)
	if err != nil {
		t.Fatalf("BuildAgentMTLSConfig: %v", err)
	}
	cliTLS, err := BuildHubMTLSConfig(caCert, hubCert, hubKey, "127.0.0.1")
	if err != nil {
		t.Fatalf("BuildHubMTLSConfig: %v", err)
	}

	lis, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer lis.Close()

	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte("ok"))
			}(conn)
		}
	}()

	c, err := tls.Dial("tcp", lis.Addr().String(), cliTLS)
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer c.Close()
	buf, _ := io.ReadAll(c)
	if string(buf) != "ok" {
		t.Fatalf("expected ok, got %q", string(buf))
	}

	// Verify untrusted CA is rejected.
	otherCA, otherKey, _ := GenerateRootCA()
	badHubCert, badHubKey, _ := IssueHubClientCert(otherCA, otherKey)
	badCliTLS, _ := BuildHubMTLSConfig(caCert, badHubCert, badHubKey, "127.0.0.1")
	if badConn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", lis.Addr().String(), badCliTLS); err == nil {
		_, rErr := io.ReadAll(badConn)
		_ = badConn.Close()
		if rErr == nil {
			t.Fatalf("expected untrusted client cert to fail handshake")
		}
	}
}

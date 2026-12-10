package bootstrap

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// FetchHostFingerprint connects over TCP to the target SSHD purely to retrieve
// and format its SHA-256 host key fingerprint for explicit Admin confirmation.
func FetchHostFingerprint(host string, port int) (string, error) {
	if port <= 0 || port > 65535 {
		port = 22
	}
	var captured string
	cfg := &ssh.ClientConfig{
		User:    "cairnwall-probe",
		Timeout: 8 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			captured = ssh.FingerprintSHA256(key)
			return errors.New("probe complete")
		},
	}
	addr := net.JoinHostPort(strings.TrimSpace(host), fmt.Sprintf("%d", port))
	_, _ = ssh.Dial("tcp", addr, cfg)
	if captured == "" {
		return "", fmt.Errorf("could not retrieve SSH host key from %s", addr)
	}
	return captured, nil
}

type SSHOptions struct {
	Host                string
	Port                int
	Username            string
	Password            string
	KeyPassphrase       string
	SudoPassword        string
	PrivateKey          string
	ExpectedFingerprint string
	AgentsDir           string
	SocketPath          string
	BootstrapToken      string
	ListenMTLS          string
	CACertPEM           []byte
	NodeCertPEM         []byte
	NodeKeyPEM          []byte
	OpenUFW             bool
	HubAllowFrom        string
}

// Zero clears sensitive credential fields from memory immediately after use.
func (o *SSHOptions) Zero() {
	o.Password = ""
	o.KeyPassphrase = ""
	o.SudoPassword = ""
	o.PrivateKey = ""
	o.BootstrapToken = ""
	for i := range o.NodeKeyPEM {
		o.NodeKeyPEM[i] = 0
	}
	o.NodeKeyPEM = nil
}

// InstallAgentOverSSH connects using the confirmed host fingerprint, detects architecture,
// uploads the matching bundled static cairnwall-agent binary, configures systemd, and starts it.
func InstallAgentOverSSH(opts *SSHOptions) error {
	defer opts.Zero()

	if opts.ExpectedFingerprint == "" {
		return errors.New("expected_fingerprint is required")
	}
	if opts.Port <= 0 || opts.Port > 65535 {
		opts.Port = 22
	}

	var authMethods []ssh.AuthMethod
	if strings.TrimSpace(opts.PrivateKey) != "" {
		var signer ssh.Signer
		var err error
		if opts.KeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(opts.PrivateKey), []byte(opts.KeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(opts.PrivateKey))
		}
		if err != nil {
			return fmt.Errorf("parse private key: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}
	if opts.Password != "" {
		authMethods = append(authMethods, ssh.Password(opts.Password))
	}
	if len(authMethods) == 0 {
		return errors.New("either password or private_key is required")
	}

	cfg := &ssh.ClientConfig{
		User:    opts.Username,
		Auth:    authMethods,
		Timeout: 15 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got := ssh.FingerprintSHA256(key)
			if got != opts.ExpectedFingerprint {
				return fmt.Errorf("SSH host key mismatch: got %s, expected %s", got, opts.ExpectedFingerprint)
			}
			return nil
		},
	}

	addr := net.JoinHostPort(strings.TrimSpace(opts.Host), fmt.Sprintf("%d", opts.Port))
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return fmt.Errorf("ssh dial %s: %w", addr, err)
	}
	defer client.Close()

	archOut, err := runSSH(client, "uname -m")
	if err != nil {
		return fmt.Errorf("detect arch: %w", err)
	}
	goArch, err := mapUnameArch(strings.TrimSpace(archOut))
	if err != nil {
		return err
	}

	binPath := filepath.Join(opts.AgentsDir, "cairnwall-agent-linux-"+goArch)
	binBytes, err := os.ReadFile(binPath)
	if err != nil {
		return fmt.Errorf("read bundled agent %s: %w", binPath, err)
	}

	sudoPass := opts.SudoPassword
	if sudoPass == "" {
		sudoPass = opts.Password
	}

	// Upload binary to /tmp then move atomically with root permissions.
	if err := uploadBytes(client, "/tmp/cairnwall-agent.upload", binBytes); err != nil {
		return fmt.Errorf("upload agent binary: %w", err)
	}

	var tlsFilesCmd string
	if opts.ListenMTLS != "" {
		if err := uploadBytes(client, "/tmp/cairnwall-ca.crt", opts.CACertPEM); err != nil {
			return fmt.Errorf("upload ca.crt: %w", err)
		}
		if err := uploadBytes(client, "/tmp/cairnwall-agent.crt", opts.NodeCertPEM); err != nil {
			return fmt.Errorf("upload agent.crt: %w", err)
		}
		if err := uploadBytes(client, "/tmp/cairnwall-agent.key", opts.NodeKeyPEM); err != nil {
			return fmt.Errorf("upload agent.key: %w", err)
		}
		tlsFilesCmd = `
install -m 0644 /tmp/cairnwall-ca.crt /etc/cairnwall/ca.crt
install -m 0600 /tmp/cairnwall-agent.crt /etc/cairnwall/agent.crt
install -m 0600 /tmp/cairnwall-agent.key /etc/cairnwall/agent.key
rm -f /tmp/cairnwall-ca.crt /tmp/cairnwall-agent.crt /tmp/cairnwall-agent.key`
	}

	var ufwCmd string
	if opts.ListenMTLS != "" && opts.OpenUFW {
		_, port, splitErr := net.SplitHostPort(opts.ListenMTLS)
		if splitErr != nil || port == "" {
			port = "9443"
		}
		allowFrom := strings.TrimSpace(opts.HubAllowFrom)
		if allowFrom != "" && allowFrom != "any" {
			ufwCmd = fmt.Sprintf(`
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow proto tcp from %s to any port %s comment 'Cairnwall Hub mTLS' || true
fi`, allowFrom, port)
		} else {
			ufwCmd = fmt.Sprintf(`
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow %s/tcp comment 'Cairnwall Hub mTLS' || true
fi`, port)
		}
	}

	unit := systemdUnit(opts.SocketPath, opts.ListenMTLS)
	rootScript := fmt.Sprintf(`set -e
groupadd -g 1990 -f cairnwall || true
mkdir -p /etc/cairnwall /run/cairnwall /usr/local/bin
install -m 0755 /tmp/cairnwall-agent.upload /usr/local/bin/cairnwall-agent
rm -f /tmp/cairnwall-agent.upload
printf '%%s\n' '%s' > /etc/cairnwall/agent.token
chmod 0600 /etc/cairnwall/agent.token%s
cat <<'EOF' > /etc/systemd/system/cairnwall-agent.service
%s
EOF%s
systemctl daemon-reload
systemctl enable cairnwall-agent.service
systemctl restart cairnwall-agent.service
`, opts.BootstrapToken, tlsFilesCmd, unit, ufwCmd)

	var out string
	if opts.Username == "root" {
		out, err = runSSH(client, rootScript)
	} else {
		// Execute rootScript cleanly via sudo sh, supplying sudo password on stdin if available.
		if sudoPass != "" {
			out, err = runSSHWithInput(client, "sudo -S -p '' sh -s", sudoPass+"\n"+rootScript)
		} else {
			out, err = runSSHWithInput(client, "sudo -n sh -s", rootScript)
		}
	}
	if err != nil {
		return fmt.Errorf("remote agent install failed: %w (%s)", err, strings.TrimSpace(out))
	}
	return nil
}

func mapUnameArch(u string) (string, error) {
	switch u {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("unsupported host architecture: %s", u)
	}
}

func systemdUnit(sockPath, listenMTLS string) string {
	execArgs := fmt.Sprintf("--socket %q --token-file /etc/cairnwall/agent.token --allowed-gid 1990", sockPath)
	if listenMTLS != "" {
		execArgs += fmt.Sprintf(" --listen-mtls %q --tls-ca /etc/cairnwall/ca.crt --tls-cert /etc/cairnwall/agent.crt --tls-key /etc/cairnwall/agent.key", listenMTLS)
	}
	return fmt.Sprintf(`[Unit]
Description=Cairnwall Host Security Agent
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/cairnwall-agent %s
Restart=always
RestartSec=3
NoNewPrivileges=no

[Install]
WantedBy=multi-user.target`, execArgs)
}

func runSSHWithInput(c *ssh.Client, cmd, input string) (string, error) {
	sess, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	sess.Stdin = strings.NewReader(input)
	var out bytes.Buffer
	sess.Stdout = &out
	sess.Stderr = &out
	err = sess.Run(cmd)
	return out.String(), err
}

func runSSH(c *ssh.Client, cmd string) (string, error) {
	sess, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	out, err := sess.CombinedOutput(cmd)
	return string(out), err
}

func uploadBytes(c *ssh.Client, remotePath string, data []byte) error {
	sess, err := c.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdin = bytes.NewReader(data)
	return sess.Run(fmt.Sprintf("cat > %s", remotePath))
}

// ManualInstallCommand returns a safe copy-paste command for admins who prefer manual install.
func ManualInstallCommand(token, sockPath string) string {
	return fmt.Sprintf(`sudo groupadd -g 1990 -f cairnwall && \
sudo mkdir -p /etc/cairnwall /run/cairnwall && \
printf '%%s\n' '%s' | sudo tee /etc/cairnwall/agent.token >/dev/null && \
sudo chmod 0600 /etc/cairnwall/agent.token && \
sudo docker cp cairnwall:/opt/cairnwall/agents/cairnwall-agent-linux-$(dpkg --print-architecture) /usr/local/bin/cairnwall-agent && \
sudo chmod 0755 /usr/local/bin/cairnwall-agent && \
sudo tee /etc/systemd/system/cairnwall-agent.service >/dev/null <<'EOF'
%s
EOF
sudo systemctl daemon-reload && sudo systemctl enable cairnwall-agent.service && sudo systemctl restart cairnwall-agent.service`, token, systemdUnit(sockPath, ""))
}

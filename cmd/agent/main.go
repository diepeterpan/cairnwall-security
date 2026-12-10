package main

import (
	"flag"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/diepeterpan/cairnwall/internal/adapters"
	"github.com/diepeterpan/cairnwall/internal/agent"
	ccrypto "github.com/diepeterpan/cairnwall/internal/crypto"
	"github.com/diepeterpan/cairnwall/internal/version"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "reset-pairing" {
		if err := agent.ResetPairingFiles(agent.DefaultAgentConfigDir); err != nil {
			log.Fatalf("reset-pairing: %v", err)
		}
		_ = exec.Command("systemctl", "stop", "cairnwall-agent.service").Run()
		log.Println("cairnwall-agent pairing credentials removed; host is ready to pair with a new console.")
		return
	}

	sockPath := flag.String("socket", "/run/cairnwall/agent.sock", "Unix domain socket path (empty to disable)")
	listenMTLS := flag.String("listen-mtls", "", "Optional mTLS TCP listen address (e.g. 0.0.0.0:9443)")
	tlsCA := flag.String("tls-ca", "/etc/cairnwall/ca.crt", "Internal CA cert PEM for mTLS")
	tlsCert := flag.String("tls-cert", "/etc/cairnwall/agent.crt", "Agent leaf cert PEM for mTLS")
	tlsKey := flag.String("tls-key", "/etc/cairnwall/agent.key", "Agent private key PEM for mTLS")
	tokenPath := flag.String("token-file", "/etc/cairnwall/agent.token", "Bearer token file path")
	socketGroup := flag.String("socket-group", "cairnwall", "Group owning the Unix socket (or empty)")
	allowedUID := flag.Int("allowed-uid", -1, "Allowed peer UID (-1 = any matching GID/root)")
	allowedGID := flag.Int("allowed-gid", -1, "Allowed peer GID (-1 = resolve from socket-group)")
	flag.Parse()

	if *sockPath == "" && *listenMTLS == "" {
		log.Fatalf("at least one of --socket or --listen-mtls must be set")
	}

	token, err := agent.LoadOrCreateAgentToken(*tokenPath)
	if err != nil {
		log.Fatalf("load agent token %s: %v", *tokenPath, err)
	}

	exePath, _ := os.Executable()
	srv := agent.NewServer(exePath)
	srv.Scheduler.Reload()
	defer srv.Scheduler.Stop()
	var servers []*grpc.Server
	var wg sync.WaitGroup

	if *sockPath != "" {
		gid := *allowedGID
		if gid < 0 && *socketGroup != "" {
			if grp, err := user.LookupGroup(*socketGroup); err == nil {
				if parsed, err := strconv.Atoi(grp.Gid); err == nil {
					gid = parsed
				}
			}
		}
		if err := os.MkdirAll(filepath.Dir(*sockPath), 0o755); err != nil {
			log.Fatalf("mkdir socket dir: %v", err)
		}
		_ = os.Remove(*sockPath)
		lis, err := net.Listen("unix", *sockPath)
		if err != nil {
			log.Fatalf("listen unix %s: %v", *sockPath, err)
		}
		if gid >= 0 {
			_ = os.Chown(*sockPath, 0, gid)
		}
		if err := os.Chmod(*sockPath, 0o660); err != nil {
			log.Fatalf("chmod socket: %v", err)
		}
		unixSrv := grpc.NewServer(
			grpc.MaxRecvMsgSize(32*1024*1024),
			grpc.MaxSendMsgSize(32*1024*1024),
			grpc.Creds(agent.PeerCreds{AllowedUID: *allowedUID, AllowedGID: gid}),
			grpc.UnaryInterceptor(agent.TokenUnaryInterceptor(token)),
			grpc.StreamInterceptor(agent.TokenStreamInterceptor(token)),
		)
		agent.RegisterAllServices(unixSrv, srv)
		servers = append(servers, unixSrv)
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Printf("cairnwall-agent v%s listening on unix://%s (gid=%d)", version.Version, *sockPath, gid)
			if err := unixSrv.Serve(lis); err != nil {
				log.Printf("unix serve stopped: %v", err)
			}
		}()
	}

	if *listenMTLS != "" {
		caPEM, err := os.ReadFile(*tlsCA)
		if err != nil {
			log.Fatalf("read tls-ca %s: %v", *tlsCA, err)
		}
		certPEM, err := os.ReadFile(*tlsCert)
		if err != nil {
			log.Fatalf("read tls-cert %s: %v", *tlsCert, err)
		}
		keyPEM, err := os.ReadFile(*tlsKey)
		if err != nil {
			log.Fatalf("read tls-key %s: %v", *tlsKey, err)
		}
		tlsCfg, err := ccrypto.BuildAgentMTLSConfig(caPEM, certPEM, keyPEM)
		if err != nil {
			log.Fatalf("build mTLS config: %v", err)
		}
		lis, err := net.Listen("tcp", *listenMTLS)
		if err != nil {
			log.Fatalf("listen mtls %s: %v", *listenMTLS, err)
		}
		mtlsSrv := grpc.NewServer(
			grpc.MaxRecvMsgSize(32*1024*1024),
			grpc.MaxSendMsgSize(32*1024*1024),
			grpc.Creds(credentials.NewTLS(tlsCfg)),
			grpc.UnaryInterceptor(agent.TokenUnaryInterceptor(token)),
			grpc.StreamInterceptor(agent.TokenStreamInterceptor(token)),
		)
		agent.RegisterAllServices(mtlsSrv, srv)
		servers = append(servers, mtlsSrv)
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Printf("cairnwall-agent v%s listening on mtls://%s", version.Version, *listenMTLS)
			if err := mtlsSrv.Serve(lis); err != nil {
				log.Printf("mtls serve stopped: %v", err)
			}
		}()

		mtlsPort := 9443
		if _, portStr, splitErr := net.SplitHostPort(*listenMTLS); splitErr == nil {
			if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 {
				mtlsPort = p
			}
		}
		if healed, hErr := adapters.EnsureAgentUFWPortAllowed(mtlsPort); hErr != nil {
			log.Printf("ufw self-heal check failed: %v", hErr)
		} else if healed {
			log.Printf("ufw self-heal: allowed %d/tcp for cairnwall-agent", mtlsPort)
		}
		selfHealStop := make(chan struct{})
		defer close(selfHealStop)
		go func(port int) {
			ticker := time.NewTicker(1 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-selfHealStop:
					return
				case <-ticker.C:
					if healed, hErr := adapters.EnsureAgentUFWPortAllowed(port); hErr != nil {
						log.Printf("ufw self-heal check failed: %v", hErr)
					} else if healed {
						log.Printf("ufw self-heal: allowed %d/tcp for cairnwall-agent", port)
					}
				}
			}
		}(mtlsPort)
	}

	csHealStop := make(chan struct{})
	defer close(csHealStop)
	if healed, _, note, hErr := adapters.EnsureCrowdSecLAPIPort(); hErr != nil {
		log.Printf("crowdsec self-heal check failed: %v", hErr)
	} else if healed {
		log.Printf("crowdsec self-heal: %s", note)
	}
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-csHealStop:
				return
			case <-ticker.C:
				if healed, _, note, hErr := adapters.EnsureCrowdSecLAPIPort(); hErr != nil {
					log.Printf("crowdsec self-heal check failed: %v", hErr)
				} else if healed {
					log.Printf("crowdsec self-heal: %s", note)
				}
			}
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Println("cairnwall-agent shutting down...")
	for _, s := range servers {
		s.GracefulStop()
	}
	if *sockPath != "" {
		_ = os.Remove(*sockPath)
	}
	wg.Wait()
}

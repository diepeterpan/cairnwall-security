package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/diepeterpan/cairnwall/internal/auth"
	"github.com/diepeterpan/cairnwall/internal/crypto"
	"github.com/diepeterpan/cairnwall/internal/server"
	"github.com/diepeterpan/cairnwall/internal/store"
	"github.com/diepeterpan/cairnwall/internal/version"
	"github.com/diepeterpan/cairnwall/web"
)

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func isEnvTrue(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	return strings.EqualFold(v, "true") || v == "1"
}

func isEnvFalse(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	return strings.EqualFold(v, "false") || v == "0"
}

// resolveDisableTOTP defaults to true (homelab-friendly) unless explicitly
// enabled via CAIRNWALL_ENABLE_TOTP=true or CAIRNWALL_DISABLE_TOTP=false / CAIRNWALL_NO_TOTP=false.
func resolveDisableTOTP() bool {
	if isEnvTrue("CAIRNWALL_ENABLE_TOTP") {
		return false
	}
	if isEnvFalse("CAIRNWALL_DISABLE_TOTP") || isEnvFalse("CAIRNWALL_NO_TOTP") {
		return false
	}
	if isEnvTrue("CAIRNWALL_DISABLE_TOTP") || isEnvTrue("CAIRNWALL_NO_TOTP") {
		return true
	}
	return true
}

func main() {
	dataDir := envOr("CAIRNWALL_DATA_DIR", "/data")
	agentSock := envOr("CAIRNWALL_AGENT_SOCK", "/run/cairnwall/agent.sock")
	agentsDir := envOr("CAIRNWALL_AGENTS_DIR", "/opt/cairnwall/agents")
	listenAddr := envOr("CAIRNWALL_LISTEN", ":8443")
	trustedProxies := server.ParseTrustedProxies(os.Getenv("CAIRNWALL_TRUSTED_PROXIES"))
	disableTOTP := resolveDisableTOTP()
	oidcSvc := auth.NewOIDCService(auth.LoadOIDCConfigFromEnv())

	cipher, err := crypto.LoadOrCreateMasterKey(os.Getenv("CAIRNWALL_MASTER_KEY"), filepath.Join(dataDir, "master.key"))
	if err != nil {
		log.Fatalf("master key: %v", err)
	}

	st, err := store.Open(filepath.Join(dataDir, "cairnwall.db"))
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// Daily 90-day audit log pruning & expired session cleanup.
	go func() {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			ctx := context.Background()
			if n, err := st.PruneAuditOlderThan(ctx, 90*24*time.Hour); err == nil && n > 0 {
				log.Printf("pruned %d audit entries older than 90 days", n)
			}
			_ = st.Queries.PruneExpiredSessions(ctx, time.Now().UTC().Format(time.RFC3339Nano))
			<-ticker.C
		}
	}()

	app := server.NewApp(server.Config{
		DataDir:        dataDir,
		AgentSock:      agentSock,
		AgentsDir:      agentsDir,
		TrustedProxies: trustedProxies,
		DisableTOTP:    disableTOTP,
		OIDC:           oidcSvc,
	}, st, cipher, web.Dist)

	app.StartScheduler(context.Background())
	defer app.StopScheduler()

	certPath, keyPath, err := server.EnsureSelfSignedTLS(filepath.Join(dataDir, "tls"))
	if err != nil {
		log.Fatalf("tls setup: %v", err)
	}

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           app.Router(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	log.Printf("cairnwall-server v%s listening on https://%s", version.Version, listenAddr)
	if err := srv.ListenAndServeTLS(certPath, keyPath); err != nil && err != http.ErrServerClosed {
		log.Fatalf("listen: %v", err)
	}
}

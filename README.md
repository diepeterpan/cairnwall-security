# Cairnwall

> *"A cairn is a stone marker that guides travellers safely, paired with a protective wall. It feels durable, quiet, and dependable."*

> **New to Cairnwall? [Read the Step-by-Step Beginner's Tutorial (`TUTORIAL.md`)](TUTORIAL.md)** — a complete, screenshot-illustrated walkthrough covering Docker installation, environment variables, Setup Wizard, module setup, Container Security, multi-node enrollment, schedules, alerts, findings triage, daily monitoring, and troubleshooting.

**Cairnwall** is a lightweight, Docker-hosted Linux security management console built for homelabs and small servers (ARM64 & x86_64, 2–4 GB RAM, Debian/Ubuntu). Instead of reinventing antivirus or intrusion-detection engines, Cairnwall orchestrates proven open-source security tools behind a single, tightly access-controlled, 100% web-configurable, and auditable interface.

> **Latest Release (`v0.3.85`):** Auth & Optional 2FA (`CAIRNWALL_DISABLE_TOTP=true` by default; set `CAIRNWALL_ENABLE_TOTP=true` to require TOTP), **OIDC / Authelia SSO** (`CAIRNWALL_OIDC_*` with PKCE `S256`, JWKS verification, and strict Local/OIDC separation), 90-day Audit Log, Guided SSH & One-Liner Host Pairing, Multi-Node Remote Agents (`gRPC + mTLS` with automatic Internal CA & Global Node Switcher), Guided Tool Install/Uninstall & Agent Auto-Upgrade, Compact/Detailed Overview & Schedules, Fail2ban & CrowdSec (daemon + firewall bouncer control, LAPI port & bouncer self-healing), YARA + `rkhunter` + ClamAV ("Wake-Scan-Sleep" + Quarantine Vault) + AIDE, Container Security (`docker_audit` runtime posture + **Trivy** batch CVE scanning, CVE DB staleness, Registry `HEAD` update checks & inline triage), Firewall Ownership Modes (`Read-Only` / `Full Managed` + `DOCKER-USER` + 60s rollback), Lynis Hardening (`Fix on Hardening →`), Unified **Risk Management** (all findings, hardening checks, exposed/bypass ports, and container CVEs grouped by Module → Sub-Module with Select All and bulk Reason + Expiry), Live-Streaming Maintenance Jobs, 5-Tier Resource Priority, and Shoutrrr/Apprise Alerting. See [TUTORIAL.md](TUTORIAL.md) and [CHANGELOG.md](CHANGELOG.md).

---

## Architecture at a Glance

Cairnwall solves the Docker-vs-host security boundary without running a `--privileged` web container, and scales from a single server to multiple remote hosts over `gRPC + mTLS`:

1. **`cairnwall-server` (Management Console / Hub)** runs as an **unprivileged Docker container** (`UID 1990`), serving the React/TypeScript Web UI over HTTPS (`:8443`), managing Auth/TOTP, Alerting, and an internal **ECDSA P-256 Root CA**, and caching multi-node state in SQLite (WAL) with AES-256-GCM encryption. Can also run in **Management Console Only** mode with no local agent.
2. **`cairnwall-agent` (Autonomous Host Agent)** is a **static Go binary** (~11 MB, zero runtime dependencies) running natively via `systemd`.
3. **Dual Transport (`Unix Socket` or `gRPC + mTLS`):** All Server ↔ Agent calls use strictly allowlisted gRPC RPCs — over `/run/cairnwall/agent.sock` (`0660 root:cairnwall`, `SO_PEERCRED` + Bearer token) locally, or **`gRPC + mTLS`** (`:9443`) remotely using auto-issued Internal CA certificates + Bearer token (with `Full Managed` UFW preservation + 1-minute agent UFW self-healing for `:9443/tcp`).

```mermaid
flowchart LR
    Browser["Web Browser (HTTPS :8443)"] --> Hub

    subgraph Hub["cairnwall-server (Unprivileged Docker UID 1990)"]
        API["HTTP/JSON API + RBAC + Node Router"]
        Sync["1-min Sync & Alert Dispatcher"]
        DB[("SQLite Cache + Internal CA (AES-256-GCM)")]
        API --- DB
        Sync --- DB
    end

    Hub -- "Unix Socket (SO_PEERCRED + Bearer)" --> LocalAgent
    Hub -- "gRPC + mTLS (:9443 + Internal CA + Bearer)" --> RemoteAgent

    subgraph LocalAgent["Local Host (cairnwall-agent)"]
        LCron["Autonomous Cron + JobRunner"]
        LState[("/var/lib/cairnwall/state.json + logs/*.zip")]
        LCron --- LState
    end

    subgraph RemoteAgent["Remote Host(s) (cairnwall-agent)"]
        RCron["Autonomous Cron + JobRunner"]
        RState[("/var/lib/cairnwall/state.json + logs/*.zip")]
        RCron --- RState
    end
```

### Autonomous Agent & Hub ↔ Agent Sync
Each `cairnwall-agent` is self-sufficient for host security operations:
- **Local State (`/var/lib/cairnwall/state.json`):** Stores schedules (`jobs` + `resource_priority`), last 100 `job_runs`, `module_configs`, `baselines` timestamps, and `risk_exceptions`. Scan logs are archived separately in `/var/lib/cairnwall/logs/<module>/*.zip`.
- **Autonomous Cron Execution:** `cairnwall-agent` runs its own `robfig/cron` scheduler locally, so scheduled scans and `port_audit` continue running even if the management console is offline or rebooting.
- **Write-Through & Pull Sync:** Changes made in the UI are pushed immediately to the agent, and the Hub pulls `GetNodeState` every minute to update its offline-readable cache and dispatch alerts.
- **Portable Migration:** Un-enrolling a host (`Un-enroll` in the UI or `sudo cairnwall-agent reset-pairing` on the host) clears only `/etc/cairnwall/{ca.crt,agent.crt,agent.key,agent.token}`, preserving `state.json` and `.zip` logs so pairing with a new console restores everything automatically.

---

## Quick Start

### 1. Start Cairnwall in Docker
```bash
git clone https://github.com/diepeterpan/cairnwall-security.git
cd cairnwall-security/deploy
docker compose up -d --build
```

### 2. Complete the 2-Step Setup Wizard
Open `https://<your-host-ip>:8443` in your browser (accept the auto-generated self-signed TLS certificate, or place Caddy/Traefik in front with `CAIRNWALL_TRUSTED_PROXIES` configured):

1. **Create Admin (and Optional TOTP MFA):** Choose your admin username/password. TOTP 2FA is disabled by default; if enabled via `CAIRNWALL_ENABLE_TOTP=true` (or `CAIRNWALL_DISABLE_TOTP=false`), scan/enter the TOTP secret in your authenticator app and **save your 8 one-time Recovery Codes**.
2. **Pair Your Linux Host (`cairnwall-agent`):**
   - **Guided SSH Bootstrap (Recommended):** Enter your host IP/port (`host.docker.internal:22` if running on the same host), verify the **SSH host key fingerprint**, and provide ephemeral SSH credentials. Cairnwall installs `cairnwall-agent`, verifies the gRPC Unix socket handshake, and immediately zeroes the SSH credentials from RAM.
   - **Manual One-Liner:** Copy the generated command from the Setup Wizard and run it on your host with `sudo`.
   - **Management Console Only:** Skip local agent pairing to run Cairnwall purely as a central hub and enroll remote nodes anytime via Guided SSH or 15-minute signed one-liner.

### 3. Emergency Account Recovery (Local CLI Only)
If you ever lose your TOTP device or password, run `cairnwall-ctl` directly inside the container (never exposed over HTTP, always audit-logged):
```bash
docker exec -it cairnwall cairnwall-ctl reset-mfa --user admin
docker exec -it cairnwall cairnwall-ctl reset-password --user admin --password "new-strong-password"
```

---

## Alert Severity Levels

Each notification channel on **Alerts & Notifications** filters by **Minimum Severity** (`low < medium < high < critical`):

| Level | What Triggers It | Quiet Hours (`22:00–07:00`) |
| :--- | :--- | :--- |
| **Critical** | **ClamAV** malware detections and **Critical** container CVEs | **Breaks through** quiet hours |
| **High** | **YARA** rule matches, **High** container/Docker posture findings, high-impact **Hardening** issues, stopped daemons/bouncers, and **failed jobs** (after 3 retries on scheduled scans, or immediately on manual runs) | Suppressed during quiet hours |
| **Medium** *(Default)* | **rkhunter** warnings, **AIDE** file integrity changes, and outdated DB/Hub/OS update alerts | Suppressed during quiet hours |
| **Low** | Low-priority **Hardening** recommendations | Suppressed during quiet hours |

- **Scheduled Run Retries:** Failed scheduled scans automatically retry up to **3 times** (`1m`, `5m`, `15m` backoff). While retrying, **Overview** tiles stay **amber** (`Retrying`); if the 3rd retry fails, the tile turns **red** and a **High** alert is dispatched.
- **Direct SMTP & Testing:** Native HTML emails via embedded `shoutrrr` (`smtp://...`), plus Discord, Slack, Telegram, Pushover, Gotify, ntfy, and Apprise with per-channel cooldowns and a **Test** button.

---

## Nested VM Test Environment (`scripts/dev-vm.sh`)

To test Cairnwall end-to-end inside an isolated Linux VM (Debian 13 or Ubuntu 24.04) without modifying your workstation:

### Prerequisites
- Linux host with `/dev/kvm` enabled
- `qemu-system-x86_64`, `qemu-img`, `cloud-localds`, `docker`

### Usage
```bash
# Guided setup: choose Debian 13 or Ubuntu 24.04, 2 GB or 4 GB RAM
./scripts/dev-vm.sh up

# Run automated health & API checks (uses scripts/test-vm.sh with --test)
./scripts/dev-vm.sh smoke-test

# Rebuild and redeploy latest code into the VM
./scripts/dev-vm.sh reload

# Reboot, SSH, reset to clean snapshot, or destroy
./scripts/dev-vm.sh restart
./scripts/dev-vm.sh ssh
./scripts/dev-vm.sh reset
./scripts/dev-vm.sh destroy
```

---

## Building from Source

```bash
# Generate Protobuf & SQLite Go code
make proto
make sqlc

# Build React SPA (embedded into cairnwall-server)
make web

# Run Go tests & TypeScript typecheck
make test

# Cross-compile server, ctl, and linux/amd64 + linux/arm64 agents
make build
```

### Repository Layout
```text
cairnwall/
├── cmd/
│   ├── server/          # cairnwall-server (Dockerized management console)
│   ├── agent/           # cairnwall-agent (static host binary, amd64/arm64)
│   └── cairnwall-ctl/   # Emergency local recovery CLI
├── proto/cairnwall/v1/  # Buf-managed Protobuf schemas
├── internal/
│   ├── adapters/        # Fail2ban, CrowdSec, YARA, rkhunter, ClamAV, AIDE, Trivy, UFW, Lynis
│   ├── agent/           # gRPC server, SO_PEERCRED auth, JobRunner, provisioning
│   ├── auth/            # Argon2id, TOTP 2FA, recovery codes
│   ├── bootstrap/       # Ephemeral SSH bootstrapper & manual install command
│   ├── crypto/          # AES-256-GCM column encryption & token hashing
│   ├── gen/             # Generated Protobuf / gRPC Go stubs
│   ├── notify/          # Shoutrrr + Apprise alert router
│   ├── rpcclient/       # Unix socket & mTLS gRPC client + Internal CA
│   ├── scheduler/       # Hub state sync, findings upsert & alert dispatch
│   ├── server/          # HTTP/JSON API, RBAC, auto-TLS, trusted proxies, SPA serving
│   └── store/           # SQLite (WAL) migrations & sqlc queries
├── web/                 # React + TypeScript + Tailwind v4 SPA
├── deploy/              # Multi-stage Dockerfile & docker-compose.yml
├── docs/                # Tutorial screenshots
├── scripts/             # dev-vm.sh & test-vm.sh VM testbed
├── TUTORIAL.md          # Complete beginner's guide with screenshots
├── CHANGELOG.md         # Release history
└── LICENSE              # MIT License
```

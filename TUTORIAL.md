# Cairnwall Beginner's Guide & Complete Tutorial

> *"A cairn is a stone marker that guides travellers safely, paired with a protective wall. It feels durable, quiet, and dependable."*

Welcome to **Cairnwall** — a lightweight, self-hosted Linux security management console built for homelabs and small production servers (x86_64 & ARM64, Debian & Ubuntu).

This guide walks you end-to-end from a fresh install to daily monitoring, multi-node management, and troubleshooting.

---

## Table of Contents

1. [Introduction & Background](#1-introduction--background)
2. [Installation: Docker, Compose & Environment Variables](#2-installation-docker-compose--environment-variables)
3. [First-Run Setup Wizard](#3-first-run-setup-wizard)
4. [Understanding the Overview Dashboard](#4-understanding-the-overview-dashboard)
5. [Installing & Configuring Security Modules](#5-installing--configuring-security-modules)
6. [Host Hardening & OS Security Updates](#6-host-hardening--os-security-updates)
7. [Firewall & Port Audit](#7-firewall--port-audit)
8. [Container Security (Docker Posture & Trivy CVEs)](#8-container-security-docker-posture--trivy-cves)
9. [Multi-Node Enrollment](#9-multi-node-enrollment)
10. [Schedules, Resource Priority & Live Logs](#10-schedules-resource-priority--live-logs)
11. [Alerts & Notifications](#11-alerts--notifications)
12. [Risk Management (Triaging & Resolving)](#12-risk-management-triaging--resolving)
13. [Daily Monitoring & Routine Maintenance](#13-daily-monitoring--routine-maintenance)
14. [Troubleshooting & Emergency Recovery](#14-troubleshooting--emergency-recovery)

---

## 1. Introduction & Background

Most Linux security tools (`ufw`, `fail2ban`, `crowdsec`, `clamav`, `yara`, `rkhunter`, `aide`, `lynis`, `trivy`) are powerful — but managing them separately over SSH, reading raw logs, tuning CPU/RAM usage on small servers, and keeping databases current is tedious.

Cairnwall solves this **without** running a `--privileged` Docker container:

- **`cairnwall-server` (Management Console / Hub):** Runs inside an **unprivileged Docker container** (`UID 1990`), serving the web interface over HTTPS (`:8443`), storing encrypted configuration and findings in SQLite, and dispatching alerts.
- **`cairnwall-agent` (Host Agent):** A single static Go binary (~11 MB) running natively on each Linux host via `systemd`. It owns the actual OS-level scans, firewall rules, and daemon controls.
- **Secure Transport:**
  - **Local Host:** Unix socket (`/run/cairnwall/agent.sock`) authenticated with Linux `SO_PEERCRED` + Bearer token.
  - **Remote Nodes:** `gRPC + mTLS` on port `9443/tcp` using an automatic, user-invisible internal ECDSA P-256 Root CA.

[Back to Table of Contents](#table-of-contents)

---

## 2. Installation: Docker, Compose & Environment Variables

### Prerequisites
- A Linux host running **Debian 12/13** or **Ubuntu 22.04/24.04** (x86_64 or ARM64).
- **Docker** and **Docker Compose v2** (`docker compose`).
- At least **2 GB RAM** (4 GB+ recommended if you plan to enable ClamAV).
- Port **8443/tcp** reachable from your browser (and **9443/tcp** on remote nodes if enrolling multiple servers).

### Deploy with Docker Compose
Clone the repository and start Cairnwall:

```bash
git clone https://github.com/diepeterpan/cairnwall-security.git
cd cairnwall-security/deploy
docker compose up -d --build
```

### Default `deploy/docker-compose.yml`
```yaml
services:
  cairnwall:
    build:
      context: ..
      dockerfile: deploy/Dockerfile
    container_name: cairnwall
    restart: unless-stopped
    ports:
      - "8443:8443"
    volumes:
      - cairnwall_data:/data
      - /run/cairnwall:/run/cairnwall
    extra_hosts:
      - "host.docker.internal:host-gateway"
    environment:
      CAIRNWALL_DISABLE_TOTP: "true"
      CAIRNWALL_LISTEN: ":8443"

volumes:
  cairnwall_data:
```

- **`cairnwall_data:/data`**: Persists the SQLite database (`cairnwall.db`), TLS certificates, Internal CA, and `master.key`.
- **`/run/cairnwall:/run/cairnwall`**: Shared directory for the local Unix socket when pairing the Docker host itself.
- **`host.docker.internal:host-gateway`**: Lets the container reach the host's SSH port (`22`) during Guided SSH Setup.

### Environment Variables Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CAIRNWALL_LISTEN` | `:8443` | HTTPS listen address inside the container. |
| `CAIRNWALL_DATA_DIR` | `/data` | Persistent storage directory for SQLite, certs, and `master.key`. |
| `CAIRNWALL_AGENT_SOCK` | `/run/cairnwall/agent.sock` | Unix socket path for local host agent communication. |
| `CAIRNWALL_AGENTS_DIR` | `/opt/cairnwall/agents` | Directory containing prebuilt `amd64`/`arm64` agent binaries for SSH deployment and in-UI upgrades. |
| `CAIRNWALL_DISABLE_TOTP` | `true` | Disables mandatory TOTP 2FA on login/setup (`CAIRNWALL_NO_TOTP=true` is an alias). |
| `CAIRNWALL_ENABLE_TOTP` | *(unset)* | Set to `true` (or `CAIRNWALL_DISABLE_TOTP=false`) to require TOTP 2FA. |
| `CAIRNWALL_MASTER_KEY` | *(auto-generated)* | Optional hex/base64 32-byte key for AES-256-GCM column encryption (otherwise auto-generated in `/data/master.key`). |
| `CAIRNWALL_TRUSTED_PROXIES` | *(unset)* | Comma-separated CIDRs (e.g. `172.18.0.0/16,127.0.0.1/32`) when running behind Caddy, Traefik, or Nginx so client IPs are preserved. |
| `CAIRNWALL_OIDC_ENABLED` | `false` | Enable OpenID Connect (OIDC) SSO login button (`true` / `1` / `yes` / `on`). |
| `CAIRNWALL_OIDC_ISSUER_URL` | *(unset)* | OIDC provider base URL (e.g. `https://auth.example.com`). |
| `CAIRNWALL_OIDC_CLIENT_ID` | *(unset)* | OIDC client ID registered in your provider (e.g. `cairnwall`). |
| `CAIRNWALL_OIDC_CLIENT_SECRET` | *(unset)* | Optional OIDC client secret (leave empty for public PKCE clients). |
| `CAIRNWALL_OIDC_REDIRECT_URI` | *(auto-detected)* | Optional override for `/api/v1/auth/oidc/callback` (defaults to request origin / `X-Forwarded-*`). |
| `CAIRNWALL_OIDC_DISPLAY_NAME` | `SSO / OIDC` | Label shown on the login button (e.g. `Authelia`). |
| `CAIRNWALL_OIDC_SCOPES` | `openid profile email` | Space-separated OIDC scopes requested during login. |
| `CAIRNWALL_OIDC_USERNAME_CLAIM` | `preferred_username` | Claim mapped to Cairnwall's pre-provisioned username (`preferred_username` → `email` → `sub` fallback). |

### OIDC / Authelia SSO Setup (Optional)

Cairnwall supports **OIDC SSO** with **PKCE `S256`** and JWKS verification, with strict Local/OIDC separation and **no auto-provisioning**:

1. Set the `CAIRNWALL_OIDC_*` environment variables above on the `cairnwall` container.
2. Add a client in your Authelia `configuration.yml`:
   ```yaml
   identity_providers:
     oidc:
       clients:
         - client_id: cairnwall
           client_name: Cairnwall
           client_secret: '$pbkdf2-sha512$...' # or public: true for PKCE without secret
           authorization_policy: two_factor
           redirect_uris:
             - https://cairnwall.example.com/api/v1/auth/oidc/callback
           scopes:
             - openid
             - profile
             - email
           userinfo_signed_response_alg: none
   ```
3. In Cairnwall, go to **Settings & Access Control → Create User**, set **Auth Type** to **OIDC / SSO (Authelia)**, and enter the exact `preferred_username` from Authelia (no local password or 2FA is stored for OIDC users).
4. On the login screen, click **Sign in with Authelia** (or your configured `CAIRNWALL_OIDC_DISPLAY_NAME`). Local users cannot sign in via OIDC, and OIDC users cannot sign in via local password.

[Back to Table of Contents](#table-of-contents)

---

## 3. First-Run Setup Wizard

Open `https://<your-server-ip>:8443` in your browser and accept the self-signed HTTPS certificate.

### Step 1: Create Your Admin Account
1. Enter an **Admin Username** and a strong **Password**.
2. If you enabled TOTP (`CAIRNWALL_ENABLE_TOTP=true`), scan the QR code with your authenticator app, save the **8 one-time Recovery Codes**, and enter a 6-digit verification code.

![Setup Wizard Step 1: Create Admin](docs/screenshots/01-setup-admin.png)

### Step 2: Pair Your Linux Host (or Choose Hub-Only Mode)
You have three options:
- **Guided SSH Bootstrap (Recommended for local host):** Enter `host.docker.internal` (port `22`), your SSH username (with `sudo` rights), and password or SSH private key. Cairnwall fetches the SSH host key fingerprint for you to verify, installs `cairnwall-agent`, creates `/run/cairnwall/agent.sock`, and immediately wipes the SSH credentials from memory.
- **Manual One-Liner:** Copy the generated `curl | sudo bash` command and run it directly on the host.
- **Management Console Only:** Skip local pairing if this server is purely a central hub for remote nodes.

![Setup Wizard Step 2: Pair Host Agent](docs/screenshots/02-setup-pair.png)

[Back to Table of Contents](#table-of-contents)

---

## 4. Understanding the Overview Dashboard

After logging in, the **Overview** screen gives you an instant health snapshot of the currently selected node.

![Overview Dashboard](docs/screenshots/03-overview.png)

### Tile Colors (Unified Semantic Standard)
Every tile and node status indicator uses the same color rules:
- **Green (`Good`):** Service/daemon is active, no unresolved findings above `low` Lynis info, and scheduled scans are healthy.
- **Amber (`Attention`):** Action recommended — e.g. `medium` finding, outdated ClamAV/Trivy/CrowdSec database (>48h), missing AIDE/rkhunter baseline, `Not Scheduled` module, pending OS updates, or scheduled scan currently retrying.
- **Red (`Alert`):** Immediate attention needed — `critical`/`high` finding, stopped daemon/bouncer (`UFW`, `Fail2ban`, `CrowdSec`, `Firewall Bouncer Inactive`), or a failed scan after all retries.
- **Dark (`Not installed`):** Optional tool not yet installed on this host.

### Compact vs Detailed Tiles
- By default, **Module Status Tiles** open in **Compact (2-line)** mode (Title + Status Pill + 1-line summary) so all 10 host & container tiles fit cleanly on one screen.
- Click **Detailed** in the top-right of the tile grid to expand tiles and view `Last run` timestamps.

### Global Node Switcher & Activity Spinner
- When managing multiple servers, use the **Node Switcher** dropdown in the top bar (or click a node in the **Fleet** card).
- Whenever a scan, DB update, OS upgrade, or module install is running on a node, a spinning indicator appears next to that node and in the global activity banner across all pages.

[Back to Table of Contents](#table-of-contents)

---

## 5. Installing & Configuring Security Modules

Open **Modules & Agent** from the sidebar to see what is installed, RAM usage estimates, and your host's detected RAM profile (`Light <= 2 GB`, `Standard 4 GB`, `High 8+ GB`).

![Modules and Agent](docs/screenshots/04-modules.png)

### Recommended Modules by Host Size

| Module | Purpose | Default Schedule | Notes |
| :--- | :--- | :--- | :--- |
| **UFW** | Host firewall & `DOCKER-USER` protection | Always on (`port_audit` daily) | Built-in / installable |
| **Fail2ban** | SSH & service brute-force banning | Always on | Lightweight; presets (`Balanced`, `Strict`, `Quiet`) + LAN auto-allowlist |
| **CrowdSec** | Collaborative IPS + nftables firewall bouncer | Always on | Self-heals LAPI port (`8080` conflicts) & bouncer registration |
| **YARA** | Custom & starter malware pattern scanner | Weekly (`Sun 03:00`) | Very low RAM |
| **rkhunter** | Rootkit & suspicious binary checker | Weekly (`Wed 03:00`) | Take a baseline (`--propupd`) after installs/OS upgrades |
| **AIDE** | File Integrity Monitoring (`/etc`, `/usr/local/bin`) | Daily (`05:00`) | Take a baseline after installs/OS upgrades |
| **Lynis** | Deep Linux hardening audit | Disabled by default | Shows score (`0–100`) and actionable warnings |
| **ClamAV** | Full antivirus engine ("Wake-Scan-Sleep") | Disabled by default | Uses ~1 GB RAM during scans; stops `clamd` afterward. Skip on 2 GB hosts. |
| **Trivy** | Rotating batch container image CVE scanner | Disabled by default | Runs at `low` priority; scans 2–5 containers per run |

### Configuring Specific Modules
- **IDS & Bans (`/ids`):** Switch between **Fail2ban** and **CrowdSec** tabs to pick presets, inspect active bans/decisions, ban/unban IPs manually, start/stop/restart the CrowdSec service or Firewall Bouncer, and view daemon logs.

![IDS and Bans (CrowdSec)](docs/screenshots/05-ids-crowdsec.png)

  - **External Bouncers (e.g. OpenWrt Router):** Under **LAPI Network Listener**, set **Bind Address** to `0.0.0.0` (or a specific LAN IP) and your chosen port (or set `CAIRNWALL_CROWDSEC_LAPI_ADDR` on `cairnwall-agent`), then click **Save & Restart CrowdSec**. If UFW is active, allow that TCP port from your router's IP only (`ufw allow from <openwrt-ip> to any port <port> proto tcp`). Under **External Bouncers & API Keys**, enter a name (e.g. `openwrt-router`), click **Generate Key**, and copy the one-time API key + `api_url` snippet into your OpenWrt bouncer config.

- **Malware & Scans (`/malware`):** Configure **YARA**, **rkhunter**, **ClamAV** (scan paths, presets, Wake-Scan-Sleep, **Update Signatures**, **Quarantine Vault**), and **AIDE** (**Accept Baseline**).

![Malware and Scans](docs/screenshots/06-malware.png)

[Back to Table of Contents](#table-of-contents)

---

## 6. Host Hardening & Security

Open **Hardening** to review SSH, kernel (`sysctl`), and OS security posture.

![Host Hardening](docs/screenshots/07-hardening.png)

- **One-Click Fixes:** Supported checks (such as disabling root SSH login or tightening kernel network parameters) have a **Fix** button.
- **Accept Risk / Exceptions:** Use the **Manage in Risk Management →** shortcut to accept/allowlist any check with a reason and optional expiry.
- **OS Package Updates:** When `apt` reports pending updates, an amber banner appears with **Apply Security Updates** (runs `apt-get update && apt-get upgrade -y` in the background with live streaming logs).
- **Reboot Required:** If a kernel update requires a reboot, an alert banner lets you reboot safely from the UI.

[Back to Table of Contents](#table-of-contents)

---

## 7. Firewall & Port Audit

Open **Ports & Firewall** to inspect every listening TCP/UDP port and manage UFW rules safely.

![Ports and Firewall](docs/screenshots/08-ports.png)

### Firewall Ownership Modes
- **Read-Only (Default):** Cairnwall audits open ports and UFW status without modifying rules.
- **Full Managed:** Manage allow/deny rules directly in the UI. Every change includes a **60-second automatic rollback** timer — if you lock yourself out and don't click **Confirm**, Cairnwall restores the previous ruleset automatically.
- **Disabled:** Turns off firewall management.

> **Docker Bypass Protection:** Docker publishes ports via `iptables`, bypassing normal UFW `INPUT` rules. Cairnwall detects exposed container ports and (in `Full Managed` mode) enforces rules in the `DOCKER-USER` chain. Intentional LAN-exposed ports can be accepted in **Risk Management**.

[Back to Table of Contents](#table-of-contents)

---

## 8. Container Security (Docker Posture & Trivy CVEs)

Open **Containers** to monitor running Docker containers on the host.

![Container Security](docs/screenshots/09-containers.png)

### Two Complementary Checks
1. **Docker Runtime Posture (`docker_audit` — Built-in):** Inspects running containers for privilege escalation risks: `--privileged`, `/var/run/docker.sock` mounts, `host` network/PID namespaces, dangerous Linux capabilities, and running as `root`.
2. **Trivy Image CVE Scanner (`trivy` — Optional):**
   - Runs at **`low` resource priority** in rotating batches (`Quiet` = 2, `Balanced` = 3, `Strict` = 5 containers per run), prioritizing custom/local images first, then never-scanned and oldest-scanned images.
   - **Smart Skip:** Images whose `ImageId` and Trivy CVE DB timestamp haven't changed since the last scan are skipped automatically (use **Force rescan** to override).
   - **CVE DB Updates:** If the Trivy CVE DB is >48 hours old, Cairnwall shows an amber warning and an **Update CVE DB** button.
   - **Registry Update Check:** Click **Check Registry Updates** to query remote registry digests (`HEAD` request, zero pull quota) and spot `Update Available` or `Restart Pending` containers.
   - **Risk Triage:** Click any container row with findings to expand details and jump to **Manage in Risk Management →**.

[Back to Table of Contents](#table-of-contents)

---

## 9. Multi-Node Enrollment

You can manage multiple Linux servers from a single Cairnwall instance.

1. Click **+ Add Remote Node** in the sidebar (or from the **Fleet** card on Overview).
2. Choose an enrollment method:
   - **Guided SSH:** Provide the remote host's IP/DNS, SSH port, and credentials. Cairnwall verifies the SSH fingerprint, deploys `cairnwall-agent` over SSH, generates a node certificate signed by your internal Root CA, and opens `9443/tcp` in UFW if active.
   - **15-Minute One-Liner:** Copy the signed install command and run it on the remote host as `root`/`sudo`.
3. **Un-enrolling / Migrating:** Clicking **Un-enroll** in the UI (or running `sudo cairnwall-agent reset-pairing` on the host) removes pairing credentials while preserving `/var/lib/cairnwall/state.json` and zipped logs so the node can be re-paired cleanly.

[Back to Table of Contents](#table-of-contents)

---

## 10. Schedules, Resource Priority & Live Logs

Open **Schedules & Runs** to control when scans run and how much CPU/disk I/O they are allowed to use.

![Schedules and Runs](docs/screenshots/10-schedules.png)

- **Compact (3-line) vs Detailed:** Toggle between compact 3-line cards and detailed view (showing average runtimes and schedule proximity warnings).
- **Edit Schedule:** Adjust frequency (`Daily`, `Weekly`, `Monthly`, `Every X hours`, or custom cron) and enable/pause any module.
- **5-Tier Resource Priority:** Set per-tool priority (`High`, `Normal`, `Medium`, `Low`, `Ultra Low`) enforced via `systemd-run` cgroups, `nice`, and `ionice` so scans never starve your homelab services.
- **Run History & Live Logs:** Watch active jobs stream in real time or download `.zip` archives of the last 20 runs per tool.

[Back to Table of Contents](#table-of-contents)

---

## 11. Alerts & Notifications

Open **Alerts & Notifications** to receive alerts for findings, failed jobs, and cert/DB warnings.

![Alerts and Notifications](docs/screenshots/11-alerts.png)

- **Supported Channels:** Native SMTP email (`smtp://...`), Discord, Slack, Telegram, Pushover, Gotify, ntfy, or any **Shoutrrr** / **Apprise** URL.
- **Severity Filtering & Quiet Hours:** Set a **Minimum Severity** (`low`, `medium`, `high`, `critical`) per channel. `Critical` alerts break through quiet hours (`22:00–07:00`); lower severities wait until morning.
- **Cooldowns & Testing:** Configure per-channel cooldowns in minutes to prevent alert storms, and click **Test** before or after saving to verify delivery.

[Back to Table of Contents](#table-of-contents)

---

## 12. Risk Management (Triaging & Resolving)

Open **Risk Management** (or click the **Unresolved Risks** tile on Overview) for a single unified view of every actionable item across scanners, built-in hardening checks, Lynis warnings, exposed/bypass ports, container CVEs, and DB/OS maintenance checks.

![Risk Management](docs/screenshots/12-findings.png)

### Grouped View, Select All & Bulk Actions
- Items are grouped by **Module → Sub-Module** (e.g., `Host Hardening → SSH & Kernel Checks`, `Ports & Firewall → Exposed Ports`, `Container Security → Trivy Image CVEs`), with a **Grouped / Flat** toggle.
- Check individual rows or click **Select All** on any Module or Sub-Module header to apply **Acknowledge**, **Snooze 24h / 7d**, **Accept / Allowlist** (with one shared **Reason** and optional **Expiry**: Permanent, 30d, 90d, 365d), **Resolve**, or **Reopen** in bulk.

### Risk Statuses & Actions

| Action | Status Set | Overview & Fleet Effect | Future Scans | When to Use |
| :--- | :--- | :--- | :--- | :--- |
| **Acknowledge** | `acknowledged` | Still counts as active (keeps Overview tile & Fleet bullet amber/red) | Stays `acknowledged` until fixed or changed | You've reviewed it and are actively tracking a fix. |
| **Snooze 24h / 7d** | `snoozed` | Muted while snoozed (clears amber/red alert temporarily) | Automatically returns to `open` after 24h or 7d | Deferring maintenance (e.g., waiting for an upstream image rebuild). |
| **Accept / Allowlist** | `allowlisted` | Muted (clears amber/red alert; syncs Hardening & Port exceptions) | Stays `allowlisted` across rescans until optional **Expiry** (`30d` / `90d` / `365d`) | Intentional configuration or accepted risk (e.g., intentional LAN ports or false positive). |
| **Resolve** | `resolved` | Cleared immediately | **Reopens to `open`** on the next scan if still detected | You fixed the issue now and want rescans to verify it stays gone. |
| **Reopen** | `open` | Restores item to active (`open`) | Revokes any synced Hardening/Port exception | Re-evaluating a previously snoozed, allowlisted, or resolved item. |

### Quick Actions
- **`Fix on Hardening →`**: Jumps straight to `/hardening` for `hardening` items.
- **`Quarantine File`**: Safely moves YARA/rkhunter/ClamAV file detections into `/var/lib/cairnwall/quarantine` (`0600`).
- **Trivy CVE Badges**: Shows **`Update Available`** (upstream registry has a newer image digest) or **`Awaiting Upstream Rebuild`** alongside `FixedVersion`.

[Back to Table of Contents](#table-of-contents)

---

## 13. Daily Monitoring & Routine Maintenance

A healthy Cairnwall setup takes less than 2 minutes a day:

1. **Check Overview / Fleet:** Confirm all nodes are **Green**.
2. **If a node is Amber:**
   - **Outdated DB (`clamav-db`, `trivy-db`, `crowdsec-hub`):** Click **Update Signatures**, **Update CVE DB**, or **Update Hub** from the linked page.
   - **Post-Upgrade Baseline Recommended:** After running `apt upgrade` or OS updates, click **Accept Baseline** on **Malware & Scans** (AIDE) and **Update Propupd** (rkhunter) so normal package changes don't trigger false-positive file change alerts.
   - **Not Scheduled:** Enable a schedule on **Schedules & Runs** if you want automated nightly/weekly checks.
3. **If a node is Red:**
   - Check **Findings** for `critical`/`high` items, **IDS & Bans** for stopped daemons/bouncers, or **Schedules & Runs** for failed jobs.

[Back to Table of Contents](#table-of-contents)

---

## 14. Troubleshooting & Emergency Recovery

### Password or 2FA Recovery (`cairnwall-ctl`)
If you lock yourself out of the web UI, run `cairnwall-ctl` directly on the Docker host (never exposed over HTTP):

```bash
docker exec -it cairnwall cairnwall-ctl reset-mfa --user admin
docker exec -it cairnwall cairnwall-ctl reset-password --user admin --password "new-strong-password"
```

### Checking Host Agent Logs & Status
```bash
sudo systemctl status cairnwall-agent --no-pager
sudo journalctl -u cairnwall-agent -n 50 --no-pager
```

### Checking Server Container Logs
```bash
docker logs cairnwall --tail 50
```

### Common Issues & Self-Healing
- **CrowdSec Port 8080 Conflict / Bouncer Inactive:** `cairnwall-agent` automatically detects port `8080` conflicts, moves CrowdSec LAPI to a free port (`8081+`), updates `/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml`, re-registers the bouncer API key if needed, and restarts the bouncer. Check **IDS & Bans → CrowdSec** for the active LAPI port and self-heal status.
- **Remote Node Can't Connect on `:9443`:** Ensure `9443/tcp` is allowed in UFW/router firewall between the Hub and remote node. In `Full Managed` firewall mode, `cairnwall-agent` automatically preserves `:9443/tcp`.
- **Re-pairing a Node:** Run `sudo cairnwall-agent reset-pairing` on the host, then re-enroll from the UI; all schedules, presets, and log archives are preserved.

[Back to Table of Contents](#table-of-contents)

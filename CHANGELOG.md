# Changelog

All notable changes to **Cairnwall** are documented in this file.

## [0.3.57] — Summary Alerts, Batch Module Install, Inline Confirmations & Overview Sync (2026-12-08)

### Added
- **Unified Inline Confirmations (`InlineConfirmButton`):**
  - Replaced the last native browser `window.prompt` (`Allowlist` in `Findings`) with an inline expandable reason form.
  - Extracted `<InlineConfirmButton />` (`Confirm <Action>` / `Cancel`) and applied it consistently across `Stop UFW` (`PortsAudit`), `Stop` Fail2ban & `Unban` (`IDSBans`), `Delete` channel (`Alerts`), `Delete Permanently` (`MalwareScans`), `Quarantine File` (`Findings`), `Stop`/`Cancel` active scan (`ActiveScanBanner`, `SchedulesRuns`), and `Revert Acceptance` (`Hardening`, `PortsAudit`).
- **Overview Posture Banner & Module Tile Sync (`Overview`, `Ports & Firewall`, `Agent`):**
  - Synced the top **Posture Banner** and `hostTone` (`Action Required` red, `Attention Needed` amber, `All Quiet` green) with `critHighTotal`, `actionableMedLow`, and module tile severity, color-coded the **Unresolved Findings** tile (`red` on Critical/High, `amber` on Medium or non-Lynis Low, `green` when clear), updated the subtitle copy, and added `15s` auto-refresh to the `['tools']` query.
  - Mapped `port_audit` findings (`Docker Container Bypasses Host Firewall`) and `port_audit` run status to the **UFW Firewall** tile (turning it red on `critical`/`high` findings, unaccepted bypasses, or failed audits), updated **Fail2ban** / **CrowdSec** tiles to reflect open findings, fixed `Needs Baseline` pill precedence on red `aide`/`rkhunter` tiles, and synced **Ports & Firewall** risk acceptances/revocations with `port_audit` findings in SQLite and `AgentScheduler.runPortAudit`.
- **Persistent Pulsating Live Agent Toast & Full Toast Coverage (`ToastContext`, `AgentActivityWatcher`):**
  - Added a persistent, non-dismissible, pulsating (`animate-pulse`) bottom-right toast across all pages showing whatever the active node's agent is currently executing (scans, `rkhunter_propupd`, `install:`/`uninstall:`/`purge:`, `cancelling`) with elapsed time, click-through navigation, and outcome-aware completion notification (`done` / `failed` / `cancelled`), combining concurrent busy items into one unified multi-line pulsating card.
  - Added per-toast timeout cleanup (`timersRef`), fixed the `info` icon, and wired `toast.runAction` across all remaining mutations (`Alerts`, `Settings`, `MalwareScans` Quarantine Vault, `Findings` Quarantine, `ActiveScanBanner` Stop, `PrioritySelect`, `AddRemoteNodeModal`, and `Modules` force-remove).
- **Per-Module Summary Alerts (`scheduler.go`):**
  - Updated `recordScanFindings` to group `high` / `medium` / `low` findings into a single summary alert per `(node, module)` (with severity counts and up to 5 sample targets, excluding `allowlisted`/`snoozed`/`resolved` findings), while still dispatching `critical` findings individually.
- **Multi-Module Batch Installation (`Modules`):**
  - Added top-right selection checkboxes on uninstalled module cards and a bulk-install toolbar (**Select All**, **Install Recommended** excluding ClamAV on `≤2 GB RAM` hosts, and **Install Selected**) running sequentially with live provisioning output and progress toasts.
- **Security Findings Filters & Scanner Badges (`Findings`, `MalwareScans`):**
  - Added **Module** and **Severity** filters (URL-synced `?module=...&severity=...`), a **`Hide Lynis low (N)`** toggle, severity sorting (`critical > high > medium > low`), and a **Reset** button on **Security Findings**.
  - Added clickable **`N open finding(s) →`** badges on the **YARA**, **rkhunter**, **ClamAV**, and **AIDE** cards in **Malware & Scans** deep-linking to `/findings?module=<tool>`.

- **Agent UFW Self-Healing & Anti-Lockout (`firewall_manage.go`, `cmd/agent`):**
  - Preserved the agent mTLS port (`9443/tcp`) alongside `22/tcp` and `8443/tcp` when applying `Full Managed` UFW rulesets in `ApplyFirewallRuleset`.
  - Added startup and 1-minute periodic UFW self-healing (`EnsureAgentUFWPortAllowed`) when `cairnwall-agent` runs with `--listen-mtls`, automatically re-allowing the mTLS port and healing UFW `ENABLED=no` split-brain states if UFW is active without it.
  - Fixed `restoreUFWSnapshot()` to run `ufw --force disable` when rolling back to a disabled `ufw.conf`.
- **Live Docker Bypass ↔ `findings` Sync & IPv4/IPv6 Deduplication (`stage1_handlers.go`, `state.go`, `scheduler.go`):**
  - `handlePortAudit` (`/api/v1/ports/audit`) now syncs unaccepted Docker UFW bypasses directly into `findings`, resolves cleared bypasses in real time, honors `allowlisted` `port_audit` findings as risk-accepted on **Ports & Firewall** / **Overview**, and deduplicates IPv4 + IPv6 listeners on the same `(protocol, port, container)` across `handlePortAudit` and `port_audit`.
- **Unified Red "Service Down" Standard & CrowdSec Port Reconciliation (`ids.proto`, `aide.go`, `Overview`, `IDSBans`, `PortsAudit`, `Modules`):**
  - Standardized all installed-but-down protection pills (`Firewall Bouncer Inactive` in `IDSBans`, `UFW Inactive` in `PortsAudit`, and daemon `Stopped` in `Modules`) to `error` (`red`), and updated `Overview` to query `/api/v1/ids/crowdsec` so the CrowdSec tile immediately turns **red** and distinguishes `Bouncer Inactive`, `Service Stopped`, and `Service & Bouncer Stopped`.
  - Added `syncCrowdSecPortConfigs()` in `aide.go` to always reconcile `listen_uri` (`config.yaml`) → `url` (`local_api_credentials.yaml`) → `api_url` (`crowdsec-firewall-bouncer.yaml`), plus `bouncer_error` in `GetCrowdSecStatusResponse` surfaced as a red **Firewall Bouncer Self-Heal Error** banner in `IDSBans` if the bouncer still fails to start.
- **CrowdSec Firewall Bouncer Self-Healing, Controls & Logs (`ids.proto`, `aide.go`, `provision.go`, `server_stage1.go`, `stage2_handlers.go`, `IDSBans`):**
  - Added `EnsureCrowdSecBouncer()` to sync `api_url` and `api_key` across both `/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml` and `.yaml.local` overrides, clear `/var/lib/crowdsec/pending-registration` when a valid key is present, restart `crowdsec-firewall-bouncer`, auto-register a `cairnwall-firewall-bouncer` API key via `cscli bouncers add` on `401`/`403`/`access forbidden` errors, and extract `level=fatal`/`level=error` lines for `bouncer_error`.
  - Added `bouncer_logs` to `GetCrowdSecStatusResponse` (via a shared `readServiceLogs` helper), `POST /api/v1/ids/crowdsec/bouncer/service` (`Start` / `Restart` / `Stop` controls on the CrowdSec status card), and the **Firewall Bouncer Log** panel on `/ids?tab=crowdsec`.
- **Stopped Security Daemons Promoted to Red (`Overview`, `scheduler.go`, `handlers.go`, `multinode_handlers.go`, `provision.go`):**
  - Promoted installed-but-stopped daemons (`ufw` Inactive, `fail2ban` Stopped, and `crowdsec` / `crowdsec-firewall-bouncer` Stopped/Inactive) from `orange` to `red` across **Overview** tiles, the top **Posture Banner**, and the **Node Switcher** bullet (`stopped_daemons`).
- **CrowdSec LAPI Port Self-Healing (`ids.proto`, `aide.go`, `server.go`, `server_stage1.go`, `cmd/agent`, `IDSBans`):**
  - Added `EnsureCrowdSecLAPIPort()` across CrowdSec install, `Start`/`Restart`, and a 1-minute agent self-heal ticker: when `crowdsec` is stopped and its configured `listen_uri` (default `127.0.0.1:8080`) is occupied, the agent automatically selects the first free port in `127.0.0.1:8085–8099`, updates `config.yaml`, `local_api_credentials.yaml`, and `crowdsec-firewall-bouncer.yaml` together, and restarts `crowdsec` + `crowdsec-firewall-bouncer`.
  - Added `lapi_listen_uri` and `port_reassigned_note` to `GetCrowdSecStatusResponse` and rendered the `LAPI: 127.0.0.1:<port>` badge and self-healed port banner on the CrowdSec tab in `IDSBans`.
- **CrowdSec Daemon Log & Ports Table Sorting (`ids.proto`, `aide.go`, `IDSBans`, `PortsAudit`):**
  - Added `recent_logs` to `GetCrowdSecStatusResponse` (reading `/var/log/crowdsec.log` or falling back to `journalctl -u crowdsec -n 40`) and rendered the **CrowdSec Daemon Log** panel on the CrowdSec tab in `IDSBans`.
  - Added default sorting to the **Ports & Firewall** table (highest risk first → LAN/Network before Local Only → port number ascending) plus clickable column sorting on **Port**, **Reachability**, **Process / Container**, and **Risk**.
- **CrowdSec UI Tab & Service Controls (`IDSBans`, `Overview`, `Modules`, `stage2_handlers.go`, `fail2ban.go`):**
  - Added a **Fail2ban | CrowdSec** tab switcher (`?tab=crowdsec`) on `/ids` displaying CrowdSec daemon and `crowdsec-firewall-bouncer` status badges, `Start` / `Restart` / `Stop` service controls (`POST /api/v1/ids/crowdsec/service`), manual IP ban (IP, duration, reason), and active decisions with `Unban`.
  - Allowlisted `crowdsec` and `crowdsec-firewall-bouncer` in `ControlSystemdService`, and routed `crowdsec` links on **Overview** and **Modules** directly to `/ids?tab=crowdsec`.
- **Responsive Optimistic UI & Fast Status Refresh (`PrioritySelect`, `scheduler.go`, `stage1_handlers.go`, `stage2_handlers.go`, `Findings`, `IDSBans`, `Hardening`, `PortsAudit`, `MalwareScans`):**
  - Added `SyncNodeStateFast` (`3s` timeout, skipping `DetectTools`) for `GET /api/v1/scans/runs` so UI refreshes do not stall when the agent is busy, and added a `4s` RPC timeout + SQLite rollback on agent failure in `handleUpdateJobPriority`.
  - Added optimistic cache updates + `Loader2` spinners to `PrioritySelect` and busy/disabled/spinner states to mutation buttons across `Findings`, `IDSBans`, `Hardening`, `PortsAudit`, and `MalwareScans`.
- **Dockerfile Version Fallback (`deploy/Dockerfile`):**
  - Changed `ARG VERSION=""` to fall back to the repo `VERSION` file when `--build-arg VERSION=...` is not passed.
- **Homelab-Friendly TOTP Default (`cmd/server`, `Login`, `SetupWizard`, `Settings`, `deploy/docker-compose.yml`):**
  - Changed TOTP MFA to be disabled by default (`CAIRNWALL_DISABLE_TOTP=true` / `CAIRNWALL_NO_TOTP=true` default), while still allowing opt-in enforcement via `CAIRNWALL_ENABLE_TOTP=true` or `CAIRNWALL_DISABLE_TOTP=false` / `CAIRNWALL_NO_TOTP=false`.
  - Removed the amber `"MFA Disabled (Dev Mode)"` warning banner from `Login` and `SetupWizard`, and hid the `2FA On`/`2FA Off` and `reset-mfa` indicators on `Settings` when TOTP is disabled globally.
- **Dev VM Script (`scripts/dev-vm.sh`):**
  - Added `--no-totp` / `--with-totp` flag forwarding to `recreate`, plus `12) exit` in the interactive menu.

### Fixed
- **AIDE & ClamAV Exit Codes + AIDE 0.19 Parser + Stale Retry Cleanup (`aide.go`, `runner.go`, `state.go`):**
  - Updated `ParseAIDEOutput` to parse AIDE 0.19 `Added entries:` / `Removed entries:` / `Changed entries:` sections into `medium` `aide_file_change` findings.
  - Treated AIDE exit codes `1–7` (file additions/removals/changes bitmask) and ClamAV exit code `1` (malware detections with parsed findings) as `done` with findings rather than `failed`.
  - Cleared stale `next_retry_at` timestamps on agent restart in `StateStore.load()` so the UI never displays a past retry time.
- **Baseline Finding Resolution (`stage1_handlers.go`):**
  - Updated `recordBaselineVerifiedRun` so accepting/updating an **AIDE** or **`rkhunter`** baseline resolves `open`, `acknowledged`, and `snoozed` findings for that module.
- **Agent Timeout, Upgrade Banner & Connecting State (`handlers.go`, `Overview`):**
  - Added a `5s` RPC timeout and plain-English firewall/service error messages (`formatAgentReachError`) to `handleInventory` and `handleDetectTools`.
  - Replaced the misleading `Host agent connected · —` loading state on `Overview` with a neutral **Connecting to host agent...** banner (`retry: 1`), and added a blue **`Updating & Restarting Host Agent...`** banner with `1.5s` reconnect polling during agent upgrades.
- **Bidirectional Host Hardening ↔ Security Findings Sync (`stage2_handlers.go`, `stage1_handlers.go`, `Findings`, `Hardening`, `Overview`):**
  - Synced unaccepted curated **Host Hardening** checks into `findings` (`module = "hardening"`), auto-resolving them when fixed or risk-accepted, syncing allowlist/reopen actions on **Security Findings** back to `hardening_exception:`, and adding a `Hardening` filter + **`Fix on Hardening →`** link on **Security Findings**.
  - Updated `ssh_disable_password_auth` (`Disable SSH Password Logins`) on **Host Hardening** to display a **red `High Risk`** badge and mapped `hardening` findings onto the **Overview** Lynis tile so severity colors match across **Host Hardening**, **Security Findings**, and **Overview**.

## [0.3.38] — Scheduled Run Retries, Alert Editing, Lynis Sync & Overview CPU/Findings Tiles (2026-12-07)

### Added
- **Automatic Retries for Failed Scheduled Runs (`006_job_run_retries.sql`):**
  - `AgentScheduler` now retries failed scheduled scans up to **3 times** with exponential backoff (`1m`, `5m`, `15m`), persisting `retry_attempt`, `max_retries`, and `next_retry_at` on `job_runs` (cancelled runs, manual runs, and disabled schedules are not retried).
- **High-Severity Failed-Run Alerts (`DispatchJobFailureAlert`):**
  - Dispatches a `high` severity alert when a scheduled run fails after exhausting all 3 retries, when a manual run fails, or when a final/manual run is marked interrupted.
- **Overview & Schedules UI:**
  - `Overview` keeps module tiles **amber** (`Retrying`) while a scheduled retry is pending or in-flight and turns **red** (`Failed after 3 retries` / `Failed`) only after retries are exhausted or a manual run fails.
  - `Schedules & Runs` tags retry attempts (`Retry 1/3`–`3/3`) and displays the next scheduled retry time while waiting on backoff.
- **Alerts & Notifications (`Alerts`, `notify`):**
  - Added `GET /api/v1/alerts/channels/{id}` (admin-only URL decryption with Show/Hide toggle) and `PUT /api/v1/alerts/channels/{id}` with an inline **Edit** form on **Alerts & Notifications** to update channel name, type, minimum severity, cooldown (minutes, also exposed on **Add Notification Channel**), quiet hours, and optionally test/rotate the URL.
  - Added branded HTML email formatting (`FormatEmailHTML`, `prepareSMTPTarget`) for `smtp://` alerts and test emails with an embedded Cairnwall PNG logo, dark slate header, severity badge, structured key-value table, and dynamic `[Cairnwall] [<SEVERITY>] <title>` subject.
- **Interrupted-Run Race Fix (`stage1_handlers.go`):**
  - `handleListScanRuns` now checks `GetJobStatus(run.ID)` before marking a run absent from `GetActiveJobs` as `"Interrupted (agent or server restarted)"`, preventing false failure alerts when a scan completes just before `watchJob` syncs SQLite.
- **Terminology Cleanup (`email.go`, `README.md`, `RESEARCH.md`):**
  - Replaced all `"Control Plane"` phrasing with `"Host Security Management"` / `"management console"` / `"Management Hub"`.
- **Security Findings Layout (`Findings`):**
  - Aligned finding action buttons (**Acknowledge**, **Snooze 24h**, **Allowlist**, **Resolve**, **Quarantine File**) consistently to the right on the first line alongside the severity badge and title, with `target` and `detail` placed cleanly below.
- **Lynis Warnings & `Risk Accepted` Sync (`Hardening`, `Overview`):**
  - Added a **Lynis Report Warnings** section on **Host Hardening** for open `high`/`critical` `lynis` findings (with **Accept Risk**, **Resolve**, and **Revert Acceptance**), updated the **Risk Accepted** badge to green, and aligned **Overview** so informational `low` Lynis suggestions no longer keep the Lynis tile amber once checks and warnings are addressed.
- **Overview CPU %, Unresolved Findings Tile & Node Bullet Alignment (`Overview`, `Layout`):**
  - Rearranged the `Overview` top row into a `50% / 25% / 25%` layout (**Posture Banner** + **Security Modules** + clickable **Unresolved Findings** tile showing `Critical · High` and `Medium · Low` counts with clickthrough to `/findings`) and added a **`Host CPU`** KPI card with live `/proc/stat` utilization, core count, and `HealthBar`.
  - Persisted per-node `installed_tools` during `DetectTools` / `SyncNodeState` and aligned `computeNodePosture` with `Overview` (ignoring `low` Lynis suggestions, treating retrying scheduled runs as `amber`, and only checking schedules/baselines for installed modules).

## [0.3.29] — Stage 3 Multi-Node Remote Agents, Autonomous Agent State & UX Polish (2026-12-07)

### Added
- **Stage 3: Multi-Node Remote Agents (`gRPC + mTLS`):**
  - **User-Invisible Internal CA & Dual Transport:** Hub lazily generates an ECDSA P-256 Internal Root CA + Hub client cert (AES-256-GCM encrypted in SQLite) and auto-signs 1-year leaf certs for remote agents. `cairnwall-agent` now supports `--listen-mtls :9443` alongside `--socket` (requiring both valid mTLS client cert `CN=cairnwall-hub` and per-node Bearer token).
  - **Per-Node Schema & Autonomous Agent State (`004_multinode.sql`, `005_jobs_multinode.sql`, `/var/lib/cairnwall/state.json`):** Added `nodes` table and `node_id` scoping (`UNIQUE(node_id, module)` on `jobs`) on the Hub cache, while `cairnwall-agent` now runs its own autonomous `robfig/cron` scheduler and persists schedules, run history (last 100 runs + findings), module configs, baseline timestamps, and risk exceptions locally so moving a host to a new management console preserves all history and settings.
  - **Remote Enrollment, Adoption & Un-enrollment:** Guided SSH Deployment (Password or Private Key + optional passphrase/sudo password, fingerprint confirmation, automatic adoption of existing `cairnwall-agent`, and UFW `:9443/tcp` auto-allow with opt-out) plus 15-minute Manual Signed One-Liner (`curl | sudo bash`), `DELETE /api/v1/nodes/{id}` (`Unenroll` RPC + `?force=true` offline fallback), and `cairnwall-agent reset-pairing` CLI.
  - **Management Console Only Mode & Fleet UI:** Added **Management Console Only** option in Setup Wizard Step 2, global **Active Node** switcher in the sidebar (`X-Cairnwall-Node`) with live `green` / `amber` / `red` posture indicator dots, **Fleet** bar on `Overview`, and **Paired Nodes** management (Test, Add Remote Node, Un-enroll) on `Modules & Agent`.
- **In-UI Host Agent Upgrades:**
  - Out-of-date agent detection on `Overview` and `Modules & Agent` with a 1-click **Update Host Agent** button (32 MB gRPC transfer + `systemd` restart).
  - Auto-versioning via `VERSION` and `scripts/bump-version.sh` integrated into `scripts/dev-vm.sh reload` (with `--no-agent-sync` and `--no-bump` flags).
- **Overview Module Status Tiles & Per-Module Last Run:**
  - Per-module posture tiles on `Overview` (`Green` / `Amber` / `Red` / `Not installed`), Host OS rollup, **`Needs Baseline`** & **`Not Scheduled`** amber states (preventing unscheduled or baseline-missing modules from showing green/ready), and live `Installing` / `Uninstalling` indicators while provisioning runs.
  - Dedicated `Last run: <timestamp> (<status>)` display on `Overview` tiles and `<LastRunSummary />` badges on `Malware & Scans`, `Hardening`, and `Modules & Agent` (using amber `warning` for `Never run`, plus pulsing amber **Accept Baseline** / **Verify & Update Baseline** buttons when a baseline is missing or stale).
  - Readiness-aware module badges on `Modules & Agent` (`Active` / `Stopped` for daemons; `Ready · Scheduled`, `Needs Baseline`, or `Ready · Manual only` for scanners), plain-English category pills (`Firewall`, `Intrusion Prevention`, `Malware`, `Antivirus`, `Rootkit Check`, `File Integrity`, `Hardening`), `Schedule: Disabled` when paused, and **Configure & Run** links.
- **Scan History Filters & Schedule Editor (`Schedules & Runs`):**
  - Added **Module**, **Status**, and **Trigger** (`manual` / `scheduled`) filters, live matching count, and a **Reset** button above the Scan History table.
  - Added an admin **Edit Schedule** UI per module (Daily, Weekly, Monthly, Every X hours, or Custom cron + Active/Paused toggle, amber `Paused` badge with `Schedule: Disabled`) with backend `robfig/cron` validation (`400 Bad Request` on invalid cron, preserving `resource_priority`) and live **Schedule Proximity Warnings** using a 30m default gap or observed runtimes + 10m buffer.
- **Hardening & Firewall Risk Exceptions (`Hardening`, `Ports & Firewall`):**
  - **Accept Risk** (with mandatory reason and optional expiry) and **Revert Acceptance** for hardening checks, excluding accepted risks from the score banner color and `Overview` Lynis tile status.
  - Per-port (and **Accept All Bypasses**) risk exceptions on `Ports & Firewall` for Docker UFW bypasses and non-low port risks (`Accepted` badge, reason, user, timestamp, expiry, and **Revert Acceptance**), automatically clearing `Overview` and `Ports & Firewall` bypass warnings when accepted.
- **Module Uninstall & Uninstalled Module Guards:**
  - Admin **Uninstall** (with optional Purge) and persistent provisioning lock on `Modules & Agent`.
  - Muted `"Not Installed"` cards with 1-click links to `Modules & Agent` across `Malware & Scans`, `IDS & Bans`, `Ports & Firewall`, and `Schedules & Runs`, plus HTTP `400 Bad Request` guard on `POST /api/v1/scans/run`.
- **Dev/Lab TOTP Bypass & E2E Test Harness:**
  - `CAIRNWALL_DISABLE_TOTP=true` environment variable and `./scripts/dev-vm.sh up --no-totp` / `reload --no-totp` for local/lab testing.
  - Added `scripts/auto-test-vm.sh` and `scripts/test-vm.sh` for isolated QEMU/KVM E2E verification.
- **Alerts & Notifications (`Alerts`):**
  - Added a pre-save **Test** button (`POST /api/v1/alerts/test-url`) and plain-SMTP hint in the **Add Notification Channel** form, plus inline severity examples in the Minimum Severity dropdown.

### Fixed
- **AIDE & `rkhunter` Baselines:**
  - Fixed AIDE 0.19 config syntax (`@@include /etc/aide/aide.conf.d/99_cairnwall`), preserved user presets, returned HTTP `500` on baseline errors, and recorded a completed `baseline` run (resolving open module findings and backfilling any newer accepted baseline over older failed runs) with per-run `.zip` log archiving for both **AIDE** and **`rkhunter --propupd`** (plus isolated per-run `--logfile` capture for `rkhunter` scans/baselines so later runs never overwrite earlier logs).
- **Log Streaming & Orphaned Jobs:**
  - Added archived `.zip` log fallback to `GET /api/v1/scans/runs/{id}/stream` so **View Logs** works after agent restarts.
  - Reconciled orphaned `running`/`queued` jobs against `GetActiveJobs` in `handleListScanRuns` and `handleCancelScan`.
- **Scanners, Services & UX:**
  - Added `handshakeRemoteWithRetry` after `systemctl restart` during remote pairing, and live `TouchNodeStatus` version/status sync in `handleInventory` / `handleDetectTools` so **Paired Nodes** always displays the current agent version immediately.
  - Fixed YARA multi-path scanning (`--skip-larger`, completion line, and `ParseYARAOutput`), added `clamscan` fallback when `clamdscan` is unavailable, improved Fail2ban/UFW start/stop status bars, added global action toasts, and added `cancelling` state in `PendingScanContext`.
  - Balanced the `Overview` posture banner (right-aligned status badges), widened the main content container (`max-w-[1600px]`, left-aligned) for widescreen displays, and moved `LastRunSummary` into the metadata strip on `Malware & Scans` to prevent header wrapping.

## [0.3.0] — Stage 2: Hardening, Active Defense & Resource Priority (2026-12-06)

### Added
- **Global App Version & Semantic Status Colors:**
  - Global `v0.3.0` version badge on the **Login screen** and **top-left sidebar banner**.
  - Consistent semantic color badges (Green = good/running/high, Blue = info/normal, Amber/Yellow = warning/medium/pending, Red = error/risk/ultra-low, Stone = disabled/neutral).
- **Per-Tool Resource Priority (`Schedules & Runs` & `Malware & Scans`):**
  - Synced 5-tier selector per tool (`High 100%` · `Normal 80%` · `Medium 60% [Default]` · `Low 40%` · `Ultra Low 20%`) available on both `Schedules & Runs` and `Malware & Scans`, enforced on both scheduled and manual `Run Now` scans via `systemd-run` (`CPUQuota` + `IOWeight`), `nice`, `ionice`, and download rate limits.
- **ClamAV & AIDE Presets + Live Scope Previews (`Malware & Scans`):**
  - Added `Quiet`, `Balanced`, `Strict`, and `Custom` presets for **ClamAV** (scan/exclude paths, max file size, archives, PUA, Wake-Scan-Sleep, Auto-Quarantine) with a live **"What will be scanned"** summary card.
  - Added `Quiet`, `Balanced`, `Strict`, and `Custom` presets for **AIDE** (watched/exclude paths, `Fast`/`Standard`/`Deep` check profiles) with a live **"Watched Paths & Rules Preview"** of `/etc/aide/aide.conf.d/99_cairnwall`.
- **Enhanced Quarantine Vault & Findings Integration (`Malware & Scans`, `Findings`):**
  - Quarantine Vault items now display a **Source Tool badge** (`CLAMAV`, `YARA`, `RKHUNTER`, `MANUAL`), **Quarantined Date & Time**, and **SHA-256** preview.
  - **Restore** includes an inline confirmation prompt with an optional **"Add path to exclude list"** checkbox; **Findings** now includes a 1-click **Quarantine File** button on file-path detections.
- **Visual Identity & Fixes:**
  - Custom stacked cairn-stones SVG logo & favicon on a light slate background, paired with a mineral slate button palette.
  - Fixed `"Invalid Date"` on the Host Posture Overview SSH/sudo timeline by formatting protobuf timestamps as RFC3339 strings.
- **Active Job Locking, Live Log Peek & Per-Process Stop:**
  - `GetActiveJobs` gRPC RPC + `/api/v1/scans/active` showing running operation, elapsed timer, and **last 5 log lines (peek)** across `Overview`, `Malware & Scans`, and `Schedules & Runs`.
  - Disables `Run Now` buttons while any heavy scan or `rkhunter --propupd` is active (`409 Conflict` guard on API).
  - Graceful-then-force **Stop** button (`SIGTERM` → 3s → `SIGKILL` on process group & `systemd` scope) so child tools never linger as orphans.
- **Firewall Ownership Modes & 60s Safety Rollback (`Ports & Firewall`):**
  - Switchable anytime between **Read-Only Audit** (default if you already use another UFW tool), **Full Managed**, or **Disabled**.
  - **Full Managed** mode includes custom port rules, **`DOCKER-USER` governance** (prevents Docker from bypassing UFW), and **60-second Commit-Confirmed Auto-Rollback** with live countdown.
- **ClamAV "Wake-Scan-Sleep" & Quarantine Vault (`Malware & Scans`):**
  - Opt-in ClamAV (`>= 1.2 GB` free RAM check, `MaxThreads=1`, stops `clamav-daemon` immediately after scanning).
  - `/var/lib/cairnwall/quarantine` (`0600`) with 1-click **Quarantine**, **Restore**, and **Delete Permanently**.
- **Host Hardening (`Hardening`) & AIDE File Integrity:**
  - **Lynis** hardening score + color-coded posture banner.
  - Pre-checked 1-click safe fixes (`Disable SSH Password Logins` blocked unless `authorized_keys` is present + 60s rollback; `Automatic Security Updates`).
  - Focused **AIDE** file-integrity scope (`/etc`, `/usr/local/bin`, SSH keys) with 1-click **Accept Baseline**.
- **CrowdSec Support (`internal/adapters/`):**
  - Opt-in CrowdSec status, decisions list, and ban/unban RPCs alongside Fail2ban.

## [0.2.0] — Stage 1: Core Protection MVP (2026-12-06)

### Added
- **Guided Presets + Custom Configurator UX:** Read-only inspection of `Quiet Homelab`, `Balanced`, and `Strict` presets across Fail2ban, YARA, and `rkhunter`, with 1-click preset activation or **"Customize from this Preset"** to edit, save, and activate custom settings.
- **Fail2ban IDS/IPS (`IDS & Bans`):**
  - Managed `/etc/fail2ban/jail.d/cairnwall.local` with automatic RFC1918 LAN, Admin IP, and default gateway allowlisting (anti-lockout protection).
  - Pre-apply validation (`fail2ban-client -t`) with automatic rollback on invalid config.
  - Service `start` / `stop` / `restart` controls, live jail & banned-IP inspection, recent log viewer, and 1-click IP Ban / Unban.
- **YARA & `rkhunter` Scanners (`Malware & Scans`):**
  - Bundled, curated Linux starter YARA rule pack (webshells, cryptominers, reverse shells) with smart homelab path defaults/exclusions and file-size caps.
  - `rkhunter` rootkit & integrity checks with `apt`/`dpkg` upgrade detection and agent-tracked asynchronous **"Verify & Update Baseline (`--propupd`)"** (persists across page navigation).
- **Read-Only Port & Docker-Bypass Audit (`Ports & Firewall`):**
  - Maps listening TCP/UDP sockets to host processes and Docker containers, highlighting Local Only vs. LAN/Network reachability and flagging Docker ports that bypass UFW.
- **Job Scheduler & Light-Hardware Guardrails (`Schedules & Runs`):**
  - Staggered default cron schedules (YARA Sunday 03:00, `rkhunter` Wednesday 03:00, Port Audit daily 04:00) + on-demand **Run Now**.
  - Global single heavy-scan lock, `< 250 MB` free RAM pre-flight abort guard, `systemd-run` cgroup caps (`MemoryMax=512M`, `CPUQuota=50%`) + `nice -n 15` + `ionice -c 3`, live streaming scan logs, job cancellation, and `.zip` log archives capped to the last 20 runs per module.
- **Unified Findings (`Findings`):**
  - Normalized findings with deterministic SHA-256 deduplication and lifecycle management (`Open`, `Acknowledged`, `Snoozed` with auto-reopen expiry, `Allowlisted` with mandatory audit reason, `Resolved`).
- **Multi-Channel Alerting (`Alerts`):**
  - Embedded Go **Shoutrrr** (Ntfy, Gotify, Discord, Telegram, Email/SMTP) + optional **Apprise API** webhook bridge, AES-256-GCM encrypted channel configs, minimum severity routing, quiet hours, duplicate cooldowns, and 1-click **Test** alert.

## [0.1.0] — Stage 0: Foundation & Trust Boundary (2026-12-06)

### Added
- Unprivileged multi-stage Docker image (`cairnwall-server`, UID `1990`) + static `linux/amd64` and `linux/arm64` `cairnwall-agent` binaries (`~11 MB` each).
- Guided 2-step **Setup Wizard**: Admin creation (`Argon2id`) + scannable TOTP QR code + 1-click Copy/Download Recovery Codes, followed by **Guided SSH Bootstrap** (with host key fingerprint confirmation & immediate credential zeroing) or manual one-liner.
- Defense-in-depth Unix socket RPC (`/run/cairnwall/agent.sock`, `0660`, `SO_PEERCRED` + Bearer token) with strictly allowlisted Protobuf/gRPC services.
- 3-role RBAC (`Viewer` / `Operator` / `Admin`), auto-generated self-signed TLS + `TRUSTED_PROXIES` IP extraction, emergency CLI recovery (`cairnwall-ctl reset-mfa` / `reset-password`), and 90-day rolling append-only Audit Log with CSV/JSON export.
- Host Overview (`Overview`), Guided Tool Provisioning (`Modules & Agent`), and nested QEMU/KVM + Cloud-Init testbed (`scripts/dev-vm.sh`).

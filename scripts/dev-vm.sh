#!/usr/bin/env bash
set -euo pipefail

# Cairnwall — Nested Linux VM + Docker Test Environment (QEMU/KVM + Cloud-Init)
# Tests Cairnwall running in Docker inside a real Debian 13 or Ubuntu 24.04 VM
# while the VM itself acts as the protected Linux host for cairnwall-agent.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

CACHE_DIR="${CAIRNWALL_VM_CACHE:-$HOME/.cache/cairnwall-vm}"
STATE_DIR="${CAIRNWALL_VM_STATE:-$HOME/.local/share/cairnwall-vm}"
PID_FILE="${STATE_DIR}/qemu.pid"
SERIAL_LOG="${STATE_DIR}/console.log"
SSH_KEY="${STATE_DIR}/id_ed25519"
OVERLAY_IMG="${STATE_DIR}/vm-disk.qcow2"
CLEAN_IMG="${STATE_DIR}/vm-clean.qcow2"
SEED_ISO="${STATE_DIR}/seed.iso"
META_ENV="${STATE_DIR}/vm.env"

SSH_PORT="${CAIRNWALL_VM_SSH_PORT:-2222}"
WEB_PORT="${CAIRNWALL_VM_WEB_PORT:-8443}"
WEB_BIND="${CAIRNWALL_VM_WEB_BIND:-0.0.0.0}"
DISABLE_TOTP="${CAIRNWALL_DISABLE_TOTP:-true}"

pick_free_port() {
  local port="$1"
  while ss -tlnH "sport = :${port}" 2>/dev/null | grep -q .; do
    port=$((port + 1))
  done
  echo "$port"
}
VM_USER="cairnwall"
VM_PASS="cairnwall-dev"
IMAGE_TAG="cairnwall:stage0"

UBUNTU_URL="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
DEBIAN_URL="https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2"

info()  { printf '\033[1;34m[cairnwall-vm]\033[0m %s\n' "$*"; }
ok()    { printf '\033[1;32m[ok]\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m[warn]\033[0m %s\n' "$*"; }
err()   { printf '\033[1;31m[err]\033[0m %s\n' "$*" >&2; }

ssh_exec() {
  ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -i "$SSH_KEY" -p "$SSH_PORT" "${VM_USER}@127.0.0.1" "$@"
}

is_running() {
  if [[ -f "$PID_FILE" ]]; then
    local pid
    pid="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

load_meta() {
  if [[ -f "$META_ENV" ]]; then
    # shellcheck source=/dev/null
    source "$META_ENV"
    SSH_PORT="${VM_SSH_PORT:-$SSH_PORT}"
    WEB_PORT="${VM_WEB_PORT:-$WEB_PORT}"
    if [[ -z "${CAIRNWALL_DISABLE_TOTP:-}" && -n "${VM_DISABLE_TOTP:-}" ]]; then
      DISABLE_TOTP="${VM_DISABLE_TOTP}"
    fi
  fi
}

check_prereqs() {
  local missing=()
  for cmd in qemu-system-x86_64 qemu-img cloud-localds curl ssh docker; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      missing+=("$cmd")
    fi
  done

  if [[ ${#missing[@]} -gt 0 ]]; then
    warn "Missing required tools: ${missing[*]}"
    if command -v apt-get >/dev/null 2>&1; then
      read -r -p "Install QEMU/KVM + cloud-image-utils via apt-get? [Y/n] " ans
      ans="${ans:-Y}"
      if [[ "$ans" =~ ^[Yy]$ ]]; then
        sudo apt-get update
        sudo apt-get install -y qemu-system-x86 qemu-utils cloud-image-utils
      else
        err "Cannot continue without: ${missing[*]}"
        exit 1
      fi
    else
      err "Please install: ${missing[*]}"
      exit 1
    fi
  fi

  if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
    warn "/dev/kvm is not writable by $(whoami) — falling back to QEMU TCG (slower). For hardware speed, run: sudo usermod -aG kvm $(whoami) && newgrp kvm"
  fi
}

wait_for_ssh() {
  info "Waiting for VM SSH on 127.0.0.1:${SSH_PORT}... (live log: tail -f ${SERIAL_LOG})"
  local start_ts
  start_ts=$(date +%s)
  for i in $(seq 1 120); do
    if ssh_exec "true" 2>/dev/null; then
      return 0
    fi
    if (( i % 5 == 0 )); then
      local elapsed=$(( $(date +%s) - start_ts ))
      local last_line=""
      if [[ -f "$SERIAL_LOG" ]]; then
        last_line="$(tr -cd '[:print:]\n' < "$SERIAL_LOG" | grep -v '^[[:space:]]*$' | tail -n 1 | cut -c1-90 || true)"
      fi
      info "  ...still waiting for SSH (${elapsed}s): ${last_line:-booting kernel}"
    fi
    sleep 2
  done
  err "Timed out waiting for SSH. Check ${SERIAL_LOG}"
  exit 1
}

wait_for_cloud_init() {
  info "Waiting for cloud-init (Docker & SSH setup) inside VM... (live log: tail -f ${SERIAL_LOG})"
  local start_ts
  start_ts=$(date +%s)
  ssh_exec "cloud-init status --wait" >/dev/null 2>&1 &
  local pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    sleep 10
    if kill -0 "$pid" 2>/dev/null; then
      local elapsed=$(( $(date +%s) - start_ts ))
      local last_line=""
      if [[ -f "$SERIAL_LOG" ]]; then
        last_line="$(tr -cd '[:print:]\n' < "$SERIAL_LOG" | grep -v '^[[:space:]]*$' | tail -n 1 | cut -c1-90 || true)"
      fi
      info "  ...cloud-init running (${elapsed}s): ${last_line:-installing packages}"
    fi
  done
  local rc=0
  wait "$pid" || rc=$?
  if [[ "$rc" -ne 0 && "$rc" -ne 2 ]]; then
    err "cloud-init failed with exit code ${rc}"
    exit "$rc"
  fi
  ok "cloud-init finished inside VM"
}

start_qemu() {
  if is_running; then
    ok "VM is already running (PID $(cat "$PID_FILE"))"
    return 0
  fi
  # shellcheck source=/dev/null
  source "$META_ENV"
  SSH_PORT="${VM_SSH_PORT:-$SSH_PORT}"
  WEB_PORT="${VM_WEB_PORT:-$WEB_PORT}"
  local accel_args=(-machine type=q35,accel=kvm -cpu host)
  if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
    accel_args=(-machine type=q35,accel=tcg -cpu max)
  fi
  info "Booting ${VM_DISTRO} VM (${VM_RAM_MB} MB RAM, ${VM_CPUS} vCPUs)..."
  qemu-system-x86_64 \
    "${accel_args[@]}" \
    -smp "$VM_CPUS" \
    -m "$VM_RAM_MB" \
    -drive "file=${OVERLAY_IMG},format=qcow2,if=virtio" \
    -drive "file=${SEED_ISO},format=raw,if=virtio" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22,hostfwd=tcp:${WEB_BIND}:${WEB_PORT}-:8443" \
    -device virtio-net-pci,netdev=net0 \
    -display none \
    -daemonize \
    -pidfile "$PID_FILE" \
    -serial "file:${SERIAL_LOG}"
  wait_for_ssh
}

stop_qemu() {
  if ! is_running; then
    rm -f "$PID_FILE"
    return 0
  fi
  local pid
  pid="$(cat "$PID_FILE")"
  info "Stopping VM (PID ${pid})..."
  kill -TERM "$pid" 2>/dev/null || true
  for _ in $(seq 1 20); do
    if ! kill -0 "$pid" 2>/dev/null; then
      rm -f "$PID_FILE"
      ok "VM stopped"
      return 0
    fi
    sleep 1
  done
  kill -KILL "$pid" 2>/dev/null || true
  rm -f "$PID_FILE"
}

ensure_host_image() {
  if ! docker image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
    info "Building ${IMAGE_TAG} on host..."
    docker build -f "${REPO_ROOT}/deploy/Dockerfile" -t "$IMAGE_TAG" "$REPO_ROOT"
  fi
}

stream_and_start_cairnwall() {
  ensure_host_image
  info "Streaming ${IMAGE_TAG} into VM Docker (fast tar pipe)..."
  docker save "$IMAGE_TAG" | ssh_exec "sudo docker load"

  info "Deploying Cairnwall compose stack inside VM..."
  ssh_exec "sudo mkdir -p /opt/cairnwall /run/cairnwall"
  cat <<EOF | ssh_exec "sudo tee /opt/cairnwall/docker-compose.yml >/dev/null"
services:
  cairnwall:
    image: cairnwall:stage0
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
      CAIRNWALL_LISTEN: ":8443"
      CAIRNWALL_DISABLE_TOTP: "${DISABLE_TOTP}"

volumes:
  cairnwall_data:
EOF
  ssh_exec "cd /opt/cairnwall && sudo docker compose up -d --force-recreate"
  ok "Cairnwall container started inside VM"
}

cmd_up() {
  local totp_flag=""
  for arg in "$@"; do
    case "$arg" in
      --no-totp) DISABLE_TOTP="true"; totp_flag="true" ;;
      --with-totp) DISABLE_TOTP="false"; totp_flag="false" ;;
    esac
  done
  check_prereqs
  mkdir -p "$CACHE_DIR" "$STATE_DIR"

  if [[ -f "$OVERLAY_IMG" && -f "$META_ENV" ]]; then
    info "Existing VM found in ${STATE_DIR}. Starting it..."
    start_qemu
    if [[ -n "$totp_flag" ]]; then
      sed -i '/^VM_DISABLE_TOTP=/d' "$META_ENV"
      echo "VM_DISABLE_TOTP=\"${totp_flag}\"" >> "$META_ENV"
      DISABLE_TOTP="$totp_flag"
      stream_and_start_cairnwall
    elif [[ ! -f "$CLEAN_IMG" ]]; then
      wait_for_cloud_init
      info "Saving clean post-Docker snapshot for fast resets..."
      stop_qemu
      cp "$OVERLAY_IMG" "$CLEAN_IMG"
      start_qemu
      stream_and_start_cairnwall
    fi
    cmd_status
    return 0
  fi

  echo ""
  echo "=== Cairnwall VM Testbed Setup ==="
  echo "Select guest Linux distribution:"
  echo "  1) Debian 13 (Trixie) [Recommended]"
  echo "  2) Ubuntu 24.04 LTS (Noble)"
  read -r -p "Choice [1]: " distro_choice
  distro_choice="${distro_choice:-1}"

  local distro img_url base_img
  if [[ "$distro_choice" == "2" ]]; then
    distro="ubuntu-24.04"
    img_url="$UBUNTU_URL"
    base_img="${CACHE_DIR}/ubuntu-24.04-amd64.img"
  else
    distro="debian-13-trixie"
    img_url="$DEBIAN_URL"
    base_img="${CACHE_DIR}/debian-13-trixie-amd64.qcow2"
  fi

  echo ""
  echo "Select VM hardware profile:"
  echo "  1) 2 GB RAM / 2 vCPU / 20 GB sparse disk (light_2gb Pi baseline) [Default]"
  echo "  2) 4 GB RAM / 2 vCPU / 25 GB sparse disk (extra headroom)"
  read -r -p "Choice [1]: " hw_choice
  hw_choice="${hw_choice:-1}"

  local ram_mb="2048" cpus="2" disk_gb="20G"
  if [[ "$hw_choice" == "2" ]]; then
    ram_mb="4096"
    disk_gb="25G"
  fi

  SSH_PORT="$(pick_free_port "$SSH_PORT")"
  WEB_PORT="$(pick_free_port "$WEB_PORT")"

  cat >"$META_ENV" <<EOF
VM_DISTRO="${distro}"
VM_RAM_MB="${ram_mb}"
VM_CPUS="${cpus}"
VM_DISK_GB="${disk_gb}"
VM_SSH_PORT="${SSH_PORT}"
VM_WEB_PORT="${WEB_PORT}"
VM_DISABLE_TOTP="${DISABLE_TOTP}"
EOF

  if [[ ! -f "$base_img" ]]; then
    info "Downloading ${distro} cloud image (cached in ${CACHE_DIR})..."
    curl -fL --progress-bar "$img_url" -o "${base_img}.tmp"
    mv "${base_img}.tmp" "$base_img"
  else
    ok "Using cached cloud image: ${base_img}"
  fi

  if [[ ! -f "$SSH_KEY" ]]; then
    ssh-keygen -t ed25519 -N "" -f "$SSH_KEY" -C "cairnwall-vm" >/dev/null
  fi
  local pub_key
  pub_key="$(cat "${SSH_KEY}.pub")"

  info "Generating cloud-init seed ISO..."
  cat >"${STATE_DIR}/meta-data" <<EOF
instance-id: cairnwall-test-vm
local-hostname: cairnwall-vm
EOF

  cat >"${STATE_DIR}/user-data" <<EOF
#cloud-config
users:
  - name: ${VM_USER}
    groups: [sudo]
    shell: /bin/bash
    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
    lock_passwd: false
    plain_text_passwd: ${VM_PASS}
    ssh_authorized_keys:
      - ${pub_key}
ssh_pwauth: true
package_update: true
packages:
  - ca-certificates
  - curl
  - sudo
  - systemd
runcmd:
  - curl -fsSL https://get.docker.com | sh
  - usermod -aG docker ${VM_USER}
  - systemctl enable --now docker
  - systemctl enable --now ssh
EOF

  cloud-localds "$SEED_ISO" "${STATE_DIR}/user-data" "${STATE_DIR}/meta-data"

  info "Creating ${disk_gb} sparse qcow2 overlay..."
  qemu-img create -f qcow2 -F qcow2 -b "$base_img" "$OVERLAY_IMG" "$disk_gb" >/dev/null

  start_qemu
  wait_for_cloud_init

  info "Saving clean post-Docker snapshot for fast resets..."
  stop_qemu
  cp "$OVERLAY_IMG" "$CLEAN_IMG"
  start_qemu

  stream_and_start_cairnwall

  local lan_ip
  lan_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  echo ""
  ok "Cairnwall VM Test Environment is READY!"
  echo "  Web UI (local):    https://localhost:${WEB_PORT}"
  if [[ -n "$lan_ip" ]]; then
    echo "  Web UI (remote):   https://${lan_ip}:${WEB_PORT}"
  fi
  echo "  Host SSH (local):  ssh -i ${SSH_KEY} -p ${SSH_PORT} ${VM_USER}@127.0.0.1"
  echo ""
  echo "  In the Cairnwall Setup Wizard (Step 2 - Guided SSH Bootstrap), use:"
  echo "    Host:     host.docker.internal"
  echo "    Port:     22"
  echo "    Username: ${VM_USER}"
  echo "    Password: ${VM_PASS}  (or paste ${SSH_KEY})"
  echo ""
}

cmd_reload() {
  local run_tests=0
  local sync_agent=0
  local bump_ver=1
  for arg in "$@"; do
    case "$arg" in
      --test) run_tests=1 ;;
      --sync-agent) sync_agent=1 ;;
      --no-agent-sync) sync_agent=0 ;;
      --no-bump) bump_ver=0 ;;
      --no-totp) DISABLE_TOTP="true" ;;
      --with-totp) DISABLE_TOTP="false" ;;
    esac
  done
  load_meta
  if [[ -f "$META_ENV" ]]; then
    for arg in "$@"; do
      case "$arg" in
        --no-totp)
          DISABLE_TOTP="true"
          sed -i '/^VM_DISABLE_TOTP=/d' "$META_ENV"
          echo 'VM_DISABLE_TOTP="true"' >> "$META_ENV"
          ;;
        --with-totp)
          DISABLE_TOTP="false"
          sed -i '/^VM_DISABLE_TOTP=/d' "$META_ENV"
          echo 'VM_DISABLE_TOTP="false"' >> "$META_ENV"
          ;;
      esac
    done
  fi
  if ! is_running; then
    err "VM is not running. Run '$0 up' first."
    exit 1
  fi
  local app_ver="0.3.0"
  if [[ "$bump_ver" == "1" && -x "${REPO_ROOT}/scripts/bump-version.sh" ]]; then
    app_ver="$("${REPO_ROOT}/scripts/bump-version.sh")"
  elif [[ -f "${REPO_ROOT}/VERSION" ]]; then
    app_ver="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"
  fi
  info "Rebuilding ${IMAGE_TAG} (v${app_ver}) on host..."
  docker build --build-arg "VERSION=${app_ver}" -f "${REPO_ROOT}/deploy/Dockerfile" -t "$IMAGE_TAG" "$REPO_ROOT"
  stream_and_start_cairnwall
  if [[ "$sync_agent" == "1" ]] && ssh_exec "systemctl is-active --quiet cairnwall-agent" 2>/dev/null; then
    info "Syncing updated cairnwall-agent binary inside VM..."
    ssh_exec "sudo docker cp cairnwall:/opt/cairnwall/agents/cairnwall-agent-linux-amd64 /usr/local/bin/cairnwall-agent.new && sudo chmod +x /usr/local/bin/cairnwall-agent.new && sudo mv /usr/local/bin/cairnwall-agent.new /usr/local/bin/cairnwall-agent && sudo systemctl restart cairnwall-agent"
  fi
  cmd_smoke_test
  if [[ "$run_tests" == "1" ]]; then
    cmd_test
  fi
}

cmd_test() {
  "${REPO_ROOT}/scripts/test-vm.sh"
}

cmd_restart() {
  load_meta
  if ! is_running; then
    err "VM is not running."
    exit 1
  fi
  info "Rebooting VM to test systemd & Docker persistence..."
  ssh_exec "sudo reboot" || true
  sleep 4
  wait_for_ssh
  ok "VM rebooted cleanly"
  cmd_smoke_test
}

cmd_smoke_test() {
  load_meta
  if ! is_running; then
    err "VM is not running."
    exit 1
  fi
  info "Running Stage 0 smoke tests against VM..."

  local uid
  uid="$(ssh_exec "sudo docker exec cairnwall id -u")"
  if [[ "$uid" != "1990" ]]; then
    err "Expected cairnwall container UID 1990, got ${uid}"
    exit 1
  fi
  ok "Container runs unprivileged as UID ${uid}"

  local http_code
  http_code="$(curl -k -s -o /dev/null -w '%{http_code}' "https://localhost:${WEB_PORT}/api/v1/setup/status")"
  if [[ "$http_code" != "200" ]]; then
    err "Expected HTTP 200 from /api/v1/setup/status, got ${http_code}"
    exit 1
  fi
  ok "HTTPS API reachable on https://localhost:${WEB_PORT} (200 OK)"

  if ssh_exec "systemctl is-active --quiet cairnwall-agent" 2>/dev/null; then
    local sock_info
    sock_info="$(ssh_exec "stat -c '%a %U:%G' /run/cairnwall/agent.sock")"
    ok "cairnwall-agent.service active; socket ${sock_info}"
  else
    warn "cairnwall-agent.service not paired yet (complete Setup Wizard Step 2 in browser)"
  fi
}

cmd_ssh() {
  load_meta
  if ! is_running; then
    err "VM is not running."
    exit 1
  fi
  ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -i "$SSH_KEY" -p "$SSH_PORT" "${VM_USER}@127.0.0.1"
}

cmd_status() {
  load_meta
  if is_running; then
    local lan_ip
    lan_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    ok "VM running (PID $(cat "$PID_FILE")), SSH 127.0.0.1:${SSH_PORT}, Web https://${lan_ip:-localhost}:${WEB_PORT} (bound ${WEB_BIND})"
    ssh_exec "uptime; sudo docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'" || true
    ssh_exec "systemctl status cairnwall-agent --no-pager -l 2>/dev/null | head -n 5 || echo 'cairnwall-agent: not installed yet'"
  else
    warn "VM is stopped"
  fi
}

cmd_reset() {
  if [[ ! -f "$CLEAN_IMG" ]]; then
    err "No clean snapshot found at ${CLEAN_IMG}. Run '$0 destroy' then '$0 up'."
    exit 1
  fi
  stop_qemu
  info "Restoring VM disk to clean post-Docker snapshot..."
  cp "$CLEAN_IMG" "$OVERLAY_IMG"
  start_qemu
  stream_and_start_cairnwall
  ok "VM reset to fresh Stage 0 state!"
}

cmd_stop() {
  load_meta
  if is_running; then
    stop_qemu
    ok "VM stopped"
  else
    warn "VM is already stopped"
  fi
}

cmd_top() {
  load_meta
  if ! is_running; then
    err "VM is not running."
    exit 1
  fi
  ssh_exec "ps -eo pid,ppid,user,%cpu,%mem,etime,cmd --sort=-%cpu | head -n 15"
}

cmd_recreate() {
  stop_qemu
  read -r -p "Destroy and recreate VM in ${STATE_DIR} from scratch? [y/N] " ans
  if [[ "$ans" =~ ^[Yy]$ ]]; then
    rm -rf "$STATE_DIR"
    cmd_up "$@"
  fi
}

cmd_destroy() {
  stop_qemu
  read -r -p "Delete VM disk & state in ${STATE_DIR}? (Cached cloud images in ${CACHE_DIR} are kept) [y/N] " ans
  if [[ "$ans" =~ ^[Yy]$ ]]; then
    rm -rf "$STATE_DIR"
    ok "VM state deleted"
  fi
}

cmd_help() {
  cat <<EOF
Cairnwall Nested VM Test Environment (QEMU/KVM + Cloud-Init)

Usage: $0 [command]

Commands:
  up          Guided setup & start VM + Docker + Cairnwall (--no-totp, --with-totp)
  stop        Stop the running VM cleanly
  reload      Update Docker inside VM with latest code (auto-bumps VERSION) (--test, --sync-agent, --no-bump, --no-totp)
  test        Run full Go, frontend, and live VM test suite
  top         Show highest CPU processes inside the VM
  restart     Reboot the VM and verify container + agent persistence
  smoke-test  Verify unprivileged UID, HTTPS API, and agent socket
  ssh         Open an interactive SSH session into the VM
  status      Show VM, Docker container, and cairnwall-agent status
  reset       Restore VM to clean post-Docker snapshot (re-test Setup Wizard)
  recreate    Destroy and re-provision VM from scratch (--no-totp, --with-totp)
  destroy     Stop VM and delete VM state
  help        Show this help message
EOF
}

interactive_menu() {
  local vm_state="stopped"
  is_running && vm_state="running"
  echo ""
  echo "=== Cairnwall VM Testbed (${STATE_DIR} — ${vm_state}) ==="
  echo "  1) up          - Start / Create VM + Docker + Cairnwall"
  echo "  2) stop        - Stop running VM"
  echo "  3) reload      - Update Docker inside VM with latest code (without agent sync)"
  echo "  4) status      - Check VM, Docker & agent status"
  echo "  5) top         - View highest CPU processes in VM"
  echo "  6) smoke-test  - Run automated health checks"
  echo "  7) restart     - Reboot VM & verify persistence"
  echo "  8) ssh         - Open SSH shell into VM"
  echo "  9) reset       - Reset VM to clean snapshot"
  echo " 10) recreate    - Destroy & recreate VM from scratch"
  echo " 11) destroy     - Delete VM state"
  echo " 12) exit        - Exit"
  read -r -p "Select action [1]: " choice
  case "${choice:-1}" in
    1) cmd_up ;;
    2) cmd_stop ;;
    3) cmd_reload ;;
    4) cmd_status ;;
    5) cmd_top ;;
    6) cmd_smoke_test ;;
    7) cmd_restart ;;
    8) cmd_ssh ;;
    9) cmd_reset ;;
    10) cmd_recreate ;;
    11) cmd_destroy ;;
    12|q|Q|exit) exit 0 ;;
    *) err "Invalid selection"; exit 1 ;;
  esac
}

case "${1:-}" in
  up|start) shift; cmd_up "$@" ;;
  stop) cmd_stop ;;
  reload) shift; cmd_reload "$@" ;;
  test) cmd_test ;;
  top) cmd_top ;;
  restart) cmd_restart ;;
  smoke-test) cmd_smoke_test ;;
  ssh) cmd_ssh ;;
  status) cmd_status ;;
  reset) cmd_reset ;;
  recreate) shift; cmd_recreate "$@" ;;
  destroy|delete) cmd_destroy ;;
  help|--help|-h) cmd_help ;;
  "") interactive_menu ;;
  *) err "Unknown command: $1"; cmd_help; exit 1 ;;
esac

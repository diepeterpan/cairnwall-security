#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="${CAIRNWALL_VM_STATE:-${CAIRNWALL_VM_DIR:-$HOME/.local/share/cairnwall-vm}}"
META_FILE="${STATE_DIR}/vm.env"
WEB_PORT="8443"
SSH_PORT="2222"
VM_USER="cairnwall"
SSH_KEY="${STATE_DIR}/id_ed25519"
if [[ -f "$META_FILE" ]]; then
  # shellcheck disable=SC1090
  source "$META_FILE"
fi
WEB_PORT="${VM_WEB_PORT:-$WEB_PORT}"
SSH_PORT="${VM_SSH_PORT:-$SSH_PORT}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

PASS_COUNT=0
FAIL_COUNT=0
CREATED_QUAR_PATH=""
CREATED_QUAR_ID=""

pass() { echo -e "${GREEN}[PASS]${NC} $*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { echo -e "${RED}[FAIL]${NC} $*"; FAIL_COUNT=$((FAIL_COUNT + 1)); exit 1; }
info() { echo -e "${BLUE}[TEST]${NC} $*"; }
warn() { echo -e "${YELLOW}[SKIP]${NC} $*"; }

cleanup() {
  if [[ -n "${CREATED_QUAR_PATH}" ]]; then
    ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
      -i "$SSH_KEY" -p "$SSH_PORT" "${VM_USER}@127.0.0.1" \
      "rm -f '${CREATED_QUAR_PATH}'" 2>/dev/null || true
  fi
}
trap cleanup EXIT

vm_is_running() {
  [[ -f "${STATE_DIR}/qemu.pid" ]] && kill -0 "$(cat "${STATE_DIR}/qemu.pid" 2>/dev/null)" 2>/dev/null
}

SKIP_VM_TESTS=0
if [[ -t 0 && "${CAIRNWALL_NO_PROMPT:-0}" != "1" && -f "$META_FILE" ]]; then
  if ! vm_is_running; then
    echo ""
    echo "=== VM (${STATE_DIR}) is currently STOPPED ==="
    echo "  1) Start VM & run full test suite [Default]"
    echo "  2) Reset/Recreate VM to clean snapshot & run tests"
    echo "  3) Run Go unit + frontend build tests only (leave VM stopped)"
    read -r -p "Select action [1]: " vm_ans
    case "${vm_ans:-1}" in
      1) CAIRNWALL_VM_STATE="$STATE_DIR" "${REPO_ROOT}/scripts/dev-vm.sh" up ;;
      2) CAIRNWALL_VM_STATE="$STATE_DIR" "${REPO_ROOT}/scripts/dev-vm.sh" reset ;;
      3) SKIP_VM_TESTS=1 ;;
      *) echo "Invalid selection"; exit 1 ;;
    esac
  else
    echo ""
    echo "=== VM (${STATE_DIR}) is currently RUNNING ==="
    echo "  1) Run tests against running VM [Default]"
    echo "  2) Reset/Recreate VM to clean snapshot & run tests"
    echo "  3) Stop VM now (exit without testing)"
    echo "  4) View highest CPU process in VM"
    echo "  5) Rebuild latest code & recreate Docker container in VM, then run tests"
    read -r -p "Select action [1]: " vm_ans
    case "${vm_ans:-1}" in
      1) ;;
      2) CAIRNWALL_VM_STATE="$STATE_DIR" "${REPO_ROOT}/scripts/dev-vm.sh" reset ;;
      3)
        kill "$(cat "${STATE_DIR}/qemu.pid")" 2>/dev/null || true
        echo -e "${GREEN}[ok]${NC} VM stopped."
        exit 0
        ;;
      4)
        ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
          -i "$SSH_KEY" -p "$SSH_PORT" "${VM_USER}@127.0.0.1" \
          "ps -eo pid,ppid,user,%cpu,%mem,etime,cmd --sort=-%cpu | head -n 15"
        exit 0
        ;;
      5) CAIRNWALL_VM_STATE="$STATE_DIR" "${REPO_ROOT}/scripts/dev-vm.sh" reload ;;
      *) echo "Invalid selection"; exit 1 ;;
    esac
  fi
  # Re-read vm.env in case up/reset updated ports
  # shellcheck disable=SC1090
  source "$META_FILE"
  WEB_PORT="${VM_WEB_PORT:-$WEB_PORT}"
  SSH_PORT="${VM_SSH_PORT:-$SSH_PORT}"
fi

info "1/4 Running Go unit & adapter tests (go test ./...)..."
if command -v go >/dev/null 2>&1; then
  (cd "$REPO_ROOT" && go test ./...)
else
  docker run --rm -v "${REPO_ROOT}:/src" -w /src -v cairnwall-gomod:/go/pkg/mod golang:alpine go test ./...
fi
pass "Go unit & adapter tests"

info "2/4 Running frontend TypeScript check & Vite production build..."
(cd "${REPO_ROOT}/web" && npm run typecheck && npm run build)
pass "Frontend typecheck & build"

if [[ "$SKIP_VM_TESTS" == "1" ]]; then
  warn "Skipped live VM checks (VM left stopped)."
  echo ""
  echo -e "${GREEN}All ${PASS_COUNT} checks passed (${FAIL_COUNT} failed).${NC}"
  exit 0
fi

info "3/4 Checking live VM HTTPS endpoints & agent..."
BASE_URL="https://localhost:${WEB_PORT}"
STATUS_JSON="$(curl -k -fsS "${BASE_URL}/api/v1/setup/status")" || fail "GET /api/v1/setup/status failed"
python3 - <<PY "$STATUS_JSON"
import json, sys
d = json.loads(sys.argv[1])
assert "version" in d, "missing version"
assert "agent_paired" in d, "missing agent_paired"
assert "needs_admin" in d, "missing needs_admin"
print(f"       version={d['version']} agent_paired={d['agent_paired']} needs_admin={d['needs_admin']}")
PY
pass "GET /api/v1/setup/status"

FAV_CODE="$(curl -k -s -o /dev/null -w '%{http_code}' "${BASE_URL}/favicon.svg")"
[[ "$FAV_CODE" == "200" ]] || fail "Expected 200 for /favicon.svg, got ${FAV_CODE}"
pass "GET /favicon.svg (200 OK)"

info "4/4 Live VM authenticated E2E fixture tests..."
if [[ -z "${CAIRNWALL_TEST_USER:-}" || -z "${CAIRNWALL_TEST_PASS:-}" ]]; then
  warn "Set CAIRNWALL_TEST_USER, CAIRNWALL_TEST_PASS (and CAIRNWALL_TEST_TOTP or CAIRNWALL_TEST_TOTP_SECRET) to run authenticated live VM E2E tests."
else
  COOKIE_JAR="$(mktemp)"
  trap 'rm -f "$COOKIE_JAR"; cleanup' EXIT

  if [[ -n "${CAIRNWALL_TEST_TOTP_SECRET:-}" ]]; then
    export CAIRNWALL_TEST_TOTP="$(python3 - <<PY "$CAIRNWALL_TEST_TOTP_SECRET"
import base64, hashlib, hmac, struct, sys, time
s = sys.argv[1].strip().upper()
s += "=" * ((8 - len(s) % 8) % 8)
key = base64.b32decode(s)
digest = hmac.new(key, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest()
off = digest[-1] & 0x0F
print(f"{((struct.unpack('>I', digest[off:off+4])[0] & 0x7FFFFFFF) % 1000000):06d}")
PY
)"
  fi

  LOGIN_PAYLOAD="$(python3 - <<PY
import json, os
print(json.dumps({
    "username": os.environ["CAIRNWALL_TEST_USER"],
    "password": os.environ["CAIRNWALL_TEST_PASS"],
    "totp_code": os.environ.get("CAIRNWALL_TEST_TOTP", ""),
}))
PY
)"
  LOGIN_CODE="$(curl -k -s -c "$COOKIE_JAR" -o /dev/null -w '%{http_code}' \
    -H "Content-Type: application/json" -d "$LOGIN_PAYLOAD" "${BASE_URL}/api/v1/auth/login")"
  [[ "$LOGIN_CODE" == "200" ]] || fail "Login failed with HTTP ${LOGIN_CODE}"
  pass "POST /api/v1/auth/login"

  # Auth timeline timestamp regression check (no Invalid Date)
  TIMELINE_JSON="$(curl -k -fsS -b "$COOKIE_JAR" "${BASE_URL}/api/v1/agent/auth-timeline?limit=5")"
  python3 - <<PY "$TIMELINE_JSON"
import datetime, json, sys
d = json.loads(sys.argv[1])
for ev in d.get("events", []):
    ts = ev.get("timestamp", "")
    assert isinstance(ts, str) and ts, f"bad timestamp: {ts!r}"
    datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
PY
  pass "GET /api/v1/agent/auth-timeline (valid ISO timestamps)"

  # Configs & Presets (YARA, Rkhunter, ClamAV, AIDE)
  CFG_JSON="$(curl -k -fsS -b "$COOKIE_JAR" "${BASE_URL}/api/v1/scans/configs")"
  python3 - <<PY "$CFG_JSON"
import json, sys
d = json.loads(sys.argv[1])
for mod in ("yara", "rkhunter", "clamav", "aide"):
    assert mod in d, f"missing module {mod} in /api/v1/scans/configs"
    assert "presets" in d[mod], f"missing presets for {mod}"
PY
  pass "GET /api/v1/scans/configs (yara, rkhunter, clamav, aide)"

  # Priority sync check
  PRIO_CODE="$(curl -k -s -b "$COOKIE_JAR" -o /dev/null -w '%{http_code}' \
    -H "Content-Type: application/json" -d '{"resource_priority":"medium"}' \
    "${BASE_URL}/api/v1/jobs/yara/priority")"
  [[ "$PRIO_CODE" == "200" ]] || fail "POST /api/v1/jobs/yara/priority returned ${PRIO_CODE}"
  pass "POST /api/v1/jobs/yara/priority"

  # Safe Quarantine E2E fixture
  CREATED_QUAR_PATH="/tmp/cairnwall-test-quar-$(date +%s).txt"
  ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -i "$SSH_KEY" -p "$SSH_PORT" "${VM_USER}@127.0.0.1" \
    "echo 'cairnwall-safe-test-fixture' > '${CREATED_QUAR_PATH}'"

  Q_ADD_JSON="$(curl -k -fsS -b "$COOKIE_JAR" -H "Content-Type: application/json" \
    -d "{\"path\":\"${CREATED_QUAR_PATH}\",\"reason\":\"Automated test fixture\",\"source_tool\":\"yara\"}" \
    "${BASE_URL}/api/v1/quarantine")"
  CREATED_QUAR_ID="$(python3 - <<PY "$Q_ADD_JSON"
import json, sys
d = json.loads(sys.argv[1])
assert d.get("success") is True, f"quarantine failed: {d}"
print(d["id"])
PY
)"
  Q_LIST_JSON="$(curl -k -fsS -b "$COOKIE_JAR" "${BASE_URL}/api/v1/quarantine")"
  python3 - <<PY "$Q_LIST_JSON" "$CREATED_QUAR_ID"
import json, sys
d = json.loads(sys.argv[1])
qid = sys.argv[2]
matches = [i for i in d.get("items", []) if i.get("id") == qid]
assert matches, "quarantined fixture not found in list"
it = matches[0]
assert it.get("source_tool") == "yara", f"unexpected source_tool: {it}"
assert it.get("quarantined_at"), "missing quarantined_at"
assert it.get("sha256"), "missing sha256"
PY
  curl -k -fsS -b "$COOKIE_JAR" -H "Content-Type: application/json" \
    -d '{"allowlist":false}' "${BASE_URL}/api/v1/quarantine/${CREATED_QUAR_ID}/restore" >/dev/null
  pass "Safe Quarantine E2E (add -> verify tool/date/sha256 -> restore)"

  # Core read endpoints
  for ep in "/api/v1/firewall/config" "/api/v1/hardening" "/api/v1/findings" "/api/v1/alerts/channels" "/api/v1/audit?limit=5"; do
    CODE="$(curl -k -s -b "$COOKIE_JAR" -o /dev/null -w '%{http_code}' "${BASE_URL}${ep}")"
    [[ "$CODE" == "200" ]] || fail "GET ${ep} returned ${CODE}"
    pass "GET ${ep} (200 OK)"
  done

  if [[ "${CAIRNWALL_TEST_FULL_SCANS:-0}" == "1" || "${1:-}" == "--full-scans" ]]; then
    info "Running host Run Now checks via container -> agent.sock..."
    TOOLS_JSON="$(curl -k -fsS -b "$COOKIE_JAR" "${BASE_URL}/api/v1/agent/tools")"
    RUN_LIST="$(python3 - <<PY "$TOOLS_JSON"
import json, sys
d = json.loads(sys.argv[1])
installed = {t["id"] for t in d.get("tools", []) if t.get("installed")}
mods = ["port_audit"] + [m for m in ("yara", "rkhunter", "clamav", "aide", "lynis") if m in installed]
print(" ".join(mods))
PY
)"
    for mod in $RUN_LIST; do
      info "  Triggering Run Now for ${mod}..."
      RUN_RES="$(curl -k -fsS -b "$COOKIE_JAR" -H "Content-Type: application/json" \
        -d "{\"module\":\"${mod}\"}" "${BASE_URL}/api/v1/scans/run")"
      JOB_ID="$(python3 - <<PY "$RUN_RES"
import json, sys
print(json.loads(sys.argv[1])["job_id"])
PY
)"
      for _ in $(seq 1 60); do
        ACT="$(curl -k -fsS -b "$COOKIE_JAR" "${BASE_URL}/api/v1/scans/active")"
        STILL="$(python3 - <<PY "$ACT" "$JOB_ID"
import json, sys
jobs = json.loads(sys.argv[1]).get("jobs", [])
print("1" if any(j.get("job_id") == sys.argv[2] for j in jobs) else "0")
PY
)"
        [[ "$STILL" == "0" ]] && break
        sleep 2
      done
      RUNS_JSON="$(curl -k -fsS -b "$COOKIE_JAR" "${BASE_URL}/api/v1/scans/runs")"
      python3 - <<PY "$RUNS_JSON" "$JOB_ID" "$mod"
import json, sys
runs = json.loads(sys.argv[1]).get("runs", [])
jid, mod = sys.argv[2], sys.argv[3]
match = next((r for r in runs if r.get("id") == jid), None)
assert match is not None, f"Run {jid} for {mod} not found in history"
assert match.get("status") == "done", f"{mod} scan ended with status={match.get('status')}: {match.get('error_message')}"
PY
      pass "Run Now completed (status=done) over agent.sock: ${mod} (${JOB_ID:0:8})"
    done
  fi
fi

echo ""
echo -e "${GREEN}All ${PASS_COUNT} checks passed (${FAIL_COUNT} failed).${NC}"

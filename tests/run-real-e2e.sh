#!/usr/bin/env bash
# Repeatable Real E2E for Data Relay Link.
# Controller-driven bash/SSH (+ PowerShell remote for Windows when available).
# Does not change firewalls/DNS providers. Does not target the controller host.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${FRP_E2E_PROFILE:-baseline-linux}"
# shellcheck source=lib/require-release-target.sh
source "$ROOT/tests/lib/require-release-target.sh"
frp_require_release_target || exit 1
SERVER_ALIAS="$FRP_E2E_SERVER_ALIAS"
CLIENT_ALIAS="${FRP_E2E_CLIENT_ALIAS:-}"
SERVER_IP="$FRP_E2E_SERVER_IP"
PUBLIC_HOSTNAME="${FRP_E2E_PUBLIC_HOSTNAME:-}"
SSH_USER="${FRP_E2E_SSH_USER:-aella}"
TUNNEL_SSH_USER="${FRP_E2E_TUNNEL_SSH_USER:-}"
SSH_KEY="${FRP_E2E_SSH_KEY:-$HOME/.ssh/frp_e2e_ed25519}"
EXPECTED_SERVER_HOST="${FRP_E2E_SERVER_HOSTNAME:-}"
EXPECTED_CLIENT_HOST="${FRP_E2E_CLIENT_HOSTNAME:-}"
CONTROLLER_HOST="$(hostname 2>/dev/null || true)"
FORBIDDEN_HOST="${FRP_E2E_FORBIDDEN_HOSTNAME:-dev-dp-mirror}"
# Retired lab host — never a Real E2E / release-gate target.
EXCLUDED_SERVER_IP="${FRP_E2E_EXCLUDED_SERVER_IP:-221.139.249.112}"
EXCLUDED_SERVER_HOST="${FRP_E2E_EXCLUDED_SERVER_HOSTNAME:-dp-os-upgrade}"
CLIENT_LABEL="${FRP_E2E_CLIENT_LABEL:-}"
PLATFORM_KIND="${FRP_E2E_PLATFORM_KIND:-linux}"
SKIP_SERVER_INSTALL="${FRP_E2E_SKIP_SERVER_INSTALL:-0}"
SKIP_SERVER_PURGE="${FRP_E2E_SKIP_SERVER_PURGE:-0}"
RUN_ID="${FRP_E2E_RUN_ID:-${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}}"
OUT_DIR="${FRP_E2E_OUT_DIR:-${OUT_DIR:-$ROOT/e2e-reports/real-e2e-$RUN_ID}}"
HEAD_SHA="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
# Qualification uses the exact current candidate. No ancestor substitution.
# Server-local installer URLs are verified by the actual scenario.
INSTALLER_SHA="${FRP_E2E_INSTALLER_SHA:-$HEAD_SHA}"
if [[ "$INSTALLER_SHA" != "$HEAD_SHA" ]]; then
  echo "ERROR: installer override does not match current candidate" >&2
  exit 2
fi
SCENARIO="${FRP_E2E_SCENARIO:-full}"
STEP_TIMEOUT="${FRP_E2E_STEP_TIMEOUT:-240}"
REBOOT_TRIES="${FRP_E2E_REBOOT_TRIES:-36}"
REBOOT_DELAY="${FRP_E2E_REBOOT_DELAY:-5}"
EXT_TRIES="${FRP_E2E_EXT_TRIES:-12}"
EXT_DELAY="${FRP_E2E_EXT_DELAY:-5}"
BACKUP_REPEAT="${FRP_E2E_BACKUP_REPEAT:-1}"
CLIENT_REBOOT_REPEAT="${FRP_E2E_CLIENT_REBOOT_REPEAT:-1}"
SERVER_REBOOT_REPEAT="${FRP_E2E_SERVER_REBOOT_REPEAT:-1}"
# When 1, macOS/Windows full scenarios keep the enrolled client (no local uninstall / server release).
SKIP_UNINSTALL="${FRP_E2E_SKIP_UNINSTALL:-0}"
OVERALL_TIMEOUT="${FRP_E2E_OVERALL_TIMEOUT:-5400}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=3)
CLIENT_MID=""
CLIENT_MID_PREFIX=""
SSH_PUBLIC_PORT="6000"
ACCESS_HOST="$SERVER_IP"

apply_profile() {
  local configured row inv_profile inv_alias inv_hostname inv_user inv_kind
  configured="$(python3 "$ROOT/tools/e2e_host_inventory.py" configured)" || exit 2
  if [[ "$configured" == yes ]]; then
    row="$(python3 "$ROOT/tools/e2e_host_inventory.py" profile "$PROFILE")" || exit 2
    IFS=$'\t' read -r inv_profile inv_alias inv_hostname inv_user inv_kind <<<"$row"
    [[ "$inv_hostname" != "-" ]] || inv_hostname=""
    # Explicit overrides cannot silently redirect an assigned disposable profile.
    if [[ -n "$CLIENT_ALIAS" && "$CLIENT_ALIAS" != "$inv_alias" ]] ||
       [[ -n "$EXPECTED_CLIENT_HOST" && "$EXPECTED_CLIENT_HOST" != "$inv_hostname" ]] ||
       [[ -n "$TUNNEL_SSH_USER" && "$TUNNEL_SSH_USER" != "$inv_user" ]]; then
      echo "ERROR: client override conflicts with owner-assigned inventory profile" >&2; exit 2
    fi
    PROFILE="$inv_profile"; CLIENT_ALIAS="$inv_alias"; EXPECTED_CLIENT_HOST="$inv_hostname"
    TUNNEL_SSH_USER="$inv_user"; PLATFORM_KIND="$inv_kind"
    CLIENT_LABEL="${CLIENT_LABEL:-real-e2e-$PROFILE}"
    python3 "$ROOT/tools/e2e_host_inventory.py" allows-server "$SERVER_ALIAS" || exit 2
  else
  case "$PROFILE" in
    baseline-linux|linux|ubuntu)
      PROFILE=baseline-linux
      CLIENT_ALIAS="${CLIENT_ALIAS:-frp-e2e-client}"
      EXPECTED_CLIENT_HOST="${EXPECTED_CLIENT_HOST:-rickmodular}"
      TUNNEL_SSH_USER="${TUNNEL_SSH_USER:-aella}"
      CLIENT_LABEL="${CLIENT_LABEL:-real-e2e-linux}"
      PLATFORM_KIND=linux
      ;;
    amazon-linux-2023|al2023|aws)
      PROFILE=amazon-linux-2023
      CLIENT_ALIAS="${CLIENT_ALIAS:-frp-e2e-aws}"
      EXPECTED_CLIENT_HOST="${EXPECTED_CLIENT_HOST:-ip-10-0-19-146.ap-northeast-2.compute.internal}"
      TUNNEL_SSH_USER="${TUNNEL_SSH_USER:-ec2-user}"
      CLIENT_LABEL="${CLIENT_LABEL:-real-e2e-al2023}"
      PLATFORM_KIND=linux
      ;;
    rocky-linux-8.10|rocky8|rocky)
      PROFILE=rocky-linux-8.10
      CLIENT_ALIAS="${CLIENT_ALIAS:-frp-e2e-rocky8}"
      # Host identity and tunnel account come from the ssh inventory/env, not source.
      EXPECTED_CLIENT_HOST="${EXPECTED_CLIENT_HOST:-}"
      CLIENT_LABEL="${CLIENT_LABEL:-real-e2e-rocky8}"
      PLATFORM_KIND=linux
      ;;
    rocky-linux-9.4|rocky9)
      PROFILE=rocky-linux-9.4
      CLIENT_ALIAS="${CLIENT_ALIAS:-frp-e2e-rocky9}"
      # Host identity and tunnel account come from the ssh inventory/env, not source.
      EXPECTED_CLIENT_HOST="${EXPECTED_CLIENT_HOST:-}"
      CLIENT_LABEL="${CLIENT_LABEL:-real-e2e-rocky9}"
      PLATFORM_KIND=linux
      ;;
    ubuntu-24.04|ubuntu24)
      PROFILE=ubuntu-24.04
      CLIENT_ALIAS="${CLIENT_ALIAS:-frp-e2e-linux114}"
      EXPECTED_CLIENT_HOST="${EXPECTED_CLIENT_HOST:-frp-client}"
      TUNNEL_SSH_USER="${TUNNEL_SSH_USER:-aella}"
      CLIENT_LABEL="${CLIENT_LABEL:-real-e2e-ubuntu24}"
      PLATFORM_KIND=linux
      ;;
    macos|macos-arm64)
      PROFILE=macos-arm64
      CLIENT_ALIAS="${CLIENT_ALIAS:-frp-e2e-macos}"
      EXPECTED_CLIENT_HOST="${EXPECTED_CLIENT_HOST:-Leeui-MacBookAir.local}"
      TUNNEL_SSH_USER="${TUNNEL_SSH_USER:-leeruda}"
      CLIENT_LABEL="${CLIENT_LABEL:-real-e2e-macos}"
      PLATFORM_KIND=macos
      ;;
    windows|windows-10)
      PROFILE=windows-10
      CLIENT_ALIAS="${CLIENT_ALIAS:-frp-e2e-windows}"
      EXPECTED_CLIENT_HOST="${EXPECTED_CLIENT_HOST:-}"
      TUNNEL_SSH_USER="${TUNNEL_SSH_USER:-aella}"
      CLIENT_LABEL="${CLIENT_LABEL:-real-e2e-windows}"
      PLATFORM_KIND=windows
      ;;
    *)
      echo "unknown profile: $PROFILE" >&2
      exit 2
      ;;
  esac
  fi
  if [[ -z "$TUNNEL_SSH_USER" ]]; then
    TUNNEL_SSH_USER="$SSH_USER"
  fi
  if [[ -n "$PUBLIC_HOSTNAME" ]]; then
    ACCESS_HOST="$PUBLIC_HOSTNAME"
  else
    ACCESS_HOST="$SERVER_IP"
  fi
}

mkdir -p "$OUT_DIR"
SUMMARY="$OUT_DIR/summary.txt"
RESULTS="$OUT_DIR/results.tsv"
MATRIX_ROW="$OUT_DIR/matrix-row.tsv"
: >"$SUMMARY"
: >"$RESULTS"

FAILED=0
PASSED=0
SKIPPED=0
ABORTED=0
MATRIX_INSTALL=SKIP
MATRIX_ENROLL=SKIP
MATRIX_SERVICE=SKIP
MATRIX_REBOOT=SKIP
MATRIX_UNINSTALL=SKIP
MATRIX_DNS=SKIP

note() { printf '%s\n' "$*" | tee -a "$SUMMARY"; }

note "INSTALLER_SHA=$INSTALLER_SHA"

redact() {
  python3 - "$1" <<'PY' 2>/dev/null || true
import re, sys
from pathlib import Path
p = Path(sys.argv[1])
try:
    text = p.read_text(encoding="utf-8", errors="replace")
except Exception:
    raise SystemExit(0)
patterns = [
    (re.compile(r'(Enrollment Code\s*[:=]\s*)\S+', re.I), r'\1[REDACTED]'),
    (re.compile(r'(token(?:_ciphertext)?\s*[:=]\s*)\S+', re.I), r'\1[REDACTED]'),
    (re.compile(r'(mgmt_mac_key\s*[:=]\s*)\S+', re.I), r'\1[REDACTED]'),
    (re.compile(r'(FRP_ENROLLMENT_CODE=)\S+'), r'\1[REDACTED]'),
    (re.compile(r'(FRP_BOOTSTRAP_TICKET\s*=\s*)\S+', re.I), r'\1[REDACTED]'),
    (re.compile(r'bt1\.[0-9a-f]{16}\.[0-9a-f]{32,}', re.I), 'bt1.<redacted>'),
    (re.compile(r'zt1\.[A-Za-z0-9_-]{16,}', re.I), 'zt1.<redacted>'),
    (re.compile(r'(/i/)[^/?\s#]+', re.I), r'\1<redacted>'),
    (re.compile(r'(https://[^/\s]+/)[A-Za-z0-9_-]{8}(?=\|Out-String\))'), r'\1<redacted>'),
    (re.compile(r'(curl -fsSL )(\S+)'), r'\1[REDACTED_URL]'),
]
for rx, repl in patterns:
    text = rx.sub(repl, text)
p.write_text(text, encoding="utf-8")
PY
}

record() {
  local name="$1" status="$2" rc="$3" elapsed="$4"
  printf '%s\t%s\t%s\t%ss\n' "$name" "$status" "$rc" "$elapsed" >>"$RESULTS"
  note "STEP $name $status rc=$rc elapsed=${elapsed}s"
  case "$status" in
    PASS) PASSED=$((PASSED + 1)) ;;
    FAIL) FAILED=$((FAILED + 1)) ;;
    SKIP) SKIPPED=$((SKIPPED + 1)) ;;
    ABORT) ABORTED=$((ABORTED + 1)) ;;
  esac
}

ssh_cmd() {
  local alias="$1"; shift
  ssh "${SSH_OPTS[@]}" "$alias" "$@"
}

run_timed() {
  local name="$1" log="$2"; shift 2
  local start rc=0
  start="$(date +%s)"
  set +e
  timeout "$STEP_TIMEOUT" "$@" >"$log" 2>&1
  rc=$?
  set -uo pipefail
  local elapsed=$(( $(date +%s) - start ))
  redact "$log"
  if [[ "$rc" -eq 0 ]]; then
    record "$name" PASS "$rc" "$elapsed"
    return 0
  fi
  record "$name" FAIL "$rc" "$elapsed"
  note "FAIL_CMD=$name"
  return "$rc"
}

run_local() {
  local name="$1"; shift
  run_timed "$name" "$OUT_DIR/${name}.log" "$@"
}

run_server() {
  local name="$1"; shift
  run_timed "$name" "$OUT_DIR/${name}.log" ssh "${SSH_OPTS[@]}" "$SERVER_ALIAS" "$@"
}

run_client() {
  local name="$1"; shift
  run_timed "$name" "$OUT_DIR/${name}.log" ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" "$@"
}

run_client_confirm_yes() {
  local name="$1"; shift
  # Keep run_timed in the parent shell so PASS/FAIL counters remain authoritative
  # across independent phases. Feed confirmation through stdin rather than piping the
  # stateful accounting function into a Bash subshell.
  run_timed "$name" "$OUT_DIR/${name}.log" ssh -tt "${SSH_OPTS[@]}" "$CLIENT_ALIAS" "$@" <<< 'y'
}

wait_host() {
  local alias="$1" name="${2:-wait-$alias}" tries="${3:-$REBOOT_TRIES}" delay="${4:-$REBOOT_DELAY}"
  local i start rc=1
  start="$(date +%s)"
  for i in $(seq 1 "$tries"); do
    if ssh "${SSH_OPTS[@]}" "$alias" 'hostname' >/dev/null 2>&1; then
      rc=0
      break
    fi
    sleep "$delay"
  done
  local elapsed=$(( $(date +%s) - start ))
  if [[ "$rc" -eq 0 ]]; then
    record "$name" PASS 0 "$elapsed"
  else
    record "$name" FAIL 1 "$elapsed"
    note "FAIL reconnect $alias after ${tries}x${delay}s"
  fi
  return "$rc"
}

wait_external_ssh() {
  local name="${1:-wait-external-ssh}" tries="${2:-$EXT_TRIES}" delay="${3:-$EXT_DELAY}"
  local host="${4:-$ACCESS_HOST}" port="${5:-$SSH_PUBLIC_PORT}" user="${6:-$TUNNEL_SSH_USER}"
  local remote_cmd="${7:-}"
  local i start rc=1
  if [[ -z "$remote_cmd" ]]; then
    if [[ "$PLATFORM_KIND" == "windows" ]]; then
      remote_cmd='hostname'
    else
      remote_cmd='hostname && id -un'
    fi
  fi
  start="$(date +%s)"
  for i in $(seq 1 "$tries"); do
    if ssh "${SSH_OPTS[@]}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o IdentitiesOnly=yes -i "$SSH_KEY" -p "$port" "$user@$host" \
      "$remote_cmd" >"$OUT_DIR/${name}.log" 2>&1; then
      rc=0
      break
    fi
    sleep "$delay"
  done
  redact "$OUT_DIR/${name}.log"
  local elapsed=$(( $(date +%s) - start ))
  if [[ "$rc" -eq 0 ]]; then
    record "$name" PASS 0 "$elapsed"
  else
    record "$name" FAIL 1 "$elapsed"
  fi
  return "$rc"
}

assert_host_identity() {
  local alias="$1" expected="$2" role="$3"
  local got
  if ! got="$(ssh "${SSH_OPTS[@]}" "$alias" 'hostname' 2>"$OUT_DIR/identity-$role.err")"; then
    note "BLOCKED_MANAGEMENT_PATH: actual identity action failed on $alias"
    record "identity-$role" SKIP 2 0
    MATRIX_INSTALL=BLOCKED; MATRIX_ENROLL=BLOCKED; MATRIX_SERVICE=BLOCKED
    MATRIX_REBOOT=BLOCKED; MATRIX_UNINSTALL=BLOCKED; MATRIX_DNS=BLOCKED
    return 2
  fi
  # Windows OpenSSH terminates output with CRLF; a CR must never reach the compare.
  got="${got//$'\r'/}"
  note "$role hostname=$got expected=${expected:-<explicit target only>}"
  if [[ -n "$CONTROLLER_HOST" && "$got" == "$CONTROLLER_HOST" ]]; then
    note "ABORT: SSH target resolves to this E2E controller host $CONTROLLER_HOST"
    record "identity-$role" ABORT 2 0
    return 2
  fi
  if [[ "$got" == "$FORBIDDEN_HOST" ]]; then
    note "ABORT: SSH target is forbidden controller host $FORBIDDEN_HOST"
    record "identity-$role" ABORT 2 0
    return 2
  fi
  if [[ -n "$EXCLUDED_SERVER_HOST" && "$got" == "$EXCLUDED_SERVER_HOST" ]]; then
    note "ABORT: $role host $got is excluded from Real E2E (retired lab)"
    record "identity-$role" ABORT 2 0
    return 2
  fi
  if [[ -n "$expected" && "$got" != "$expected" ]]; then
    note "ABORT: unexpected $role identity got=$got expected=$expected"
    record "identity-$role" ABORT 2 0
    return 2
  fi
  record "identity-$role" PASS 0 0
}

python_remote() {
  local alias="$1" name="$2"
  local start rc=0
  start="$(date +%s)"
  set +e
  timeout "$STEP_TIMEOUT" ssh "${SSH_OPTS[@]}" "$alias" 'sudo python3 /dev/stdin' \
    >"$OUT_DIR/${name}.log" 2>&1
  rc=$?
  set -uo pipefail
  local elapsed=$(( $(date +%s) - start ))
  redact "$OUT_DIR/${name}.log"
  if [[ "$rc" -eq 0 ]]; then
    record "$name" PASS "$rc" "$elapsed"
  else
    record "$name" FAIL "$rc" "$elapsed"
  fi
  return "$rc"
}

discover_client_identity() {
  local start rc=0
  start="$(date +%s)"
  set +e
  CLIENT_MID="$(ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" \
    'sudo python3 -c "import json; print(json.load(open(\"/etc/frp/client-state.json\"))[\"machine_id\"])"' 2>"$OUT_DIR/discover-mid.err")"
  rc=$?
  if [[ "$rc" -eq 0 && -n "$CLIENT_MID" ]]; then
    CLIENT_MID_PREFIX="${CLIENT_MID:0:8}"
    SSH_PUBLIC_PORT="$(ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" \
      'sudo python3 -c "import json; d=json.load(open(\"/etc/frp/client-state.json\")); s=(d.get(\"services\") or {}).get(\"rs-ssh\") or (d.get(\"services\") or {}).get(\"ssh\") or {}; print(s.get(\"remote_port\") or \"\")"' \
      2>>"$OUT_DIR/discover-mid.err")"
    rc=$?
  fi
  set -uo pipefail
  local elapsed=$(( $(date +%s) - start ))
  if [[ "$rc" -ne 0 || -z "$CLIENT_MID" || -z "$SSH_PUBLIC_PORT" ]]; then
    record discover-client-identity FAIL 1 "$elapsed"
    note "CLIENT_MID='$CLIENT_MID' SSH_PUBLIC_PORT='$SSH_PUBLIC_PORT'"
    return 1
  fi
  note "CLIENT_MID=$CLIENT_MID"
  note "CLIENT_MID_PREFIX=$CLIENT_MID_PREFIX"
  note "SSH_PUBLIC_PORT=$SSH_PUBLIC_PORT"
  note "ACCESS_HOST=$ACCESS_HOST"
  printf '%s\n' "$CLIENT_MID" >"$OUT_DIR/client-mid.txt"
  printf '%s\n' "$SSH_PUBLIC_PORT" >"$OUT_DIR/ssh-public-port.txt"
  printf '%s\n' "$TUNNEL_SSH_USER" >"$OUT_DIR/ssh-user.txt"
  printf '%s\n' "$CLIENT_ALIAS" >"$OUT_DIR/client-alias.txt"
  record discover-client-identity PASS 0 "$elapsed"
}

write_matrix_row() {
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$PROFILE" "$MATRIX_INSTALL" "$MATRIX_ENROLL" "$MATRIX_SERVICE" \
    "$MATRIX_REBOOT" "$MATRIX_UNINSTALL" "$MATRIX_DNS" >"$MATRIX_ROW"
  note "MATRIX_ROW $PROFILE install=$MATRIX_INSTALL enroll=$MATRIX_ENROLL service=$MATRIX_SERVICE reboot=$MATRIX_REBOOT uninstall=$MATRIX_UNINSTALL dns=$MATRIX_DNS"
}

fail_stop() {
  if [[ "$PHASE_SCOPED" == 1 ]]; then
    return 1
  fi
  finish 1
}

# Stop only the actual dependent chain, not every independent phase.
PHASE_SCOPED=0
run_profile_phase() {
  local label="$1" field="$2" fn="$3" rc
  note "PHASE_START=$label"
  PHASE_SCOPED=1
  "$fn"; rc=$?
  PHASE_SCOPED=0
  if [[ "$rc" -ne 0 ]]; then
    [[ -z "$field" ]] || printf -v "$field" '%s' FAIL
    note "PHASE_FAIL=$label rc=$rc"
    return 1
  fi
  note "PHASE_COMPLETE=$label"
  return 0
}

cleanup_http_fixture() {
  if [[ "${HTTP_FIXTURE_STARTED:-0}" == 1 ]]; then
    # Only the PIDs and native fixture directory created by this scenario.
    # A failed teardown remains a concrete failure, not a fabricated PASS.
    run_client fixture-cleanup "set -e; d='$HTTP_FIXTURE_DIR'; if [ -f \"\$d/tls/tls.pid\" ]; then sudo kill \$(cat \"\$d/tls/tls.pid\") 2>/dev/null || true; sleep 1; fi; for f in \"\$d\"/*.pid; do [ -f \"\$f\" ] || continue; p=\$(cat \"\$f\"); case \"\$p\" in *[!0-9]*|'') exit 1;; esac; if kill -0 \"\$p\" 2>/dev/null; then ps -p \"\$p\" -o args= | grep -F -- \"\$d/\" >/dev/null || exit 1; kill \"\$p\"; for i in 1 2 3 4 5; do kill -0 \"\$p\" 2>/dev/null || break; sleep 1; done; if kill -0 \"\$p\" 2>/dev/null; then ps -p \"\$p\" -o stat= | grep -q '^Z' || exit 1; fi; fi; done; rm -rf -- \"\$d\"; test ! -e \"\$d\"" || return 1
    HTTP_FIXTURE_STARTED=0
  fi
  return 0
}

finish() {
  local rc="${1:-0}"
  cleanup_http_fixture || rc=1
  write_matrix_row
  note "PASSED=$PASSED FAILED=$FAILED SKIPPED=$SKIPPED ABORTED=$ABORTED"
  if [[ "$FAILED" -gt 0 || "$ABORTED" -gt 0 ]]; then
    note "FINAL=FAIL"
    rc=1
  elif [[ "$MATRIX_INSTALL" == BLOCKED || "$MATRIX_ENROLL" == BLOCKED || "$MATRIX_SERVICE" == BLOCKED || "$MATRIX_REBOOT" == BLOCKED || "$MATRIX_UNINSTALL" == BLOCKED || "$MATRIX_DNS" == BLOCKED ]]; then
    note "FINAL=BLOCKED"
    rc=2
  elif [[ "$rc" -ne 0 ]]; then
    note "FINAL=FAIL"
  else
    note "FINAL=PASS"
  fi
  exit "$rc"
}

server_install_env() {
  local env=(
    "FRP_PUBLIC_IP=$SERVER_IP"
    "FRP_INTERNAL_IP=$SERVER_IP"
    "FRP_DEPLOYMENT_MODE=${FRP_E2E_DEPLOYMENT_MODE:-direct}"
    "FRP_PORT_START=6000"
    "FRP_PORT_END=6098"
    "FRP_CLIENT_INSTALLER_URL=https://raw.githubusercontent.com/datarelay-labs/datarelay-link/${INSTALLER_SHA:-$HEAD_SHA}/dist/bootstrap-client.sh"
  )
  if [[ "${FRP_E2E_DEPLOYMENT_MODE:-direct}" == single443 ]]; then
    # single443 owns shared TCP/443 with the project frontend; control and allocator
    # ports come from the installer defaults, and the mode switch is explicit.
    env+=("FRP_CONFIRM_MODE_SWITCH=yes")
  else
    env+=("FRP_CONTROL_PUBLIC_PORT=443" "FRP_CONTROL_LISTEN_PORT=443"
      "FRP_ALLOCATOR_PUBLIC_PORT=6099" "FRP_ALLOCATOR_LISTEN_PORT=6099"
      "FRP_ALLOCATOR_PUBLIC_URL=https://$SERVER_IP:6099/enroll")
  fi
  if [[ -n "$PUBLIC_HOSTNAME" ]]; then
    env+=("FRP_PUBLIC_HOSTNAME=$PUBLIC_HOSTNAME")
  fi
  printf '%s ' "${env[@]}"
}

create_zero_touch() {
  local out="$1" cmd_out="$2" name="$3" note_text="$4"
  local start rc=0 payload platform_choice=1
  start="$(date +%s)"
  set +e
  # Public guided Zero-Touch onboarding:
  #   set enrollment zero-touch → platform → name → note → customer proxy (blank = Direct) → SSH only → port
  # Platform: 1=Linux, 3=macOS (same bash installer path).
  case "$PLATFORM_KIND" in
    macos) platform_choice=3 ;;
    *) platform_choice=1 ;;
  esac
  # Guided create under sudo use_pty cannot consume a pipe. Deliver answers via
  # FRP_CTL_TEST_INPUT using base64 so remote /bin/sh does not mangle newlines.
  payload="$(printf '%s\n' "$platform_choice" "$CLIENT_LABEL" "$note_text" '' '1' '22' | base64 -w0 2>/dev/null || printf '%s\n' "$platform_choice" "$CLIENT_LABEL" "$note_text" '' '1' '22' | base64)"
  ssh "${SSH_OPTS[@]}" "$SERVER_ALIAS" \
    "sudo env FRP_CTL_TEST_INPUT=\"\$(printf '%s' '$payload' | base64 -d)\" /usr/local/bin/drlink set enrollment zero-touch" \
    >"$out" 2>&1
  rc=$?
  set -uo pipefail
  if [[ "$rc" -eq 0 ]]; then
    python3 - "$out" "$cmd_out" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
# Only the fixed owner-approved entry fields.
commands = [line for line in text.splitlines()
            if re.fullmatch(r"curl -kfsS https://[^/\s]+/[A-Za-z0-9_-]{8}\|sudo bash",line)]
if len(commands) != 1:
    raise SystemExit("missing or ambiguous current Zero-Touch command")
open(sys.argv[2], "w", encoding="utf-8").write(commands[0] + "\n")
PY
    rc=$?
  fi
  # Guard against mangled guided answers (seen when TEST_INPUT newlines were lost).
  if [[ "$rc" -eq 0 ]] && grep -qE 'Managed Host name[[:space:]]*:[[:space:]]*1$|SSH port[[:space:]]*:[[:space:]]*1$' "$out"; then
    echo "ERROR: zero-touch guided answers look mangled (client name/port became 1)" >>"$out"
    rc=1
  fi
  redact "$out"
  record "$name" "$([[ $rc -eq 0 ]] && echo PASS || echo FAIL)" "$rc" "$(( $(date +%s) - start ))"
  return "$rc"
}

create_zero_touch_windows() {
  local out="$1" enc_out="$2" name="$3" note_text="$4" service="${5:-ssh}"
  local start rc=0 payload
  start="$(date +%s)"
  set +e
  # Windows Zero-Touch SSH: set enrollment zero-touch → Windows → name → note → customer proxy (blank = Direct) → SSH only → port
  case "$service" in
    ssh) payload="$(printf '%s\n' '2' "$CLIENT_LABEL" "$note_text" '' '2' '22' | base64 -w0 2>/dev/null || printf '%s\n' '2' "$CLIENT_LABEL" "$note_text" '' '2' '22' | base64)" ;;
    rdp) payload="$(printf '%s\n' '2' "$CLIENT_LABEL" "$note_text" '' '1' '3389' 'yes' | base64 -w0 2>/dev/null || printf '%s\n' '2' "$CLIENT_LABEL" "$note_text" '' '1' '3389' 'yes' | base64)" ;;
    *) return 2 ;;
  esac
  ssh "${SSH_OPTS[@]}" "$SERVER_ALIAS" \
    "sudo env FRP_CTL_TEST_INPUT=\"\$(printf '%s' '$payload' | base64 -d)\" /usr/local/bin/drlink set enrollment zero-touch" \
    >"$out" 2>&1
  rc=$?
  set -uo pipefail
  if [[ "$rc" -eq 0 ]]; then
    # Shared, unit-tested parser (tests/test-real-e2e-windows-command-parse.py):
    # accepts the fixed PowerShell entry command.
    python3 "$ROOT/tests/lib/real_e2e_windows_command.py" "$out" "$enc_out"
    rc=$?
  fi
  if [[ "$rc" -eq 0 ]] && grep -qE 'Managed Host name[[:space:]]*:[[:space:]]*1$|SSH port[[:space:]]*:[[:space:]]*1$' "$out"; then
    echo "ERROR: zero-touch guided answers look mangled (client name/port became 1)" >>"$out"
    rc=1
  fi
  redact "$out"
  record "$name" "$([[ $rc -eq 0 ]] && echo PASS || echo FAIL)" "$rc" "$(( $(date +%s) - start ))"
  return "$rc"
}

discover_client_identity_windows() {
  local start rc=0
  start="$(date +%s)"
  set +e
  CLIENT_MID="$(ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" \
    "powershell.exe -NoProfile -Command \"\$j=Get-Content 'C:\\ProgramData\\drlink\\state\\client-state.json' -Raw | ConvertFrom-Json; Write-Output ([string]\$j.machine_id)\"" \
    2>"$OUT_DIR/discover-mid.err" | tr -d '\r' | tr -d '\n')"
  rc=$?
  if [[ "$rc" -eq 0 && -n "$CLIENT_MID" ]]; then
    CLIENT_MID_PREFIX="${CLIENT_MID:0:8}"
    SSH_PUBLIC_PORT="$(ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" \
      "powershell.exe -NoProfile -Command \"\$j=Get-Content 'C:\\ProgramData\\drlink\\state\\client-state.json' -Raw | ConvertFrom-Json; \$s=\$j.services.'rs-ssh'; if (-not \$s) { \$s=\$j.services.ssh }; Write-Output ([string]\$s.remote_port)\"" \
      2>>"$OUT_DIR/discover-mid.err" | tr -d '\r' | tr -d '\n')"
    rc=$?
  fi
  set -uo pipefail
  local elapsed=$(( $(date +%s) - start ))
  if [[ "$rc" -ne 0 || -z "$CLIENT_MID" || -z "$SSH_PUBLIC_PORT" ]]; then
    record discover-client-identity FAIL 1 "$elapsed"
    note "CLIENT_MID='$CLIENT_MID' SSH_PUBLIC_PORT='$SSH_PUBLIC_PORT'"
    return 1
  fi
  note "CLIENT_MID=$CLIENT_MID"
  note "CLIENT_MID_PREFIX=$CLIENT_MID_PREFIX"
  note "SSH_PUBLIC_PORT=$SSH_PUBLIC_PORT"
  note "ACCESS_HOST=$ACCESS_HOST"
  printf '%s\n' "$CLIENT_MID" >"$OUT_DIR/client-mid.txt"
  printf '%s\n' "$SSH_PUBLIC_PORT" >"$OUT_DIR/ssh-public-port.txt"
  printf '%s\n' "$TUNNEL_SSH_USER" >"$OUT_DIR/ssh-user.txt"
  printf '%s\n' "$CLIENT_ALIAS" >"$OUT_DIR/client-alias.txt"
  record discover-client-identity PASS 0 "$elapsed"
}

discover_client_identity_macos() {
  local start rc=0
  local state_json='/Library/Application Support/drlink/client-state.json'
  start="$(date +%s)"
  set +e
  CLIENT_MID="$(ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" \
    "sudo python3 -c \"import json; print(json.load(open('$state_json'))['machine_id'])\"" \
    2>"$OUT_DIR/discover-mid.err" | tr -d '\r' | tr -d '\n')"
  rc=$?
  if [[ "$rc" -eq 0 && -n "$CLIENT_MID" ]]; then
    CLIENT_MID_PREFIX="${CLIENT_MID:0:8}"
    SSH_PUBLIC_PORT="$(ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" \
      "sudo python3 -c \"import json; d=json.load(open('$state_json')); s=d.get('services') or {}; print((s.get('rs-ssh') or s.get('ssh') or {}).get('remote_port') or '')\"" \
      2>>"$OUT_DIR/discover-mid.err" | tr -d '\r' | tr -d '\n')"
    rc=$?
  fi
  set -uo pipefail
  local elapsed=$(( $(date +%s) - start ))
  if [[ "$rc" -ne 0 || -z "$CLIENT_MID" || -z "$SSH_PUBLIC_PORT" ]]; then
    record discover-client-identity FAIL 1 "$elapsed"
    note "CLIENT_MID='$CLIENT_MID' SSH_PUBLIC_PORT='$SSH_PUBLIC_PORT'"
    return 1
  fi
  note "CLIENT_MID=$CLIENT_MID"
  note "CLIENT_MID_PREFIX=$CLIENT_MID_PREFIX"
  note "SSH_PUBLIC_PORT=$SSH_PUBLIC_PORT"
  note "ACCESS_HOST=$ACCESS_HOST"
  printf '%s\n' "$CLIENT_MID" >"$OUT_DIR/client-mid.txt"
  printf '%s\n' "$SSH_PUBLIC_PORT" >"$OUT_DIR/ssh-public-port.txt"
  printf '%s\n' "$TUNNEL_SSH_USER" >"$OUT_DIR/ssh-user.txt"
  printf '%s\n' "$CLIENT_ALIAS" >"$OUT_DIR/client-alias.txt"
  record discover-client-identity PASS 0 "$elapsed"
}

verify_qualified_installer_urls() {
  # Installed candidate must provide both Server-local OS artifacts; no overrides.
  run_server qualified-installer-sources "sudo /usr/local/bin/drlink system status | tee /dev/stderr | grep -q '/artifacts/agent/bootstrap-client.sh' && sudo /usr/local/bin/drlink system status | grep -q '/artifacts/agent/bootstrap-client.ps1'"
}

windows_uninstall_release() {
  run_client 52-client-uninstall "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"foreach(\$i in 1..36){ \$o = (& 'C:\\ProgramData\\drlink\\tools\\drlink.cmd' system uninstall --yes 2>&1 | Out-String); Write-Output \$o; if(\$o -notmatch 'already running'){ break }; Start-Sleep 10 }; 1..30 | ForEach-Object { if (Test-Path 'C:\\ProgramData\\drlink') { Start-Sleep 1 } }; if (Test-Path 'C:\\ProgramData\\drlink') { exit 1 }; Write-Output UNINSTALL_OK\"" || { fail_stop; return 1; }
  # Local uninstall preserves server reservations by design; release so matrix fleet
  # DNS does not probe a dead Windows proxy after the profile completes.
  run_server 53-release-client "printf 'y\n' | sudo /usr/local/bin/drlink unset managed-host '$CLIENT_MID_PREFIX'" || { fail_stop; return 1; }
  return 0
}

# Explicit RDP readiness scenario, not the authenticated login gate.
# Never disable RDP, reset an Agent, replace the Server or reboot.
scenario_windows_rdp_ready() {
  umask 077
  local expected_source expected_digest version digest enc state_enc rc port
  expected_source="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["source_head"])' "$ROOT/release-manifest.json")" || return 2
  expected_digest="$(sha256sum "$ROOT/dist/bootstrap-client.ps1" | awk '{print $1}')" || return 2
  [[ "$expected_source" =~ ^[0-9a-f]{40}$ && "$expected_digest" =~ ^[0-9a-f]{64}$ ]] || return 2
  version="$(ssh_cmd "$SERVER_ALIAS" 'sudo /usr/local/bin/drlink system version')" || return 2
  printf '%s\n' "$version" >"$OUT_DIR/rdp-server-version.log"
  if ! grep -Fxq "Source HEAD: $expected_source" <<<"$version"; then
    note "BLOCKED_RDP_CANDIDATE: installed Server source differs from $expected_source"
    record rdp-exact-server SKIP 2 0
    MATRIX_INSTALL=BLOCKED
    return 2
  fi
  digest="$(ssh_cmd "$SERVER_ALIAS" 'sudo sha256sum /usr/local/share/drlink/artifacts/agent/bootstrap-client.ps1' | awk '{print $1}')" || return 2
  if [[ "$digest" != "$expected_digest" ]]; then
    note "BLOCKED_RDP_ARTIFACT: installed Windows bootstrap digest differs"
    record rdp-exact-server SKIP 2 0
    MATRIX_INSTALL=BLOCKED
    return 2
  fi
  record rdp-exact-server PASS 0 0
  # A retained, published test relay requires an explicitly selected
  # disposable Windows host and operator acceptance of keeping the fixture.
  if [[ "$SKIP_UNINSTALL" != 1 ]]; then
    note "BLOCKED_RDP_FIXTURE: set FRP_E2E_SKIP_UNINSTALL=1 for the assigned idle test host; authenticate and clean up afterward"
    MATRIX_INSTALL=BLOCKED
    return 2
  fi
  state_enc="$(python3 "$ROOT/tests/lib/real_e2e_windows_command.py" --encode-file "$ROOT/tests/lib/real_e2e_windows_rdp_state.ps1")" || return 2
  run_client rdp-baseline "powershell.exe -NoProfile -NonInteractive -EncodedCommand $state_enc" || return 1
  if ! python3 "$ROOT/tests/lib/real_e2e_windows_rdp.py" baseline "$OUT_DIR/rdp-baseline.log"
  then
    note "BLOCKED_RDP_FIXTURE: baseline does not admit clean disabled-host enrollment"
    record rdp-baseline-admission SKIP 2 0
    MATRIX_INSTALL=BLOCKED
    return 2
  fi
  record rdp-baseline-admission PASS 0 0
  verify_qualified_installer_urls || return 1
  create_zero_touch_windows "$OUT_DIR/rdp-zero-touch-create.log" "$OUT_DIR/rdp-zero-touch.enc" rdp-zero-touch-create "automated-rdp-readiness-$RUN_ID" rdp || return 1
  enc="$(tr -d '\n\r' <"$OUT_DIR/rdp-zero-touch.enc")"
  run_client rdp-zero-touch-run "powershell.exe -NoProfile -NonInteractive -EncodedCommand $enc"
  rc=$?
  unset enc
  rm -f -- "$OUT_DIR/rdp-zero-touch.enc"
  [[ "$rc" == 0 ]] || return 1
  run_client rdp-after "powershell.exe -NoProfile -NonInteractive -EncodedCommand $state_enc" || return 1
  port="$(python3 "$ROOT/tests/lib/real_e2e_windows_rdp.py" after "$OUT_DIR/rdp-baseline.log" "$OUT_DIR/rdp-after.log")" || { record rdp-host-readiness FAIL 1 0; return 1; }
  record rdp-host-readiness PASS 0 0
  run_client rdp-agent-version 'powershell.exe -NoProfile -NonInteractive -Command "& C:\ProgramData\drlink\tools\drlink.cmd system version"' || return 1
  if ! tr -d '\r' <"$OUT_DIR/rdp-agent-version.log" | grep -Fxqi "Source HEAD: $expected_source"; then
    record rdp-agent-source FAIL 1 0
    return 1
  fi
  record rdp-agent-source PASS 0 0
  MATRIX_INSTALL=PASS
  MATRIX_ENROLL=PASS
  run_local rdp-relay-negotiation python3 "$ROOT/tests/lib/real_e2e_windows_rdp.py" "$ACCESS_HOST" "$port" || return 1
  note "RDP_RELAY_NEGOTIATION=PASS endpoint=$ACCESS_HOST:$port"
  note "RDP_AUTHENTICATED_LOGIN=NOT_RUN; requires existing authorized Windows account and actual RDP client"
  note "RDP_REBOOT_UPDATE=NOT_RUN"
  MATRIX_SERVICE=BLOCKED
  note "RDP_READY_FOR_AUTHENTICATED_TEST; keep only this assigned fixture until login/cleanup"
  return 2
}

scenario_windows_full() {
  # Minimal Real E2E for Windows client: enroll + published SSH + uninstall.
  # Full Linux service/reboot/backup matrix is not portable to Windows OpenSSH/cmd.
  run_server 01-server-before "hostname; cat /etc/os-release; uname -a; sudo systemctl --no-pager --full status drlink-server 2>/dev/null || true; sudo /usr/local/bin/drlink show status 2>/dev/null || true" || { fail_stop; return 1; }
  run_client 02-client-before 'powershell.exe -NoProfile -Command "$env:COMPUTERNAME; $PSVersionTable.PSVersion.ToString(); ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"' || { fail_stop; return 1; }

  verify_qualified_installer_urls || { fail_stop; return 1; }

  local probe_enc
  probe_enc="$(python3 "$ROOT/tests/lib/real_e2e_windows_command.py" --encode-file "$ROOT/tests/lib/real_e2e_windows_preinstall_probe.ps1")" || { fail_stop; return 1; }
  run_client 04-client-uninstall "powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand $probe_enc" || { fail_stop; return 1; }
  record 03-server-purge SKIP 0 0
  record 05-server-install SKIP 0 0
  MATRIX_INSTALL=PASS

  create_zero_touch_windows "$OUT_DIR/07-zero-touch-create.log" "$OUT_DIR/07-zero-touch.enc" 07-zero-touch-create "automated-real-e2e-$PROFILE" || { fail_stop; return 1; }
  local enc
  enc="$(tr -d '\n\r' <"$OUT_DIR/07-zero-touch.enc")"
  run_client 08-zero-touch-run "powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand $enc" || { fail_stop; return 1; }
  redact "$OUT_DIR/08-zero-touch-run.log"
  discover_client_identity_windows || { fail_stop; return 1; }
  run_server 09-server-enrollment "sudo /usr/local/bin/drlink show managed-hosts; echo ====; sudo /usr/local/bin/drlink show managed-host '$CLIENT_MID_PREFIX'" || { fail_stop; return 1; }
  wait_external_ssh 09b-external-ssh || { fail_stop; return 1; }
  MATRIX_ENROLL=PASS

  run_client 10-client-info "powershell.exe -NoProfile -Command \"& 'C:\\ProgramData\\drlink\\tools\\drlink.cmd' show status\"" || { fail_stop; return 1; }
  run_server 11-remote-service-inventory "sudo /usr/local/bin/drlink show managed-host '$CLIENT_MID_PREFIX' remote-services | tee /tmp/windows-e2e-remote-services.txt; grep -qi 'ssh' /tmp/windows-e2e-remote-services.txt; grep -Eq 'ssh.*[0-9]+|[0-9]+.*(HEALTHY|DEGRADED|DISABLED)' /tmp/windows-e2e-remote-services.txt" || { fail_stop; return 1; }
  MATRIX_SERVICE=PASS
  MATRIX_REBOOT=SKIP
  MATRIX_DNS=SKIP

  if [[ "$SKIP_UNINSTALL" == "1" ]]; then
    note "SKIP_UNINSTALL=1 keeping Windows client enrolled for live fleet"
    record 52-client-uninstall SKIP 0 0
    MATRIX_UNINSTALL=SKIP
    return 0
  fi
  windows_uninstall_release || return 1
  MATRIX_UNINSTALL=PASS
}

# Windows recovery: the enrolled Agent must survive its own process being killed, its
# autostart task being restarted, a Server restart and a full OS reboot, with the
# published SSH endpoint answering again after each. The reverse test tunnel
# (FRPE2EReverseSSH) is owned by the host and is never touched.
WIN_RECOVER_REBOOT_TIMEOUT="${FRP_E2E_WIN_REBOOT_TIMEOUT:-900}"

# The recovery script is too long for one Windows command line once encoded, so it is
# streamed to the host's temp directory and run with -File.
WIN_REC_REMOTE='%TEMP%\drlink-e2e-recovery.ps1'

win_ps_upload() {
  # A just-rebooted host can accept the connection and then never deliver stdin EOF; a bounded
  # call lets the caller retry instead of hanging the whole scenario.
  timeout 90 ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" 'powershell.exe -NoProfile -NonInteractive -Command "[IO.File]::WriteAllText($env:TEMP + \"\drlink-e2e-recovery.ps1\", [Console]::In.ReadToEnd())"' \
    <"$ROOT/tests/lib/real_e2e_windows_recovery.ps1"
}

win_ps() {
  local label="$1" action="$2"
  win_ps_upload >"$OUT_DIR/$label-upload.log" 2>&1 || { record "$label" FAIL 1 0; note "FAIL_CMD=$label upload"; return 1; }
  run_client "$label" "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $WIN_REC_REMOTE -Action $action"
}

win_ps_raw() {
  local label="$1" action="$2"
  win_ps_upload >/dev/null 2>&1 || return 1
  timeout 120 ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $WIN_REC_REMOTE -Action $action" 2>/dev/null | tr -d '\r'
}

windows_reboot_cycle() {
  local before after start now ok=0
  win_ps winrec-r4-boot-before boot-id || return 1
  before="$(grep -ao 'BOOT_ID=[0-9T:.+-]*' "$OUT_DIR/winrec-r4-boot-before.log" | head -1)"
  [[ -n "$before" ]] || { record winrec-r4-boot-before-parse FAIL 1 0; return 1; }
  win_ps winrec-r4-reboot reboot || return 1
  start="$(date +%s)"
  sleep 20
  while :; do
    if ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" hostname >/dev/null 2>&1; then
      after="$(win_ps_raw winrec-r4-boot-poll boot-id | grep -ao 'BOOT_ID=[0-9T:.+-]*' | head -1)"
      if [[ -n "$after" && "$after" != "$before" ]]; then ok=1; break; fi
    fi
    now="$(date +%s)"
    (( now - start >= WIN_RECOVER_REBOOT_TIMEOUT )) && break
    sleep 10
  done
  now="$(date +%s)"
  if (( ok )); then
    record winrec-r4-host-back-new-boot PASS 0 "$((now - start))"
  else
    record winrec-r4-host-back-new-boot FAIL 1 "$((now - start))"
    note "WINDOWS_REBOOT_RECOVERY=FAIL host did not return with a new boot id within ${WIN_RECOVER_REBOOT_TIMEOUT}s"
    return 1
  fi
  # the Agent must come back by itself (autostart/lifecycle); no manual start
  start="$(date +%s)"; ok=0
  while :; do
    if win_ps_raw winrec-r4-state-poll state | grep -aq WINDOWS_AGENT_STATE_OK; then ok=1; break; fi
    now="$(date +%s)"
    (( now - start >= 300 )) && break
    sleep 10
  done
  now="$(date +%s)"
  if (( ok )); then record winrec-r4-agent-recovered PASS 0 "$((now - start))"
  else record winrec-r4-agent-recovered FAIL 1 "$((now - start))"; return 1; fi
  wait_external_ssh winrec-r4-external-ssh 60 5 || return 1
  return 0
}

scenario_windows_recovery() {
  local keep="$SKIP_UNINSTALL" WINDOWS_SUPERVISION=PASS
  # A previous run that kept the client enrolled leaves a Server reservation; a local
  # uninstall keeps it by design and the next bootstrap ticket is refused. Release only the
  # reservation named for this profile.
  run_server winrec-pre-release "id=\$(sudo /usr/local/bin/drlink show managed-hosts | awk '\$2==\"real-e2e-$PROFILE\"{print \$1}'); if [ -n \"\$id\" ]; then printf 'y\\n' | sudo /usr/local/bin/drlink unset managed-host \"\$id\"; else echo NO_PREVIOUS_RESERVATION; fi" || { fail_stop; return 1; }
  SKIP_UNINSTALL=1
  scenario_windows_full || { SKIP_UNINSTALL="$keep"; return 1; }
  SKIP_UNINSTALL="$keep"
  # Right after install/enroll the Agent may still be applying the first published configuration
  # (a deliberate frpc restart ~30 s later). Let it settle before the recorded state check; the
  # check itself stays strict.
  for _settle in $(seq 1 24); do
    win_ps_raw winrec-00-settle-poll state | grep -aq WINDOWS_AGENT_STATE_OK && break
    sleep 5
  done
  win_ps winrec-00-state state || { fail_stop; return 1; }
  wait_external_ssh winrec-00-external-ssh || { fail_stop; return 1; }

  # r1: Agent process killed (not paused). The lifecycle worker supervises frpc and must
  # restart it without manual action; a missing respawn is a FAIL.
  win_ps winrec-r1-kill-agent kill-agent || { fail_stop; return 1; }
  grep -aq AGENT_RESPAWNED_BY_SUPERVISOR "$OUT_DIR/winrec-r1-kill-agent.log" || { fail_stop; return 1; }
  note "WINDOWS_AGENT_PROCESS_SUPERVISION=PASS killed Agent respawned without manual action"
  wait_external_ssh winrec-r1-external-ssh 40 3 || { fail_stop; return 1; }
  win_ps winrec-r1-state state || { fail_stop; return 1; }

  # r2: Agent (re)started through its autostart task
  win_ps winrec-r2-restart-task restart-task || { fail_stop; return 1; }
  wait_external_ssh winrec-r2-external-ssh 40 3 || { fail_stop; return 1; }
  win_ps winrec-r2-state state || { fail_stop; return 1; }

  # r3: Server restart -> the Agent reconnects and the endpoint answers again
  run_server winrec-r3-server-restart "sudo systemctl restart drlink-server && sleep 2 && systemctl is-active drlink-server" || { fail_stop; return 1; }
  wait_external_ssh winrec-r3-external-ssh 60 3 || { fail_stop; return 1; }
  win_ps winrec-r3-state state || { fail_stop; return 1; }

  # r4: full OS reboot. Opt-in only: the host's own reverse test tunnel must come back too,
  # so a reboot is requested explicitly with FRP_E2E_WIN_REBOOT=1.
  if [[ "${FRP_E2E_WIN_REBOOT:-0}" == "1" ]]; then
    windows_reboot_cycle || { fail_stop; return 1; }
    win_ps winrec-r4-state state || { fail_stop; return 1; }
    note "WINDOWS_RECOVERY=PASS autostart-task restart, server restart and OS reboot each recovered the published SSH endpoint; process supervision=$WINDOWS_SUPERVISION"
    MATRIX_REBOOT=PASS
  else
    record winrec-r4-os-reboot SKIP 0 0
    note "WINDOWS_OS_REBOOT=NOT_RUN set FRP_E2E_WIN_REBOOT=1 to reboot the Windows host"
    note "WINDOWS_RECOVERY=PASS autostart-task restart and server restart recovered the published SSH endpoint; OS reboot NOT_RUN; process supervision=$WINDOWS_SUPERVISION"
    MATRIX_REBOOT=SKIP
  fi

  if [[ "$SKIP_UNINSTALL" == "1" ]]; then
    note "SKIP_UNINSTALL=1 keeping Windows client enrolled for live fleet"
    MATRIX_UNINSTALL=SKIP
    return 0
  fi
  windows_uninstall_release || { fail_stop; return 1; }
  MATRIX_UNINSTALL=PASS
  return 0
}

scenario_macos_full() {
  # Minimal Real E2E for macOS Apple Silicon: bash ZT enroll + SSH/HTTP + uninstall.
  local state_root='/Library/Application Support/drlink'
  run_server 01-server-before "hostname; cat /etc/os-release; uname -a; sudo systemctl --no-pager --full status drlink-server 2>/dev/null || true; sudo /usr/local/bin/drlink show status 2>/dev/null || true" || { fail_stop; return 1; }
  run_client 02-client-before 'sw_vers; uname -m; sudo -n true; sudo /usr/local/bin/drlink show status 2>/dev/null || true' || { fail_stop; return 1; }

  run_local 04-client-uninstall bash -lc "ssh ${SSH_OPTS[*]} '$CLIENT_ALIAS' 'sudo bash -s --' < '$ROOT/dist/uninstall-client.sh'" || { fail_stop; return 1; }
  run_client 04b-client-clean "test ! -d '$state_root' && echo CLEAN" || { fail_stop; return 1; }
  record 03-server-purge SKIP 0 0
  record 05-server-install SKIP 0 0
  MATRIX_INSTALL=PASS

  create_zero_touch "$OUT_DIR/07-zero-touch-create.log" "$OUT_DIR/07-zero-touch-command.sh" 07-zero-touch-create "automated-real-e2e-$PROFILE" || { fail_stop; return 1; }
  run_local 08-zero-touch-run bash -lc "ssh ${SSH_OPTS[*]} '$CLIENT_ALIAS' 'bash -s' < '$OUT_DIR/07-zero-touch-command.sh'" || { fail_stop; return 1; }
  redact "$OUT_DIR/08-zero-touch-run.log"
  discover_client_identity_macos || { fail_stop; return 1; }
  run_server 09-server-enrollment "sudo /usr/local/bin/drlink show managed-hosts; echo ====; sudo /usr/local/bin/drlink show managed-host '$CLIENT_MID_PREFIX'" || { fail_stop; return 1; }
  wait_external_ssh 09b-external-ssh || { fail_stop; return 1; }
  MATRIX_ENROLL=PASS

  run_client 10-client-doctor "sudo /usr/local/bin/drlink system diagnostics" || { fail_stop; return 1; }
  # Verify current Remote Access policy semantics through the public CLI.
  run_server 11-remote-policy-probe "printf 'y\n' | sudo /usr/local/bin/drlink unset network-object real-e2e-loopback >/dev/null 2>&1 || true; sudo /usr/local/bin/drlink set network-object real-e2e-loopback type ip value 127.0.0.1; sudo /usr/local/bin/drlink test remote-access source real-e2e-loopback destination '$CLIENT_LABEL' service ssh | tee /tmp/real-e2e-remote-policy.txt; grep -q 'Effective Result.*ALLOW' /tmp/real-e2e-remote-policy.txt; printf 'y\n' | sudo /usr/local/bin/drlink unset network-object real-e2e-loopback" || { fail_stop; return 1; }

  HTTP_FIXTURE_DIR="/tmp/drlink-real-e2e-$RUN_ID"; HTTP_FIXTURE_STARTED=1
  run_client 12-http-fixtures "set -e; d='$HTTP_FIXTURE_DIR'; mkdir -p \"\$d/web\"; printf 'macos-web\n' >\"\$d/web/index.html\"; nohup python3 -m http.server 18080 --bind 127.0.0.1 -d \"\$d/web\" >\"\$d/http.log\" 2>&1 </dev/null & echo \$! >\"\$d/http.pid\"; sleep 1; curl -fsS http://127.0.0.1:18080" || { fail_stop; return 1; }
  run_client_confirm_yes 12b-http-cleanup "sudo /usr/local/bin/drlink unset remote-service web >/dev/null 2>&1 || true" || { fail_stop; return 1; }
  run_server 12c-http-object-cleanup "printf 'y\n' | sudo /usr/local/bin/drlink unset service-object macos-e2e-http >/dev/null 2>&1 || true" || { fail_stop; return 1; }
  run_server 13-http-object-create "sudo /usr/local/bin/drlink set service-object macos-e2e-http type tcp port 18080" || { fail_stop; return 1; }
  run_client 13b-http-sync "sudo /usr/local/bin/drlink system synchronize" || { fail_stop; return 1; }
  run_client 13c-http-add "sudo /usr/local/bin/drlink set remote-service web destination this-host service macos-e2e-http enabled && sudo /usr/local/bin/drlink show remote-service web" || { fail_stop; return 1; }
  local http_port
  http_port="$(ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" \
    "sudo /usr/local/bin/drlink show remote-service web | sed -n 's/^Endpoint[[:space:]]*: .*:\\([0-9][0-9]*\\)$/\\1/p' | tail -n1" | tr -d '\r\n')"
  [[ -n "$http_port" ]] || { fail_stop; return 1; }
  note "HTTP_PUBLIC_PORT=$http_port"
  run_server 14-http-external "curl -fsS 'http://127.0.0.1:$http_port' | grep -q macos-web" || { fail_stop; return 1; }
  run_client_confirm_yes 14b-http-delete "sudo /usr/local/bin/drlink unset remote-service web" || { fail_stop; return 1; }
  run_server 14c-http-object-delete "printf 'y\n' | sudo /usr/local/bin/drlink unset service-object macos-e2e-http" || { fail_stop; return 1; }
  cleanup_http_fixture || { fail_stop; return 1; }
  MATRIX_SERVICE=PASS
  MATRIX_REBOOT=SKIP
  MATRIX_DNS=SKIP

  if [[ "$SKIP_UNINSTALL" == "1" ]]; then
    note "SKIP_UNINSTALL=1 keeping macOS client enrolled for live fleet"
    record 52-client-uninstall SKIP 0 0
    MATRIX_UNINSTALL=SKIP
    return 0
  fi
  run_local 52-client-uninstall bash -lc "ssh ${SSH_OPTS[*]} '$CLIENT_ALIAS' 'sudo bash -s --' < '$ROOT/dist/uninstall-client.sh'" || { fail_stop; return 1; }
  run_client 52b-client-gone "test ! -d '$state_root' && echo LOCAL_GONE" || { fail_stop; return 1; }
  run_server 53-release-client "printf 'y\n' | sudo /usr/local/bin/drlink unset managed-host '$CLIENT_MID_PREFIX'" || { fail_stop; return 1; }
  MATRIX_UNINSTALL=PASS
}

scenario_unsupported() {
  local reason="$1"
  note "UNSUPPORTED_PLATFORM profile=$PROFILE reason=$reason"
  record unsupported-platform SKIP 0 0
  MATRIX_INSTALL=SKIP
  MATRIX_ENROLL=SKIP
  MATRIX_SERVICE=SKIP
  MATRIX_REBOOT=SKIP
  MATRIX_UNINSTALL=SKIP
  MATRIX_DNS=SKIP
  finish 0
}

scenario_dns_checks() {
  if [[ -z "$PUBLIC_HOSTNAME" ]]; then
    MATRIX_DNS=SKIP
    record dns-skipped SKIP 0 0
    return 0
  fi
  run_server dns-01-doctor-hostname "sudo /usr/local/bin/drlink system diagnostics | tee /tmp/frp-dns-doctor.txt; grep -E 'public_hostname_dn' /tmp/frp-dns-doctor.txt | grep -E 'PASS|WARN'" || { fail_stop; return 1; }
  run_server dns-02-status "sudo /usr/local/bin/drlink show status | tee /tmp/frp-dns-status.txt; getent hosts '$PUBLIC_HOSTNAME' | tee /tmp/frp-dns-resolve.txt; grep -F '$SERVER_IP' /tmp/frp-dns-resolve.txt" || { fail_stop; return 1; }
  run_client dns-03-access-info "sudo /usr/local/bin/drlink show remote-services; echo ====; sudo python3 - <<'PY'
from pathlib import Path
text = Path('/etc/frp/access-info.txt').read_text(encoding='utf-8', errors='replace')
print(text)
assert '$PUBLIC_HOSTNAME' in text, text
print('ACCESS_INFO_HOSTNAME_OK')
PY" || { fail_stop; return 1; }
  wait_external_ssh dns-04-external-via-hostname "$EXT_TRIES" "$EXT_DELAY" "$PUBLIC_HOSTNAME" "$SSH_PUBLIC_PORT" "$TUNNEL_SSH_USER" || { fail_stop; return 1; }
  # IP fallback must still work while hostname configured (additive alias).
  wait_external_ssh dns-06-external-via-ip "$EXT_TRIES" "$EXT_DELAY" "$SERVER_IP" "$SSH_PUBLIC_PORT" "$TUNNEL_SSH_USER" || { fail_stop; return 1; }
  MATRIX_DNS=PASS
}

scenario_install() {
  run_server 01-server-before "hostname; cat /etc/os-release; uname -a; sudo systemctl --no-pager --full status drlink-server 2>/dev/null || true; sudo /usr/local/bin/drlink show status 2>/dev/null || true" || { fail_stop; return 1; }
  run_client 02-client-before "hostname; cat /etc/os-release 2>/dev/null || true; uname -a; getenforce 2>/dev/null || true; sudo systemctl --no-pager --full status drlink-client 2>/dev/null || true; sudo /usr/local/bin/drlink show status 2>/dev/null || true" || { fail_stop; return 1; }

  if [[ "$SKIP_SERVER_PURGE" != "1" ]]; then
    run_local 03-server-purge bash -lc "ssh ${SSH_OPTS[*]} '$SERVER_ALIAS' 'sudo bash -s -- --purge --yes' < '$ROOT/dist/uninstall-server.sh'" || { fail_stop; return 1; }
  else
    record 03-server-purge SKIP 0 0
  fi
  run_local 04-client-uninstall bash -lc "ssh ${SSH_OPTS[*]} '$CLIENT_ALIAS' 'sudo bash -s --' < '$ROOT/dist/uninstall-client.sh'" || { fail_stop; return 1; }

  if [[ "$SKIP_SERVER_INSTALL" != "1" ]]; then
    local env_prefix
    env_prefix="$(server_install_env)"
    run_local 05-server-install bash -lc "ssh ${SSH_OPTS[*]} '$SERVER_ALIAS' 'sudo env $env_prefix bash -s --' < '$ROOT/dist/bootstrap-server.sh'" || { fail_stop; return 1; }
  else
    record 05-server-install SKIP 0 0
  fi
  run_server 06-server-doctor "sudo /usr/local/bin/drlink show status; echo ====; sudo /usr/local/bin/drlink system diagnostics" || { fail_stop; return 1; }

  verify_qualified_installer_urls || { fail_stop; return 1; }
  MATRIX_INSTALL=PASS

  create_zero_touch "$OUT_DIR/07-zero-touch-create.log" "$OUT_DIR/07-zero-touch-command.sh" 07-zero-touch-create "automated-real-e2e-$PROFILE" || { fail_stop; return 1; }
  run_local 08-zero-touch-run bash -lc "ssh ${SSH_OPTS[*]} '$CLIENT_ALIAS' 'bash -s' < '$OUT_DIR/07-zero-touch-command.sh'" || { fail_stop; return 1; }
  redact "$OUT_DIR/08-zero-touch-run.log"
  discover_client_identity || { fail_stop; return 1; }
  run_server 09-server-enrollment "sudo /usr/local/bin/drlink show managed-hosts; echo ====; sudo /usr/local/bin/drlink show managed-host '$CLIENT_MID_PREFIX'" || { fail_stop; return 1; }
  wait_external_ssh 09b-external-ssh || { fail_stop; return 1; }
  MATRIX_ENROLL=PASS
}

scenario_services() {
  local service_object="real-e2e-http"
  local remote_service="web"

  HTTP_FIXTURE_DIR="/tmp/drlink-real-e2e-$RUN_ID"; HTTP_FIXTURE_STARTED=1
  run_client 10-http-fixtures "set -e; d='$HTTP_FIXTURE_DIR'; mkdir -p \"\$d/a\" \"\$d/b\"; printf 'web-a\n' >\"\$d/a/index.html\"; printf 'web-b\n' >\"\$d/b/index.html\"; nohup python3 -m http.server 18080 --bind 127.0.0.1 -d \"\$d/a\" >\"\$d/a.log\" 2>&1 </dev/null & echo \$! >\"\$d/a.pid\"; nohup python3 -m http.server 18081 --bind 127.0.0.1 -d \"\$d/b\" >\"\$d/b.log\" 2>&1 </dev/null & echo \$! >\"\$d/b.pid\"; sleep 1; curl -fsS http://127.0.0.1:18080; echo ====; curl -fsS http://127.0.0.1:18081" || { fail_stop; return 1; }

  # Canonical v2.4 model: the Server owns the Service Object definition and
  # the Agent owns the Remote Service that binds it to this-host.
  run_client_confirm_yes 10b-http-cleanup "sudo /usr/local/bin/drlink unset remote-service '$remote_service' >/dev/null 2>&1 || true" || { fail_stop; return 1; }
  run_server 10c-http-object-cleanup "printf 'y\n' | sudo /usr/local/bin/drlink unset service-object '$service_object' >/dev/null 2>&1 || true" || { fail_stop; return 1; }
  run_server 11-http-object-create "sudo /usr/local/bin/drlink set service-object '$service_object' type tcp port 18080 && sudo /usr/local/bin/drlink show service-object '$service_object'" || { fail_stop; return 1; }
  run_client 11b-http-sync "sudo /usr/local/bin/drlink system synchronize" || { fail_stop; return 1; }
  run_client 11c-http-add "sudo /usr/local/bin/drlink set remote-service '$remote_service' destination this-host service '$service_object' enabled && sudo /usr/local/bin/drlink show remote-service '$remote_service'" || { fail_stop; return 1; }

  local http_port
  http_port="$(ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS"     "sudo /usr/local/bin/drlink show remote-service '$remote_service' | sed -n 's/^Endpoint[[:space:]]*: .*:\\([0-9][0-9]*\\)$/\\1/p' | tail -n1" | tr -d '\r\n')"
  [[ -n "$http_port" ]] || { fail_stop; return 1; }
  note "HTTP_PUBLIC_PORT=$http_port"

  run_server 12-http-external "curl -fsS 'http://127.0.0.1:$http_port'" || { fail_stop; return 1; }

  # Edit the referenced Service Object, synchronize catalog, and re-apply the
  # same Remote Service. Endpoint allocation must stay coherent.
  run_server 13-http-object-edit "sudo /usr/local/bin/drlink set service-object '$service_object' port 18081 && sudo /usr/local/bin/drlink show service-object '$service_object'" || { fail_stop; return 1; }
  run_client 13b-http-sync "sudo /usr/local/bin/drlink system synchronize" || { fail_stop; return 1; }
  run_client 13c-http-edit "sudo /usr/local/bin/drlink set remote-service '$remote_service' service '$service_object' enabled && sudo /usr/local/bin/drlink show remote-service '$remote_service'" || { fail_stop; return 1; }
  run_server 14-http-external-edited "curl -fsS 'http://127.0.0.1:$http_port' | grep -q web-b" || { fail_stop; return 1; }

  run_client 15-http-disable "sudo /usr/local/bin/drlink set remote-service '$remote_service' disabled && sudo /usr/local/bin/drlink show remote-service '$remote_service'" || { fail_stop; return 1; }
  run_server 16-http-disabled "! curl -fsS --max-time 5 'http://127.0.0.1:$http_port'" || { fail_stop; return 1; }

  run_client 17-http-enable "sudo /usr/local/bin/drlink set remote-service '$remote_service' enabled && sudo /usr/local/bin/drlink show remote-service '$remote_service'" || { fail_stop; return 1; }
  run_server 18-http-reenabled "curl -fsS 'http://127.0.0.1:$http_port' | grep -q web-b" || { fail_stop; return 1; }

  run_client_confirm_yes 19-http-delete "sudo /usr/local/bin/drlink unset remote-service '$remote_service' && sudo /usr/local/bin/drlink show remote-services" || { fail_stop; return 1; }
  run_server 20-http-released "! curl -fsS --max-time 5 'http://127.0.0.1:$http_port'" || { fail_stop; return 1; }
  run_server 21-server-remote-services "sudo /usr/local/bin/drlink show managed-host '$CLIENT_MID_PREFIX' remote-services | tee /tmp/real-e2e-remote-services.txt; ! grep -q '$remote_service' /tmp/real-e2e-remote-services.txt" || { fail_stop; return 1; }
  run_server 22-http-object-delete "printf 'y\n' | sudo /usr/local/bin/drlink unset service-object '$service_object'" || { fail_stop; return 1; }
  run_client 23-client-show-services "sudo /usr/local/bin/drlink show remote-services" || { fail_stop; return 1; }

  wait_external_ssh 24b-ssh-unaffected || { fail_stop; return 1; }
  cleanup_http_fixture || { fail_stop; return 1; }
  MATRIX_SERVICE=PASS
}

wait_boot_changed() {
  local alias="$1" before="$2" label="$3" start now cur
  start="$(date +%s)"
  if [[ -z "$before" ]]; then
    record "$label" FAIL 1 0
    return 1
  fi
  while :; do
    cur="$(ssh "${SSH_OPTS[@]}" "$alias" 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\r\n')" || true
    now="$(date +%s)"
    if [[ -n "$cur" && "$cur" != "$before" ]]; then
      record "$label" PASS 0 "$((now - start))"
      return 0
    fi
    if (( now - start >= ${BOOT_CHANGE_TIMEOUT:-300} )); then
      record "$label" FAIL 1 "$((now - start))"
      return 1
    fi
    sleep 3
  done
}

read_boot_id() {
  ssh "${SSH_OPTS[@]}" "$1" 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\r\n' || true
}

scenario_reboots() {
  local i boot_before
  for i in $(seq 1 "$CLIENT_REBOOT_REPEAT"); do
    boot_before="$(read_boot_id "$CLIENT_ALIAS")"
    run_local "30-client-reboot-$i" bash -lc "ssh ${SSH_OPTS[*]} '$CLIENT_ALIAS' 'sudo reboot' || true"
    wait_boot_changed "$CLIENT_ALIAS" "$boot_before" "30b-client-boot-changed-$i" || { fail_stop; return 1; }
    wait_host "$CLIENT_ALIAS" "31-client-reconnect-$i" || { fail_stop; return 1; }
    wait_external_ssh "32-client-reboot-ssh-$i" || { fail_stop; return 1; }
    run_client "33-client-id-after-reboot-$i" "sudo python3 -c \"import json; d=json.load(open('/etc/frp/client-state.json')); print(d.get('machine_id')); print(list((d.get('services') or {}).keys()))\"" || { fail_stop; return 1; }
  done
  for i in $(seq 1 "$SERVER_REBOOT_REPEAT"); do
    boot_before="$(read_boot_id "$SERVER_ALIAS")"
    run_local "34-server-reboot-$i" bash -lc "ssh ${SSH_OPTS[*]} '$SERVER_ALIAS' 'sudo reboot' || true"
    wait_boot_changed "$SERVER_ALIAS" "$boot_before" "34b-server-boot-changed-$i" || { fail_stop; return 1; }
    wait_host "$SERVER_ALIAS" "35-server-reconnect-$i" || { fail_stop; return 1; }
    wait_external_ssh "36-server-reboot-ssh-$i" || { fail_stop; return 1; }
    run_server "37-server-registry-after-reboot-$i" "sudo /usr/local/bin/drlink show managed-host '$CLIENT_MID_PREFIX'; sudo /usr/local/bin/drlink system diagnostics" || { fail_stop; return 1; }
  done
  MATRIX_REBOOT=PASS
}

scenario_backup_repeat() {
  local i
  local marker="real-e2e-restore-marker"
  for i in $(seq 1 "$BACKUP_REPEAT"); do
    run_server "39-backup-clean-$i" "printf 'y\n' | sudo /usr/local/bin/drlink unset network-object '$marker' >/dev/null 2>&1 || true" || { fail_stop; return 1; }
    run_server "40-backup-$i" "sudo /usr/local/bin/drlink system backup /var/lib/drlink/backups/real-e2e-backup-$i.tar.gz" || { fail_stop; return 1; }

    # Mutate canonical v2.4 control-plane state after the backup. A successful
    # restore must remove this post-backup marker while preserving the Managed Host.
    run_server "41-mutate-$i" "sudo /usr/local/bin/drlink set network-object '$marker' type ip value 198.51.100.10 && sudo /usr/local/bin/drlink show network-object '$marker'" || { fail_stop; return 1; }
    run_local "42-restore-$i" bash -lc "cat '$ROOT/tools/frp-restore' | ssh ${SSH_OPTS[*]} '$SERVER_ALIAS' 'sudo tee /tmp/frp-restore >/dev/null && sudo chmod 755 /tmp/frp-restore'; cat '$ROOT/tools/frp-backup' | ssh ${SSH_OPTS[*]} '$SERVER_ALIAS' 'sudo tee /tmp/frp-backup >/dev/null && sudo chmod 755 /tmp/frp-backup'; ssh ${SSH_OPTS[*]} '$SERVER_ALIAS' 'sudo python3 /tmp/frp-restore --yes --withdraw-execution /var/lib/drlink/backups/real-e2e-backup-$i.tar.gz'" || { fail_stop; return 1; }
    run_server "43-restore-verify-$i" "! sudo /usr/local/bin/drlink show network-object '$marker' >/tmp/restore-marker.txt 2>&1; sudo /usr/local/bin/drlink show managed-host '$CLIENT_MID_PREFIX'; echo ====; sudo /usr/local/bin/drlink system diagnostics; echo ====; sudo test ! -f /var/lib/drlink/server-update-pending.json && sudo test ! -f /var/lib/drlink/client-update-pending.json && echo PENDING_MARKER_CLEARED=YES; echo ====; sudo python3 -c \"import json; c=json.load(open('/etc/drlink/config.json')); print('public_hostname='+str(c.get('public_hostname') or ''))\"" || { fail_stop; return 1; }
    wait_external_ssh "44-restore-ssh-$i" || { fail_stop; return 1; }
  done
}

scenario_uninstall_reinstall() {
  run_server 50-pre-uninstall-server "sudo /usr/local/bin/drlink show managed-host '$CLIENT_MID_PREFIX'" || { fail_stop; return 1; }
  run_client 51-pre-uninstall-client "sudo /usr/local/bin/drlink show remote-services; sudo /usr/local/bin/drlink show status" || { fail_stop; return 1; }
  run_local 52-client-uninstall bash -lc "ssh ${SSH_OPTS[*]} '$CLIENT_ALIAS' 'sudo bash -s --' < '$ROOT/dist/uninstall-client.sh'" || { fail_stop; return 1; }
  run_client 53-post-uninstall-local "echo frpc=\$(systemctl is-active drlink-client 2>/dev/null || echo inactive); ls /etc/frp 2>/dev/null || echo NO_ETC_FRP; ls /usr/local/bin/frp* 2>/dev/null || echo NO_FRP_BIN; test ! -f /etc/frp/client-state.json && echo CLIENT_STATE_GONE=YES || echo CLIENT_STATE_GONE=NO; ps -eo comm= | grep -E '^(frpc|frp-client)\$' || echo NO_FRP_PROCESS" || { fail_stop; return 1; }
  run_server 54-post-uninstall-server "sudo /usr/local/bin/drlink show managed-host '$CLIENT_MID_PREFIX'" || { fail_stop; return 1; }
  # Local uninstall leaves the Server registry record bound to the old key; release it
  # (same step as the other scenarios) so zero-touch re-enrollment is not rejected.
  run_server 54b-release-client "printf 'y\n' | sudo /usr/local/bin/drlink unset managed-host '$CLIENT_MID_PREFIX'" || { fail_stop; return 1; }

  create_zero_touch "$OUT_DIR/55-zero-touch-create.log" "$OUT_DIR/55-zero-touch-command.sh" 55-zero-touch-create "uninstall-reinstall-$PROFILE" || { fail_stop; return 1; }
  run_local 56-reinstall bash -lc "ssh ${SSH_OPTS[*]} '$CLIENT_ALIAS' 'bash -s' < '$OUT_DIR/55-zero-touch-command.sh'" || { fail_stop; return 1; }
  redact "$OUT_DIR/56-reinstall.log"
  discover_client_identity || { fail_stop; return 1; }
  run_client 57-post-reinstall "sudo /usr/local/bin/drlink show remote-services; sudo /usr/local/bin/drlink show status" || { fail_stop; return 1; }
  run_server 58-post-reinstall-server "sudo /usr/local/bin/drlink show managed-hosts; sudo /usr/local/bin/drlink show managed-host '$CLIENT_MID_PREFIX'" || { fail_stop; return 1; }
  wait_external_ssh 59-reinstall-ssh || { fail_stop; return 1; }
  MATRIX_UNINSTALL=PASS
}

# ---------------------------------------------------------------------------
# Direct/Control coexistence and supervisor-restart traffic recovery.
#
# Each mode is verified by itself and reported separately.  An individual mode
# success is never counted as coexistence: COEXIST_RESULT is PASS only when the
# single443 shared-443 phase proves Control, the allocated-port endpoint and the
# SNI route carry traffic at the same time and recover together after restarts.
# Direct mode is recorded as the product reports it (preflight topology_readiness).
# ---------------------------------------------------------------------------
COEXIST_HTTP_PORT=""
COEXIST_SNI_HOST=""
COEXIST_SNI_PORT=""
COEXIST_RECOVER_TIMEOUT="${FRP_E2E_COEXIST_RECOVER_TIMEOUT:-180}"
COEXIST_RESULT="NOT_RUN"

coexist_probe_raw() {
  local sni="$1"
  ssh "${SSH_OPTS[@]}" "$SERVER_ALIAS" "curl -fsS --max-time 8 'http://127.0.0.1:$COEXIST_HTTP_PORT' | grep -q coexist-web" >/dev/null 2>&1 || return 1
  ssh "${SSH_OPTS[@]}" "$SERVER_ALIAS" "timeout 6 bash -c 'exec 3<>/dev/tcp/127.0.0.1/$SSH_PUBLIC_PORT; head -c 4 <&3 | grep -q SSH-'" >/dev/null 2>&1 || return 1
  if [[ -n "$sni" ]]; then
    ssh "${SSH_OPTS[@]}" "$SERVER_ALIAS" "curl -ksS --max-time 10 --resolve '$COEXIST_SNI_HOST:443:127.0.0.1' 'https://$COEXIST_SNI_HOST/' | grep -q coexist-tls" >/dev/null 2>&1 || return 1
  fi
  return 0
}

coexist_probe() {
  local label="$1" sni="${2:-}"
  run_server "$label-http" "curl -fsS --max-time 8 'http://127.0.0.1:$COEXIST_HTTP_PORT' | grep -q coexist-web" || return 1
  wait_external_ssh "$label-external-ssh" || return 1
  run_server "$label-ssh-banner" "timeout 6 bash -c 'exec 3<>/dev/tcp/127.0.0.1/$SSH_PUBLIC_PORT; head -c 4 <&3 | grep -q SSH-'" || return 1
  if [[ -n "$sni" ]]; then
    run_server "$label-sni-content" "curl -ksS --max-time 10 --resolve '$COEXIST_SNI_HOST:443:127.0.0.1' 'https://$COEXIST_SNI_HOST/' | grep -q coexist-tls" || return 1
    run_server "$label-sni-cert" "echo | openssl s_client -connect 127.0.0.1:443 -servername '$COEXIST_SNI_HOST' 2>/dev/null | openssl x509 -noout -subject | tee /dev/stderr | grep -q '$COEXIST_SNI_HOST'" || return 1
    run_server "$label-sni-unknown-closed" "! curl -ksS --max-time 6 --resolve 'unknown-sni.invalid:443:127.0.0.1' 'https://unknown-sni.invalid/' >/dev/null 2>&1" || return 1
  fi
  return 0
}

coexist_wait_recover() {
  local label="$1" sni="${2:-}" start now
  start="$(date +%s)"
  while :; do
    if coexist_probe_raw "$sni"; then
      now="$(date +%s)"
      record "$label-recovered" PASS 0 "$((now - start))"
      return 0
    fi
    now="$(date +%s)"
    if (( now - start >= COEXIST_RECOVER_TIMEOUT )); then
      record "$label-recovered" FAIL 1 "$((now - start))"
      return 1
    fi
    sleep 3
  done
}

# kill the supervised children of a unit's MainPID; the supervisor itself must stay and respawn them
coexist_kill_children() {
  local label="$1" runner="$2" alias="$3" unit="$4" script="$OUT_DIR/coexist-kill.sh"
  cat >"$script" <<'KILL'
#!/bin/bash
# Supervisor-restart proof.  If the unit's MainPID has supervised children, kill them and
# require the same supervisor PID to respawn all of them.  If the unit's MainPID is itself
# the service process (frps under drlink-server), kill it and require systemd to start a
# new MainPID.  Either way the unit must end active.
unit="$1"
p="$(systemctl show -p MainPID --value "$unit")"
before="$(pgrep -P "$p" | sort)"
echo "main=$p"; echo "children_before=$(echo $before)"
if [ -n "$before" ]; then
  echo MODE=children
  for c in $before; do kill -KILL "$c"; done
  for i in $(seq 1 90); do
    [ "$(systemctl show -p MainPID --value "$unit")" = "$p" ] || { echo SUPERVISOR_PID_CHANGED; exit 2; }
    after="$(pgrep -P "$p" | sort)"
    if [ -n "$after" ] && [ -z "$(comm -12 <(echo "$before") <(echo "$after"))" ]; then
      echo "children_after=$(echo $after)"; echo CHILDREN_RESPAWNED_BY_SUPERVISOR; exit 0
    fi
    sleep 1
  done
  echo TIMEOUT_NO_RESPAWN; exit 3
fi
echo MODE=mainpid
[ -n "$p" ] && [ "$p" != 0 ] || { echo NO_MAINPID; exit 1; }
kill -KILL "$p"
for i in $(seq 1 90); do
  n="$(systemctl show -p MainPID --value "$unit")"
  if [ -n "$n" ] && [ "$n" != 0 ] && [ "$n" != "$p" ] && systemctl is-active --quiet "$unit"; then
    echo "main_after=$n"; echo MAINPID_RESPAWNED_BY_SYSTEMD; exit 0
  fi
  sleep 1
done
echo TIMEOUT_NO_RESPAWN; exit 3
KILL
  run_local "$label-push" bash -lc "ssh ${SSH_OPTS[*]} '$alias' 'cat >/tmp/coexist-kill.sh' < '$script'" || return 1
  "$runner" "$label" "sudo bash /tmp/coexist-kill.sh $unit" || return 1
}

coexist_restart_matrix() {
  local tag="$1" sni="${2:-}"
  run_server "$tag-r1-server-restart" "sudo systemctl restart drlink-server && sleep 1 && systemctl is-active drlink-server" || return 1
  coexist_wait_recover "$tag-r1-server" "$sni" || return 1
  coexist_probe "$tag-r1-after" "$sni" || return 1

  run_client "$tag-r2-agent-restart" "sudo systemctl restart drlink-client && sleep 1 && systemctl is-active drlink-client" || return 1
  coexist_wait_recover "$tag-r2-agent" "$sni" || return 1
  coexist_probe "$tag-r2-after" "$sni" || return 1

  coexist_kill_children "$tag-r3-server-supervised" run_server "$SERVER_ALIAS" drlink-server || return 1
  coexist_wait_recover "$tag-r3-server" "$sni" || return 1
  coexist_probe "$tag-r3-after" "$sni" || return 1

  coexist_kill_children "$tag-r4-agent-supervised" run_client "$CLIENT_ALIAS" drlink-client || return 1
  coexist_wait_recover "$tag-r4-agent" "$sni" || return 1
  coexist_probe "$tag-r4-after" "$sni" || return 1

  run_server "$tag-r5-both-server" "sudo systemctl restart drlink-server" || return 1
  run_client "$tag-r5-both-agent" "sudo systemctl restart drlink-client" || return 1
  coexist_wait_recover "$tag-r5-both" "$sni" || return 1
  coexist_probe "$tag-r5-after" "$sni" || return 1
  return 0
}

coexist_http_fixture() {
  local service_object="coexist-http" remote_service="coexist-web"
  HTTP_FIXTURE_DIR="/tmp/drlink-real-e2e-$RUN_ID"; HTTP_FIXTURE_STARTED=1
  run_client co-10-fixture "set -e; d='$HTTP_FIXTURE_DIR'; mkdir -p \"\$d/web\"; printf 'coexist-web\n' >\"\$d/web/index.html\"; nohup python3 -m http.server 18090 --bind 127.0.0.1 -d \"\$d/web\" >\"\$d/web.log\" 2>&1 </dev/null & echo \$! >\"\$d/web.pid\"; sleep 1; curl -fsS http://127.0.0.1:18090 | grep -q coexist-web" || return 1
  run_server co-11-object "sudo /usr/local/bin/drlink set service-object '$service_object' type tcp port 18090 && sudo /usr/local/bin/drlink show service-object '$service_object'" || return 1
  run_client co-11b-sync "sudo /usr/local/bin/drlink system synchronize" || return 1
  run_client co-11c-add "sudo /usr/local/bin/drlink set remote-service '$remote_service' destination this-host service '$service_object' enabled && sudo /usr/local/bin/drlink show remote-service '$remote_service'" || return 1
  COEXIST_HTTP_PORT="$(ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" "sudo /usr/local/bin/drlink show remote-service '$remote_service' | sed -n 's/^Endpoint[[:space:]]*: .*:\\([0-9][0-9]*\\)\$/\\1/p' | tail -n1" | tr -d '\r\n')"
  [[ -n "$COEXIST_HTTP_PORT" ]] || { record co-11d-endpoint-port FAIL 1 0; return 1; }
  note "COEXIST_HTTP_PORT=$COEXIST_HTTP_PORT"
}

coexist_http_cleanup() {
  run_client co-89-tls-fixture-stop "d='$HTTP_FIXTURE_DIR'; if [ -f \"\$d/tls/tls.pid\" ]; then sudo kill \$(cat \"\$d/tls/tls.pid\") 2>/dev/null || true; fi; sleep 1; sudo rm -rf \"\$d/tls\"" || true
  run_client_confirm_yes co-90-remote-service-cleanup "sudo /usr/local/bin/drlink unset remote-service coexist-web >/dev/null 2>&1 || true; sudo /usr/local/bin/drlink unset remote-service coexist-tls >/dev/null 2>&1 || true" || true
  run_server co-91-object-cleanup "printf 'y\n' | sudo /usr/local/bin/drlink unset service-object coexist-http >/dev/null 2>&1 || true" || true
  cleanup_http_fixture || true
}

scenario_coexistence_direct() {
  discover_client_identity || return 1
  run_server codir-00-preflight "! sudo /usr/local/bin/drlink set server web-publishing enabled > /tmp/coexist-direct-web.txt 2>&1; cat /tmp/coexist-direct-web.txt; grep -q 'requires the single443 deployment mode' /tmp/coexist-direct-web.txt" || return 1
  note "DIRECT_SHARED_FRONTEND_COEXISTENCE=GAP product reports DIRECT_SHARED_FRONTEND_UNAVAILABLE/FRPS_OWNS_443; not counted as coexistence"
  run_server codir-01-listeners "sudo ss -ltnp | grep -E ':(443|6099) '; sudo python3 -c \"import json;c=json.load(open('/etc/drlink/config.json'));assert c['deployment_mode']=='direct';print('MODE',c['deployment_mode'],c.get('frp_control_public_port'))\"" || return 1
  coexist_http_fixture || return 1
  coexist_probe codir-02-baseline "" || return 1
  coexist_restart_matrix codir "" || return 1
  coexist_http_cleanup
  note "DIRECT_RESTART_RECOVERY=PASS (Direct control + allocated-port traffic only; not coexistence)"
}

scenario_coexistence_single443() {
  if [[ -z "$PUBLIC_HOSTNAME" ]]; then
    note "SINGLE443_COEXISTENCE=NOT_RUN reason=no-control-hostname"
    record co443-skipped SKIP 0 0
    return 0
  fi
  COEXIST_SNI_HOST="e2e-sni.$PUBLIC_HOSTNAME"
  FRP_E2E_DEPLOYMENT_MODE=single443
  scenario_install || return 1
  run_server co443-00-mode "sudo python3 -c \"import json;c=json.load(open('/etc/drlink/config.json'));print({k:c.get(k) for k in ('deployment_mode','frp_transport','frp_control_public_port','frp_control_listen_port','remote_service_sni_enabled')});assert c['deployment_mode']=='single443'\"; sudo systemctl is-active drlink-frontend drlink-server" || return 1
  run_server co443-01-enable-sni "sudo python3 - <<'PY'
import json, os, tempfile
p='/etc/drlink/config.json'
st=os.stat(p)
c=json.load(open(p))
c['remote_service_sni_enabled']=True
fd,tmp=tempfile.mkstemp(dir='/etc/drlink')
with os.fdopen(fd,'w') as f:
    json.dump(c,f,indent=2); f.write('\n')
os.chmod(tmp,st.st_mode&0o7777); os.chown(tmp,st.st_uid,st.st_gid); os.replace(tmp,p)
print('SNI_FLAG_SET')
PY" || return 1
  local env_prefix
  env_prefix="$(server_install_env)"
  run_local co443-02-server-reinstall bash -lc "ssh ${SSH_OPTS[*]} '$SERVER_ALIAS' 'sudo env $env_prefix bash -s --' < '$ROOT/dist/bootstrap-server.sh'" || return 1
  run_server co443-03-sni-flag-kept "sudo python3 -c \"import json;c=json.load(open('/etc/drlink/config.json'));assert c['remote_service_sni_enabled'] is True and c['deployment_mode']=='single443'\"; sudo systemctl is-active drlink-frontend drlink-server" || return 1
  coexist_http_fixture || return 1

  # TLS service on the Agent: the backend terminates TLS with its own certificate.
  # The shared-443 SNI route is built only for the built-in https Remote Service
  # (published service_type=https), whose local target is 127.0.0.1:443.
  run_client co443-10-tls-fixture "set -e; d='$HTTP_FIXTURE_DIR'; sudo mkdir -p \"\$d/tls\"; cd \"\$d/tls\"; sudo openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj '/CN=$COEXIST_SNI_HOST' -addext 'subjectAltName=DNS:$COEXIST_SNI_HOST' >/dev/null 2>&1; printf 'coexist-tls\n' | sudo tee index.html >/dev/null; sudo tee srv.py >/dev/null <<'PY'
import http.server, os, ssl
os.chdir(os.path.dirname(os.path.abspath(__file__)))
open('tls.pid', 'w').write(str(os.getpid()))
s = http.server.ThreadingHTTPServer(('127.0.0.1', 443), http.server.SimpleHTTPRequestHandler)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('c.pem', 'k.pem')
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()
PY
sudo chown -R \"\$(id -un)\" \"\$d/tls\"; sudo sh -c \"nohup python3 \$d/tls/srv.py >\$d/tls/srv.log 2>&1 </dev/null &\"; sudo chown -R \"\$(id -un)\" \"\$d/tls\"; ok=0; for i in 1 2 3 4 5 6 7 8 9 10; do sleep 1; if curl -ksS --max-time 5 https://127.0.0.1:443 2>/dev/null | grep -q coexist-tls; then ok=1; break; fi; done; test \"\$ok\" = 1" || return 1
  run_client co443-12-tls-service "sudo /usr/local/bin/drlink set remote-service coexist-tls destination this-host service https hostname '$COEXIST_SNI_HOST' enabled && sudo /usr/local/bin/drlink show remote-service coexist-tls" || return 1
  run_server co443-13-sni-routes "sudo ss -ltnp | grep -E ':443 ' | cut -c1-140; sudo grep -n -E 'stream|ssl_preread|$COEXIST_SNI_HOST' /etc/drlink/frontend.conf | head; sudo /usr/local/bin/drlink show managed-host '$CLIENT_MID_PREFIX' remote-services" || true

  # The shared-443 service SNI route exists only when the product renders a
  # stream/ssl_preread route for this hostname. Never fabricate it: when it is
  # absent, record a GAP and verify only control + allocated-port recovery.
  local sni_arg="sni"
  if ! ssh "${SSH_OPTS[@]}" "$SERVER_ALIAS" "sudo grep -q ssl_preread /etc/drlink/frontend.conf && sudo grep -q '$COEXIST_SNI_HOST' /etc/drlink/frontend.conf" >/dev/null 2>&1; then
    sni_arg=""
    note "SINGLE443_SHARED_SERVICE_SNI=GAP frontend.conf has no ssl_preread route for $COEXIST_SNI_HOST. Legacy shared-443 service SNI needs a DNS control hostname and the installer accepts a Public IP only (the frontend refuses SNI routes on an IP control host); HTTPS hostname publication on single443 is the FQDN publication workflow. SNI probes NOT_RUN"
  fi

  coexist_probe co443-20-baseline $sni_arg || return 1
  coexist_restart_matrix co443 $sni_arg || return 1

  # frontend (shared 443) restart as an additional supervisor/service
  run_server co443-30-frontend-restart "sudo systemctl restart drlink-frontend && sleep 1 && systemctl is-active drlink-frontend" || return 1
  coexist_wait_recover co443-30-frontend $sni_arg || return 1
  coexist_probe co443-31-after $sni_arg || return 1
  if [[ -n "$sni_arg" ]]; then
    COEXIST_RESULT=PASS
    note "SINGLE443_COEXISTENCE=PASS control+port endpoint+SNI route concurrently, recovery after server/agent/supervised-child/frontend restarts"
  else
    COEXIST_RESULT=GAP
    note "SINGLE443_RESTART_RECOVERY=PASS control+allocated-port traffic only; SINGLE443_COEXISTENCE=GAP (shared-443 service SNI not active; not counted as coexistence)"
  fi
}

scenario_coexistence() {
  local failed=0
  run_profile_phase coexist-direct "" scenario_coexistence_direct || failed=1
  run_profile_phase coexist-single443 "" scenario_coexistence_single443 || { failed=1; COEXIST_RESULT=FAIL; }
  [[ -d "$OUT_DIR" ]] && cp -a "$OUT_DIR" "${OUT_DIR}-single443-evidence" 2>/dev/null || true
  # restore the designated Server to its Direct baseline
  FRP_E2E_DEPLOYMENT_MODE=direct
  run_profile_phase coexist-restore-direct "" scenario_install || failed=1
  note "COEXISTENCE_RESULT=$COEXIST_RESULT"
  finish "$failed"
}

scenario_groups_probe() {
  run_server 60-groups-probe "sudo /usr/local/bin/drlink show managed-host-groups || true"
}

scenario_dns_only() {
  # Requires an already-installed server+client from a prior scenario, or runs install first.
  if [[ -z "$PUBLIC_HOSTNAME" ]]; then
    note "FRP_E2E_PUBLIC_HOSTNAME required for dns scenario"
    finish 2
  fi
  if ! ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" 'sudo test -f /etc/frp/client-state.json' >/dev/null 2>&1; then
    scenario_install
  else
    discover_client_identity || { scenario_install; }
  fi
  # Ensure hostname configured (install may have set it; also exercise runtime set).
  run_server dns-set "sudo /usr/local/bin/drlink set server public-hostname '$PUBLIC_HOSTNAME'" || { fail_stop; return 1; }
  ACCESS_HOST="$PUBLIC_HOSTNAME"
  scenario_dns_checks
  # Configuration change to a second hostname that also resolves (sslip alternate form not required).
  run_server dns-change-unset "printf 'y\n' | sudo /usr/local/bin/drlink unset server public-hostname" || { fail_stop; return 1; }
  ACCESS_HOST="$SERVER_IP"
  wait_external_ssh dns-ip-fallback "$EXT_TRIES" "$EXT_DELAY" "$SERVER_IP" "$SSH_PUBLIC_PORT" "$TUNNEL_SSH_USER" || { fail_stop; return 1; }
  run_server dns-change-reset "sudo /usr/local/bin/drlink set server public-hostname '$PUBLIC_HOSTNAME'" || { fail_stop; return 1; }
  ACCESS_HOST="$PUBLIC_HOSTNAME"
  wait_external_ssh dns-after-reset "$EXT_TRIES" "$EXT_DELAY" "$PUBLIC_HOSTNAME" "$SSH_PUBLIC_PORT" "$TUNNEL_SSH_USER" || { fail_stop; return 1; }
  run_server dns-ports-unchanged "sudo /usr/local/bin/drlink show managed-host '$CLIENT_MID_PREFIX'" || { fail_stop; return 1; }
  MATRIX_DNS=PASS
}

main() {
  apply_profile
  [[ "$RUN_ID" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]] || { echo "invalid RUN_ID" >&2; exit 2; }
  note "RUN_ID=$RUN_ID"
  note "PROFILE=$PROFILE"
  note "PLATFORM_KIND=$PLATFORM_KIND"
  note "CANDIDATE_SHA=$HEAD_SHA"
  note "SCENARIO=$SCENARIO"
  note "PUBLIC_HOSTNAME=${PUBLIC_HOSTNAME:-<unset>}"
  note "CLIENT_ALIAS=$CLIENT_ALIAS"
  note "TUNNEL_SSH_USER=$TUNNEL_SSH_USER"
  note "FAILURE_SCOPE=DEPENDENT_PHASE"
  note "OVERALL_TIMEOUT=$OVERALL_TIMEOUT"
  note "STARTED=$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  if [[ -n "$EXCLUDED_SERVER_IP" && "$SERVER_IP" == "$EXCLUDED_SERVER_IP" ]]; then
    note "ABORT: SERVER_IP=$SERVER_IP is excluded from Real E2E (retired lab host .112)"
    record "excluded-server-ip" ABORT 2 0
    finish 2
  fi

  # First actual scenario action observes the assigned identity. A transport
  # failure is scoped to that host, never a separate lab-wide preflight.
  assert_host_identity "$SERVER_ALIAS" "$EXPECTED_SERVER_HOST" server || finish 2
  assert_host_identity "$CLIENT_ALIAS" "$EXPECTED_CLIENT_HOST" client || finish 2

  if [[ "$PLATFORM_KIND" == "macos" ]]; then
    case "$SCENARIO" in
      full|install)
        scenario_macos_full
        ;;
      *)
        note "macos scenario '$SCENARIO' not implemented; use full"
        finish 2
        ;;
    esac
    note "FINISHED=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    finish 0
  fi

  if [[ "$PLATFORM_KIND" == "windows" ]]; then
    case "$SCENARIO" in
      rdp-ready)
        scenario_windows_rdp_ready
        local rdp_rc=$?
        note "FINISHED=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        finish "$rdp_rc"
        ;;
      full|install)
        scenario_windows_full
        ;;
      recovery)
        scenario_windows_recovery
        ;;
      *)
        note "windows scenario '$SCENARIO' not implemented; use full"
        finish 2
        ;;
    esac
    note "FINISHED=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    finish 0
  fi

  case "$SCENARIO" in
    full)
      local profile_failed=0
      if ! run_profile_phase install "" scenario_install; then
        if [[ "$MATRIX_INSTALL" == PASS ]]; then
          MATRIX_ENROLL=FAIL
          scenario_groups_probe || true
        else
          MATRIX_INSTALL=FAIL
        fi
        finish 1
      fi
      if ! run_profile_phase services MATRIX_SERVICE scenario_services; then
        profile_failed=1
        cleanup_http_fixture || finish 1
      fi
      # DNS and reboot are independent of a failed HTTP assertion.
      run_profile_phase dns MATRIX_DNS scenario_dns_checks || profile_failed=1
      if ! run_profile_phase reboot MATRIX_REBOOT scenario_reboots; then
        profile_failed=1
        note "DEPENDENT_BACKUP_REINSTALL=NOT_RUN reason=reboot-recovery"
      elif ! run_profile_phase backup "" scenario_backup_repeat; then
        profile_failed=1
        note "DEPENDENT_REINSTALL=NOT_RUN reason=shared-restore-failure"
      else
        run_profile_phase uninstall MATRIX_UNINSTALL scenario_uninstall_reinstall || profile_failed=1
      fi
      scenario_groups_probe || profile_failed=1
      finish "$profile_failed"
      ;;
    install) scenario_install; scenario_dns_checks ;;
    services) discover_client_identity || fail_stop; scenario_services ;;
    reboot-repeat)
      discover_client_identity || fail_stop
      CLIENT_REBOOT_REPEAT="${FRP_E2E_CLIENT_REBOOT_REPEAT:-3}"
      SERVER_REBOOT_REPEAT="${FRP_E2E_SERVER_REBOOT_REPEAT:-3}"
      scenario_reboots
      ;;
    backup-repeat)
      discover_client_identity || fail_stop
      BACKUP_REPEAT="${FRP_E2E_BACKUP_REPEAT:-5}"
      scenario_backup_repeat
      ;;
    uninstall) discover_client_identity || fail_stop; scenario_uninstall_reinstall ;;
    dns) scenario_dns_only ;;
    coexistence) scenario_coexistence ;;
    coexistence-direct) scenario_coexistence_direct; finish "$?" ;;
    coexistence-single443) scenario_coexistence_single443; finish "$?" ;;
    *)
      note "unknown scenario $SCENARIO"
      finish 2
      ;;
  esac

  note "FINISHED=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  finish 0
}

if [[ "${FRP_E2E_INNER:-}" == "1" ]]; then
  main
  exit $?
fi

export FRP_E2E_INNER=1
export FRP_E2E_RUN_ID="$RUN_ID"
export FRP_E2E_OUT_DIR="$OUT_DIR"
export FRP_E2E_PROFILE="$PROFILE"
export FRP_E2E_PUBLIC_HOSTNAME="$PUBLIC_HOSTNAME"
export FRP_E2E_SKIP_SERVER_INSTALL="$SKIP_SERVER_INSTALL"
export FRP_E2E_SKIP_SERVER_PURGE="$SKIP_SERVER_PURGE"
export ROOT SERVER_ALIAS CLIENT_ALIAS SERVER_IP SSH_USER SSH_KEY TUNNEL_SSH_USER
export EXPECTED_SERVER_HOST EXPECTED_CLIENT_HOST FORBIDDEN_HOST CLIENT_LABEL PLATFORM_KIND
export EXCLUDED_SERVER_IP EXCLUDED_SERVER_HOST
export PUBLIC_HOSTNAME ACCESS_HOST
export RUN_ID OUT_DIR HEAD_SHA SCENARIO STEP_TIMEOUT
export REBOOT_TRIES REBOOT_DELAY EXT_TRIES EXT_DELAY
export BACKUP_REPEAT CLIENT_REBOOT_REPEAT SERVER_REBOOT_REPEAT OVERALL_TIMEOUT
exec timeout "$OVERALL_TIMEOUT" bash "$0" "$@"

#!/usr/bin/env bash
# Shared helpers for production-realistic qualification.
# shellcheck disable=SC2034
set -uo pipefail

PROD_QUAL_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROD_QUAL_SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3)
PROD_QUAL_SSH_KEY="${FRP_E2E_SSH_KEY:-$HOME/.ssh/frp_e2e_ed25519}"
PROD_QUAL_SERVER="${FRP_E2E_SERVER_ALIAS:-}"
PROD_QUAL_SERVER_IP="${FRP_E2E_SERVER_IP:-}"
PROD_QUAL_PUBLIC_HOSTNAME="${FRP_E2E_PUBLIC_HOSTNAME:-}"

# Existing historical defaults remain available only without a configured registry.
PROD_QUAL_INVENTORY="$PROD_QUAL_ROOT/tools/e2e_host_inventory.py"
PROD_QUAL_INVENTORY_CONFIGURED="$(python3 "$PROD_QUAL_INVENTORY" configured)" || exit 2
PROD_QUAL_MATRIX_TARGETS="ubuntu-24.04,amazon-linux-2023,rocky-linux-8.10,macos-arm64,windows-10"
PROD_QUAL_HOSTS=(
  "ubuntu:frp-e2e-client:aella"
  "ubuntu24:frp-e2e-linux114:aella"
  "rocky:frp-e2e-rocky8:root"
  "aws_linux:frp-e2e-aws:ec2-user"
  "macos:frp-e2e-macos:leeruda"
  "windows:frp-e2e-windows:aella"
)
PQ_BASELINE=frp-e2e-client; PQ_RECOVERY=frp-e2e-linux114
PQ_AWS=frp-e2e-aws; PQ_ROCKY=frp-e2e-rocky8; PQ_MAC=frp-e2e-macos; PQ_WINDOWS=frp-e2e-windows
PROD_QUAL_LINUX_HOSTS=("$PQ_BASELINE" "$PQ_RECOVERY" "$PQ_ROCKY" "$PQ_AWS")
PROD_QUAL_AGENT_HOSTS=("${PROD_QUAL_LINUX_HOSTS[@]}" "$PQ_MAC" "$PQ_WINDOWS")
pq_inventory_alias() {
  local row
  row="$(python3 "$PROD_QUAL_INVENTORY" profile "$1")" || return 1
  cut -f2 <<<"$row"
}
if [[ "$PROD_QUAL_INVENTORY_CONFIGURED" == yes ]]; then
  PROD_QUAL_MATRIX_TARGETS="$(python3 "$PROD_QUAL_INVENTORY" profiles)" || exit 2
  _pq_entries="$(python3 "$PROD_QUAL_INVENTORY" entries)" || exit 2
  _pq_linux="$(python3 "$PROD_QUAL_INVENTORY" linux-agents)" || exit 2
  _pq_agents="$(python3 "$PROD_QUAL_INVENTORY" agents)" || exit 2
  [[ -n "$_pq_linux" ]] || { echo "ERROR: no assigned Linux agents" >&2; exit 2; }
  mapfile -t PROD_QUAL_HOSTS <<<"$_pq_entries"
  mapfile -t PROD_QUAL_LINUX_HOSTS <<<"$_pq_linux"
  mapfile -t PROD_QUAL_AGENT_HOSTS <<<"$_pq_agents"
  PQ_BASELINE="$(pq_inventory_alias ubuntu-24.04 || true)"
  PQ_RECOVERY="$(pq_inventory_alias ubuntu-22.04 || true)"
  PQ_AWS="$(python3 "$PROD_QUAL_INVENTORY" external-source)" || exit 2
  PQ_ROCKY="$(pq_inventory_alias rocky-linux-8.10 || true)"
  PQ_MAC="$(pq_inventory_alias macos-arm64 2>/dev/null || true)"
  PQ_WINDOWS="$(pq_inventory_alias windows-10 2>/dev/null || true)"
fi

pq_allow_target() {
  if [[ "$PROD_QUAL_INVENTORY_CONFIGURED" == yes ]]; then
    [[ -n "$1" ]] || return 2
    if [[ "$1" == "$PROD_QUAL_SERVER" ]]; then
      python3 "$PROD_QUAL_INVENTORY" allows-server "$1"
    else
      python3 "$PROD_QUAL_INVENTORY" allows "$1"
    fi
  fi
}

pq_note() {
  local msg="$*"
  printf '%s\n' "$msg"
  if [[ -n "${PROD_QUAL_SUMMARY:-}" ]]; then
    printf '%s\n' "$msg" >>"$PROD_QUAL_SUMMARY"
  fi
}

pq_ssh() {
  local alias="$1"
  shift
  pq_allow_target "$alias" || return 2
  ssh "${PROD_QUAL_SSH_OPTS[@]}" "$alias" "$@"
}

pq_ssh_confirm_yes() {
  local alias="$1"
  shift
  pq_allow_target "$alias" || return 2
  printf 'y\n' | ssh -tt "${PROD_QUAL_SSH_OPTS[@]}" "$alias" "$@"
}

pq_gate() {
  local name="$1" status="$2" requested_status="$2" prior_status=""
  local gates="${PROD_QUAL_GATES:-}"
  # Qualification findings are monotonic: later attempts may add information,
  # but cannot erase a recorded FAIL or BLOCKED with PASS/NOT_RUN.
  if [[ -n "$gates" && -f "$gates" ]]; then
    prior_status="$(awk -F= -v key="$name" '$1 == key { value=$2 } END { print value }' "$gates")"
    awk -F= -v key="$name" '$1 != key' "$gates" >"${gates}.tmp"
    mv "${gates}.tmp" "$gates"
  fi
  if [[ "$prior_status" == "FAIL" || "$prior_status" == "BLOCKED" ]]; then
    status="$prior_status"
    pq_note "GATE $name later $requested_status ignored; retaining prior $prior_status"
  fi
  printf '%s=%s\n' "$name" "$status" | tee -a "${gates:-/dev/null}"
  pq_note "GATE $name=$status"
  if [[ ( "$status" == "FAIL" || "$status" == "BLOCKED" ) && "$prior_status" != "$status" ]]; then
    PROD_QUAL_FAILS=$((${PROD_QUAL_FAILS:-0} + 1))
  fi
}

pq_sample_server_resources() {
  local out="$1"
  pq_ssh "$PROD_QUAL_SERVER" 'sudo python3 -' <<'PY' >"$out"
import json, os, subprocess, time
def main_pid(unit):
    try:
        return int(subprocess.check_output(
            ["systemctl", "show", "-p", "MainPID", "--value", unit], text=True).strip() or 0)
    except Exception:
        return 0
units = ["drlink-server", "drlink-allocator", "drlink-access", "drlink-egress", "drlink-tcp-egress", "drlink-frontend"]
sample = {"ts": time.time(), "units": {}, "loadavg": os.getloadavg()}
for u in units:
    pid = main_pid(u)
    d = {"pid": pid}
    if pid > 0:
        try:
            st = open(f"/proc/{pid}/status", encoding="utf-8").read().splitlines()
            for line in st:
                if line.startswith(("VmRSS:", "Threads:", "FDSize:")):
                    k, v = line.split(":", 1)
                    d[k] = v.strip()
            d["fds"] = len(os.listdir(f"/proc/{pid}/fd"))
            with open(f"/proc/{pid}/stat") as f:
                fields = f.read().split()
                # utime+stime jiffies
                d["cpu_jiffies"] = int(fields[13]) + int(fields[14])
        except Exception as e:
            d["err"] = str(e)
    sample["units"][u] = d
print(json.dumps(sample))
PY
}

pq_gate_token() {
  local token="${1^^}"
  token="${token//-/_}"
  printf '%s' "${token//./_}"
}

pq_failed_gates() {
  grep -E '=(FAIL|BLOCKED|NOT_RUN)$' "$PROD_QUAL_GATES" || true
}

# Convert child-process completion and immutable-source checks into the same
# gate ledger consumed by the terminal qualification decision.
pq_gate_from_rc() {
  local gate="$1" rc="$2"
  if [[ "$rc" == "0" ]]; then
    pq_gate "$gate" PASS
  else
    pq_gate "$gate" FAIL
  fi
}

# Record PASS only when every required command in a phase completed successfully.
pq_gate_from_all_rcs() {
  local gate="$1"
  shift
  local rc
  for rc in "$@"; do
    if [[ "$rc" != "0" ]]; then
      pq_gate "$gate" FAIL
      return 1
    fi
  done
  pq_gate "$gate" PASS
  return 0
}

pq_check_resource_bounds() {
  python3 - "$1" "$2" <<'PY'
import json, sys
from pathlib import Path
before = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
after = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
units_before, units_after = before.get("units") or {}, after.get("units") or {}
if not units_before or set(units_before) != set(units_after):
    raise SystemExit("resource samples do not contain the same units")
for unit, old in units_before.items():
    new = units_after[unit]
    for key, threshold, additive in (("VmRSS", 2, 50000), ("fds", 1, 200), ("Threads", 1, 50)):
        try:
            prior = int(str(old[key]).split()[0])
            current = int(str(new[key]).split()[0])
        except (KeyError, ValueError, IndexError):
            raise SystemExit("missing %s measurement for %s" % (key, unit))
        if current > prior * threshold + additive:
            raise SystemExit("%s bound exceeded for %s: %s -> %s" % (key, unit, prior, current))
PY
}

# Remote script helper used by upgrade qualification; each unit is checked on
# its own because systemctl is-active with several names is any-active.
pq_runtime_health_check() {
  local unit prefix="${1:-/tmp/drlink-runtime}"
  drlink system diagnostics >"${prefix}-diagnostics.txt" 2>&1 || return 1
  drlink show status >"${prefix}-status.txt" 2>&1 || return 1
  for unit in drlink-server drlink-allocator drlink-access drlink-egress; do
    systemctl is-active --quiet "$unit" || return 1
  done
  return 0
}

pq_record_head_unchanged() {
  local expected="$1" actual="$2"
  if [[ -n "$expected" && "$expected" == "$actual" ]]; then
    pq_gate HEAD_UNCHANGED PASS
    return 0
  fi
  pq_gate HEAD_UNCHANGED FAIL
  return 1
}

pq_record_reboot_recovery() {
  local evidence_dir="$1" recovery_status=""
  local recovery_file="$evidence_dir/fleet-reboot-recovery.env"
  local clients_file="$evidence_dir/fleet-after-reboot.txt"
  if [[ -f "$recovery_file" ]]; then
    recovery_status="$(grep -E '^FLEET_REBOOT_RECOVERY=' "$recovery_file" | tail -n1 | cut -d= -f2-)"
  fi
  if [[ "$recovery_status" == PASS && -f "$clients_file" ]] && grep -qi ONLINE "$clients_file"; then
    pq_gate SERVER_REBOOT_RECOVERY PASS
    pq_gate CLIENT_RESTART_RECOVERY PASS
    pq_gate RECONNECT_STORM PASS
    return 0
  fi
  pq_note "matrix reboot recovery evidence missing/failed (status=${recovery_status:-absent})"
  pq_gate SERVER_REBOOT_RECOVERY FAIL
  pq_gate CLIENT_RESTART_RECOVERY FAIL
  pq_gate RECONNECT_STORM FAIL
  return 1
}

pq_precheck_hosts() {
  local fails=0
  local stale
  stale="$(grep -c '221\.139\.249\.112' "$HOME/.ssh/config" 2>/dev/null || true)"
  if [[ "${stale:-0}" != "0" ]]; then
    pq_note "STALE_112_REFERENCE_IN_ACTIVE_CONFIG=$stale"
    fails=$((fails + 1))
  else
    pq_note "STALE_112_REFERENCE_IN_ACTIVE_CONFIG=0"
  fi
  if pq_ssh "$PROD_QUAL_SERVER" 'hostname' >/dev/null 2>&1; then
    pq_gate SERVER_SSH PASS
  else
    pq_gate SERVER_SSH FAIL
    fails=$((fails + 1))
  fi
  if pq_ssh "$PROD_QUAL_SERVER" 'sudo -n true' >/dev/null 2>&1; then
    pq_gate SERVER_SUDO PASS
  else
    pq_gate SERVER_SUDO FAIL
    fails=$((fails + 1))
  fi
  local entry alias label
  for entry in "${PROD_QUAL_HOSTS[@]}"; do
    label="$(pq_gate_token "${entry%%:*}")"
    alias="${entry#*:}"; alias="${alias%%:*}"
    if pq_ssh "$alias" 'echo ok' >/dev/null 2>&1; then
      pq_gate "${label}_SSH" PASS
    else
      pq_gate "${label}_SSH" FAIL
      fails=$((fails + 1))
    fi
  done
  return "$fails"
}

pq_head_sha() {
  git -C "$PROD_QUAL_ROOT" rev-parse HEAD
}

pq_macos_listener_owned() {
  # Ownership proof for :2222 reverse-SSH cleanup. Never kill unrelated listeners.
  # Accept if: recorded PID matches, or cmdline looks like our reverse tunnel, or
  # process user matches the expected macOS reverse-SSH owner on this controller.
  local pid="$1"
  local recorded="${PROD_QUAL_MACOS_SSH_PID:-}"
  local recorded_file="${PROD_QUAL_MACOS_SSH_PID_FILE:-/tmp/frp-macos-reverse-ssh.pid}"
  local expect_user="${PROD_QUAL_MACOS_SSH_USER:-}"
  [[ -n "$pid" && "$pid" =~ ^[0-9]+$ ]] || return 1
  if [[ -z "$recorded" && -f "$recorded_file" ]]; then
    recorded="$(tr -d '[:space:]' <"$recorded_file" 2>/dev/null || true)"
  fi
  if [[ -n "$recorded" && "$recorded" == "$pid" ]]; then
    return 0
  fi
  local cmdline=""
  cmdline="$(ps -p "$pid" -o args= 2>/dev/null || true)"
  if printf '%s' "$cmdline" | grep -Eqi \
    'frp-e2e-macos|macos.*2222|2222.*(ssh|autossh)|reverse.?ssh|sshd.*:2222|ssh.*-R.*2222'; then
    return 0
  fi
  if [[ -n "$expect_user" ]]; then
    local owner=""
    owner="$(ps -p "$pid" -o user= 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ -n "$owner" && "$owner" == "$expect_user" ]]; then
      # User match alone is insufficient without a tunnel-ish cmdline.
      if printf '%s' "$cmdline" | grep -Eqi 'ssh|autossh|sshd|reverse'; then
        return 0
      fi
    fi
  fi
  return 1
}

pq_wait_macos() {
  [[ -n "$PQ_MAC" ]] || return 1
  local max="${1:-60}"
  local t
  pq_note "Waiting for macOS reverse SSH (max ${max} tries)..."
  for t in $(seq 1 "$max"); do
    if ssh "${PROD_QUAL_SSH_OPTS[@]}" -o ConnectTimeout=6 "$PQ_MAC" 'echo ok' >/dev/null 2>&1; then
      pq_note "MACOS_SSH_READY try=$t"
      return 0
    fi
    # Clear only owned stale listeners so Mac-side launchd can rebind.
    # Never kill an unrelated :2222 process (ownership via cmdline/user/recorded PID).
    local p
    for p in $(sudo -n lsof -t -iTCP:2222 -sTCP:LISTEN 2>/dev/null || true); do
      if pq_macos_listener_owned "$p"; then
        pq_note "MACOS_STALE_LISTENER_KILL pid=$p (owned)"
        sudo -n kill "$p" 2>/dev/null || true
      else
        pq_note "MACOS_STALE_LISTENER_SKIP pid=$p (unrelated; not owned)"
      fi
    done
    sleep 10
  done
  pq_note "MACOS_SSH_NOT_READY after ${max} tries"
  return 1
}

pq_matrix_platform_gate() {
  # Args: tsv_path
  # INSTALL / ENROLL / SERVICE are required for a platform PASS.
  # REBOOT / UNINSTALL / DNS may be intentional SKIP on some profiles.
  # Unexpected values (empty, UNKNOWN, etc.) are FAIL — never silent PASS.
  local tsv="$1"
  [[ -f "$tsv" ]] || return 1
  local plat install enroll service reboot uninstall dns
  local any_fail=0
  local -A observed=()
  local allowed_skip='^(PASS|SKIP|HEADROOM_LIMIT)$'
  while IFS=$'\t' read -r plat install enroll service reboot uninstall dns; do
    [[ "$plat" == "PLATFORM" || -z "$plat" ]] && continue
    [[ "$plat" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || { any_fail=1; continue; }
    [[ -z "${observed[$plat]+x}" ]] || { any_fail=1; continue; }
    observed[$plat]=1
    local status=PASS
    # Normalize empties to UNKNOWN so they cannot slip through as PASS.
    [[ -n "$install" ]] || install=UNKNOWN
    [[ -n "$enroll" ]] || enroll=UNKNOWN
    [[ -n "$service" ]] || service=UNKNOWN
    [[ -n "$reboot" ]] || reboot=UNKNOWN
    [[ -n "$uninstall" ]] || uninstall=UNKNOWN
    [[ -n "$dns" ]] || dns=UNKNOWN

    if [[ "$install" == "FAIL" || "$enroll" == "FAIL" || "$service" == "FAIL" ]]; then
      status=FAIL
      any_fail=1
    elif [[ "$install" == "BLOCKED" || "$enroll" == "BLOCKED" || "$service" == "BLOCKED" ]]; then
      status=BLOCKED
      any_fail=1
    elif [[ "$install" != "PASS" || "$enroll" != "PASS" || "$service" != "PASS" ]]; then
      # Required columns must be PASS. SKIP/UNKNOWN/empty on SERVICE is not OK.
      status=FAIL
      any_fail=1
    else
      # Optional columns: only PASS, intentional SKIP, or HEADROOM_LIMIT allowed.
      for col in "$reboot" "$uninstall" "$dns"; do
        if [[ "$col" == "FAIL" ]]; then
          status=FAIL
          any_fail=1
          break
        elif [[ "$col" == "BLOCKED" ]]; then
          status=BLOCKED
          any_fail=1
          break
        elif [[ ! "$col" =~ $allowed_skip ]]; then
          status=FAIL
          any_fail=1
          break
        fi
      done
    fi
    local profile_gate; profile_gate="$(pq_gate_token "$plat")"
    pq_gate "PLATFORM_${profile_gate}_REAL_E2E" "$status"
    case "$plat" in
      ubuntu-24.04|baseline-linux) pq_gate UBUNTU_REAL_E2E "$status" ;;
      rocky-linux-8.10) pq_gate ROCKY_REAL_E2E "$status" ;;
      amazon-linux-2023) pq_gate AWS_LINUX_REAL_E2E "$status" ;;
      macos-arm64) pq_gate MACOS_REAL_E2E "$status" ;;
      windows-10) pq_gate WINDOWS_REAL_E2E "$status" ;;
    esac
  done <"$tsv"
  if [[ "$PROD_QUAL_INVENTORY_CONFIGURED" == yes ]]; then
    local required_profiles=() required
    IFS=',' read -r -a required_profiles <<<"$PROD_QUAL_MATRIX_TARGETS"
    # Do not turn a missing native platform or omitted assigned guest into a release PASS.
    for required in "${required_profiles[@]}" macos-arm64 windows-10; do
      if [[ -z "${observed[$required]+x}" ]]; then
        local missing_gate; missing_gate="$(pq_gate_token "$required")"
        pq_gate "PLATFORM_${missing_gate}_REAL_E2E" BLOCKED
        any_fail=1
      fi
    done
  fi
  return "$any_fail"
}

pq_record_macos_retry() {
  local retry_row="$1"
  if [[ -s "$retry_row" ]] && awk -F'\t' \
    'NR==1 { valid=($2=="PASS" && $3=="PASS" && $4=="PASS"); exit } END { if (NR==0) exit 1; exit !valid }' \
    "$retry_row"; then
    pq_gate MACOS_REAL_E2E_RETRY PASS
  else
    pq_gate MACOS_REAL_E2E_RETRY FAIL
  fi
}

#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

PURGE=false
PURGE_YES=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --purge) PURGE=true; shift ;;
    --yes|-y) PURGE_YES=true; shift ;;
    -h|--help)
      cat <<'EOF'
Usage: uninstall-server.sh [--purge] [--yes]

Remove the Data Relay Link server role completely from this host.

Product-owned binaries, services, configuration, identity, tokens, CA
material, registry, reservations, backups, caches, locks, and empty
product directories are deleted. Backup/restore is the way to keep data.

  --purge   Compatibility alias; same as default complete uninstall
  --yes     Compatibility alias; accepted and ignored

Server and Agent roles cannot coexist on one host. If role detection finds
conflicting or ambiguous state, this command refuses before changing files.
EOF
      exit 0
      ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

# An explicitly empty test root is a harness configuration error, not consent
# to fall back to the installed host. Reject it before any host mutation.
if [[ ${FRP_UNINSTALL_TEST_ROOT+x} == x && -z "${FRP_UNINSTALL_TEST_ROOT:-}" ]]; then
  echo "ERROR: empty uninstall test root" >&2
  echo "FAILURE_CLASS=PATH_DELETION_REFUSED" >&2
  exit 2
fi

if [[ ${EUID} -ne 0 && -z "${FRP_UNINSTALL_TEST_ROOT:-}" ]]; then
  echo 'Run as root' >&2
  exit 1
fi

# Resolve the directory of this script when executed as a real file.
# Stdin / bash -s execution leaves BASH_SOURCE[0] unset under `set -u`;
# never fall back to $0 (may be "bash") or the current working directory.
frp_u_script_dir() {
  local src=""
  if [[ -n "${BASH_SOURCE[0]+x}" && -n "${BASH_SOURCE[0]}" ]]; then
    src="${BASH_SOURCE[0]}"
  fi
  if [[ -z "$src" || "$src" == "-" || "$src" == "bash" || "$src" == "sh" ]]; then
    printf ''
    return 0
  fi
  if [[ ! -f "$src" ]]; then
    printf ''
    return 0
  fi
  cd "$(dirname "$src")" && pwd
}
_HERE="$(frp_u_script_dir)"

frp_u_path() {
  local p="$1"
  if [[ -n "${FRP_UNINSTALL_TEST_ROOT:-}" ]]; then
    printf '%s' "${FRP_UNINSTALL_TEST_ROOT}${p}"
  else
    printf '%s' "$p"
  fi
}

frp_u_has_product_paths() {
  local marker path
  for marker in \
    /etc/drlink /etc/frp /var/lib/drlink /usr/local/lib/drlink \
    /etc/systemd/system/drlink-server.service \
    /etc/systemd/system/drlink-allocator.service \
    /etc/systemd/system/drlink-client.service \
    /usr/local/bin/drlink /usr/local/bin/frpctl /usr/local/bin/frps \
    /usr/local/bin/frpc /usr/local/bin/frp-client \
    /usr/local/sbin/frp-create-client; do
    path="$(frp_u_path "$marker")"
    if [[ -e "$path" || -L "$path" ]]; then
      return 0
    fi
  done
  return 1
}

frp_u_require_expected_role() {
  local expected="$1" root doctor role
  root="${FRP_UNINSTALL_TEST_ROOT:-}"
  doctor="$(frp_u_path /usr/local/lib/drlink/frp_doctor.py)"
  if [[ ! -f "$doctor" && -n "${_HERE:-}" ]]; then
    [[ -f "${_HERE}/lib/frp_doctor.py" ]] && doctor="${_HERE}/lib/frp_doctor.py"
    [[ -f "$doctor" ]] || doctor="${_HERE}/../lib/frp_doctor.py"
  fi
  if [[ ! -f "$doctor" ]]; then
    if ! frp_u_has_product_paths; then
      FRP_UNINSTALL_NOOP=1
      return 0
    fi
    echo "ERROR: role diagnostics unavailable; refusing uninstall." >&2
    return 1
  fi
  role="$(PYTHONDONTWRITEBYTECODE=1 python3 - "$doctor" "$root" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).resolve().parent))
from frp_doctor import Paths, detect_role
print(detect_role(Paths(sys.argv[2])).get('role') or 'unknown')
PY
  )" || role=unknown
  case "$expected:$role" in
    server:server|server:partial_server|server:uninstalled) return 0 ;;
    *)
      echo "ERROR: Server uninstall requires a single Server role; detected ${role}. Refusing mutation." >&2
      return 1
      ;;
  esac
}

frp_u_unsafe_path() {
  local path="${1:-}"
  if [[ -z "$path" || "$path" == "/" || "$path" == "." || "$path" == ".." || "$path" == "//" ]]; then
    return 0
  fi
  case "$path" in
    /*) ;;
    *) return 0 ;;
  esac
  return 1
}

frp_u_safe_rm_rf() {
  local path="${1:-}"
  if frp_u_unsafe_path "$path"; then
    echo "ERROR: refusing unsafe recursive deletion" >&2
    echo "FAILURE_CLASS=PATH_DELETION_REFUSED" >&2
    return 1
  fi
  if [[ -L "$path" ]]; then
    echo "ERROR: refusing to recursively delete through a symlink" >&2
    echo "FAILURE_CLASS=SYMLINK_REFUSED" >&2
    return 1
  fi
  if [[ ! -e "$path" ]]; then
    return 0
  fi
  if [[ ! -d "$path" ]]; then
    echo "ERROR: refusing recursive deletion of a non-directory" >&2
    echo "FAILURE_CLASS=PATH_DELETION_REFUSED" >&2
    return 1
  fi
  rm -rf "$path"
}

frp_u_rm_file() {
  local path="${1:-}"
  if frp_u_unsafe_path "$path"; then
    echo "ERROR: refusing unsafe file deletion" >&2
    echo "FAILURE_CLASS=PATH_DELETION_REFUSED" >&2
    return 1
  fi
  rm -f "$path"
}

frp_u_has_server_control_state() {
  [[ -d "$(frp_u_path /var/lib/drlink)" ]] \
    || [[ -e "$(frp_u_path /etc/drlink/config.json)" ]] \
    || [[ -e "$(frp_u_path /etc/frp/server_token)" ]] \
    || [[ -e "$(frp_u_path /var/lib/drlink/registry.json)" ]]
}

frp_u_remove_legacy_sbin_wrappers() {
  local tool
  frp_u_rm_file "$(frp_u_path /usr/local/sbin/frpctl)"
  frp_u_rm_file "$(frp_u_path /usr/local/bin/frpctl)"
  frp_u_rm_file "$(frp_u_path /usr/bin/drlink)"
  for tool in frp-create-client frp-enrollments frp-enrollment-revoke frp-enrollment-purge frp-enroll-bulk \
    frp-clients frp-client-info frp-client-set frp-release-client \
    frp-release-service frp-access frp-egress frp-profile frp-revoke-client frp-set-client-installer-url \
    frp-server-set frp-server-status frp-update frp-upstream frp-project-update frp-backup frp-restore frp-support-bundle \
    frp-groups frp-group-set; do
    frp_u_rm_file "$(frp_u_path /usr/local/sbin/${tool})"
  done
}

frp_u_project_files_py() {
  local cand
  local cands=( "$(frp_u_path /usr/local/lib/drlink/frp_project_files.py)" )
  if [[ -n "${_HERE:-}" ]]; then
    cands+=(
      "${_HERE}/lib/frp_project_files.py"
      "${_HERE}/../lib/frp_project_files.py"
    )
  fi
  for cand in "${cands[@]}"; do
    if [[ -f "$cand" ]]; then
      printf '%s' "$cand"
      return 0
    fi
  done
  return 1
}

frp_u_require_expected_role server || exit 1
if [[ "${FRP_UNINSTALL_NOOP:-}" == "1" ]]; then
  echo "Nothing to uninstall; no product state found."
  exit 0
fi


frp_u_legacy_marker_is_server() {
  local legacy="$1" op
  [[ -f "$legacy" ]] || return 1
  op="$(python3 - "$legacy" <<'PY'
import json, sys
from pathlib import Path
try:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(0)
print(str(data.get("operation") or "").strip())
PY
)"
  case "$op" in
    install|project-update|frp-update) return 0 ;;
    *) return 1 ;;
  esac
}

frp_u_release_control_locks() {
  if [[ -n "${FRP_UNINSTALL_ROLE_LOCK_FD:-}" ]]; then
    flock -u "$FRP_UNINSTALL_ROLE_LOCK_FD" 2>/dev/null || true
    { exec {FRP_UNINSTALL_ROLE_LOCK_FD}>&-; } 2>/dev/null || true
    unset FRP_UNINSTALL_ROLE_LOCK_FD
  fi
  if [[ -n "${FRP_UNINSTALL_LOCK_HOLD:-}" ]]; then
    rm -f "$FRP_UNINSTALL_LOCK_HOLD"
  fi
  if [[ -n "${FRP_UNINSTALL_LOCKER_PID:-}" ]]; then
    wait "$FRP_UNINSTALL_LOCKER_PID" 2>/dev/null || true
    unset FRP_UNINSTALL_LOCKER_PID
  fi
  if [[ -n "${FRP_UNINSTALL_LOCK_STATUS:-}" ]]; then
    rm -f "$FRP_UNINSTALL_LOCK_STATUS"
  fi
  unset FRP_UNINSTALL_LOCK_HOLD FRP_UNINSTALL_LOCK_STATUS
}

frp_u_acquire_control_locks() {
  local timeout life_lock ctrl_lock reg_lock status deadline role_lock
  timeout="${FRP_UNINSTALL_LOCK_TIMEOUT:-30}"
  life_lock="$(frp_u_path /var/lib/drlink/server-lifecycle.lock)"
  ctrl_lock="$(frp_u_path /var/lib/drlink/control-state.lock)"
  reg_lock="$(frp_u_path /var/lib/drlink/registry.lock)"
  if [[ -z "${FRP_UNINSTALL_TEST_ROOT:-}" || -n "${DRLINK_HOST_ROLE_LOCK_FILE:-}" ]]; then
    role_lock="${DRLINK_HOST_ROLE_LOCK_FILE:-/run/drlink-host-role-install.lock}"
    mkdir -p "$(dirname "$role_lock")"
    if [[ -L "$role_lock" || ( -e "$role_lock" && ! -f "$role_lock" ) ]]; then
      echo "ERROR: unsafe shared host-role lock path." >&2
      echo "FAILURE_CLASS=LOCK_CONTENTION" >&2
      exit 1
    fi
    if ! command -v flock >/dev/null 2>&1; then
      echo "ERROR: flock is required to serialize server uninstall with host lifecycle operations." >&2
      echo "FAILURE_CLASS=LOCK_CONTENTION" >&2
      exit 1
    fi
    exec {FRP_UNINSTALL_ROLE_LOCK_FD}>>"$role_lock"
    if ! flock -n "$FRP_UNINSTALL_ROLE_LOCK_FD"; then
      echo "ERROR: another Server or Agent lifecycle operation is already running." >&2
      echo "FAILURE_CLASS=LOCK_CONTENTION" >&2
      exit 1
    fi
    chmod 600 "$role_lock" 2>/dev/null || true
  fi
  mkdir -p "$(dirname "$life_lock")" "$(dirname "$ctrl_lock")" "$(dirname "$reg_lock")"
  if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 is required to serialize server uninstall." >&2
    echo "FAILURE_CLASS=LOCK_CONTENTION" >&2
    exit 1
  fi
  # Hold canonical fcntl locks (same as backup/restore) without depending on
  # the util-linux flock CLI, which minimal Amazon Linux hosts may omit.
  FRP_UNINSTALL_LOCK_HOLD="$(mktemp "${TMPDIR:-/tmp}/frp-uninstall-hold.XXXXXX")"
  FRP_UNINSTALL_LOCK_STATUS="$(mktemp "${TMPDIR:-/tmp}/frp-uninstall-status.XXXXXX")"
  python3 - "$life_lock" "$ctrl_lock" "$reg_lock" "$timeout" "$FRP_UNINSTALL_LOCK_HOLD" "$FRP_UNINSTALL_LOCK_STATUS" <<'PY' &
import fcntl
import os
import sys
import time

life_path, ctrl_path, reg_path, timeout_s, hold_path, status_path = (
    sys.argv[1],
    sys.argv[2],
    sys.argv[3],
    float(sys.argv[4]),
    sys.argv[5],
    sys.argv[6],
)
deadline = time.monotonic() + timeout_s


def write_status(msg):
    tmp = status_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(msg)
    os.replace(tmp, status_path)


def lock_nb(path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= deadline:
                os.close(fd)
                raise TimeoutError
            time.sleep(0.05)


try:
    parent = os.path.dirname(life_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    parent = os.path.dirname(ctrl_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    parent = os.path.dirname(reg_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    life_fd = lock_nb(life_path)
    ctrl_fd = lock_nb(ctrl_path)
    reg_fd = lock_nb(reg_path)
    write_status("LOCKED")
    while os.path.exists(hold_path):
        time.sleep(0.05)
    os.close(reg_fd)
    os.close(ctrl_fd)
    os.close(life_fd)
except TimeoutError:
    write_status("TIMEOUT")
    raise SystemExit(2)
except Exception:
    write_status("ERROR")
    raise
PY
  FRP_UNINSTALL_LOCKER_PID=$!
  status=""
  deadline=$((SECONDS + timeout + 2))
  while (( SECONDS < deadline )); do
    if [[ -s "$FRP_UNINSTALL_LOCK_STATUS" ]]; then
      status="$(tr -d '\n' <"$FRP_UNINSTALL_LOCK_STATUS" || true)"
      break
    fi
    if ! kill -0 "$FRP_UNINSTALL_LOCKER_PID" 2>/dev/null; then
      status="$(tr -d '\n' <"$FRP_UNINSTALL_LOCK_STATUS" 2>/dev/null || true)"
      break
    fi
    sleep 0.05
  done
  if [[ "$status" != "LOCKED" ]]; then
    echo "ERROR: timed out waiting for the server control locks." >&2
    echo "FAILURE_CLASS=LOCK_CONTENTION" >&2
    frp_u_release_control_locks
    exit 1
  fi
  trap 'frp_u_release_control_locks' EXIT
  if [[ -n "${FRP_UNINSTALL_LOCK_HOOK_READY:-}" ]]; then
    printf 'ready\n' >"$FRP_UNINSTALL_LOCK_HOOK_READY"
    if [[ -n "${FRP_UNINSTALL_LOCK_HOOK_GO:-}" ]]; then
      local hook_wait start_s
      hook_wait="${FRP_UNINSTALL_LOCK_HOOK_WAIT:-10}"
      start_s=$SECONDS
      while (( SECONDS - start_s < hook_wait )); do
        if [[ -f "$FRP_UNINSTALL_LOCK_HOOK_GO" ]]; then
          break
        fi
        sleep 0.05
      done
    fi
  fi
}

frp_u_systemctl() {
  if [[ -n "${FRP_UNINSTALL_HOOK_SYSTEMCTL:-}" ]]; then
    "${FRP_UNINSTALL_HOOK_SYSTEMCTL}" "$@"
    return $?
  fi
  command -v systemctl >/dev/null 2>&1 || return 1
  systemctl "$@"
}

frp_u_unit_load_state() {
  local unit="$1" st
  st="$(frp_u_systemctl show -p LoadState --value "$unit" 2>/dev/null || true)"
  printf '%s' "$st"
}

frp_u_unit_exists() {
  local st
  st="$(frp_u_unit_load_state "$1")"
  [[ "$st" == "loaded" || "$st" == "masked" || "$st" == "stub" ]]
}

frp_u_unit_active() {
  local st
  st="$(frp_u_systemctl is-active "$1" 2>/dev/null || true)"
  [[ "$st" == "active" || "$st" == "activating" || "$st" == "reloading" ]]
}

# Historical frps.service must match product ExecStart/Description fingerprints.
frp_u_legacy_server_unit_is_product_owned() {
  local unit_file="${1:-}"
  local desc="" exec_line="" line
  [[ -n "$unit_file" && -f "$unit_file" ]] || return 1
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      Description=*) desc="${line#Description=}" ;;
      ExecStart=*) exec_line="${line#ExecStart=}" ;;
    esac
  done <"$unit_file"
  case "$exec_line" in
    */usr/local/bin/frps\ -c\ /etc/frp/frps.toml|*/usr/local/bin/frps\ -c\ /etc/frp/frps.toml\ *) ;;
    /usr/local/bin/frps\ -c\ /etc/frp/frps.toml|/usr/local/bin/frps\ -c\ /etc/frp/frps.toml\ *) ;;
    *) return 1 ;;
  esac
  case "$desc" in
    'FRP Server'|'Data Relay Link Server'|'Data Relay Link Server (legacy unit name; use drlink-server)')
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

frp_u_should_manage_unit() {
  local unit="$1"
  local unit_file
  if [[ "$unit" != "frps" ]]; then
    return 0
  fi
  unit_file="$(frp_u_path /etc/systemd/system/frps.service)"
  if [[ -f "$unit_file" ]] && frp_u_legacy_server_unit_is_product_owned "$unit_file"; then
    return 0
  fi
  return 1
}

frp_u_rm_legacy_frps_unit_if_owned() {
  local unit_file
  unit_file="$(frp_u_path /etc/systemd/system/frps.service)"
  [[ -f "$unit_file" ]] || return 0
  if frp_u_legacy_server_unit_is_product_owned "$unit_file"; then
    frp_u_rm_file "$unit_file"
  else
    echo "WARNING: leaving non-product frps.service in place at ${unit_file}" >&2
  fi
}

frp_u_web_units() {
  # The manager first: it would start the others again. Sockets before the
  # services they start.
  printf '%s\n' drlink-web-manager.socket drlink-web-manager.service drlink-relay.socket drlink-relay.service \
    drlink-web-authority.socket drlink-web-authority.service
  local record
  for record in "$(frp_u_path /var/lib/drlink/web/lanes)"/*/; do
    [[ -d "$record" ]] || continue
    printf 'drlink-web-lane@%s.service\n' "$(basename "$record")"
  done
}

frp_u_stop_product_units() {
  local unit
  for unit in $(frp_u_web_units) drlink-mcp-tls-renew.timer drlink-mcp-tls-renew drlink-mcp-bridge drlink-frontend drlink-tcp-egress drlink-egress drlink-access drlink-allocator drlink-server frps frp-port-allocator frp-access-plugin frp-egress-gateway frp-frontend; do
    if ! frp_u_should_manage_unit "$unit"; then
      continue
    fi
    if ! frp_u_unit_exists "$unit" && ! frp_u_unit_active "$unit"; then
      continue
    fi
    if frp_u_unit_active "$unit"; then
      if ! frp_u_systemctl stop "$unit"; then
        echo "ERROR: failed to stop ${unit}." >&2
        echo "FAILURE_CLASS=SERVICE_STOP_FAILED" >&2
        return 1
      fi
    fi
    if frp_u_unit_active "$unit"; then
      echo "ERROR: ${unit} remains active after stop." >&2
      echo "FAILURE_CLASS=SERVICE_STILL_ACTIVE" >&2
      return 1
    fi
  done
  return 0
}

frp_u_disable_product_units() {
  local unit enabled
  for unit in $(frp_u_web_units) drlink-mcp-tls-renew.timer drlink-mcp-tls-renew drlink-mcp-bridge drlink-frontend drlink-tcp-egress drlink-egress drlink-access drlink-allocator drlink-server frps frp-port-allocator frp-access-plugin frp-egress-gateway frp-frontend; do
    if ! frp_u_should_manage_unit "$unit"; then
      continue
    fi
    if ! frp_u_unit_exists "$unit"; then
      continue
    fi
    if frp_u_systemctl disable "$unit" >/dev/null 2>&1; then
      continue
    fi
    enabled="$(frp_u_systemctl is-enabled "$unit" 2>/dev/null || true)"
    case "$enabled" in
      enabled|enabled-runtime|linked|linked-runtime)
        echo "ERROR: failed to disable ${unit}." >&2
        echo "FAILURE_CLASS=SERVICE_DISABLE_FAILED" >&2
        return 1
        ;;
    esac
  done
  return 0
}

# Do not recreate /var/lib/drlink merely to take locks. Leftover empty library
# trees can be removed without control-plane serialization.
if frp_u_has_server_control_state; then
  frp_u_acquire_control_locks
fi

SKIP_SYSTEMD=0
if [[ "${FRP_UNINSTALL_HOOK_SKIP_SYSTEMD:-}" == "1" ]]; then
  SKIP_SYSTEMD=1
elif [[ -n "${FRP_UNINSTALL_TEST_ROOT:-}" && -z "${FRP_UNINSTALL_HOOK_SYSTEMCTL:-}" ]]; then
  SKIP_SYSTEMD=1
elif [[ -z "${FRP_UNINSTALL_HOOK_SYSTEMCTL:-}" ]] && ! command -v systemctl >/dev/null 2>&1; then
  if [[ -z "${FRP_UNINSTALL_TEST_ROOT:-}" ]]; then
    echo "ERROR: cannot prove product services are stopped (systemctl is unavailable)." >&2
    echo "FAILURE_CLASS=SERVICE_STOP_FAILED" >&2
    exit 1
  fi
  SKIP_SYSTEMD=1
fi

if [[ "$SKIP_SYSTEMD" != "1" ]]; then
  if ! frp_u_stop_product_units; then
    exit 1
  fi
  if ! frp_u_disable_product_units; then
    exit 1
  fi
fi
# Never enable, start, or unmask distro nginx.service. Uninstall removes
# drlink-frontend.service only. If this project installed nginx and disabled
# the distro unit, leave nginx.service disabled. Do not restore unknown
# external nginx configuration.

# Remove managed project files from the canonical server manifest.
if py="$(frp_u_project_files_py)"; then
  mapfile -t _managed_rels < <(python3 "$py" managed-rels --single443 2>/dev/null || python3 "$py" managed-rels)
  for rel in ${_managed_rels[@]+"${_managed_rels[@]}"}; do
    [[ -n "$rel" ]] || continue
    frp_u_rm_file "$(frp_u_path "/${rel}")"
  done
  # Legacy unit name is not in the managed manifest; retire only when product-owned.
  frp_u_rm_legacy_frps_unit_if_owned
else
  # Fallback when the helper is already gone (partial uninstall / exotic layout).
  frp_u_rm_file "$(frp_u_path /etc/systemd/system/drlink-server.service)"
  frp_u_rm_file "$(frp_u_path /etc/systemd/system/drlink-allocator.service)"
  for f in drlink-relay.socket drlink-relay.service drlink-web-authority.socket drlink-web-authority.service \
    drlink-web-manager.socket drlink-web-manager.service drlink-web-lane@.service; do
    frp_u_rm_file "$(frp_u_path "/etc/systemd/system/${f}")"
  done
  frp_u_rm_file "$(frp_u_path /etc/systemd/system/drlink-access.service)"
  frp_u_rm_file "$(frp_u_path /etc/systemd/system/drlink-egress.service)"
  frp_u_rm_file "$(frp_u_path /etc/systemd/system/drlink-tcp-egress.service)"
  frp_u_rm_file "$(frp_u_path /etc/systemd/system/drlink-frontend.service)"
  # Legacy unit names from pre-rename installs.
  frp_u_rm_legacy_frps_unit_if_owned
  frp_u_rm_file "$(frp_u_path /etc/systemd/system/frp-port-allocator.service)"
  frp_u_rm_file "$(frp_u_path /etc/systemd/system/frp-access-plugin.service)"
  frp_u_rm_file "$(frp_u_path /etc/systemd/system/frp-egress-gateway.service)"
  frp_u_rm_file "$(frp_u_path /etc/systemd/system/frp-frontend.service)"
  frp_u_rm_file "$(frp_u_path /etc/drlink/frontend.conf)"
  frp_u_rm_file "$(frp_u_path /usr/local/bin/frps)"
  for tool in frp-create-client frp-enrollments frp-enrollment-revoke frp-enrollment-purge frp-enroll-bulk \
    frp-clients frp-client-info frp-client-set frp-release-client \
    frp-release-service frp-access frp-egress frp-profile frp-revoke-client frp-set-client-installer-url \
    frp-server-set frp-server-status frp-update frp-upstream frp-project-update frp-backup frp-restore frp-support-bundle     frp-groups frp-group-set; do
    frp_u_rm_file "$(frp_u_path /usr/local/sbin/${tool})"
    frp_u_rm_file "$(frp_u_path /usr/local/lib/drlink/${tool})"
  done
  frp_u_rm_file "$(frp_u_path /usr/local/sbin/frpctl)"
  frp_u_rm_file "$(frp_u_path /usr/local/bin/frpctl)"
  frp_u_rm_file "$(frp_u_path /usr/local/bin/drlink)"
  frp_u_rm_file "$(frp_u_path /usr/local/lib/drlink/frpctl)"
  libdir="$(frp_u_path /usr/local/lib/drlink)"
  if [[ -d "$libdir" && ! -L "$libdir" ]]; then
    for f in frp-port-allocator.py frp-access-plugin.py frp-egress-gateway.py drlink-tcp-egress.py frp_access_control.py frp_egress_control.py frp_egress_runtime.py frp_pki.py frp_frontend.py frp_client_registry.py \
      frp_enrollment_lifecycle.py frp_audit.py frp_zero_touch.py drlink_qualified_artifacts.py \
      frp_install_txn.py frp_software_rollback.py frp_health_check.py frp_service_profiles.py \
      frp-server-upgrade.sh frp_project_files.py frp_control_locks.py frp_server_config.py \
      server-project-files.manifest release-manifest.json SHA256SUMS; do
      frp_u_rm_file "${libdir}/${f}"
    done
    for f in frp-common.sh frp_mgmt_auth.py frp_health_check.py frp-client-common.sh \
      frp-doctor-common.sh frp_doctor.py frp_support_bundle.py frp_ctl_grammar.py \
      frp_cli_catalog.py frp_version_identity.py frp_cli_final_commands.json frp_service_profiles.py frp_ctl_repl.py drlink_cli.py drlink_cli_json.py drlink_backup_seal.py; do
      frp_u_rm_file "${libdir}/${f}"
    done
  fi
fi
frp_u_rm_file "$(frp_u_path /usr/local/bin/frps)"
frp_u_rm_file "$(frp_u_path /usr/local/bin/drlink)"
frp_u_rm_file "$(frp_u_path /etc/drlink/frontend.conf)"
frp_u_remove_legacy_sbin_wrappers
frp_u_safe_rm_rf "$(frp_u_path /usr/local/share/drlink/artifacts)"

libdir="$(frp_u_path /usr/local/lib/drlink)"
if [[ -L "$libdir" ]]; then
  echo "ERROR: refusing to delete symlink library directory" >&2
  echo "FAILURE_CLASS=SYMLINK_REFUSED" >&2
  echo "FAILURE_CLASS=UNINSTALL_PARTIAL" >&2
  exit 1
fi

if [[ "$SKIP_SYSTEMD" != "1" ]]; then
  frp_u_systemctl daemon-reload || {
    echo "ERROR: systemd daemon-reload failed." >&2
    echo "FAILURE_CLASS=SERVICE_STOP_FAILED" >&2
    exit 1
  }
  frp_u_systemctl reset-failed >/dev/null 2>&1 || true
fi

# Default uninstall is complete local removal. --purge/--yes are aliases.
PURGE_FAILED=0
PURGE_REMAINING=""
record_remaining() {
  local p="$1"
  PURGE_FAILED=1
  if [[ -n "$PURGE_REMAINING" ]]; then
    PURGE_REMAINING="${PURGE_REMAINING}
${p}"
  else
    PURGE_REMAINING="$p"
  fi
}

try_rm_file() {
  local path="$1"
  if [[ -e "$path" || -L "$path" ]]; then
    if [[ "${FRP_UNINSTALL_HOOK_PURGE_FAIL_PATH:-}" == "$path" ]]; then
      record_remaining "$path"
      return 0
    fi
    frp_u_rm_file "$path" || record_remaining "$path"
  fi
}

try_rm_rf() {
  local path="$1"
  if [[ "${FRP_UNINSTALL_HOOK_PURGE_FAIL_PATH:-}" == "$path" ]]; then
    record_remaining "$path"
    return 0
  fi
  if [[ -L "$path" ]]; then
    frp_u_rm_file "$path" || record_remaining "$path"
    return 0
  fi
  if [[ -e "$path" ]]; then
    frp_u_safe_rm_rf "$path" || record_remaining "$path"
  fi
}

var_lib="$(frp_u_path /var/lib/drlink)"
# Server-owned pending marker only; never clear client-update-pending.json.
try_rm_file "${var_lib}/server-update-pending.json"
legacy_marker="${var_lib}/update-pending.json"
if frp_u_legacy_marker_is_server "$legacy_marker"; then
  try_rm_file "$legacy_marker"
fi
try_rm_rf "${var_lib}/enrollments"
try_rm_rf "${var_lib}/bootstrap"
try_rm_rf "${var_lib}/agent-runtimes"
try_rm_rf "${var_lib}/backups"
try_rm_file "${var_lib}/registry.json"
try_rm_file "${var_lib}/runtime/client-inventory.json"
try_rm_file "${var_lib}/access-control.json"
try_rm_file "${var_lib}/egress-control.json"
try_rm_file "${var_lib}/service-profiles.json"
try_rm_file "${var_lib}/service-profiles.json.lock"
try_rm_file "${var_lib}/install-grants.json"
try_rm_file "${var_lib}/install-grants.json.lock"
for grant_store_tmp in "${var_lib}"/install-grants.json.*.tmp; do
  [[ -e "$grant_store_tmp" || -L "$grant_store_tmp" ]] || continue
  try_rm_file "$grant_store_tmp"
done
try_rm_file "${var_lib}/drlink.db"
try_rm_file "${var_lib}/drlink.db-wal"
try_rm_file "${var_lib}/drlink.db-shm"
try_rm_rf "${var_lib}/runtime"
try_rm_file "${var_lib}/mgmt-nonces.json"
try_rm_file "${var_lib}/mgmt-nonces.journal"
try_rm_file "${var_lib}/registry.lock"
try_rm_file "${var_lib}/control-state.lock"
try_rm_file "${var_lib}/server-lifecycle.lock"
try_rm_file "${var_lib}/nginx-ownership"
try_rm_file "${var_lib}/install-actions.log"

try_rm_rf "$(frp_u_path /etc/frp)"
try_rm_rf "$(frp_u_path /etc/drlink/pki)"
try_rm_file "$(frp_u_path /etc/drlink/config.json)"
try_rm_file "$(frp_u_path /etc/drlink/version)"
try_rm_rf "$(frp_u_path /var/log/drlink)"
try_rm_rf "$(frp_u_path /var/log/drlink-web)"
for runtime_path in drlink drlink-relay drlink-web-authority drlink-frontend drlink-frps drlink-mcp-control; do
  try_rm_rf "$(frp_u_path "/run/${runtime_path}")"
done
try_rm_file "$(frp_u_path /run/drlink-web-manager.sock)"
rmdir "$(frp_u_path /usr/local/share/drlink)" 2>/dev/null || true
# The approval to run commands on this Server must not come back with a later installation.
try_rm_rf "$(frp_u_path /etc/systemd/system/drlink-mcp-bridge.service.d)"
if [[ "$(frp_u_path /)" == / ]] && command -v semodule >/dev/null 2>&1 && semodule -l 2>/dev/null | grep -q '^drlink-frontend\b'; then
  semodule -r drlink-frontend || echo "WARNING: remove the SELinux policy module with: semodule -r drlink-frontend" >&2
fi
try_rm_rf "$var_lib"
try_rm_rf "$libdir"
try_rm_rf "$(frp_u_path /etc/drlink)"
try_rm_rf "$(frp_u_path /var/log/drlink)"

# install-server.sh creates the AI executor workspace/account (drlink-mcp) and
# the dedicated egress account (drlink-egress). A complete uninstall removes
# them too. Never touch real accounts when running against a test root, and
# only remove low-UID system accounts that this product created.
try_rm_rf "$(frp_u_path /var/lib/drlink-mcp)"
if [[ -z "${FRP_UNINSTALL_TEST_ROOT:-}" ]] && command -v userdel >/dev/null 2>&1; then
  for acct in drlink-mcp drlink-egress drlink-access drlink-frps drlink-mcp-net drlink-frontend drlink-relay \
    drlink-web-authority drlink-web-lane drlink-run drlink-state; do
    if getent passwd "$acct" >/dev/null 2>&1; then
      acct_uid="$(id -u "$acct" 2>/dev/null || echo 65534)"
      if [[ "$acct_uid" =~ ^[0-9]+$ ]] && (( acct_uid < 1000 )); then
        userdel "$acct" >/dev/null 2>&1 || record_remaining "account:$acct"
      else
        record_remaining "account:$acct"
      fi
    fi
    if getent group "$acct" >/dev/null 2>&1; then
      groupdel "$acct" >/dev/null 2>&1 || record_remaining "group:$acct"
    fi
  done
fi

if [[ "$PURGE_FAILED" == "1" ]]; then
  echo "ERROR: server uninstall did not complete." >&2
  echo "FAILURE_CLASS=PURGE_PARTIAL" >&2
  echo "Remaining paths:" >&2
  printf '%s\n' "$PURGE_REMAINING" >&2
  exit 1
fi

echo 'Data Relay Link server removed from this host.'

#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

# Resolve discovery/invalid arguments before privilege checks or host mutation.
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      cat <<'EOF'
Usage: uninstall-client.sh
       uninstall-client.sh --help

Remove the Data Relay Link Agent role completely from this host.
Local software, identity, configuration and autostart state are removed.
Server-side Managed Host records and endpoint reservations remain.

  -h, --help  Show this help without changing the host.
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
if [[ -z "${FRP_UNINSTALL_TEST_ROOT:-${FRP_CLIENT_TEST_ROOT:-}}" && ( ${FRP_UNINSTALL_TEST_ROOT+x} == x || ${FRP_CLIENT_TEST_ROOT+x} == x ) ]]; then
  echo "ERROR: empty uninstall test root" >&2
  echo "FAILURE_CLASS=PATH_DELETION_REFUSED" >&2
  exit 2
fi

if [[ ${EUID} -ne 0 && -z "${FRP_UNINSTALL_TEST_ROOT:-}" && -z "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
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
_frp_u_here="$(frp_u_script_dir)"
_frp_u_macos_cands=()
if [[ -n "${_frp_u_here:-}" ]]; then
  _frp_u_macos_cands+=(
    "${_frp_u_here}/lib/frp-macos.sh"
    "${_frp_u_here}/frp-macos.sh"
  )
fi
_frp_u_macos_cands+=( '/Library/Application Support/drlink/lib/frp-macos.sh' )
for _frp_u_macos in ${_frp_u_macos_cands[@]+"${_frp_u_macos_cands[@]}"}; do
  if [[ -f "$_frp_u_macos" ]]; then
    frp_is_darwin() { [[ "${FRP_TEST_UNAME_S:-$(uname -s)}" == Darwin ]]; }
    frp_command_exists() { command -v "$1" >/dev/null 2>&1; }
    frp_invoke() { local cmd="$1"; shift; command "$cmd" "$@"; }
    # shellcheck disable=SC1090
    . "$_frp_u_macos"
    break
  fi
done
unset _frp_u_macos _frp_u_macos_cands

# The product-owned runtime remains available until the final state-root
# cleanup. Direct uninstaller execution also works without system Python.
if declare -F frp_macos_managed_python >/dev/null 2>&1 && frp_is_darwin; then
  if _frp_u_python="$(frp_macos_managed_python)"; then
    export PATH="${_frp_u_python%/*}:$PATH"
  fi
  unset _frp_u_python
fi

frp_u_is_darwin() {
  declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin
}

# Platform check that does not depend on the optional macOS library being installed
# (a rejected or interrupted install can leave state without lib/frp-macos.sh).
frp_u_host_is_darwin() {
  [[ "${FRP_TEST_UNAME_S:-$(uname -s 2>/dev/null)}" == Darwin ]]
}

frp_u_path() {
  local p="$1"
  local root="${FRP_UNINSTALL_TEST_ROOT:-${FRP_CLIENT_TEST_ROOT:-}}"
  if frp_u_is_darwin && declare -F frp_macos_map_path >/dev/null 2>&1; then
    p="$(frp_macos_map_path "$p")"
  fi
  if [[ -n "$root" ]]; then
    printf '%s' "${root}${p}"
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
    /usr/local/sbin/frp-client \
    '/Library/LaunchDaemons/com.datarelay.drlink.frpc.plist' \
    '/Library/LaunchDaemons/com.datarelay.drlink.lifecycle.plist'; do
    path="$(frp_u_path "$marker")"
    if [[ -e "$path" || -L "$path" ]]; then
      return 0
    fi
  done
  return 1
}

# Without the role diagnostics the role is read from what is left: a removal
# that was cut off took the services and programs of the Agent first, and a
# Server always has one of the others.
frp_u_agent_removal_was_cut_off() {
  local path
  for path in /etc/systemd/system/drlink-client.service /etc/systemd/system/drlink-lifecycle.service \
    /usr/local/bin/frpc /usr/local/bin/frp-client /usr/local/bin/drlink /usr/bin/drlink \
    /etc/drlink/config.json /etc/drlink/pki /etc/frp/server_token /etc/frp/frps.toml \
    /var/lib/drlink/registry.json /var/lib/drlink/runtime /var/lib/drlink/enrollments /usr/local/bin/frps \
    /usr/local/lib/drlink/frp-port-allocator.py /usr/local/lib/drlink/uninstall-server.sh \
    /etc/systemd/system/drlink-server.service /etc/systemd/system/drlink-allocator.service \
    /etc/systemd/system/frps.service; do
    path="$(frp_u_path "$path")"
    [[ ! -e "$path" && ! -L "$path" ]] || return 1
  done
}

frp_u_require_expected_role() {
  local expected="$1" root doctor role
  root="${FRP_UNINSTALL_TEST_ROOT:-${FRP_CLIENT_TEST_ROOT:-}}"
  doctor="$(frp_u_path /usr/local/lib/drlink/frp_doctor.py)"
  if [[ ! -f "$doctor" && -n "${_frp_u_here:-}" ]]; then
    [[ -f "${_frp_u_here}/lib/frp_doctor.py" ]] && doctor="${_frp_u_here}/lib/frp_doctor.py"
    [[ -f "$doctor" ]] || doctor="${_frp_u_here}/../lib/frp_doctor.py"
  fi
  if [[ ! -f "$doctor" ]]; then
    if ! frp_u_has_product_paths; then
      FRP_UNINSTALL_NOOP=1
      return 0
    fi
    if frp_u_host_is_darwin && [[ "$expected" == client ]]; then
      # macOS hosts are Agent-only (the Server is Linux-only), so the role is fixed. A rejected or
      # interrupted install can leave identity state without the doctor or the product library;
      # the official uninstall must still be able to clean that host instead of stranding it.
      # Only an incomplete install qualifies: no enrolled Agent state and no launchd job.
      local mac_state="${root}/Library/Application Support/drlink"
      local mac_daemons="${root}/Library/LaunchDaemons"
      if [[ ! -e "$mac_state/client-state.json" && ! -e "$mac_state/frpc.toml" \
        && ! -e "$mac_daemons/com.datarelay.drlink.frpc.plist" \
        && ! -e "$mac_daemons/com.datarelay.drlink.lifecycle.plist" ]]; then
        rm -rf -- "$mac_state"
        echo "Removed an incomplete Data Relay Link install (no enrolled Agent state)."
        FRP_UNINSTALL_NOOP=1
        return 0
      fi
    fi
    if frp_u_agent_removal_was_cut_off; then
      echo "An earlier removal of the Agent did not finish; it is finished now."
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
    client:client|client:partial_client|client:uninstalled) return 0 ;;
    *)
      echo "ERROR: Agent uninstall requires a single Agent role; detected ${role}. Refusing mutation." >&2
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

frp_u_stop_owned_frpc() {
  local canonical pid exe still
  canonical="$(frp_u_path /usr/local/bin/frpc)"
  [[ -n "$canonical" ]] || return 0
  still=0
  if [[ -d /proc ]]; then
    for pid in /proc/[0-9]*; do
      pid="${pid#/proc/}"
      [[ "$pid" =~ ^[1-9][0-9]*$ ]] || continue
      exe="$(readlink -f "/proc/${pid}/exe" 2>/dev/null || true)"
      if [[ "$exe" == "$canonical" || "$exe" == "${canonical} (deleted)" ]]; then
        kill "$pid" 2>/dev/null || true
        still=1
      fi
    done
  else
    while read -r pid cmd; do
      [[ "$pid" =~ ^[1-9][0-9]*$ ]] || continue
      exe="${cmd%% *}"
      if [[ "$exe" == "$canonical" ]]; then
        kill "$pid" 2>/dev/null || true
        still=1
      fi
    done < <(ps -axo pid=,command= 2>/dev/null || true)
  fi
  if [[ "$still" == "1" ]]; then
    sleep 1
    still=0
    if [[ -d /proc ]]; then
      for pid in /proc/[0-9]*; do
        pid="${pid#/proc/}"
        exe="$(readlink -f "/proc/${pid}/exe" 2>/dev/null || true)"
        if [[ "$exe" == "$canonical" || "$exe" == "${canonical} (deleted)" ]]; then
          kill -9 "$pid" 2>/dev/null || true
          # Its entry stays until the kernel and its parent are done with it. A zombie has no program.
          for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
            [[ -n "$(readlink "/proc/${pid}/exe" 2>/dev/null || true)" ]] || break
            sleep 0.25
          done
          if [[ -n "$(readlink "/proc/${pid}/exe" 2>/dev/null || true)" ]]; then
            echo "ERROR: failed to stop project-owned frpc pid ${pid}" >&2
            echo "FAILURE_CLASS=OWNED_PROCESS_STOP_FAILED" >&2
            return 1
          fi
        fi
      done
    fi
  fi
  return 0
}

SKIP_SYSTEMD=0
if [[ "${FRP_UNINSTALL_HOOK_SKIP_SYSTEMD:-}" == "1" ]]; then
  SKIP_SYSTEMD=1
elif [[ -n "${FRP_UNINSTALL_TEST_ROOT:-}${FRP_CLIENT_TEST_ROOT:-}" && -z "${FRP_UNINSTALL_HOOK_SYSTEMCTL:-}" ]]; then
  SKIP_SYSTEMD=1
fi

echo 'Local software will be removed.'
echo 'Server-side reservations remain.'
echo 'On the DRLink Server, inspect the Managed Host with: show managed-host <HOST>'
echo 'Retiring it with unset managed-host <HOST> removes its record and reservations.'
echo

frp_u_legacy_client_unit_is_product_owned() {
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
    */usr/local/bin/frpc\ -c\ /etc/frp/frpc.toml|*/usr/local/bin/frpc\ -c\ /etc/frp/frpc.toml\ *) ;;
    /usr/local/bin/frpc\ -c\ /etc/frp/frpc.toml|/usr/local/bin/frpc\ -c\ /etc/frp/frpc.toml\ *) ;;
    *) return 1 ;;
  esac
  case "$desc" in
    'FRP Client'|'Data Relay Link Client'|'Data Relay Link Client (legacy unit name; use drlink-client)')
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

frp_u_legacy_systemctl() {
  if [[ -n "${FRP_UNINSTALL_HOOK_SYSTEMCTL:-}" ]]; then
    "${FRP_UNINSTALL_HOOK_SYSTEMCTL}" "$@"
    return $?
  fi
  command -v systemctl >/dev/null 2>&1 || return 1
  systemctl "$@"
}

frp_u_use_systemd() {
  [[ "$SKIP_SYSTEMD" != "1" ]] && ! frp_u_is_darwin \
    && { [[ -n "${FRP_UNINSTALL_HOOK_SYSTEMCTL:-}" ]] || command -v systemctl >/dev/null 2>&1; }
}

frp_u_unit_is_active() {
  local unit="$1" st
  st="$(frp_u_legacy_systemctl is-active "$unit" 2>/dev/null || true)"
  [[ "$st" == "active" || "$st" == "activating" || "$st" == "reloading" ]]
}

frp_u_unit_owns_product_frpc() {
  local unit="$1"
  local main_pid="" exe=""
  if [[ -n "${FRP_LEGACY_RETIRE_HOOK_OWNS_FRPC:-}" ]]; then
    "${FRP_LEGACY_RETIRE_HOOK_OWNS_FRPC}"
    return $?
  fi
  main_pid="$(frp_u_legacy_systemctl show -p MainPID --value "$unit" 2>/dev/null || true)"
  [[ "$main_pid" =~ ^[1-9][0-9]*$ ]] || return 1
  if ! kill -0 "$main_pid" 2>/dev/null; then
    return 1
  fi
  if [[ -e "/proc/${main_pid}/exe" ]]; then
    exe="$(readlink -f "/proc/${main_pid}/exe" 2>/dev/null || true)"
    case "$exe" in
      /usr/local/bin/frpc|/usr/local/bin/frpc\ \(deleted\)) return 0 ;;
    esac
    return 1
  fi
  return 0
}

frp_u_retire_unit_fail_closed() {
  local unit="$1"
  local unit_file="$2"
  local label="$3"
  local class_prefix="${4:-CLIENT_UNIT}"
  local attempt max_attempts=3 enabled=""
  [[ -f "$unit_file" ]] || return 0
  if frp_u_use_systemd; then
    if frp_u_unit_is_active "$unit" || frp_u_unit_owns_product_frpc "$unit"; then
      attempt=1
      while (( attempt <= max_attempts )); do
        if frp_u_legacy_systemctl stop "$unit" >/dev/null 2>&1; then
          break
        fi
        if (( attempt == max_attempts )); then
          echo "ERROR: failed to stop ${label}" >&2
          echo "FAILURE_CLASS=${class_prefix}_STOP_FAILED" >&2
          return 1
        fi
        sleep 0.2
        attempt=$((attempt + 1))
      done
      if frp_u_unit_is_active "$unit"; then
        echo "ERROR: ${label} remains active after stop" >&2
        echo "FAILURE_CLASS=${class_prefix}_STILL_ACTIVE" >&2
        return 1
      fi
      if frp_u_unit_owns_product_frpc "$unit"; then
        echo "ERROR: ${label} MainPID still owns frpc after stop" >&2
        echo "FAILURE_CLASS=${class_prefix}_PROCESS_REMAINS" >&2
        return 1
      fi
    fi
    if ! frp_u_legacy_systemctl disable "$unit" >/dev/null 2>&1; then
      enabled="$(frp_u_legacy_systemctl is-enabled "$unit" 2>/dev/null || true)"
      case "$enabled" in
        enabled|enabled-runtime|linked|linked-runtime)
          echo "ERROR: failed to disable ${label}" >&2
          echo "FAILURE_CLASS=${class_prefix}_DISABLE_FAILED" >&2
          return 1
          ;;
      esac
    fi
  fi
  frp_u_rm_file "$unit_file"
  if frp_u_use_systemd; then
    if ! frp_u_legacy_systemctl daemon-reload >/dev/null 2>&1; then
      echo "ERROR: daemon-reload failed after removing ${label}" >&2
      echo "FAILURE_CLASS=${class_prefix}_RELOAD_FAILED" >&2
      return 1
    fi
    frp_u_legacy_systemctl reset-failed "$unit" >/dev/null 2>&1 || true
  fi
  return 0
}

frp_u_retire_canonical_client_unit() {
  local unit unit_file
  unit=drlink-client.service
  unit_file="$(frp_u_path /etc/systemd/system/drlink-client.service)"
  frp_u_retire_unit_fail_closed "$unit" "$unit_file" "product-owned drlink-client.service" "CLIENT_UNIT"
}

frp_u_retire_ai_agent_unit() {
  local unit unit_file
  unit=drlink-ai-agent.service
  unit_file="$(frp_u_path /etc/systemd/system/drlink-ai-agent.service)"
  [[ -f "$unit_file" ]] || return 0
  frp_u_retire_unit_fail_closed "$unit" "$unit_file" "product-owned drlink-ai-agent.service" "AI_AGENT_UNIT"
}

frp_u_retire_web_unit() {
  local unit unit_file
  unit=drlink-web-client.service
  unit_file="$(frp_u_path /etc/systemd/system/drlink-web-client.service)"
  [[ -f "$unit_file" ]] || return 0
  frp_u_retire_unit_fail_closed "$unit" "$unit_file" "product-owned drlink-web-client.service" "WEB_CLIENT_UNIT"
}

frp_u_retire_lifecycle_unit() {
  local unit unit_file
  unit=drlink-lifecycle.service
  unit_file="$(frp_u_path /etc/systemd/system/drlink-lifecycle.service)"
  [[ -f "$unit_file" ]] || return 0
  frp_u_retire_unit_fail_closed "$unit" "$unit_file" "product-owned drlink-lifecycle.service" "LIFECYCLE_UNIT"
}

frp_u_best_effort_disconnect() {
  local worker root
  worker="$(frp_u_path /usr/local/lib/drlink/drlink_agent_lifecycle.py)"
  [[ -f "$worker" ]] || return 0
  root="${FRP_UNINSTALL_TEST_ROOT:-${FRP_CLIENT_TEST_ROOT:-}}"
  python3 "$worker" disconnect --root "$root" >/dev/null 2>&1 || true
}

frp_u_retire_legacy_client_unit() {
  local unit unit_file
  unit=frpc.service
  unit_file="$(frp_u_path /etc/systemd/system/frpc.service)"
  [[ -f "$unit_file" ]] || return 0
  if ! frp_u_legacy_client_unit_is_product_owned "$unit_file"; then
    echo "WARNING: leaving non-product frpc.service in place at ${unit_file}" >&2
    return 0
  fi
  frp_u_retire_unit_fail_closed "$unit" "$unit_file" "product-owned legacy frpc.service" "LEGACY_UNIT"
}

frp_u_require_expected_role client || exit 1
if [[ "${FRP_UNINSTALL_NOOP:-}" == "1" ]]; then
  echo "Nothing to uninstall; no product state found."
  exit 0
fi

# A Linux Agent uninstall removes state shared by install/update/restore. Join
# the same cross-role lock before stopping services or deleting any fixture.
# macOS Agent lifecycle has its own launchd path and does not use the Linux
# /run lock protocol.
# Bash 3.2 compatible descriptor allocation (numbered fds only). Linux-only:
# the Darwin path below never reaches these helpers. Self-contained on purpose:
# the uninstaller must also work from stdin or without the product lib tree.
frp_u_open_role_lock_fd() {
  local lock_file="$1" fd
  FRP_UNINSTALL_ROLE_LOCK_FD=""
  [[ -d /proc/self/fd ]] || return 1
  for ((fd = 10; fd < 256; fd++)); do
    [[ -e "/proc/self/fd/${fd}" || -L "/proc/self/fd/${fd}" ]] && continue
    eval "exec $fd>>\"\$lock_file\"" || return 1
    FRP_UNINSTALL_ROLE_LOCK_FD="$fd"
    return 0
  done
  return 1
}

frp_u_close_role_lock_fd() {
  local fd="${1:-}"
  [[ "$fd" =~ ^[0-9]+$ ]] || return 0
  eval "exec $fd>&-"
}

if ! frp_u_is_darwin && [[ -z "${FRP_UNINSTALL_TEST_ROOT:-${FRP_CLIENT_TEST_ROOT:-}}" || -n "${DRLINK_HOST_ROLE_LOCK_FILE:-}" ]]; then
  role_lock="${DRLINK_HOST_ROLE_LOCK_FILE:-/run/drlink-host-role-install.lock}"
  mkdir -p "$(dirname "$role_lock")"
  if [[ -L "$role_lock" || ( -e "$role_lock" && ! -f "$role_lock" ) ]]; then
    echo "ERROR: unsafe shared host-role lock path." >&2
    echo "FAILURE_CLASS=LOCK_CONTENTION" >&2
    exit 1
  fi
  if ! command -v flock >/dev/null 2>&1; then
    echo "ERROR: flock is required to serialize Agent uninstall with host lifecycle operations." >&2
    echo "FAILURE_CLASS=LOCK_CONTENTION" >&2
    exit 1
  fi
  if ! frp_u_open_role_lock_fd "$role_lock"; then
    echo "ERROR: unable to open shared host-role lock." >&2
    echo "FAILURE_CLASS=LOCK_CONTENTION" >&2
    exit 1
  fi
  if ! flock -n "$FRP_UNINSTALL_ROLE_LOCK_FD"; then
    echo "ERROR: another Server or Agent lifecycle operation is already running." >&2
    echo "FAILURE_CLASS=LOCK_CONTENTION" >&2
    exit 1
  fi
  chmod 600 "$role_lock" 2>/dev/null || true
  trap 'flock -u "$FRP_UNINSTALL_ROLE_LOCK_FD" 2>/dev/null || true; frp_u_close_role_lock_fd "$FRP_UNINSTALL_ROLE_LOCK_FD"' EXIT
fi

# Everything that can refuse the removal is checked before the first change.
for _frp_u_dir in /usr/local/lib/drlink /etc/frp /etc/frp/backups /etc/drlink /var/lib/drlink \
  /var/lib/drlink/client-upgrades /var/lib/drlink-web /var/log/drlink; do
  _frp_u_dir="$(frp_u_path "$_frp_u_dir")"
  if [[ -L "$_frp_u_dir" ]]; then
    echo "ERROR: ${_frp_u_dir} is a symbolic link. Nothing was removed; replace the link with a directory or remove it, then run this again." >&2
    echo "FAILURE_CLASS=SYMLINK_REFUSED" >&2
    exit 1
  fi
  if [[ -e "$_frp_u_dir" && ! -d "$_frp_u_dir" ]]; then
    echo "ERROR: ${_frp_u_dir} is not a directory. Nothing was removed." >&2
    echo "FAILURE_CLASS=PATH_DELETION_REFUSED" >&2
    exit 1
  fi
done
unset _frp_u_dir

if [[ "$SKIP_SYSTEMD" != "1" ]]; then
  if frp_u_is_darwin; then
    if ! frp_macos_launchd_set_enabled disable; then
      echo 'ERROR: failed to persist launchd disable; leaving files for recovery.' >&2
      echo 'FAILURE_CLASS=LAUNCHD_DISABLE_FAILED' >&2
      exit 1
    fi
    frp_macos_launchd_bootout
    frp_macos_lifecycle_set_enabled disable || true
    frp_macos_lifecycle_bootout || true
    if ! frp_macos_web_remove; then
      echo 'FAILURE_CLASS=WEB_CLIENT_STOP_FAILED' >&2
      exit 1
    fi
  fi
fi
# Canonical supervisor must stop fail-closed before binary/config removal.
if ! frp_u_retire_canonical_client_unit; then
  exit 1
fi
# Product-owned AI worker must not survive uninstall and respawn on reboot.
if ! frp_u_retire_web_unit; then
  exit 1
fi
if ! frp_u_retire_ai_agent_unit; then
  exit 1
fi
# Independent lifecycle worker must not survive uninstall either.
if ! frp_u_retire_lifecycle_unit; then
  exit 1
fi
# Best-effort signed lifecycle notification, after the worker that reports "connected" has ended: its last report
# must not undo this one. Offline uninstall must still complete; heartbeat expiry is the server-side fallback.
frp_u_best_effort_disconnect
# Historical product supervisor must not survive uninstall and respawn on reboot.
if ! frp_u_retire_legacy_client_unit; then
  exit 1
fi
frp_u_stop_owned_frpc

frp_u_rm_file "$(frp_u_path /usr/local/bin/frpc)"
frp_u_rm_file "$(frp_u_path /usr/local/bin/frp-client)"
frp_u_rm_file "$(frp_u_path /usr/local/sbin/frp-client)"

frp_u_rm_file "$(frp_u_path /usr/local/bin/drlink)"
frp_u_rm_file "$(frp_u_path /usr/bin/drlink)"
frp_u_rm_file "$(frp_u_path /usr/local/bin/frpctl)"
frp_u_rm_file "$(frp_u_path /usr/local/bin/frp-support-bundle)"
frp_u_rm_file "$(frp_u_path /usr/local/bin/frp-update)"

etc_frp="$(frp_u_path /etc/frp)"
if [[ -d "$etc_frp" ]]; then
  for f in client-state.json frpc.toml access-info.txt client-id \
    client-identity.key client-identity.pub client-identity.mac \
    apply-pending.json enroll-pending.json \
    client-manage.lock client-manage.lock.pid; do
    frp_u_rm_file "${etc_frp}/${f}"
  done
  frp_u_safe_rm_rf "${etc_frp}/backups"
fi

frp_u_rm_file "$(frp_u_path /etc/drlink/allocator-ca.crt)"
# Client role owns client-update-pending.json only. Never remove the server marker.
frp_u_rm_file "$(frp_u_path /var/lib/drlink/client-update-pending.json)"
legacy_marker="$(frp_u_path /var/lib/drlink/update-pending.json)"
if [[ -f "$legacy_marker" ]]; then
  legacy_op="$(python3 - "$legacy_marker" <<'PY'
import json, sys
from pathlib import Path
try:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(0)
print(str(data.get("operation") or "").strip())
PY
)"
  if [[ "$legacy_op" == "client-update" ]]; then
    frp_u_rm_file "$legacy_marker"
  fi
fi
frp_u_rm_file "$(frp_u_path /var/lib/drlink/client-draft.json)"
frp_u_rm_file "$(frp_u_path /var/lib/drlink/agent-lifecycle.json)"
frp_u_rm_file "$(frp_u_path /var/lib/drlink/update-actions.log)"
frp_u_safe_rm_rf "$(frp_u_path /var/lib/drlink/client-upgrades)"

frp_u_rm_file "$(frp_u_path /etc/drlink/version)"
frp_u_safe_rm_rf "$(frp_u_path /etc/frp)"
frp_u_safe_rm_rf "$(frp_u_path /etc/drlink)"
frp_u_safe_rm_rf "$(frp_u_path /var/lib/drlink)"
frp_u_safe_rm_rf "$(frp_u_path /var/lib/drlink-web)"
if [[ -z "${FRP_UNINSTALL_TEST_ROOT:-}${FRP_CLIENT_TEST_ROOT:-}" && "$EUID" -eq 0 ]] && command -v userdel >/dev/null 2>&1; then
  rm -rf -- /run/drlink-frpc
  for acct in drlink-frpc drlink-web; do
    if getent passwd "$acct" >/dev/null 2>&1 && (( $(id -u "$acct") > 0 && $(id -u "$acct") < 1000 )); then
      userdel "$acct" >/dev/null 2>&1 || echo "WARNING: system account ${acct} was not removed" >&2
    fi
    if getent group "$acct" >/dev/null 2>&1; then
      groupdel "$acct" >/dev/null 2>&1 || true
    fi
  done
fi
frp_u_safe_rm_rf "$(frp_u_path /var/log/drlink)"
# Last: with the program files a removal that was cut off can tell the role again.
frp_u_safe_rm_rf "$(frp_u_path /usr/local/lib/drlink)"

if frp_u_use_systemd; then
  if ! frp_u_legacy_systemctl daemon-reload >/dev/null 2>&1; then
    echo "ERROR: daemon-reload failed after Agent Host uninstall" >&2
    echo "FAILURE_CLASS=CLIENT_UNIT_RELOAD_FAILED" >&2
    exit 1
  fi
  frp_u_legacy_systemctl reset-failed >/dev/null 2>&1 || true
fi

echo 'Data Relay Link Agent Host removed locally.'
echo 'A signed disconnect notification was attempted when the Server was reachable.'
echo 'Offline uninstall still completes; Server presence then expires by heartbeat timeout.'
echo 'Remote Managed Host records and reservations remain until removed on the server.'
echo 'On the DRLink Server:'
echo '  unset managed-host <HOST>'

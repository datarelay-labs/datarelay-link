#!/usr/bin/env bash
# Shared client-side helpers for install-client.sh and tools/frp-client.
# Source this file; do not execute it.

if [[ -n "${FRP_CLIENT_COMMON_LOADED:-}" ]]; then
  return 0 2>/dev/null || exit 0
fi
FRP_CLIENT_COMMON_LOADED=1

FRP_CLIENT_STATE_SCHEMA=1
FRP_CLIENT_BACKUP_KEEP="${FRP_CLIENT_BACKUP_KEEP:-5}"
FRP_CLIENT_UPGRADE_BACKUP_KEEP="${FRP_CLIENT_UPGRADE_BACKUP_KEEP:-5}"

# Defaults match VERSION. A sibling VERSION file overrides project/FRP versions.
PROJECT_VERSION="${PROJECT_VERSION:-2.4.0}"
FRP_VERSION="${FRP_VERSION:-0.71.0}"
_FRP_CLIENT_COMMON_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${_FRP_CLIENT_COMMON_DIR}/../VERSION" ]]; then
  # shellcheck disable=SC1091
  . "${_FRP_CLIENT_COMMON_DIR}/../VERSION"
fi
if [[ -z "${FRP_COMMON_LOADED:-}" ]]; then
  if [[ -f "${_FRP_CLIENT_COMMON_DIR}/frp-common.sh" ]]; then
    # shellcheck source=frp-common.sh
    . "${_FRP_CLIENT_COMMON_DIR}/frp-common.sh"
  elif [[ -f /usr/local/lib/drlink/frp-common.sh ]]; then
    # shellcheck disable=SC1091
    . /usr/local/lib/drlink/frp-common.sh
  elif [[ -f '/Library/Application Support/drlink/lib/frp-common.sh' ]]; then
    # shellcheck disable=SC1091
    . '/Library/Application Support/drlink/lib/frp-common.sh'
  fi
fi
if declare -F frp_select_compatible_python >/dev/null 2>&1; then
  frp_select_compatible_python || true
fi
_FRP_CLIENT_UPDATE_URL_EXPLICIT=0
_FRP_CLIENT_UPDATE_METADATA_URL_EXPLICIT=0
if [[ -n "${FRP_CLIENT_UPDATE_URL:-}" ]]; then
  _FRP_CLIENT_UPDATE_URL_EXPLICIT=1
else
  FRP_CLIENT_UPDATE_URL="$(frp_default_client_update_url)"
fi
if [[ -n "${FRP_CLIENT_UPDATE_METADATA_URL:-}" ]]; then
  _FRP_CLIENT_UPDATE_METADATA_URL_EXPLICIT=1
else
  FRP_CLIENT_UPDATE_METADATA_URL="$(frp_default_client_update_metadata_url)"
fi

frp_client_path() {
  local p="$1"
  # frp-common.sh may be absent in older staged test fixtures; keep Linux identity.
  if declare -F frp_platform_map_path >/dev/null 2>&1; then
    p="$(frp_platform_map_path "$p")"
  fi
  if [[ -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    printf '%s' "${FRP_CLIENT_TEST_ROOT}${p}"
  else
    printf '%s' "$p"
  fi
}

frp_client_state_path() {
  frp_client_path /etc/frp/client-state.json
}

frp_client_toml_path() {
  frp_client_path /etc/frp/frpc.toml
}

frp_client_access_path() {
  frp_client_path /etc/frp/access-info.txt
}

frp_client_backup_dir() {
  frp_client_path /etc/frp/backups
}

frp_client_lock_dir() {
  frp_client_path /etc/frp/client-manage.lock
}

frp_client_pending_path() {
  frp_client_path /etc/frp/apply-pending.json
}

frp_client_draft_path() {
  frp_client_path /var/lib/drlink/client-draft.json
}

frp_client_identity_key_path() {
  frp_client_path /etc/frp/client-identity.key
}

frp_client_identity_pub_path() {
  frp_client_path /etc/frp/client-identity.pub
}

frp_client_identity_mac_path() {
  frp_client_path /etc/frp/client-identity.mac
}

frp_pending_enroll_path() {
  frp_client_path /etc/frp/enroll-pending.json
}

frp_allocator_ca_path() {
  frp_client_path /etc/drlink/allocator-ca.crt
}

# Unclaimed CA residue and CA atomic-write scratch files are safe to recover.
# Do not classify an enrolled, interrupted, dual-role, or unknown installation
# as disposable merely because the CLI is missing. The fresh installer has
# already created client-id, which is the OS machine identifier, not a claim.
frp_client_has_orphan_allocator_ca_only() {
  local ca dir etc_frp entry path found=0
  ca="$(frp_allocator_ca_path)"
  dir="${ca%/*}"
  [[ -d "$dir" && ! -L "$dir" ]] || return 1
  for entry in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
    [[ -e "$entry" || -L "$entry" ]] || continue
    if frp_is_darwin; then
      # macOS maps /etc/frp and /etc/drlink into a single product root.
      # A fresh installer may have initialized empty subdirectories.
      case "${entry##*/}" in
        client-id) [[ -f "$entry" && ! -L "$entry" ]] || return 1; continue ;;
        bin|lib|state|logs)
          [[ -d "$entry" && ! -L "$entry" && -z "$(find "$entry" -mindepth 1 -maxdepth 1 -print -quit)" ]] || return 1
          continue ;;
      esac
    fi
    [[ -f "$entry" && ! -L "$entry" ]] || return 1
    if [[ "$entry" != "$ca" && ! "${entry##*/}" =~ ^allocator-ca\.crt\.[a-zA-Z0-9]{6}$ ]]; then
      return 1
    fi
    found=1
  done
  [[ "$found" == "1" ]] || return 1
  etc_frp="$(frp_client_path /etc/frp)"
  [[ ! -L "$etc_frp" ]] || return 1
  if [[ -e "$etc_frp" ]]; then
    [[ -d "$etc_frp" ]] || return 1
    for entry in "$etc_frp"/* "$etc_frp"/.[!.]* "$etc_frp"/..?*; do
      [[ -e "$entry" || -L "$entry" ]] || continue
      if frp_is_darwin; then
        continue  # the shared state root was checked in full above
      fi
      [[ "$entry" == "$etc_frp/client-id" && -f "$entry" && ! -L "$entry" ]] || return 1
    done
  fi
  for path in /var/lib/drlink /opt/drlink /usr/local/lib/drlink \
    /usr/local/bin/drlink /usr/bin/drlink /usr/local/bin/frpctl \
    /usr/local/bin/frpc /usr/bin/frpc /usr/local/bin/frp-client \
    /usr/local/sbin/frp-client /etc/systemd/system/drlink-client.service \
    /etc/systemd/system/drlink-ai-agent.service /etc/systemd/system/drlink-lifecycle.service \
    /etc/systemd/system/drlink-server.service /etc/systemd/system/frpc.service \
    /etc/systemd/system/frps.service /lib/systemd/system/drlink-client.service \
    /usr/lib/systemd/system/drlink-client.service; do
    entry="$(frp_client_path "$path")"
    if frp_is_darwin && [[ "$path" == /var/lib/drlink || "$path" == /usr/local/lib/drlink ]]; then
      [[ ! -e "$entry" || ( -d "$entry" && ! -L "$entry" && -z "$(find "$entry" -mindepth 1 -maxdepth 1 -print -quit)" ) ]] || return 1
      continue
    fi
    [[ ! -e "$entry" && ! -L "$entry" ]] || return 1
  done
  return 0
}

# Called only by first-time installation, before the ordinary CA bootstrap.
# A qualified same-origin Zero-Touch candidate can replace an unclaimed CA,
# never an existing Agent trust anchor. Validate the new fingerprint and
# bundle provenance before touching the old file; replace it atomically.
frp_client_recover_orphan_allocator_ca_macos() {
  local url="$1" origin ca expected actual source entry scratch=0
  local ALLOCATOR_URL="$1"
  [[ -n "${FRP_BOOTSTRAP_LOCATOR:-}" && -n "${FRP_ALLOCATOR_CA_FILE:-}" ]] || return 0
  [[ -n "${FRP_ALLOCATOR_CA_SHA256:-}" ]] || return 0
  frp_client_has_orphan_allocator_ca_only || return 0
  origin="$(frp_allocator_origin_url "$url")" || return 1
  [[ "${FRP_INSTALLER_URL:-}" == "$origin/artifacts/agent/bootstrap-client.sh" ]] || return 0
  source="$FRP_ALLOCATOR_CA_FILE"
  expected="$(frp_normalize_ca_fingerprint "$FRP_ALLOCATOR_CA_SHA256")" || return 1
  ca="$(frp_allocator_ca_path)"
  actual="$(frp_ca_fingerprint_file "$ca" 2>/dev/null)" || actual=""
  for entry in "${ca%/*}"/allocator-ca.crt.*; do
    [[ -f "$entry" && ! -L "$entry" ]] || continue
    [[ "${entry##*/}" =~ ^allocator-ca\.crt\.[a-zA-Z0-9]{6}$ ]] || continue
    scratch=1
  done
  [[ "$actual" != "$expected" || "$scratch" == "1" ]] || return 0
  actual="$(frp_ca_fingerprint_file "$source")" || return 1
  [[ "$actual" == "$expected" ]] || {
    echo "ERROR: incoming allocator CA fingerprint mismatch" >&2
    return 1
  }
  frp_client_verify_fresh_source_provenance "$source" || return 1
  # Recheck before the atomic replacement; never remove unknown state.
  frp_client_has_orphan_allocator_ca_only || return 1
  frp_atomic_install_allocator_ca "$source" "$expected" || return 1
  for entry in "${ca%/*}"/allocator-ca.crt.*; do
    [[ -f "$entry" && ! -L "$entry" ]] || continue
    [[ "${entry##*/}" =~ ^allocator-ca\.crt\.[a-zA-Z0-9]{6}$ ]] || continue
    rm -f -- "$entry" || return 1
  done
  echo "Removed stale, unclaimed Agent CA residue; continuing fresh enrollment."
}

# Build a bounded deletion plan from the packaged Agent runtime inventory.
# Generic frpc binaries require positive product ownership. A nonempty
# configuration, identity, transaction, Server marker or unknown file vetoes
# cleanup. The incoming CA and artifact are qualified before mutation.
frp_client_orphan_residue_linux() {
  local url="$1" origin source expected actual plan sandbox=0 path
  local ALLOCATOR_URL="$1"
  local -a args
  [[ -n "${FRP_BOOTSTRAP_LOCATOR:-}" && -n "${FRP_ALLOCATOR_CA_FILE:-}" ]] || return 0
  [[ -n "${FRP_ALLOCATOR_CA_SHA256:-}" ]] || return 0
  origin="$(frp_allocator_origin_url "$url")" || return 1
  [[ "${FRP_INSTALLER_URL:-}" == "$origin/artifacts/agent/bootstrap-client.sh" ]] || return 0
  [[ -n "${FRP_CLIENT_TEST_ROOT:-}" ]] && sandbox=1
  args=()
  for path in /etc/frp /etc/drlink /var/lib/drlink /var/log/drlink /usr/local/lib/drlink /opt/drlink \
    /etc/drlink/allocator-ca.crt /usr/local/bin/frpc \
    /usr/local/bin/drlink /usr/bin/drlink /usr/local/bin/frp-client /usr/local/sbin/frp-client \
    /usr/local/bin/frpctl /usr/local/sbin/frpctl /usr/local/bin/frp-support-bundle /usr/local/bin/frp-update \
    /etc/systemd/system/drlink-client.service /etc/systemd/system/drlink-ai-agent.service \
    /etc/systemd/system/drlink-lifecycle.service /etc/systemd/system/frpc.service \
    /usr/local/bin/frps /usr/bin/frps /usr/bin/frpc /etc/systemd/system/frps.service \
    /etc/systemd/system/drlink-server.service /etc/systemd/system/drlink-allocator.service \
    /etc/systemd/system/drlink-access.service /etc/systemd/system/drlink-egress.service \
    /etc/systemd/system/drlink-tcp-egress.service /etc/systemd/system/drlink-frontend.service \
    /etc/systemd/system/drlink-mcp-bridge.service \
    /lib/systemd/system/drlink-client.service /usr/lib/systemd/system/drlink-client.service; do
    args+=("$(frp_client_path "$path")")
  done
  plan="$(PYTHONDONTWRITEBYTECODE=1 python3 "${_FRP_CLIENT_COMMON_DIR}/drlink_agent_residue.py" plan "$sandbox" ${args[@]+"${args[@]}"})" || return 1
  [[ -n "$plan" ]] || return 0
  source="$FRP_ALLOCATOR_CA_FILE"
  expected="$(frp_normalize_ca_fingerprint "$FRP_ALLOCATOR_CA_SHA256")" || return 1
  actual="$(frp_ca_fingerprint_file "$source")" || return 1
  [[ "$actual" == "$expected" ]] || { echo "ERROR: incoming allocator CA fingerprint mismatch" >&2; return 1; }
  frp_client_verify_fresh_source_provenance "$source" || return 1
  printf '%s' "$plan" | PYTHONDONTWRITEBYTECODE=1 python3 "${_FRP_CLIENT_COMMON_DIR}/drlink_agent_residue.py" apply "$sandbox" ${args[@]+"${args[@]}"} || return 1
  frp_atomic_install_allocator_ca "$source" "$expected" || return 1
  echo "Removed unclaimed Agent installation residue; continuing fresh enrollment."
}

frp_client_recover_orphan_allocator_ca() {
  if frp_is_darwin; then
    frp_client_recover_orphan_allocator_ca_macos "$1"
  else
    frp_client_orphan_residue_linux "$1"
  fi
}

frp_valid_https_allocator_url() {
  local url="${1:-}"
  case "$url" in
    https://?*) ;;
    *) return 1 ;;
  esac
  if [[ "$url" == *$'\n'* || "$url" == *$'\r'* || "$url" == *$'\t'* || "$url" == *' '* ]]; then
    return 1
  fi
  local rest="${url#https://}"
  local hostport="${rest%%/*}"
  [[ -n "$hostport" ]]
}

frp_allocator_origin_url() {
  local url="${1:-}"
  python3 - "$url" <<'PY'
import sys
url = sys.argv[1].strip()
if not url.lower().startswith('https://'):
    raise SystemExit(1)
rest = url[8:]
hostport = rest.split('/', 1)[0]
if not hostport:
    raise SystemExit(1)
sys.stdout.write('https://' + hostport)
PY
}

frp_ca_validate_x509() {
  local src="$1"
  local err="${2:-allocator CA is not a valid X.509 certificate}"
  if ! command -v openssl >/dev/null 2>&1; then
    echo "ERROR: openssl is required to validate the allocator CA" >&2
    return 1
  fi
  if ! openssl x509 -in "$src" -noout >/dev/null 2>&1; then
    echo "ERROR: ${err}" >&2
    return 1
  fi
  return 0
}

frp_ca_fingerprint_file() {
  local src="$1" der fp
  local err="${2:-allocator CA is not a valid X.509 certificate}"
  frp_ca_validate_x509 "$src" "$err" || return 1
  der="$(mktemp)"
  if ! openssl x509 -in "$src" -outform DER -out "$der" 2>/dev/null || [[ ! -s "$der" ]]; then
    rm -f "$der"
    echo "ERROR: ${err}" >&2
    return 1
  fi
  fp="$(python3 - "$der" <<'PY'
import hashlib, sys
from pathlib import Path
print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)" || {
    rm -f "$der"
    echo "ERROR: ${err}" >&2
    return 1
  }
  rm -f "$der"
  if [[ ! "$fp" =~ ^[0-9a-f]{64}$ ]]; then
    echo "ERROR: ${err}" >&2
    return 1
  fi
  printf '%s\n' "$fp"
}

frp_normalize_ca_fingerprint() {
  python3 - "$1" <<'PY'
import re, sys
text = sys.argv[1]
cleaned = []
for ch in text:
    o = ord(ch)
    if 48 <= o <= 57:
        cleaned.append(ch)
    elif 65 <= o <= 70:
        cleaned.append(chr(o + 32))
    elif 97 <= o <= 102:
        cleaned.append(ch)
hexstr = ''.join(cleaned)
if not re.fullmatch(r'[0-9a-f]{64}', hexstr):
    raise SystemExit(1)
print(hexstr)
PY
}

frp_atomic_install_allocator_ca() {
  local src="$1" dest expected actual tmp dir
  dest="$(frp_allocator_ca_path)"
  expected="${2:-}"
  actual="$(frp_ca_fingerprint_file "$src")" || return 1
  if [[ -n "$expected" ]]; then
    expected="$(frp_normalize_ca_fingerprint "$expected")" || {
      echo "ERROR: invalid CA fingerprint" >&2
      return 1
    }
    if [[ "$actual" != "$expected" ]]; then
      echo "ERROR: CA fingerprint mismatch" >&2
      return 1
    fi
  fi
  dir="$(dirname "$dest")"
  mkdir -p "$dir"
  tmp="$(mktemp "${dir}/allocator-ca.crt.XXXXXX")"
  # Only the certificate that was checked: whatever else the file holds would be trusted as well.
  if ! openssl x509 -in "$src" -out "$tmp" 2>/dev/null; then
    rm -f "$tmp"
    echo "ERROR: allocator CA is not a valid X.509 certificate" >&2
    return 1
  fi
  chmod 644 "$tmp"
  if [[ "$(id -u)" == "0" ]]; then
    chown root:root "$tmp" 2>/dev/null || true
  fi
  mv -f "$tmp" "$dest"
  chmod 644 "$dest"
}

frp_bootstrap_allocator_ca() {
  local url="${1:-}" origin ca_url dest tmp expected actual
  dest="$(frp_allocator_ca_path)"
  expected="${FRP_ALLOCATOR_CA_SHA256:-}"

  if ! frp_valid_https_allocator_url "$url"; then
    if [[ "$url" == http://* ]]; then
      echo "ERROR: plain HTTP allocator URL is not supported; HTTPS is required" >&2
    else
      echo "ERROR: FRP allocator URL must be an https:// URL with a host" >&2
    fi
    return 1
  fi

  if [[ -n "${FRP_ALLOCATOR_CA_FILE:-}" ]]; then
    [[ -f "$FRP_ALLOCATOR_CA_FILE" ]] || {
      echo "ERROR: pre-provisioned allocator CA file is missing" >&2
      return 1
    }
    if [[ -f "$dest" && -n "${FRP_BOOTSTRAP_LOCATOR:-}" ]]; then
      actual="$(frp_ca_fingerprint_file "$dest")" || return 1
      if [[ "$actual" != "$(frp_normalize_ca_fingerprint "$expected")" ]]; then
        echo "ERROR: existing allocator CA fingerprint mismatch" >&2
        return 1
      fi
    fi
    frp_atomic_install_allocator_ca "$FRP_ALLOCATOR_CA_FILE" "$expected" || return 1
    return 0
  fi

  if [[ -f "$dest" ]]; then
    actual="$(frp_ca_fingerprint_file "$dest")" || return 1
    if [[ -n "$expected" ]]; then
      expected="$(frp_normalize_ca_fingerprint "$expected")" || {
        echo "ERROR: invalid CA fingerprint" >&2
        return 1
      }
      if [[ "$actual" != "$expected" ]]; then
        echo "ERROR: CA fingerprint mismatch" >&2
        return 1
      fi
    fi
    if [[ "$(grep -c -e '-----BEGIN ' "$dest")" != 1 ]]; then
      frp_atomic_install_allocator_ca "$dest" "$expected" || return 1
    fi
    return 0
  fi

  if [[ -z "$expected" ]]; then
    echo "ERROR: allocator CA SHA256 fingerprint is required for first enrollment" >&2
    echo "Set FRP_ALLOCATOR_CA_SHA256 from sudo drlink set enrollment, or supply FRP_ALLOCATOR_CA_FILE." >&2
    return 1
  fi
  expected="$(frp_normalize_ca_fingerprint "$expected")" || {
    echo "ERROR: invalid CA fingerprint" >&2
    return 1
  }

  origin="$(frp_allocator_origin_url "$url")" || {
    echo "ERROR: cannot derive allocator origin from URL" >&2
    return 1
  }
  ca_url="${origin}/ca.crt"
  tmp="$(mktemp)"
  # Insecure retrieval is limited to the public CA certificate. No code,
  # identity, or management headers are sent on this request.
  if ! curl --fail --silent --show-error --max-time 30 \
    --proto '=https' --insecure \
    -o "$tmp" \
    "$ca_url"; then
    rm -f "$tmp"
    echo "ERROR: allocator TLS CA certificate could not be downloaded from ${ca_url}" >&2
    return 1
  fi
  if ! frp_ca_validate_x509 "$tmp" "downloaded allocator CA is not a valid X.509 certificate"; then
    rm -f "$tmp"
    return 1
  fi
  if ! actual="$(frp_ca_fingerprint_file "$tmp" "downloaded allocator CA is not a valid X.509 certificate")"; then
    rm -f "$tmp"
    return 1
  fi
  if [[ "$actual" != "$expected" ]]; then
    rm -f "$tmp"
    echo "ERROR: CA fingerprint mismatch" >&2
    return 1
  fi
  if ! frp_atomic_install_allocator_ca "$tmp" "$expected"; then
    rm -f "$tmp"
    return 1
  fi
  rm -f "$tmp"
  return 0
}

frp_explain_allocator_curl_error() {
  local err_file="${1:-}"
  local text=""
  if [[ -n "$err_file" && -f "$err_file" ]]; then
    text="$(cat "$err_file" 2>/dev/null || true)"
  fi
  local lowered
  lowered="$(printf '%s' "$text" | tr '[:upper:]' '[:lower:]')"
  if [[ "$lowered" == *'could not get local issuer'* || "$lowered" == *'unable to get local issuer'* || "$lowered" == *'unknown ca'* ]]; then
    echo "ERROR: allocator TLS verification failed: unknown CA" >&2
  elif [[ "$lowered" == *'does not match'* || "$lowered" == *'alternative certificate subject'* || "$lowered" == *'hostname'* ]]; then
    echo "ERROR: allocator TLS verification failed: server certificate hostname mismatch" >&2
  elif [[ "$lowered" == *'expired'* ]]; then
    echo "ERROR: allocator TLS verification failed: expired certificate" >&2
  elif [[ "$lowered" == *'not yet valid'* ]]; then
    echo "ERROR: allocator TLS verification failed: certificate is not yet valid" >&2
  elif [[ "$lowered" == *'timed out'* || "$lowered" == *'timeout'* ]]; then
    echo "ERROR: the Data Relay Link server did not answer in time" >&2
  elif [[ "$lowered" == *'connection refused'* || "$lowered" == *'failed to connect'* ]]; then
    echo "ERROR: allocator TLS listener unavailable" >&2
  else
    echo "ERROR: allocator request failed" >&2
  fi
  if [[ -n "$text" ]]; then
    printf '%s\n' "$text" >&2
  fi
}

frp_allocator_curl() {
  local ca dest
  dest="$(frp_allocator_ca_path)"
  if [[ ! -f "$dest" ]]; then
    echo "ERROR: trusted allocator CA is missing (${dest})" >&2
    echo "ERROR: unknown CA; re-run enrollment with FRP_ALLOCATOR_CA_SHA256" >&2
    return 1
  fi
  if [[ -n "${DRLINK_CUSTOMER_PROXY:-}" ]]; then
    # Zero-Touch supplies this explicit first hop before the protected Agent
    # proxy store exists. Override generic bypass lists so installer traffic
    # cannot silently dial the management origin directly.
    # From the environment, not --proxy: the address may hold a password.
    # A caller that needs other limits gives them after these.
    https_proxy="$DRLINK_CUSTOMER_PROXY" curl --silent --show-error --connect-timeout 15 --max-time 90 --cacert "$dest" \
      --noproxy "" "$@"
  else
    curl --silent --show-error --connect-timeout 15 --max-time 90 --cacert "$dest" "$@"
  fi
}

frp_mgmt_auth_py() {
  local cand libdir here
  if [[ -n "${FRP_MGMT_AUTH_PY:-}" && -f "${FRP_MGMT_AUTH_PY}" ]]; then
    printf '%s' "$FRP_MGMT_AUTH_PY"
    return 0
  fi
  libdir="$(frp_client_lib_dir)"
  for cand in \
    "${libdir}/frp_mgmt_auth.py" \
    "${FRP_CLIENT_LIB:-}/frp_mgmt_auth.py"
  do
    if [[ -f "$cand" ]]; then
      printf '%s' "$cand"
      return 0
    fi
  done
  if [[ -n "${FRP_CLIENT_LIB:-}" && -f "${FRP_CLIENT_LIB}" ]]; then
    cand="$(dirname "$FRP_CLIENT_LIB")/frp_mgmt_auth.py"
    if [[ -f "$cand" ]]; then
      printf '%s' "$cand"
      return 0
    fi
  fi
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  for cand in \
    "$here/frp_mgmt_auth.py" \
    "$here/../lib/frp_mgmt_auth.py" \
    /usr/local/lib/drlink/frp_mgmt_auth.py
  do
    if [[ -f "$cand" ]]; then
      printf '%s' "$cand"
      return 0
    fi
  done
  echo "ERROR: missing frp_mgmt_auth.py" >&2
  return 1
}

frp_health_check_py() {
  local cand libdir here
  if [[ -n "${FRP_HEALTH_CHECK_PY:-}" && -f "${FRP_HEALTH_CHECK_PY}" ]]; then
    printf '%s' "$FRP_HEALTH_CHECK_PY"
    return 0
  fi
  libdir="$(frp_client_lib_dir)"
  for cand in \
    "${libdir}/frp_health_check.py" \
    "${FRP_CLIENT_LIB:-}/frp_health_check.py"
  do
    if [[ -f "$cand" ]]; then
      printf '%s' "$cand"
      return 0
    fi
  done
  if [[ -n "${FRP_CLIENT_LIB:-}" && -f "${FRP_CLIENT_LIB}" ]]; then
    cand="$(dirname "$FRP_CLIENT_LIB")/frp_health_check.py"
    if [[ -f "$cand" ]]; then
      printf '%s' "$cand"
      return 0
    fi
  fi
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  for cand in \
    "$here/frp_health_check.py" \
    "$here/../lib/frp_health_check.py" \
    /usr/local/lib/drlink/frp_health_check.py
  do
    if [[ -f "$cand" ]]; then
      printf '%s' "$cand"
      return 0
    fi
  done
  echo "ERROR: missing frp_health_check.py" >&2
  return 1
}

frp_access_control_py() {
  local cand libdir here
  libdir="$(frp_client_lib_dir)"
  for cand in \
    "${libdir}/frp_access_control.py" \
    "${FRP_CLIENT_LIB:-}/frp_access_control.py"
  do
    if [[ -f "$cand" ]]; then
      printf '%s' "$cand"
      return 0
    fi
  done
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  for cand in \
    "$here/frp_access_control.py" \
    "$here/../lib/frp_access_control.py" \
    /usr/local/lib/drlink/frp_access_control.py
  do
    if [[ -f "$cand" ]]; then
      printf '%s' "$cand"
      return 0
    fi
  done
  return 1
}

frp_identity_status() {
  local key pub mac macval
  key="$(frp_client_identity_key_path)"
  pub="$(frp_client_identity_pub_path)"
  mac="$(frp_client_identity_mac_path)"
  if [[ ! -e "$key" && ! -e "$pub" && ! -e "$mac" ]]; then
    printf 'missing'
    return 0
  fi
  if [[ ! -f "$key" ]]; then
    printf 'corrupt'
    return 0
  fi
  if ! python3 "$(frp_mgmt_auth_py)" check-key "$key" >/dev/null 2>&1; then
    printf 'corrupt'
    return 0
  fi
  # A local key without a confirmed response key is not enrolled. This avoids
  # treating a half-finished first enrollment as a usable identity.
  if [[ ! -f "$mac" ]]; then
    printf 'pending'
    return 0
  fi
  macval="$(tr -d '\n' <"$mac" 2>/dev/null || true)"
  if [[ ${#macval} -ne 64 ]]; then
    printf 'pending'
    return 0
  fi
  printf 'enrolled'
}

frp_identity_label() {
  case "$(frp_identity_status)" in
    enrolled) printf 'enrolled' ;;
    corrupt) printf 'unusable' ;;
    *) printf 'not established' ;;
  esac
}

frp_identity_ensure() {
  local key pub status py
  key="$(frp_client_identity_key_path)"
  pub="$(frp_client_identity_pub_path)"
  py="$(frp_mgmt_auth_py)" || return 1
  mkdir -p "$(dirname "$key")"
  chmod 700 "$(dirname "$key")" 2>/dev/null || true
  status="$(frp_identity_status)"
  if [[ "$status" == corrupt ]]; then
    echo "ERROR: this Agent's management identity is unusable." >&2
    echo "The local identity file exists but cannot be used." >&2
    echo "Create a new Enrollment Code on the Data Relay Link server with sudo drlink set enrollment manual" >&2
    echo "Move the damaged identity aside, then re-enroll this Agent Host." >&2
    echo "Do not overwrite ${key} automatically." >&2
    return 1
  fi
  if [[ "$status" == enrolled || "$status" == pending ]]; then
    if [[ ! -f "$pub" ]]; then
      if ! python3 "$py" pub "$key" >"${pub}.tmp" || ! chmod 644 "${pub}.tmp" || ! mv "${pub}.tmp" "$pub"; then
        rm -f "${pub}.tmp"
        echo "ERROR: ${pub} could not be written" >&2
        return 1
      fi
    fi
    return 0
  fi
  if ! python3 "$py" gen-key "$key" "$pub" || ! chmod 600 "$key" "$pub" || ! chmod 644 "$pub" ||
      [[ ! -s "$key" || ! -s "$pub" ]]; then
    echo "ERROR: the management key of this Agent could not be created in $(dirname "$key")" >&2
    return 1
  fi
}

frp_identity_public_pem() {
  local key pub py
  py="$(frp_mgmt_auth_py)" || return 1
  key="$(frp_client_identity_key_path)"
  pub="$(frp_client_identity_pub_path)"
  if [[ -f "$pub" ]]; then
    python3 "$py" pub "$key"
    return 0
  fi
  python3 "$py" pub "$key"
}

frp_identity_store_mac() {
  local dest value="${1:-}"
  dest="$(frp_client_identity_mac_path)"
  MGMT_MAC_VALUE="$value" python3 - "$dest" <<'PY'
import os, sys, tempfile
from pathlib import Path
dest = Path(sys.argv[1])
text = os.environ.get('MGMT_MAC_VALUE', '').strip() + '\n'
if len(text.strip()) != 64:
    raise SystemExit('ERROR: invalid management response key')
dest.parent.mkdir(parents=True, exist_ok=True)
fd, tmp = tempfile.mkstemp(prefix=dest.name + '.', suffix='.tmp', dir=str(dest.parent))
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, dest)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
  unset MGMT_MAC_VALUE
}

frp_identity_load_mac() {
  local path
  path="$(frp_client_identity_mac_path)"
  if [[ ! -f "$path" ]]; then
    echo "ERROR: management identity is missing a response key; re-enroll this Agent." >&2
    return 1
  fi
  tr -d '\n' <"$path"
}

frp_identity_derive_and_store_mac() {
  local machine_id="$1" secret="$2" mac py
  py="$(frp_mgmt_auth_py)" || return 1
  mac="$(MGMT_ENROLL_SECRET="$secret" python3 "$py" derive-mac "$machine_id")" || return 1
  unset MGMT_ENROLL_SECRET
  if [[ ${#mac} -ne 64 ]]; then
    echo "ERROR: failed to derive management response key" >&2
    return 1
  fi
  frp_identity_store_mac "$mac"
}

frp_identity_public_fingerprint() {
  # SHA-256 fingerprint (hex) of this Agent Host's management public key, when a
  # local identity exists. Used only for crash-safe recovery bookkeeping
  # (lib/frp-client-common.sh pending-enrollment helpers); never required for
  # trust decisions, which remain signature-based.
  local pub py
  pub="$(frp_client_identity_pub_path)"
  [[ -f "$pub" ]] || return 1
  py="$(frp_mgmt_auth_py)" || return 1
  python3 "$py" fingerprint "$pub" 2>/dev/null | tr -d '\n'
}

frp_read_existing_token() {
  python3 - "$(frp_client_toml_path)" <<'PY'
import re, sys
from pathlib import Path
path = Path(sys.argv[1])
if not path.is_file():
    raise SystemExit('ERROR: existing FRP client configuration is missing; re-enroll this Agent Host.')
text = path.read_text(encoding='utf-8')
for line in text.splitlines():
    m = re.match(r'^\s*auth\.token\s*=\s*"(.*)"\s*$', line)
    if m:
        sys.stdout.write(m.group(1))
        raise SystemExit(0)
raise SystemExit('ERROR: existing FRP client configuration is missing the FRP token; re-enroll this Agent Host.')
PY
}

frp_client_lib_dir() {
  frp_client_path /usr/local/lib/drlink
}

frp_client_version_file() {
  frp_client_path /etc/drlink/version
}

frp_client_upgrade_backup_root() {
  frp_client_path /var/lib/drlink/client-upgrades
}

frp_client_write_version_file() {
  frp_write_version_file "$(frp_client_version_file)" client
}

frp_client_read_kv() {
  local file="$1" key="$2"
  if [[ ! -f "$file" ]]; then
    return 0
  fi
  awk -F= -v k="$key" '$1==k {print substr($0, index($0,"=")+1); exit}' "$file"
}

frp_client_installed_project_version() {
  local pv
  pv="$(frp_client_read_kv "$(frp_client_version_file)" PROJECT_VERSION)"
  if [[ -z "$pv" ]]; then
    printf '%s' "legacy / unknown"
    return 0
  fi
  printf '%s' "$pv"
}

frp_client_installed_frp_version() {
  local fv
  fv="$(frp_client_read_kv "$(frp_client_version_file)" FRP_VERSION)"
  if [[ -n "$fv" ]]; then
    printf '%s' "$fv"
    return 0
  fi
  printf '%s' "${FRP_VERSION:-0.71.0}"
}

frp_client_installed_release_channel() {
  local v
  v="$(frp_client_read_kv "$(frp_client_version_file)" RELEASE_CHANNEL)"
  if [[ -z "$v" ]]; then
    printf '%s' "unknown"
    return 0
  fi
  printf '%s' "$v"
}

frp_client_installed_source_ref() {
  local v
  v="$(frp_client_read_kv "$(frp_client_version_file)" SOURCE_REF)"
  if [[ -z "$v" ]]; then
    printf '%s' "unknown"
    return 0
  fi
  printf '%s' "$v"
}

frp_client_provenance_token_equal() {
  local left="$1" right="$2"
  if [[ "$left" =~ ^[0-9a-fA-F]{40}$ && "$right" =~ ^[0-9a-fA-F]{40}$ ]]; then
    [[ "$(printf '%s' "$left" | tr '[:upper:]' '[:lower:]')" == "$(printf '%s' "$right" | tr '[:upper:]' '[:lower:]')" ]]
    return
  fi
  [[ "$left" == "$right" ]]
}

# Exact validated candidate SHA is the applied commit. A checked-in development
# manifest source_head intentionally lags that SHA, so it must not win.
# Tag and RC refs take SOURCE_HEAD only from the artifact manifest.
frp_client_candidate_source_head() {
  local source="$1" candidate_ref="$2" head=""
  if [[ "$candidate_ref" =~ ^[0-9a-fA-F]{40}$ ]]; then
    printf '%s' "$candidate_ref" | tr '[:upper:]' '[:lower:]'
    return 0
  fi
  if [[ -f "${source}/release-manifest.json" ]]; then
    head="$(python3 - "${source}/release-manifest.json" <<'PY'
import json, re, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(0)
head = str(data.get("source_head") or "").strip()
if re.fullmatch(r"[0-9a-fA-F]{40}", head):
    sys.stdout.write(head.lower())
PY
)" || head=""
  fi
  printf '%s' "$head"
}

# 0 when persisted SOURCE_REF/SOURCE_HEAD already match the validated candidate.
frp_client_provenance_identity_matches() {
  local installed_ref="$1" candidate_ref="$2" candidate_head="$3"
  local installed_head=""
  installed_head="$(frp_client_read_kv "$(frp_client_version_file)" SOURCE_HEAD)"
  frp_client_provenance_token_equal "$installed_ref" "$candidate_ref" || return 1
  if [[ "$candidate_head" =~ ^[0-9a-fA-F]{40}$ ]]; then
    frp_client_provenance_token_equal "$installed_head" "$candidate_head" || return 1
  fi
  return 0
}

frp_client_installed_bundle_sha256() {
  local v
  v="$(frp_client_read_kv "$(frp_client_version_file)" BUNDLE_SHA256)"
  if [[ -z "$v" ]]; then
    printf '%s' "unknown"
    return 0
  fi
  printf '%s' "$v"
}

frp_client_external_bundle_sha256() {
  # Artifact SHA passed in from an external verifier (SHA256SUMS), not a
  # self-hash of the bundle that is about to execute.
  local digest=""
  if [[ "${FRP_BUNDLE_SHA256:-}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    digest="$(printf '%s' "$FRP_BUNDLE_SHA256" | tr '[:upper:]' '[:lower:]')"
  elif [[ "${FRP_VERIFIED_CLIENT_UPDATE_SHA256:-}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    digest="$(printf '%s' "$FRP_VERIFIED_CLIENT_UPDATE_SHA256" | tr '[:upper:]' '[:lower:]')"
  elif [[ "${FRP_CLIENT_UPDATE_SHA256:-}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    digest="$(printf '%s' "$FRP_CLIENT_UPDATE_SHA256" | tr '[:upper:]' '[:lower:]')"
  fi
  printf '%s' "$digest"
}

frp_client_known_release_channel() {
  local raw="${1:-}" parsed=""
  parsed="$(frp_parse_known_release_channel "$raw" 2>/dev/null)" || return 1
  [[ -n "$parsed" ]] || return 1
  printf '%s' "$parsed"
}

frp_client_has_trustworthy_release_line() {
  local channel ref
  channel="$(frp_client_installed_release_channel)"
  ref="$(frp_client_installed_source_ref)"
  frp_client_known_release_channel "$channel" >/dev/null || return 1
  [[ -n "$ref" && "$ref" != "unknown" ]] || return 1
  return 0
}

frp_client_has_verified_build_identity() {
  local sha
  sha="$(frp_client_installed_bundle_sha256)"
  [[ "$sha" =~ ^[0-9a-f]{64}$ ]]
}

frp_client_explicit_expected_channel() {
  local raw="${FRP_EXPECTED_RELEASE_CHANNEL:-${FRP_RELEASE_CHANNEL:-}}"
  [[ -n "$raw" ]] || return 1
  frp_client_known_release_channel "$raw"
}

frp_client_emit_legacy_secure_bridge() {
  echo "ERROR: this Agent has no trustworthy persisted release identity." >&2
  echo "A pre-P2.20 updater cannot retroactively verify an artifact before executing it." >&2
  echo "A bundle hashing itself is identity, not external verification." >&2
  echo "Perform the documented one-time verified bridge; do not pipe main into sudo." >&2
  echo "Legacy secure bridge required"
  echo "State mutation           : NO"
  frp_emit_failure_class LEGACY_CLIENT_SECURE_BRIDGE_REQUIRED
}

frp_client_report_identity() {
  local installed_version="$1" target_version="$2"
  local installed_channel="$3" target_channel="$4"
  local installed_ref="$5" target_ref="$6"
  local installed_bundle="$7" target_bundle="$8"
  echo "Installed project version : ${installed_version}"
  echo "Target project version    : ${target_version}"
  echo "Installed release channel : ${installed_channel}"
  echo "Target release channel    : ${target_channel}"
  echo "Installed source ref      : ${installed_ref}"
  echo "Target source ref         : ${target_ref}"
  echo "Installed bundle SHA256   : ${installed_bundle}"
  echo "Target bundle SHA256      : ${target_bundle}"
}

frp_client_file_nonempty() {
  [[ -s "$1" ]]
}

frp_client_has_enrolled_local_state() {
  if frp_client_file_nonempty "$(frp_client_state_path)"; then
    return 0
  fi
  if frp_client_file_nonempty "$(frp_client_toml_path)" \
    && frp_client_file_nonempty "$(frp_client_identity_key_path)"; then
    return 0
  fi
  return 1
}

frp_client_has_canonical_cli() {
  [[ -x "$(frp_client_path /usr/local/bin/drlink)" ]] \
    || [[ -x "$(frp_client_path /usr/bin/drlink)" ]]
}

frp_client_has_frpc_runtime() {
  [[ -x "$(frp_client_path /usr/local/bin/frpc)" ]]
}

frp_client_has_runtime_payload() {
  [[ -f "$(frp_client_lib_dir)/frp-client-common.sh" ]] \
    && [[ -f "$(frp_client_lib_dir)/frpctl" ]]
}

frp_client_requires_service_definition() {
  # Do not require Linux systemd evidence in sandboxes, or on macOS/Windows.
  if [[ -n "${FRP_CLIENT_TEST_ROOT:-}" || "${FRP_SKIP_SYSTEMD:-}" == "1" ]]; then
    return 1
  fi
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    return 0
  fi
  local os=""
  if declare -F frp_os >/dev/null 2>&1; then
    os="$(frp_os)"
  fi
  [[ "$os" == "linux" || -z "$os" ]]
}

frp_client_has_service_definition() {
  [[ -f "$(frp_client_path /etc/systemd/system/drlink-client.service)" ]]
}

frp_client_has_complete_product_runtime() {
  frp_client_has_canonical_cli || return 1
  frp_client_has_frpc_runtime || return 1
  frp_client_has_runtime_payload || return 1
  if frp_client_requires_service_definition; then
    frp_client_has_service_definition || return 1
  fi
  return 0
}

# INSTALLED_COMPLETE: enrolled local state plus an operationally coherent
# current Data Relay Link product runtime. State/config/identity alone are
# never sufficient.
frp_client_has_existing_install() {
  frp_client_has_enrolled_local_state || return 1
  frp_client_has_complete_product_runtime || return 1
  return 0
}

frp_client_has_partial_install() {
  if frp_client_has_existing_install; then
    return 1
  fi
  if frp_client_has_enrolled_local_state; then
    return 0
  fi
  if frp_client_has_canonical_cli; then
    return 0
  fi
  if frp_client_has_service_definition; then
    return 0
  fi
  # Keys are generated before a ticket is redeemed. A rejected ticket leaves
  # no committed Agent configuration; retaining those keys must permit a new
  # valid ticket retry rather than create an unrecoverable partial install.
  if frp_client_file_nonempty "$(frp_client_toml_path)" \
    || frp_client_file_nonempty "$(frp_client_state_path)"; then
    return 0
  fi
  return 1
}

frp_client_install_class() {
  if frp_client_has_existing_install; then
    printf '%s\n' complete
    return 0
  fi
  if frp_client_has_partial_install; then
    printf '%s\n' partial
    return 0
  fi
  printf '%s\n' none
}

frp_client_state_json_usable() {
  local path
  path="$(frp_client_state_path)"
  [[ -s "$path" ]] || return 1
  python3 - "$path" <<'PY'
import json, sys
from pathlib import Path
try:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(1)
raise SystemExit(0 if isinstance(data, dict) else 1)
PY
}

# Safe to restore missing product runtime without re-enrollment or identity
# regeneration: committed local state, config, and identity are all present.
frp_client_partial_is_safe_to_repair() {
  frp_client_state_json_usable || return 1
  frp_client_file_nonempty "$(frp_client_toml_path)" || return 1
  frp_client_file_nonempty "$(frp_client_identity_key_path)" || return 1
  return 0
}

frp_client_hook_log() {
  if [[ -n "${FRP_CLIENT_HOOK_LOG:-}" ]]; then
    printf '%s\n' "$1" >>"$FRP_CLIENT_HOOK_LOG"
  fi
}

frp_client_test_hook() {
  local name="$1"
  local var="FRP_CLIENT_HOOK_${name}"
  frp_client_hook_log "$name"
  if [[ -n "${FRP_CLIENT_TEST_ROOT:-}" && "${!var:-}" == "1" ]]; then
    echo "ERROR: simulated ${name} failure" >&2
    return 1
  fi
  return 0
}

if ! declare -F frp_emit_failure_class >/dev/null 2>&1; then
  frp_emit_failure_class() {
    local class="$1"
    printf 'FAILURE_CLASS=%s\n' "$class"
    printf 'FAILURE_CLASS=%s\n' "$class" >&2
  }
fi

_FRP_TEST_INPUT_READY=0

frp_test_input_path() {
  printf '%s' "${FRP_CLIENT_TEST_INPUT_FILE:-${TMPDIR:-/tmp}/frp-client-test-input.$$}"
}

frp_reset_test_input() {
  _FRP_TEST_INPUT_READY=0
  rm -f "$(frp_test_input_path)"
}

frp_using_test_input() {
  [[ -n "${FRP_CLIENT_TEST_INPUT+x}" ]]
}

frp_open_test_input() {
  local file
  file="$(frp_test_input_path)"
  if [[ -f "$file" ]]; then
    return 0
  fi
  printf '%s' "${FRP_CLIENT_TEST_INPUT}" >"$file"
  if [[ -n "${FRP_CLIENT_TEST_INPUT:-}" && "${FRP_CLIENT_TEST_INPUT}" != *$'\n' ]]; then
    printf '\n' >>"$file"
  fi
}

frp_read_test_line() {
  local file first
  frp_open_test_input
  file="$(frp_test_input_path)"
  first="$(python3 - "$file" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text(encoding='utf-8') if path.is_file() else ''
if not text:
    sys.stdout.write('')
    raise SystemExit(0)
if text.endswith('\n') and text.count('\n') == 1 and text[:-1] == '':
    first, rest = '', ''
elif '\n' in text:
    first, rest = text.split('\n', 1)
else:
    first, rest = text, ''
path.write_text(rest, encoding='utf-8')
sys.stdout.write(first)
PY
)"
  printf '%s' "$first"
}

prompt_secret() {
  local prompt="$1" var="$2"
  if [[ -n "${!var:-}" ]]; then return 0; fi
  if frp_using_test_input; then
    printf '%s\n' "$prompt" >&2
    printf -v "$var" '%s' "$(frp_read_test_line)"
    return 0
  fi
  if [[ -r /dev/tty ]]; then
    read -r -s -p "$prompt" "$var" </dev/tty
    echo >/dev/tty
  else
    echo "ERROR: no TTY and $var is not set" >&2
    exit 1
  fi
}

read_tty() {
  local prompt="$1" default="${2:-}"
  local value=""
  if frp_using_test_input; then
    printf '%s\n' "$prompt" >&2
    value="$(frp_read_test_line)"
    printf '%s' "${value:-$default}"
    return 0
  fi
  if [[ -r /dev/tty ]]; then
    read -r -p "$prompt" value </dev/tty || true
  else
    echo "ERROR: no TTY for interactive setup; set FRP_SERVICES_JSON or FRP_CLIENT_TEST_INPUT" >&2
    exit 1
  fi
  printf '%s' "${value:-$default}"
}

# Menu selection read that reports end of input (Ctrl-D or an exhausted scripted
# input) with status 1 instead of returning an empty choice forever.
# frp_read_menu_choice <out_var> <prompt>
frp_read_menu_choice() {
  local _frp_out="$1" _frp_prompt="$2" _frp_line="" _frp_file=""
  if frp_using_test_input; then
    printf '%s\n' "$_frp_prompt" >&2
    frp_open_test_input
    _frp_file="$(frp_test_input_path)"
    if [[ ! -s "$_frp_file" ]]; then
      echo "End of input. Leaving the menu." >&2
      return 1
    fi
    printf -v "$_frp_out" '%s' "$(frp_read_test_line)"
    return 0
  fi
  if [[ -r /dev/tty ]]; then
    if ! read -r -p "$_frp_prompt" _frp_line </dev/tty; then
      echo >&2
      echo "End of input. Leaving the menu." >&2
      return 1
    fi
    printf -v "$_frp_out" '%s' "$_frp_line"
    return 0
  fi
  echo "ERROR: no TTY for interactive setup; set FRP_SERVICES_JSON or FRP_CLIENT_TEST_INPUT" >&2
  exit 1
}

# U-013: shared navigation semantics for the Agent menus.
#   ?  context help, stay          0  previous menu (submenu) / cancel (step)
#   top-level menu: 0 is explained, never a silent exit
# frp_menu_nav <top|sub> <title> <exit_number> <input>
# return: 0 = pass through (a normal choice), 10 = help shown (stay),
#         11 = 0 at the top menu (explained, stay), 12 = 0 in a submenu (go back)
frp_menu_nav() {
  local kind="$1" title="$2" exit_n="$3" input="$4"
  case "$input" in
    '?')
      {
        echo
        echo "Menu help — ${title}"
        echo "Type a number and press Enter to choose an item."
        echo "  ?   Show this help. You stay in this menu."
        if [[ "$kind" == top ]]; then
          echo "  ${exit_n}   Exit. 0 is not used here because this is the top menu."
        else
          echo "  0   Go back to the previous menu (same as ${exit_n})."
        fi
        echo
      } >&2
      return 10
      ;;
    0)
      if [[ "$kind" == top ]]; then
        echo "0 is not available here: this is the top menu. Enter ${exit_n} to exit, or ? for help." >&2
        return 11
      fi
      return 12
      ;;
  esac
  return 0
}

# Invalid menu input: keep the "ERROR: select 1-N" prefix and name the keys that exist here.
frp_menu_invalid() {
  local kind="$1" max="$2" exit_n="$3"
  if [[ "$kind" == top ]]; then
    echo "ERROR: select 1-${max} (? for help, ${exit_n} to exit)" >&2
  else
    echo "ERROR: select 1-${max} (? for help, 0 to go back)" >&2
  fi
}

# Reads one step of a guided entry. '?' shows this step's help and asks again
# (the step is kept); '0' cancels the entry. Returns 2 when cancelled.
# frp_read_step <out_var> <prompt> <default> <help_fn> [help_args...]
frp_read_step() {
  local _frp_out="$1" _frp_prompt="$2" _frp_default="$3" _frp_help="$4"
  shift 4
  local _frp_val
  while true; do
    _frp_val="$(read_tty "$_frp_prompt" "$_frp_default")"
    case "$_frp_val" in
      '?')
        "$_frp_help" "$@" >&2
        echo "Step help — ? shows this help and stays on this step; 0 cancels this entry." >&2
        ;;
      0|c|C|cancel|Cancel)
        echo "Cancelled. Nothing was changed." >&2
        return 2
        ;;
      *)
        printf -v "$_frp_out" '%s' "$_frp_val"
        return 0
        ;;
    esac
  done
}

frp_ux_display_name_help() {
  echo "Display name: a label shown in status and connection information."
  echo "Press Enter to keep the default."
}

frp_ux_service_number_help() {
  echo "Enter the number of a Remote Service from the list above."
}

probe_tcp() {
  local host="$1" port="$2"
  # Host and port are argv, never interpolated into a shell command string.
  python3 - "$host" "$port" <<'PY'
import socket
import sys

host = sys.argv[1]
port_text = sys.argv[2]
try:
    port = int(port_text)
except (TypeError, ValueError):
    raise SystemExit(1)
if port < 1 or port > 65535:
    raise SystemExit(1)
if not host or any(ch in host for ch in "\r\n\x00"):
    raise SystemExit(1)
try:
    sock = socket.create_connection((host, port), timeout=3)
except Exception:
    raise SystemExit(1)
try:
    sock.close()
except Exception:
    pass
raise SystemExit(0)
PY
}

maybe_warn_connectivity() {
  local host="$1" port="$2" label="$3"
  if [[ "${FRP_SKIP_CONNECTIVITY_CHECK:-}" == "1" ]]; then
    return 0
  fi
  if probe_tcp "$host" "$port"; then
    return 0
  fi
  echo "WARNING: cannot connect to ${label} ${host}:${port} (continuing; target may be remote or not yet listening)"
}

frp_confirm_yes() {
  local prompt="${1:-Continue? [Y/n]: }"
  local answer
  answer="$(read_tty "$prompt" "Y")"
  case "$answer" in
    ''|Y|y|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

frp_preset_type_label() {
  case "$1" in
    ssh) printf 'SSH / TCP' ;;
    http) printf 'HTTP / TCP' ;;
    https) printf 'HTTPS / TCP' ;;
    *) printf 'Custom TCP' ;;
  esac
}

service_payload() {
  python3 - "$@" <<'PY'
import json, sys
preset = sys.argv[1]
sid = sys.argv[2]
name = sys.argv[3]
host = sys.argv[4]
port = sys.argv[5]
payload = {
  'id': sid,
  'name': name,
  'protocol': 'tcp',
  'local_ip': host,
  'local_port': port,
  'preset': preset,
}
print(json.dumps(payload))
PY
}

frp_ux_intro() {
  local platform='Linux'
  frp_is_darwin && platform='macOS'
  cat <<EOF

=========================================
 Data Relay Link Agent Setup
=========================================

This installer creates Remote Services on this ${platform} system
through your Data Relay Link server.

Before continuing, you need an Enrollment Code.

Generate one on the Data Relay Link server with:

  sudo drlink set enrollment manual

The Enrollment Code is short-lived. Enter it only here.
It authorizes this first enrollment (or a later recovery).
It is not stored on this Agent Host and it is not the FRP token.
After enrollment, this Agent Host uses a local management identity
for ordinary configuration changes.

Tip:
  Values shown in [brackets] are defaults.
  Press Enter to accept the default value.

EOF
}

frp_ux_enrollment_help() {
  cat <<'EOF'
Enrollment Code
  Generated on the Data Relay Link server with: sudo drlink set enrollment manual
  Short-lived bootstrap/recovery credential. Entered interactively.
  Not stored. Not the FRP token.
  Needed for first enrollment, recovering a lost local identity,
  or after an administrator revokes this Agent Host's management access.
  Ordinary later changes use this Agent Host's local management identity.

EOF
}

frp_ux_defaults_help() {
  cat <<'EOF'
Tip:
  Values shown in [brackets] are defaults.
  Press Enter to accept the default value.

EOF
}

frp_ux_service_id_help() {
  local default="${1:-}"
  cat <<EOF
Service ID
  A short unique name for this service.
  Service IDs are lowercase and case-insensitive.
  SSH, ssh, and Ssh are the same ID.

  The Service ID is used together with this machine's identity
  to keep the same public port after reinstall or later changes.

  Usually you can keep the default.

  Examples:
    ssh
    grafana
    admin-web
    api
EOF
  if [[ -n "$default" ]]; then
    echo
  fi
}

frp_ux_target_host_help() {
  cat <<'EOF'
Target host
  The IP address or hostname where the actual service runs.

  Use 127.0.0.1 if the service is running on this machine.
  Enter another reachable internal IP if it runs on another server.

  Examples:
    127.0.0.1
    192.168.10.20
    internal-api.example.local

EOF
}

frp_ux_target_port_help() {
  local preset="${1:-custom}"
  case "$preset" in
    ssh)
      cat <<'EOF'
Target port
  TCP port used by the SSH service on the target host.

  Standard SSH uses port 22.
  Press Enter if this is a normal SSH installation.

EOF
      ;;
    http)
      cat <<'EOF'
Target port
  TCP port used by the web application.

  Standard HTTP uses port 80.
  Examples of alternate ports: 8080, 3000.

EOF
      ;;
    https)
      cat <<'EOF'
Target port
  TCP port used by the HTTPS application.

  Standard HTTPS uses port 443.

EOF
      ;;
    *)
      cat <<'EOF'
Target port
  TCP port used by the application on the target host.

  Examples:
    Grafana      3000
    API          8080
    PostgreSQL   5432

EOF
      ;;
  esac
}

frp_ux_add_service_menu() {
  cat <<'EOF'
Add a service
=============

Select the type of service you want to publish.

1) SSH
   Remote shell access.
   Default target: 127.0.0.1:22

2) HTTP
   Web application using plain HTTP.
   Default target: 127.0.0.1:80

3) HTTPS
   Web application using HTTPS.
   Default target: 127.0.0.1:443
   FRP forwards the TCP connection without terminating TLS.

4) Custom TCP
   Any other TCP service.
   Examples: Grafana :3000, API :8080, PostgreSQL :5432

5) Back

? Help   0 Back

For normal remote SSH access, choose 1.

You may publish one or more services.
SSH is optional.

EOF
}

frp_ux_empty_services_help() {
  cat <<'EOF'
No services have been configured yet.

Choose "Add service" to select what you want to access
through the Data Relay Link server.

Examples:
  SSH        - remote shell access
  HTTP       - web application using HTTP
  HTTPS      - web application using HTTPS
  Custom TCP - any other TCP service such as Grafana,
               APIs, databases, or appliance management ports

You may publish one or more services.
SSH is optional.

Initial onboarding requires at least one service.
An enrolled Agent Host may later have zero Remote Services
after reservations are released.

EOF
}

frp_ux_configured_services_help() {
  cat <<'EOF'
The public port will be assigned automatically by the Data Relay Link server.

You can add more services now, or install when finished.

You may publish one or more services.
SSH is optional.

EOF
}

frp_ux_print_all_guidance() {
  frp_ux_intro
  frp_ux_enrollment_help
  frp_ux_defaults_help
  frp_ux_service_id_help ssh
  echo
  frp_ux_target_host_help
  frp_ux_target_port_help ssh
  frp_ux_target_port_help http
  frp_ux_target_port_help https
  frp_ux_target_port_help custom
  frp_ux_add_service_menu
  frp_ux_empty_services_help
  frp_ux_configured_services_help
}

frp_prompt_service_id() {
  local default="$1" out_var="$2"
  frp_ux_service_id_help "$default"
  echo
  # Bash 3.2 portable out-param (no nameref).
  frp_read_step "$out_var" "Service ID [${default}]: " "$default" frp_ux_service_id_help "$default"
}

frp_prompt_target_host() {
  local default="${1:-127.0.0.1}" out_var="$2"
  frp_ux_target_host_help
  frp_read_step "$out_var" "Target host [${default}]: " "$default" frp_ux_target_host_help
}

frp_prompt_target_port() {
  local preset="$1" default="${2:-}" out_var="$3"
  local _frp_port_input
  frp_ux_target_port_help "$preset"
  while true; do
    if [[ -n "$default" ]]; then
      frp_read_step _frp_port_input "Target port [${default}]: " "$default" frp_ux_target_port_help "$preset" || return 2
    else
      frp_read_step _frp_port_input "Target port: " "" frp_ux_target_port_help "$preset" || return 2
    fi
    # Validate before returning to the service collector. A later payload error
    # would discard this draft and send the operator back to the service menu.
    if [[ "$_frp_port_input" =~ ^[0-9]+$ ]] &&
       [[ ${#_frp_port_input} -le 5 ]] &&
       (( 10#${_frp_port_input} >= 1 && 10#${_frp_port_input} <= 65535 )); then
      printf -v "$out_var" '%s' "$_frp_port_input"
      return 0
    fi
    echo 'ERROR: Target port must be an integer 1-65535. Stay on this step.'
  done
}

frp_ux_prompt_new_service() {
  local dest="${1:-}"
  local choice sid host port name _frp_new_payload
  while true; do
    echo
    frp_ux_add_service_menu
    if ! frp_read_menu_choice choice "Select: "; then
      if [[ -n "$dest" ]]; then
        printf -v "$dest" '%s' ""
      fi
      return 0
    fi
    local _frp_nav_rc=0
    frp_menu_nav sub "Add a service" 5 "$choice" || _frp_nav_rc=$?
    case "$_frp_nav_rc" in
      10) continue ;;
      12) choice=5 ;;
    esac
    case "$choice" in
      1)
        # A cancelled SSH field returns to the service menu with no draft.
        # Propagate each step's cancellation before rendering a payload.
        frp_prompt_service_id ssh sid || continue
        frp_prompt_target_host 127.0.0.1 host || continue
        frp_prompt_target_port ssh 22 port || continue
        maybe_warn_connectivity "$host" "$port" "SSH"
        _frp_new_payload="$(service_payload ssh "$sid" SSH "$host" "$port")"
        ;;
      2)
        frp_prompt_service_id http sid || continue
        frp_prompt_target_host 127.0.0.1 host || continue
        frp_prompt_target_port http 80 port || continue
        maybe_warn_connectivity "$host" "$port" "HTTP"
        _frp_new_payload="$(service_payload http "$sid" HTTP "$host" "$port")"
        ;;
      3)
        frp_prompt_service_id https sid || continue
        frp_prompt_target_host 127.0.0.1 host || continue
        frp_prompt_target_port https 443 port || continue
        maybe_warn_connectivity "$host" "$port" "HTTPS"
        _frp_new_payload="$(service_payload https "$sid" HTTPS "$host" "$port")"
        ;;
      4)
        frp_ux_service_id_help
        echo
        frp_read_step sid "Service ID: " "" frp_ux_service_id_help || continue
        frp_read_step name "Display name [${sid}]: " "$sid" frp_ux_display_name_help || continue
        frp_prompt_target_host 127.0.0.1 host || continue
        frp_prompt_target_port custom "" port || continue
        maybe_warn_connectivity "$host" "$port" "TCP"
        _frp_new_payload="$(service_payload custom "$sid" "$name" "$host" "$port")"
        ;;
      5|6)
        if [[ -n "$dest" ]]; then
          printf -v "$dest" '%s' ""
        fi
        return 0
        ;;
      *) frp_menu_invalid sub 5 5; continue ;;
    esac
    if [[ -n "$dest" ]]; then
      printf -v "$dest" '%s' "$_frp_new_payload"
    else
      printf '%s\n' "$_frp_new_payload"
    fi
    return 0
  done
}

frp_ux_print_install_summary() {
  local services_file="$1" version="${2:-0.71.0}"
  python3 - "$services_file" "$version" "$(frp_os)" <<'PY'
import json, sys
from pathlib import Path
services = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
version = sys.argv[2]
labels = {'ssh': 'SSH / TCP', 'http': 'HTTP / TCP', 'https': 'HTTPS / TCP'}
print()
print('Ready to install')
print('================')
print()
if not services:
    print('No Remote Services will be published (management-only).')
    print()
    print('This machine will be enrolled and manageable, and no public port')
    print('is reserved. Publish a service later with: sudo drlink')
    print()
else:
    print('The following Remote Services will be published:')
    print()
    for item in services:
        name = item.get('name') or item.get('id')
        preset = item.get('preset') or 'custom'
        kind = labels.get(preset, 'Custom TCP')
        print(name)
        print(f"  Type        : {kind}")
        print(f"  Target      : {item.get('local_ip')}:{item.get('local_port')}")
        print('  Public port : assigned automatically')
        print()
    print('The public port is assigned automatically by the Data Relay Link server.')
    print('You do not enter an external/public port here.')
    print()
print('The installer will:')
print()
print(f'  - install FRP v{version}')
if sys.argv[3] == 'darwin':
    print('  - create /Library/Application Support/drlink/frpc.toml')
    print('  - write /Library/Application Support/drlink/client-state.json')
    print('  - install the com.datarelay.drlink.frpc launchd daemon')
    if services:
        print('  - enable the Agent at boot')
        print('  - start the Agent runtime')
    else:
        print('  - leave the Agent runtime stopped until a service is added')
else:
    print('  - create /etc/frp/frpc.toml')
    print('  - write /etc/frp/client-state.json')
    if services:
        print('  - install the frpc systemd service')
        print('  - enable drlink-client at boot')
        print('  - start the FRP client')
    else:
        print('  - install the frpc systemd service (left stopped)')
        print('  - leave the FRP client stopped until a service is added')
print()
PY
}

frp_ux_print_apply_summary() {
  frp_state_diff_engine summary "$1" "$2"
}

frp_print_public_exposure_notice() {
  local acl_py
  acl_py="$(frp_access_control_py 2>/dev/null || true)"
  [[ -n "$acl_py" && -f "$acl_py" ]] || return 0
  python3 - "$acl_py" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location('frp_access_control', sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.print_public_exposure_notice(heading=True)
PY
}

frp_atomic_write_text() {
  local dest="$1" mode="$2"
  python3 - "$dest" "$mode" <<'PY'
import os, sys, tempfile
from pathlib import Path


def durable_replace(tmp, dest):
    """Rename plus parent-directory fsync, so the name survives power loss."""
    os.replace(tmp, dest)
    try:
        dfd = os.open(str(dest.parent), getattr(os, 'O_DIRECTORY', 0) | os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


dest = Path(sys.argv[1])
mode = int(sys.argv[2], 8)
text = sys.stdin.read()
dest.parent.mkdir(parents=True, exist_ok=True)
fd, tmp = tempfile.mkstemp(prefix=dest.name + '.', suffix='.tmp', dir=str(dest.parent))
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    durable_replace(tmp, dest)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
}

frp_atomic_copy_file() {
  local dest="$1" src="$2" mode="$3"
  python3 - "$dest" "$src" "$mode" <<'PY'
import os, sys, tempfile
from pathlib import Path


def durable_replace(tmp, dest):
    """Rename plus parent-directory fsync, so the name survives power loss."""
    os.replace(tmp, dest)
    try:
        dfd = os.open(str(dest.parent), getattr(os, 'O_DIRECTORY', 0) | os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


dest = Path(sys.argv[1])
src = Path(sys.argv[2])
mode = int(sys.argv[3], 8)
text = src.read_text(encoding='utf-8')
dest.parent.mkdir(parents=True, exist_ok=True)
fd, tmp = tempfile.mkstemp(prefix=dest.name + '.', suffix='.tmp', dir=str(dest.parent))
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    durable_replace(tmp, dest)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
}

frp_atomic_write_json_file() {
  local dest="$1" src="$2" mode="${3:-0600}"
  python3 - "$dest" "$src" "$mode" "${FRP_CLIENT_TEST_ROOT:-}" "${FRP_CLIENT_HOOK_STATE_WRITE:-}" <<'PY'
import json, os, sys, tempfile
from pathlib import Path
dest = Path(sys.argv[1])
src = Path(sys.argv[2])
mode = int(sys.argv[3], 8)
test_root = sys.argv[4]
hook = sys.argv[5]
data = json.loads(src.read_text(encoding='utf-8'))
dest.parent.mkdir(parents=True, exist_ok=True)
fd, tmp = tempfile.mkstemp(prefix=dest.name + '.', suffix='.tmp', dir=str(dest.parent))
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write('\n')
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    if test_root and hook == '1' and dest.name == 'client-state.json':
        raise OSError('simulated state write failure')
    os.replace(tmp, dest)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
}

frp_state_has_secrets() {
  python3 - "$1" <<'PY'
import json, sys
from pathlib import Path
forbidden = {
    'token', 'auth.token', 'token_ciphertext', 'frp_token', 'server_token',
    'enrollment_code', 'enrollment_secret', 'enroll_secret', 'secret',
    'password', 'private_key', 'mgmt_mac_key', 'mac_key',
    'bootstrap_ticket', 'frp_bootstrap_ticket',
}
def walk(obj, path=''):
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = str(k).lower()
            loc = f'{path}.{k}' if path else str(k)
            if key in forbidden or 'token' in key or 'secret' in key or 'password' in key:
                raise SystemExit(f'secret field: {loc}')
            walk(v, loc)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            walk(v, f'{path}[{i}]')
raw = Path(sys.argv[1]).read_text(encoding='utf-8')
lower = raw.lower()
if 'begin ' in lower and 'private key' in lower:
    raise SystemExit('private key material')
walk(json.loads(raw))
PY
}

frp_services_to_list() {
  python3 - "$1" <<'PY'
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
if isinstance(data, list):
    json.dump(data, sys.stdout)
    sys.stdout.write('\n')
    raise SystemExit(0)
if not isinstance(data, dict):
    raise SystemExit('ERROR: invalid services document')
services = data.get('services', data)
if isinstance(services, list):
    json.dump(services, sys.stdout)
    sys.stdout.write('\n')
    raise SystemExit(0)
out = []
for sid, item in services.items():
    rec = dict(item)
    rec['id'] = rec.get('id') or sid
    out.append(rec)
json.dump(out, sys.stdout)
sys.stdout.write('\n')
PY
}

frp_enabled_services_list() {
  python3 - "$1" <<'PY'
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
if isinstance(data, dict) and 'services' in data:
    services = data['services']
    if isinstance(services, dict):
        items = []
        for sid, item in services.items():
            rec = dict(item)
            rec['id'] = rec.get('id') or sid
            items.append(rec)
        services = items
else:
    services = data
out = []
for item in services:
    if item.get('enabled', True) is False:
        continue
    out.append(item)
json.dump(out, sys.stdout)
sys.stdout.write('\n')
PY
}

frp_count_enabled_services() {
  python3 - "$1" <<'PY'
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
services = data.get('services', {}) if isinstance(data, dict) else data
n = 0
if isinstance(services, dict):
    for item in services.values():
        if item.get('enabled', True) is not False:
            n += 1
elif isinstance(services, list):
    for item in services:
        if item.get('enabled', True) is not False:
            n += 1
print(n)
PY
}

frp_load_client_state() {
  local path="$1"
  python3 - "$path" "$FRP_CLIENT_STATE_SCHEMA" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
want = int(sys.argv[2])
if not path.is_file():
    raise SystemExit(
        'ERROR: This Agent Host predates local management state.\n'
        'Re-enroll once with the current bootstrap installer to initialize Data Relay Link Agent management.'
    )
try:
    data = json.loads(path.read_text(encoding='utf-8'))
except Exception:
    raise SystemExit('ERROR: client-state.json is not valid JSON')
if not isinstance(data, dict) or type(data.get('schema_version')) is not int or data.get('schema_version') != want:
    raise SystemExit(
        'ERROR: RECOVERY_REQUIRED: STATE_SCHEMA_UNSUPPORTED: preserve client-state.json and use a compatible product.'
    )
if not isinstance(data.get('services'), dict):
    raise SystemExit('ERROR: client-state.json services must be a map')
PY
}

frp_write_client_state() {
  local _hc_py
  _hc_py="$(frp_health_check_py)" || return 1
  python3 - "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$FRP_CLIENT_STATE_SCHEMA" "$8" "${9:-tcp}" "${10:-}" "$_hc_py" <<'PY'
import importlib.util, json, os, sys, tempfile
from pathlib import Path
dest, allocator_url, server, server_port, hostname, machine_id, host_id = sys.argv[1:8]
schema = int(sys.argv[8])
services_raw = json.loads(Path(sys.argv[9]).read_text(encoding='utf-8'))
transport = str(sys.argv[10] if len(sys.argv) > 10 else 'tcp').strip().lower() or 'tcp'
public_hostname = str(sys.argv[11] if len(sys.argv) > 11 else '').strip()
spec = importlib.util.spec_from_file_location('frp_health_check', sys.argv[12])
HC = importlib.util.module_from_spec(spec)
spec.loader.exec_module(HC)
if transport not in ('tcp', 'wss'):
    raise SystemExit('ERROR: unsupported FRP transport')
services = {}
if isinstance(services_raw, list):
    items = services_raw
elif isinstance(services_raw, dict):
    items = []
    for sid, item in services_raw.items():
        rec = dict(item)
        rec['id'] = rec.get('id') or sid
        items.append(rec)
else:
    raise SystemExit('ERROR: invalid services for client-state')
for item in items:
    rec = {
        'id': item['id'],
        'name': item.get('name') or item['id'],
        'preset': item.get('preset') or 'custom',
        'protocol': 'tcp',
        'local_ip': item['local_ip'],
        'local_port': int(item['local_port']),
        'enabled': item.get('enabled', True) is not False,
    }
    if 'remote_port' in item and item['remote_port'] is not None:
        rec['remote_port'] = int(item['remote_port'])
    try:
        HC.copy_health_check(item, rec)
    except HC.HealthCheckError as exc:
        raise SystemExit('ERROR: %s' % exc)
    services[rec['id']] = rec
state = {
    'schema_version': schema,
    'allocator_url': allocator_url,
    'frp_server': server,
    'frp_server_port': int(server_port),
    'frp_transport': transport,
    'hostname': hostname,
    'machine_id': machine_id,
    'host_id': host_id,
    'services': services,
    'management_only': not any(
        rec.get('enabled', True) is not False for rec in services.values()
    ),
}
if public_hostname:
    state['public_hostname'] = public_hostname
dest = Path(dest)
dest.parent.mkdir(parents=True, exist_ok=True)
fd, tmp = tempfile.mkstemp(prefix=dest.name + '.', suffix='.tmp', dir=str(dest.parent))
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        json.dump(state, fh, indent=2, sort_keys=True)
        fh.write('\n')
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, dest)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
}

services_init() {
  printf '%s\n' '[]' >"$SERVICES_FILE"
}

services_count() {
  python3 - "$SERVICES_FILE" <<'PY'
import json,sys
from pathlib import Path
print(len(json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))))
PY
}

services_add_json() {
  local _hc_py
  _hc_py="$(frp_health_check_py)" || return 1
  python3 - "$SERVICES_FILE" "$1" "$_hc_py" <<'PY'
import importlib.util, json, re, sys
from pathlib import Path
path = Path(sys.argv[1])
raw = json.loads(sys.argv[2])
spec = importlib.util.spec_from_file_location('frp_health_check', sys.argv[3])
HC = importlib.util.module_from_spec(spec)
spec.loader.exec_module(HC)
data = json.loads(path.read_text(encoding='utf-8'))
sid = str(raw.get('id', '')).strip().lower()
if not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,31}', sid or ''):
    raise SystemExit('ERROR: invalid service id; use [a-z0-9][a-z0-9._-]{0,31}')
if any(item.get('id') == sid for item in data):
    raise SystemExit(
        f'ERROR: duplicate service id: {sid}\n\n'
        'A service with this ID already exists.\n'
        'Service IDs are lowercase and case-insensitive.'
    )
protocol = str(raw.get('protocol', 'tcp') or 'tcp').strip().lower()
if protocol != 'tcp':
    raise SystemExit('ERROR: only tcp services are supported')
preset = str(raw.get('preset', 'custom') or 'custom').strip().lower()
if preset not in ('ssh', 'http', 'https', 'custom'):
    raise SystemExit('ERROR: invalid service preset')
name = str(raw.get('name', '') or sid).strip() or sid
if len(name) > 64 or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in name):
    raise SystemExit('ERROR: invalid service display name')
local_ip = str(raw.get('local_ip', '')).strip()
if (not local_ip or len(local_ip) > 253
        or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in local_ip)
        or any(c in local_ip for c in ' /\\;|&$`\'"<>')):
    raise SystemExit('ERROR: invalid target host')
try:
    local_port = int(str(raw.get('local_port', '')).strip())
except Exception:
    raise SystemExit('ERROR: invalid local_port; must be an integer 1-65535')
if local_port < 1 or local_port > 65535:
    raise SystemExit('ERROR: invalid local_port; must be an integer 1-65535')
item = {
    'id': sid,
    'name': name,
    'protocol': 'tcp',
    'local_ip': local_ip,
    'local_port': local_port,
    'preset': preset,
}
if 'ssh_user' in raw:
    raise SystemExit('ERROR: ssh_user is not supported')
try:
    HC.copy_health_check(raw, item)
except HC.HealthCheckError as exc:
    raise SystemExit('ERROR: %s' % exc)
if len(data) >= 32:
    raise SystemExit('ERROR: too many services')
data.append(item)
path.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
PY
}

services_load_from_env() {
  local _hc_py
  _hc_py="$(frp_health_check_py)" || return 1
  python3 - "$SERVICES_FILE" "$_hc_py" <<'PY'
import importlib.util, json, os, re, sys
from pathlib import Path

spec = importlib.util.spec_from_file_location('frp_health_check', sys.argv[2])
HC = importlib.util.module_from_spec(spec)
spec.loader.exec_module(HC)

def add(path, raw):
    data = json.loads(path.read_text(encoding='utf-8'))
    sid = str(raw.get('id', '')).strip().lower()
    if not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,31}', sid or ''):
        raise SystemExit('ERROR: invalid service id; use [a-z0-9][a-z0-9._-]{0,31}')
    if any(item.get('id') == sid for item in data):
        raise SystemExit(
            f'ERROR: duplicate service id: {sid}\n\n'
            'A service with this ID already exists.\n'
            'Service IDs are lowercase and case-insensitive.'
        )
    protocol = str(raw.get('protocol', 'tcp') or 'tcp').strip().lower()
    if protocol != 'tcp':
        raise SystemExit('ERROR: only tcp services are supported')
    preset = str(raw.get('preset', 'custom') or 'custom').strip().lower()
    if preset not in ('ssh', 'http', 'https', 'custom'):
        raise SystemExit('ERROR: invalid service preset')
    name = str(raw.get('name', '') or sid).strip() or sid
    if len(name) > 64 or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in name):
        raise SystemExit('ERROR: invalid service display name')
    local_ip = str(raw.get('local_ip', '')).strip()
    if (not local_ip or len(local_ip) > 253
            or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in local_ip)
            or any(c in local_ip for c in ' /\\;|&$`\'"<>')):
        raise SystemExit('ERROR: invalid target host')
    try:
        local_port = int(str(raw.get('local_port', '')).strip())
    except Exception:
        raise SystemExit('ERROR: invalid local_port; must be an integer 1-65535')
    if local_port < 1 or local_port > 65535:
        raise SystemExit('ERROR: invalid local_port; must be an integer 1-65535')
    item = {
        'id': sid,
        'name': name,
        'protocol': 'tcp',
        'local_ip': local_ip,
        'local_port': local_port,
        'preset': preset,
    }
    if 'ssh_user' in raw:
        raise SystemExit('ERROR: ssh_user is not supported')
    try:
        HC.copy_health_check(raw, item)
    except HC.HealthCheckError as exc:
        raise SystemExit('ERROR: %s' % exc)
    if len(data) >= 32:
        raise SystemExit('ERROR: too many services')
    data.append(item)
    path.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')

path = Path(sys.argv[1])
try:
    raw = json.loads(os.environ.get('FRP_SERVICES_JSON', ''))
except json.JSONDecodeError:
    raise SystemExit('ERROR: FRP_SERVICES_JSON is not valid JSON')
if not isinstance(raw, list):
    raise SystemExit('ERROR: FRP_SERVICES_JSON must be a list')
path.write_text('[]\n', encoding='utf-8')
for item in raw:
    add(path, item)
PY
}

services_list() {
  python3 - "$SERVICES_FILE" <<'PY'
import json,sys
from pathlib import Path
data=json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
if not data:
    print('(none)')
    raise SystemExit(0)
labels = {'ssh': 'SSH / TCP', 'http': 'HTTP / TCP', 'https': 'HTTPS / TCP'}
for i, item in enumerate(data, 1):
    preset = item.get('preset') or 'custom'
    print(f"{i}. {item.get('id')}")
    print(f"   Type   : {labels.get(preset, 'Custom TCP')}")
    print(f"   Target : {item.get('local_ip')}:{item.get('local_port')}")
    print()
PY
}

services_remove_index() {
  python3 - "$SERVICES_FILE" "$1" <<'PY'
import json,sys
from pathlib import Path
path=Path(sys.argv[1])
data=json.loads(path.read_text(encoding='utf-8'))
try:
    idx=int(sys.argv[2])
except Exception:
    raise SystemExit('ERROR: invalid service number')
if idx < 1 or idx > len(data):
    raise SystemExit('ERROR: service number out of range')
data.pop(idx-1)
path.write_text(json.dumps(data, indent=2)+'\n', encoding='utf-8')
PY
}

merge_allocated_services() {
  python3 - "$SERVICES_FILE" "$ALLOCATED_FILE" <<'PY'
import json,sys
from pathlib import Path
local_path, alloc_path = Path(sys.argv[1]), Path(sys.argv[2])
local = json.loads(local_path.read_text(encoding='utf-8'))
allocated = json.loads(alloc_path.read_text(encoding='utf-8'))
if not isinstance(allocated, list):
    raise SystemExit('ERROR: allocator response services are invalid')
by_id = {}
for item in allocated:
    sid = str(item.get('id', '')).strip()
    if not sid:
        raise SystemExit('ERROR: allocator response is missing a service id')
    if 'remote_port' not in item:
        raise SystemExit(f'ERROR: allocator response is missing remote_port for {sid}')
    by_id[sid] = int(item['remote_port'])
if len(by_id) != len(local):
    raise SystemExit('ERROR: allocator did not return every requested service')
for item in local:
    sid = item['id']
    if sid not in by_id:
        raise SystemExit(f'ERROR: allocator did not allocate a port for {sid}')
    item['remote_port'] = by_id[sid]
local_path.write_text(json.dumps(local, indent=2)+'\n', encoding='utf-8')
PY
}

render_frpc_toml() {
  local dest="$1" server="$2" server_port="$3" token="$4" host_id="$5" services_json_file="$6"
  local transport="${7:-}"
  local ca_file=""
  if [[ -z "$transport" ]]; then
    transport=tcp
  fi
  transport="$(printf '%s' "$transport" | tr '[:upper:]' '[:lower:]')"
  case "$transport" in
    tcp|wss) ;;
    *)
      echo "ERROR: unsupported FRP transport ${transport}" >&2
      return 1
      ;;
  esac
  if [[ "$transport" == "wss" ]]; then
    ca_file="$(frp_allocator_ca_path)"
    if [[ ! -f "$ca_file" ]]; then
      echo "ERROR: allocator CA is required for WSS FRP control" >&2
      return 1
    fi
  fi
  local _hc_py
  _hc_py="$(frp_health_check_py)" || return 1
  # The token is not an argument: every local user can read those of a running program.
  FRP_RENDER_TOKEN="$token" python3 - "$dest" "$server" "$server_port" "$host_id" "$services_json_file" "$transport" "$ca_file" "$_hc_py" <<'PY'
import importlib.util, json, os, sys
from pathlib import Path
dest, server, server_port, host_id, svc_path, transport, ca_file = sys.argv[1:8]
token = os.environ.pop('FRP_RENDER_TOKEN')
sys.path.insert(0, str(Path(sys.argv[8]).resolve().parent))
try:
    import drlink_agent_proxy as AP
except ImportError:
    # Mixed-version lib dir: only safe while no customer proxy was ever saved.
    AP = None
    if (Path(dest).parent / 'agent-proxy.json').exists():
        raise SystemExit('ERROR: customer proxy support files are missing')
customer_proxy = None
if AP is not None:
    try:
        customer_proxy = AP.load_proxy_beside(dest)
    except AP.ProxyConfigError as exc:
        raise SystemExit('ERROR: %s' % exc)
spec = importlib.util.spec_from_file_location('frp_health_check', sys.argv[8])
HC = importlib.util.module_from_spec(spec)
spec.loader.exec_module(HC)
raw = json.loads(Path(svc_path).read_text(encoding='utf-8'))
if isinstance(raw, dict) and 'services' in raw:
    services = []
    for sid, item in raw['services'].items():
        rec = dict(item)
        rec['id'] = rec.get('id') or sid
        services.append(rec)
else:
    services = raw
lines = [
    f'serverAddr = "{server}"',
    f'serverPort = {server_port}',
    '',
    'auth.method = "token"',
    f'auth.token = "{token}"',
    '',
    'transport.tls.enable = true',
]
if transport == 'wss':
    lines.extend([
        'transport.protocol = "wss"',
        f'transport.tls.trustedCaFile = "{ca_file}"',
    ])
if AP is not None:
    lines.extend(AP.frpc_transport_lines(customer_proxy))
for item in services:
    if item.get('enabled', True) is False:
        continue
    lines.extend([
        '',
        '[[proxies]]',
        f'name = "{host_id}-{item["id"]}"',
        'type = "tcp"',
        f'localIP = "{item["local_ip"]}"',
        f'localPort = {int(item["local_port"])}',
        f'remotePort = {int(item["remote_port"])}',
    ])
    try:
        lines.extend(HC.health_check_toml_lines(item.get('health_check')))
    except HC.HealthCheckError as exc:
        raise SystemExit('ERROR: %s' % exc)
text = '\n'.join(lines) + '\n'
path = Path(dest)
path.parent.mkdir(parents=True, exist_ok=True)
import os, tempfile
fd, tmp = tempfile.mkstemp(prefix=path.name + '.', suffix='.tmp', dir=str(path.parent))
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
finally:
    if os.path.exists(tmp):
        try:
            os.unlink(tmp)
        except OSError:
            pass
PY
}

render_access_info() {
  local dest="$1" server="$2" services_json_file="$3"
  local public_hostname="${4:-}"
  if [[ -z "$public_hostname" && -f "$services_json_file" ]]; then
    public_hostname="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1],encoding="utf-8")); print(d.get("public_hostname","") if isinstance(d,dict) else "")' "$services_json_file" 2>/dev/null || true)"
  fi
  python3 - "$dest" "$server" "$services_json_file" "$public_hostname" <<'PY'
import json,sys
from pathlib import Path
dest, server, svc_path, alias = sys.argv[1:5]
raw = json.loads(Path(svc_path).read_text(encoding='utf-8'))
if isinstance(raw, dict) and 'services' in raw:
    services = []
    for sid, item in raw['services'].items():
        rec = dict(item)
        rec['id'] = rec.get('id') or sid
        services.append(rec)
    if not alias:
        alias = str(raw.get('public_hostname') or '')
else:
    services = raw
lines = [f'Data Relay Link Server: {server}', '', 'Remote Services:', '']
def clean(value, limit=253):
    text = str(value or '')
    return ''.join(' ' if ord(c) < 32 or 127 <= ord(c) <= 159 else c for c in text)[:limit].strip()
def is_ipv6(host):
    text = str(host or '')
    if text.startswith('[') and text.endswith(']'):
        text = text[1:-1]
    try:
        import ipaddress
        return isinstance(ipaddress.ip_address(text), ipaddress.IPv6Address)
    except Exception:
        return False
def fmt_host(host):
    host = clean(host)
    if is_ipv6(host) and not (host.startswith('[') and host.endswith(']')):
        return '[' + host + ']'
    return host
def host_port(host, port):
    return f'{fmt_host(host)}:{port}'
def http_url(scheme, host, port):
    return f'{scheme}://{host_port(host, port)}'
server = clean(server)
alias = clean(alias)
https_guidance_shown = False
for item in services:
    if item.get('enabled', True) is False:
        continue
    sid = clean(item['id'], 32)
    name = clean(item.get('name') or sid, 64)
    preset = item.get('preset') or 'custom'
    local_ip = clean(item.get('local_ip'))
    local_port = item.get('local_port')
    remote_port = item.get('remote_port')
    # v2.4 rs-IDs are internal runtime identifiers, not public CLI selectors.
    # Prefer the stored public Remote Service name even if an internal ID
    # predates a rename; stripping rs- can yield an unusable selector (F005).
    if sid.startswith('rs-'):
        lines.append(name)
    else:
        lines.append(sid if name == sid else f'{sid} ({name})')
    lines.append(f'  Target : {local_ip}:{local_port}')
    preferred = alias if alias and alias != server else ''
    if preferred:
        lines.append(f'  Public : {host_port(preferred, remote_port)}')
        lines.append(f'  Fallback public : {host_port(server, remote_port)}')
    else:
        lines.append(f'  Public : {host_port(server, remote_port)}')
    if preset == 'ssh':
        user = '<username>'
        lines.append('  Connect:')
        if preferred:
            lines.append('    Preferred:')
            lines.append(f'      ssh -p {remote_port} {user}@{preferred}')
            lines.append('    Fallback:')
            lines.append(f'      ssh -p {remote_port} {user}@{server}')
        else:
            lines.append(f'    ssh -p {remote_port} {user}@{server}')
    elif preset == 'http':
        lines.append('  URL:')
        if preferred:
            lines.append('    Preferred:')
            lines.append(f'      {http_url("http", preferred, remote_port)}')
            lines.append('    Fallback:')
            lines.append(f'      {http_url("http", server, remote_port)}')
        else:
            lines.append(f'    {http_url("http", server, remote_port)}')
    elif preset == 'https':
        lines.append('  URL:')
        if preferred:
            lines.append('    Preferred:')
            lines.append(f'      {http_url("https", preferred, remote_port)}')
            lines.append('    Fallback:')
            lines.append(f'      {http_url("https", server, remote_port)}')
        else:
            lines.append(f'    {http_url("https", server, remote_port)}')
        if preferred and not https_guidance_shown:
            lines.append('  Note:')
            lines.append('    TLS is passed through to the target HTTPS service.')
            lines.append(f'    To avoid certificate warnings, the target service certificate')
            lines.append(f'    must be valid for {preferred}.')
            https_guidance_shown = True
    else:
        lines.append('  Connect:')
        if preferred:
            lines.append('    Preferred:')
            lines.append(f'      {host_port(preferred, remote_port)}')
            lines.append('    Fallback:')
            lines.append(f'      {host_port(server, remote_port)}')
        else:
            lines.append(f'    {host_port(server, remote_port)}')
    lines.append('')
has_enabled = any(item.get('enabled', True) is not False for item in services)
if not services:
    lines.append('No Remote Services configured.')
    lines.append('')
elif not has_enabled:
    lines.append('No enabled Remote Services.')
    lines.append('')
# Reachability (addresses above) is not Remote Access authorization.
# Initial Server policy is No Policy / effective ALLOW. The Agent cannot
# see the live policy, so operators inspect it on the Server.
if has_enabled:
    lines.extend([
        'Remote Access',
        '=============',
        '',
        'Published addresses above are reachability only.',
        'Remote Access authorization is the Server Access Policy.',
        '',
        'Initial Remote Access, before a policy is configured:',
        '  No Policy',
        '  Effective access = ALLOW',
        '',
        'A Blacklist policy blocks matching rules. A Whitelist policy allows only matching rules.',
        'Target SSH or application authentication is still required.',
        '',
        'On the server, inspect Remote Access policy:',
        '  drlink show remote-access',
        '',
    ])
path = Path(dest)
path.parent.mkdir(parents=True, exist_ok=True)
import os, tempfile
text = '\n'.join(lines).rstrip() + '\n'
fd, tmp = tempfile.mkstemp(prefix=path.name + '.', suffix='.tmp', dir=str(path.parent))
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
finally:
    if os.path.exists(tmp):
        try:
            os.unlink(tmp)
        except OSError:
            pass
PY
}

proxy_names_from_services() {
  local host_id="$1"
  python3 - "$host_id" "$SERVICES_FILE" <<'PY'
import json,sys
from pathlib import Path
host_id=sys.argv[1]
raw=json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))
if isinstance(raw, dict) and 'services' in raw:
    services=[]
    for sid, item in raw['services'].items():
        rec=dict(item)
        rec['id']=rec.get('id') or sid
        services.append(rec)
else:
    services=raw
for item in services:
    if item.get('enabled', True) is False:
        continue
    print(f'{host_id}-{item["id"]}')
PY
}

frp_client_runtime_unit() {
  # Canonical Linux systemd unit after Data Relay Link rename (was: frpc).
  printf '%s\n' 'drlink-client'
}

frp_client_journal_cursor() {
  # Capture a generation boundary before restart/start + readiness wait.
  # Linux: systemd journal cursor. Darwin: inode+byte-offset logpos cursor
  # over frpc.out/err logs (never a wall-clock timestamp string).
  if frp_is_darwin; then
    if declare -F frp_macos_log_cursor >/dev/null 2>&1; then
      frp_macos_log_cursor 2>/dev/null || true
    fi
    return 0
  fi
  # A management-only Agent has no client-unit journal before its first
  # proxy activation. Use the actual journal tail as the pre-start boundary;
  # readiness still reads only client-unit entries after this cursor.
  journalctl -n 0 --show-cursor --no-pager 2>/dev/null \
    | sed -n 's/^-- cursor: //p' | tail -n1 || true
}

frp_client_recent_runtime_logs() {
  local lines="${1:-400}"
  local since_cursor="${2:-}"
  if frp_is_darwin; then
    # macOS: only bytes/lines appended after the logpos cursor may count.
    if declare -F frp_macos_logs_since_cursor >/dev/null 2>&1; then
      frp_macos_logs_since_cursor "$lines" "$since_cursor" 2>/dev/null || true
    elif declare -F frp_macos_recent_logs >/dev/null 2>&1; then
      frp_macos_recent_logs "$lines" 2>/dev/null || true
    fi
    return 0
  fi
  if [[ -n "$since_cursor" ]]; then
    journalctl -u "$(frp_client_runtime_unit)" --after-cursor "$since_cursor" -n "$lines" --no-pager 2>/dev/null || true
  else
    journalctl -u "$(frp_client_runtime_unit)" -n "$lines" --no-pager 2>/dev/null || true
  fi
}

wait_for_proxies() {
  # Bounded readiness wait for frpc proxy publication.
  # Polls the canonical client unit journal (drlink-client), not the legacy
  # frpc unit name. Uses short backoff so brief startup delay does not fail
  # Zero-Touch, while genuine failure still returns non-zero within ~45s.
  #
  # Only evidence AFTER the optional generation cursor (FRP_PROXY_WAIT_CURSOR
  # or --since-cursor=...) may satisfy readiness. On Darwin the cursor is a
  # file byte-offset (logpos), not a timestamp substring.
  local logs proxy
  local -a names=()
  local since_cursor="${FRP_PROXY_WAIT_CURSOR:-}"
  local arg
  for arg in "$@"; do
    if [[ "$arg" == --since-cursor=* ]]; then
      since_cursor="${arg#--since-cursor=}"
      continue
    fi
    names+=("$arg")
  done
  local attempt=0
  local max_attempts="${FRP_PROXY_WAIT_MAX_ATTEMPTS:-24}"
  local sleep_s="${FRP_PROXY_WAIT_SLEEP_S:-1}"
  local max_sleep="${FRP_PROXY_WAIT_MAX_SLEEP_S:-3}"
  # Bulk 85+ proxies can exceed 400 journal lines per connection generation.
  # Preserve the connection/login marker and all proxy announcements.
  local max_log_lines=$(( 500 + ${#names[@]} * 12 ))
  (( max_log_lines > 4096 )) && max_log_lines=4096
  # Join with the ASCII unit separator, never a newline: the one-true-awk on
  # macOS rejects a newline inside an `awk -v` value ("newline in string"),
  # which made every readiness check with two or more proxies fail there.
  local wanted="" wanted_name
  for wanted_name in ${names[@]+"${names[@]}"}; do
    wanted="${wanted}${wanted_name}"$'\037'
  done
  while (( attempt < max_attempts )); do
    attempt=$((attempt + 1))
    if (( sleep_s > 0 )); then
      sleep "$sleep_s"
    fi
    logs="$(frp_client_recent_runtime_logs "$max_log_lines" "$since_cursor")"
    # A success from an earlier connection epoch is not live registration.
    # Respect the last login/connection failure and last event per proxy in
    # the current epoch. POSIX awk keeps this compatible with macOS Bash 3.2.
    if printf '%s\n' "$logs" | awk -v required="$wanted" '
      BEGIN {
        count=split(required, names, "\037")
        for (i=1; i<=count; i++) {
          name=tolower(names[i])
          if (name != "") { expected[name]=1; ready[name]=0 }
        }
        connected=0
      }
      {
        line=tolower($0)
        if (index(line, "login to server success")) {
          connected=1
          for (name in expected) ready[name]=0
          next
        }
        if (index(line, "login server failed") ||
            index(line, "login to server failed") ||
            index(line, "session closed") ||
            index(line, "control worker is closed") ||
            index(line, "try to reconnect") ||
            index(line, "try to connect to server") ||
            index(line, "connect to server error") ||
            index(line, "read from control stream closed")) {
          connected=0
          for (name in expected) ready[name]=0
          next
        }
        if (!connected) next
        if (match(line, /\[[^]]+\][[:space:]]+(start proxy success|start proxy error|start proxy failed|stop proxy)/)) {
          event=substr(line,RSTART,RLENGTH)
          name=event
          sub(/^\[/,"",name)
          sub(/\].*$/,"",name)
          if (name in expected) {
            if (index(event, "start proxy success")) ready[name]=1
            else ready[name]=0
          }
        }
      }
      END {
        if (!connected) exit 1
        for (name in expected) if (!ready[name]) exit 1
        exit 0
      }'; then
      return 0
    fi
    if (( sleep_s < max_sleep )) && (( attempt % 3 == 0 )); then
      sleep_s=$((sleep_s + 1))
    fi
  done
  return 1
}

frp_zero_touch_active() {
  [[ "${FRP_ZERO_TOUCH:-}" == "1" ]] || [[ -n "${FRP_BOOTSTRAP_LOCATOR:-}${FRP_BOOTSTRAP_TICKET:-}" ]]
}

frp_zero_touch_require_inputs() {
  if [[ -z "${FRP_BOOTSTRAP_LOCATOR:-}${FRP_BOOTSTRAP_TICKET:-}" ]]; then
    echo "ERROR: zero-touch setup requires a Bootstrap locator." >&2
    echo "Paste the full one-line command from the Data Relay Link server." >&2
    echo "Setup could not continue because required bootstrap data is missing." >&2
    frp_emit_failure_class ZERO_TOUCH_INPUT_INVALID
    return 1
  fi
  if [[ -z "${FRP_ALLOCATOR_CA_SHA256:-}" && -z "${FRP_ALLOCATOR_CA_FILE:-}" ]]; then
    echo "ERROR: zero-touch setup requires FRP_ALLOCATOR_CA_SHA256." >&2
    frp_emit_failure_class ZERO_TOUCH_INPUT_INVALID
    return 1
  fi
  return 0
}

frp_zero_touch_ssh_preflight() {
  # Verify only the TCP listener. SSH account selection belongs exclusively
  # to the SSH client, not to Zero-Touch enrollment or FRP tunneling.
  local port="${1:-22}"
  if ! python3 - "$port" <<'PYTEST'
import socket, sys
try:
    p=int(sys.argv[1])
    if p<1 or p>65535: raise ValueError('bad port')
    with socket.create_connection(('127.0.0.1',p),timeout=3):
        pass
except Exception:
    raise SystemExit(1)
PYTEST
  then
    echo "Setup could not continue because SSH is not listening on 127.0.0.1:${port}." >&2
    frp_emit_failure_class SSH_TARGET_UNAVAILABLE
    return 1
  fi
}

# ---------------------------------------------------------------------------
# Crash-safe pending enrollment transaction (Finding A: Zero-Touch lost-
# response recovery).
#
# If the HTTPS response from /bootstrap/redeem or /enroll is lost, or the
# client process crashes/is killed after the server has committed but before
# local state (client-state.json + frpc.toml + management identity) is
# written, the Enrollment Code/Secret and the exact request that was
# authorized must not be lost. Losing them makes exact retry impossible,
# because a used Bootstrap Ticket cannot be redeemed again and a fresh
# Enrollment Code changes the authorized identity.
#
# This pending file preserves the minimum needed for exact retry: the
# enrollment id/secret pair, machine id, hostname, the exact services
# snapshot (and its digest) that was authorized, the management-key
# fingerprint when a local identity exists, and the operation phase. It is
# written atomically, root-owned, mode 0600, under frp_client_path (so it
# honors FRP_CLIENT_TEST_ROOT in tests) and is cleared only after local state
# has been committed successfully. It never weakens ticket single-use
# semantics: the pending file only lets the client skip the (now consumed)
# /bootstrap/redeem call and replay the already-authorized /enroll exactly,
# which the allocator independently recognizes as an idempotent replay of a
# used Enrollment Code (frp-port-allocator.py _used_enrollment_idempotent_replay).
frp_pending_enroll_exists_for() {
  local machine_id="$1" path
  path="$(frp_pending_enroll_path)"
  [[ -f "$path" ]] || return 1
  python3 - "$path" "$machine_id" <<'PY'
import json, sys
from pathlib import Path
try:
    data = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
except Exception:
    raise SystemExit(1)
if not isinstance(data, dict):
    raise SystemExit(1)
if str(data.get('machine_id') or '') != sys.argv[2]:
    raise SystemExit(1)
if str(data.get('phase') or '') not in ('redeemed', 'enrolled'):
    raise SystemExit(1)
if not data.get('enroll_id') or not data.get('enroll_secret'):
    raise SystemExit(1)
PY
}

frp_pending_enroll_write() {
  # Args: phase machine_id hostname_value allocator_url enroll_id enroll_secret
  #       services_file [allocated_file] [meta_file]
  # The secret is passed via environment, not argv, to keep it out of any
  # process listing.
  local phase="$1" machine_id="$2" hostname_value="$3" allocator_url="$4"
  local enroll_id="$5" enroll_secret="$6" services_file="$7"
  local allocated_file="${8:-}" meta_file="${9:-}"
  local dest mgmt_fp operation_id
  dest="$(frp_pending_enroll_path)"
  mkdir -p "$(dirname "$dest")"
  mgmt_fp="$(frp_identity_public_fingerprint 2>/dev/null || true)"
  operation_id="${FRP_CLIENT_OPERATION_ID:-}"
  # NOTE: use a private env var name for the secret, not ENROLL_SECRET -
  # callers hold their own global ENROLL_SECRET and `unset ENROLL_SECRET`
  # below would otherwise clobber it (no `local` scope for env assignments).
  _FRP_PENDING_ENROLL_SECRET="$enroll_secret" _FRP_PENDING_OPERATION_ID="$operation_id" \
  python3 - "$dest" "$phase" "$machine_id" "$hostname_value" \
    "$allocator_url" "$enroll_id" "$services_file" "$mgmt_fp" \
    "$allocated_file" "$meta_file" <<'PY'
import hashlib, json, os, sys, tempfile, time
from pathlib import Path

dest = Path(sys.argv[1])
phase = sys.argv[2]
machine_id = sys.argv[3]
hostname_value = sys.argv[4]
allocator_url = sys.argv[5]
enroll_id = sys.argv[6]
services_file = sys.argv[7]
mgmt_fp = sys.argv[8]
allocated_file = sys.argv[9]
meta_file = sys.argv[10]
secret = os.environ.get('_FRP_PENDING_ENROLL_SECRET', '')
operation_id = os.environ.get('_FRP_PENDING_OPERATION_ID', '').strip().lower()

services = []
if services_file:
    sp = Path(services_file)
    if sp.is_file():
        try:
            services = json.loads(sp.read_text(encoding='utf-8'))
        except Exception:
            services = []
if isinstance(services, dict):
    services = services.get('services', services)
digest = hashlib.sha256(
    json.dumps(services, sort_keys=True, separators=(',', ':')).encode('utf-8')
).hexdigest()

record = {}
if dest.is_file():
    try:
        existing = json.loads(dest.read_text(encoding='utf-8'))
        if isinstance(existing, dict):
            record = existing
    except Exception:
        record = {}

now = int(time.time())
record['schema_version'] = 1
record.setdefault('created_at', now)
record['updated_at'] = now
record['phase'] = phase
record['machine_id'] = machine_id
record['hostname'] = hostname_value
record['allocator_url'] = allocator_url
record['enroll_id'] = enroll_id
record['enroll_secret'] = secret
record['services'] = services
record['services_digest'] = digest
if operation_id:
    record['operation_id'] = operation_id
else:
    record.pop('operation_id', None)
if mgmt_fp:
    record['mgmt_fingerprint'] = mgmt_fp
else:
    record.pop('mgmt_fingerprint', None)

if allocated_file:
    ap = Path(allocated_file)
    if ap.is_file():
        try:
            record['allocated_services'] = json.loads(ap.read_text(encoding='utf-8'))
        except Exception:
            pass
if meta_file:
    mp = Path(meta_file)
    if mp.is_file():
        try:
            record['enroll_meta'] = json.loads(mp.read_text(encoding='utf-8'))
        except Exception:
            pass

dest.parent.mkdir(parents=True, exist_ok=True)
fd, tmp = tempfile.mkstemp(prefix=dest.name + '.', suffix='.tmp', dir=str(dest.parent))
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        json.dump(record, fh, indent=2, sort_keys=True)
        fh.write('\n')
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, dest)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
  unset _FRP_PENDING_ENROLL_SECRET _FRP_PENDING_OPERATION_ID
}

frp_pending_enroll_load() {
  # Args: machine_id services_out allocated_out meta_out phase_var enroll_id_var enroll_secret_var
  # On success, writes the pending services snapshot to services_out (always)
  # and, when the cached phase is "enrolled" with a usable cached response,
  # writes allocated_out/meta_out so the caller can finish the local commit
  # without another /enroll round trip. Falls back to phase "redeemed" (exact
  # replay via /enroll) when the cached response is missing or incomplete.
  local machine_id="$1" services_out="$2" allocated_out="$3" meta_out="$4"
  local phase_var="$5" enroll_id_var="$6" enroll_secret_var="$7"
  local operation_id_var="${8:-}"
  local path parsed
  path="$(frp_pending_enroll_path)"
  [[ -f "$path" ]] || return 1
  parsed="$(python3 - "$path" "$machine_id" "$services_out" "$allocated_out" "$meta_out" <<'PY'
import json, sys
from pathlib import Path

path, machine_id, services_out, allocated_out, meta_out = sys.argv[1:6]
try:
    data = json.loads(Path(path).read_text(encoding='utf-8'))
except Exception:
    print('ERR')
    raise SystemExit(0)
if not isinstance(data, dict) or str(data.get('machine_id') or '') != machine_id:
    print('ERR')
    raise SystemExit(0)

phase = str(data.get('phase') or '')
enroll_id = str(data.get('enroll_id') or '')
enroll_secret = str(data.get('enroll_secret') or '')
operation_id = str(data.get('operation_id') or '').strip().lower()
if phase not in ('redeemed', 'enrolled') or not enroll_id or not enroll_secret:
    print('ERR')
    raise SystemExit(0)

services = data.get('services')
if not isinstance(services, list):
    services = []
Path(services_out).write_text(json.dumps(services, indent=2) + '\n', encoding='utf-8')

if phase == 'enrolled':
    allocated = data.get('allocated_services')
    meta = data.get('enroll_meta')
    usable = (
        isinstance(allocated, list)
        and isinstance(meta, dict)
        and meta.get('token_ciphertext')
        and meta.get('frp_server')
        and meta.get('frp_server_port')
    )
    if usable:
        Path(allocated_out).write_text(json.dumps(allocated) + '\n', encoding='utf-8')
        Path(meta_out).write_text(json.dumps(meta) + '\n', encoding='utf-8')
    else:
        # Cached response is incomplete; fall back to an exact /enroll replay.
        phase = 'redeemed'

print('OK\t%s\t%s\t%s\t%s' % (phase, enroll_id, enroll_secret, operation_id))
PY
)"
  [[ "$parsed" == OK$'\t'* ]] || return 1
  local p e s o
  p="$(printf '%s' "$parsed" | awk -F'\t' 'NR==1{print $2}')"
  e="$(printf '%s' "$parsed" | awk -F'\t' 'NR==1{print $3}')"
  s="$(printf '%s' "$parsed" | awk -F'\t' 'NR==1{print $4}')"
  o="$(printf '%s' "$parsed" | awk -F'\t' 'NR==1{print $5}')"
  printf -v "$phase_var" '%s' "$p"
  printf -v "$enroll_id_var" '%s' "$e"
  printf -v "$enroll_secret_var" '%s' "$s"
  if [[ -n "$operation_id_var" ]]; then
    printf -v "$operation_id_var" '%s' "$o"
  fi
  return 0
}

frp_pending_enroll_is_for_another_server() {
  # The Server of this command (address and certificate) is not the one that the
  # unfinished setup talked to. Not once the Agent state of that setup is written.
  local ours theirs pinned
  frp_client_has_enrolled_local_state && return 1
  ours="$(frp_allocator_origin_url "${FRP_ALLOCATOR_URL:-}" 2>/dev/null)" || return 1
  theirs="$(frp_allocator_origin_url "$(frp_pending_enroll_allocator_url)" 2>/dev/null)" || return 1
  [[ "$(printf '%s' "$ours" | tr '[:upper:]' '[:lower:]')" == "$(printf '%s' "$theirs" | tr '[:upper:]' '[:lower:]')" ]] || return 0
  [[ -n "${FRP_ALLOCATOR_CA_SHA256:-}" && -f "$(frp_allocator_ca_path)" ]] || return 1
  pinned="$(frp_ca_fingerprint_file "$(frp_allocator_ca_path)" 2>/dev/null)" || return 1
  [[ "$pinned" != "$(frp_normalize_ca_fingerprint "$FRP_ALLOCATOR_CA_SHA256")" ]]
}

frp_pending_enroll_allocator_url() {
  # Best-effort fallback so a bare resume (no re-supplied environment) can
  # still find the same allocator without requiring the admin to remember
  # FRP_ALLOCATOR_URL from the original attempt.
  local path
  path="$(frp_pending_enroll_path)"
  [[ -f "$path" ]] || return 1
  python3 -c '
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
url = str(data.get("allocator_url") or "") if isinstance(data, dict) else ""
if not url:
    raise SystemExit(1)
sys.stdout.write(url)
' "$path" 2>/dev/null
}

frp_pending_enroll_read() {
  local path
  path="$(frp_pending_enroll_path)"
  [[ -f "$path" ]] || return 1
  python3 -c '
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if not isinstance(data, dict):
    raise SystemExit(1)
print(json.dumps(data))
' "$path"
}

frp_pending_enroll_clear() {
  local path
  path="$(frp_pending_enroll_path)"
  rm -f "$path" 2>/dev/null || true
}

frp_entry_claim_payload() {
  local action="$1" locator="$2" machine="$3" hostname_value="$4" challenge="$5" out="$6"
  local py key
  py="$(frp_mgmt_auth_py)" || return 1
  key="$(frp_client_identity_key_path)"
  python3 - "$py" "$key" "$action" "$locator" "$machine" "$hostname_value" "$challenge" "$out" <<'PYCLAIM'
import importlib.util, json, sys, time
from pathlib import Path
modfile, key, action, locator, machine, hostname, nonce, out = sys.argv[1:]
spec = importlib.util.spec_from_file_location('frp_mgmt_auth', modfile)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
payload = dict(locator=locator, machine_id=machine, hostname=hostname,
               public_key=mod.canonicalize_pubkey_from_private(key),
               nonce=nonce or mod.new_nonce(), timestamp=int(time.time()))
msg = dict(payload, domain='drlink-entry-v1', action=action)
payload['signature'] = mod.sign_message(key, mod.canonical_json(msg))
p = Path(out)
p.write_text(json.dumps(payload, separators=(',', ':')), encoding='utf-8')
p.chmod(0o600)
PYCLAIM
}

frp_entry_registration_response() {
  local origin="$1" locator="$2" machine="$3" hostname_value="$4" request_file="$5"
  local response parsed challenge fingerprint
  [[ "$locator" =~ ^[A-Za-z0-9_-]{8}$ ]] || return 1
  fingerprint="$(frp_identity_public_fingerprint)" || return 1
  # Identity proof and enrollment are handled internally.
  echo "Registering Agent identity ..." >&2
  frp_entry_claim_payload request "$locator" "$machine" "$hostname_value" '' "$request_file" || return 1
  response="$(frp_allocator_curl --connect-timeout 5 --max-time 15 -X POST -H 'Content-Type: application/json' \
      --data-binary @"$request_file" "$origin/bootstrap/entry/request")" || return 1
  parsed="$(ENTRY_RESPONSE="$response" python3 - "$fingerprint" <<'PYRESP'
import json, os, re, sys
d=json.loads(os.environ['ENTRY_RESPONSE'])
if d.get('error'):
    cls=d.get('error_class')
    if cls not in ('BOOTSTRAP_TICKET_INVALID','BOOTSTRAP_RATE_LIMIT','SERVER_MUTATION_FAILED'):
        cls='BOOTSTRAP_REDEEM_FAILED'
    print('ERROR: Bootstrap registration rejected (%s). Check the active one-time command or request a new one.' % cls,file=sys.stderr)
    if cls == 'BOOTSTRAP_TICKET_INVALID':
        print('If this machine was enrolled before, ask the administrator to remove its previous Managed Host on the Server (unset managed-host) and issue a new one-time command.', file=sys.stderr)
    raise SystemExit(1)
if d.get('fingerprint') != sys.argv[1] or d.get('status') != 'approved':
    raise SystemExit(1)
if not re.fullmatch('[0-9a-f]{64}', str(d.get('challenge',''))):
    raise SystemExit(1)
print(d['challenge'])
PYRESP
)" || return 1
  challenge="$parsed"
  frp_entry_claim_payload redeem "$locator" "$machine" "$hostname_value" "$challenge" "$request_file" || return 1
  frp_allocator_curl --connect-timeout 5 --max-time 15 -X POST -H 'Content-Type: application/json' \
    --data-binary @"$request_file" "$origin/bootstrap/entry/redeem"
}

frp_redeem_bootstrap_ticket() {
  local allocator_url="$1" machine_id="$2" hostname_value="$3"
  local services_file="$4" enroll_id_var="$5" enroll_secret_var="$6"
  local origin redeem_url req_dir req_file resp_file curl_err response
  local parsed_id parsed_secret error_class error_msg

  frp_client_hook_log bootstrap_redeem
  if [[ -z "${FRP_BOOTSTRAP_LOCATOR:-}${FRP_BOOTSTRAP_TICKET:-}" ]]; then
    echo "ERROR: bootstrap locator is missing." >&2
    frp_emit_failure_class ZERO_TOUCH_INPUT_INVALID
    return 1
  fi
  origin="$(frp_allocator_origin_url "$allocator_url")" || {
    echo "ERROR: cannot derive allocator origin from URL" >&2
    frp_emit_failure_class BOOTSTRAP_REDEEM_FAILED
    return 1
  }
  redeem_url="${origin}/bootstrap/redeem"
  req_dir="$(frp_secure_mktemp_dir)" || return 1
  req_file="${req_dir}/redeem.json"
  resp_file="${req_dir}/redeem-resp.json"
  curl_err="${req_dir}/curl.err"
  chmod 700 "$req_dir"

  if [[ -n "${FRP_BOOTSTRAP_LOCATOR:-}" ]]; then
    if ! response="$(frp_entry_registration_response "$origin" "$FRP_BOOTSTRAP_LOCATOR" "$machine_id" "$hostname_value" "$req_file")"; then
      rm -rf "$req_dir"
      frp_emit_failure_class BOOTSTRAP_REDEEM_FAILED
      return 1
    fi
  else
  MACHINE_ID="$machine_id" HOSTNAME_VALUE="$hostname_value" \
    FRP_BOOTSTRAP_TICKET="${FRP_BOOTSTRAP_TICKET}" python3 - "$req_file" <<'PY'
import json, os, sys
from pathlib import Path
ticket = os.environ.get('FRP_BOOTSTRAP_TICKET', '')
payload = {
    'ticket': ticket,
    'machine_id': os.environ.get('MACHINE_ID', ''),
    'hostname': os.environ.get('HOSTNAME_VALUE', ''),
}
path = Path(sys.argv[1])
path.write_text(json.dumps(payload, separators=(',', ':')) + '\n', encoding='utf-8')
path.chmod(0o600)
PY

  if ! response="$(frp_allocator_curl \
    -X POST \
    -H 'Content-Type: application/json' \
    --data-binary @"$req_file" \
    "$redeem_url" 2>"$curl_err")"; then
    frp_explain_allocator_curl_error "$curl_err"
    rm -rf "$req_dir"
    unset FRP_BOOTSTRAP_TICKET
    frp_emit_failure_class BOOTSTRAP_REDEEM_FAILED
    return 1
  fi
  unset FRP_BOOTSTRAP_TICKET
  fi
  rm -f "$req_file"
  printf '%s\n' "$response" >"$resp_file"
  chmod 600 "$resp_file"

  parsed="$(python3 - "$resp_file" "$services_file" <<'PY'
import json, sys
from pathlib import Path
raw = Path(sys.argv[1]).read_text(encoding='utf-8')
try:
    data = json.loads(raw)
except json.JSONDecodeError:
    print('ERR\tZERO_TOUCH_INPUT_INVALID\tinvalid bootstrap response')
    raise SystemExit(1)
if not isinstance(data, dict):
    print('ERR\tBOOTSTRAP_REDEEM_FAILED\tinvalid bootstrap response')
    raise SystemExit(1)
if data.get('error'):
    cls = str(data.get('error_class') or 'BOOTSTRAP_REDEEM_FAILED')
    msg = str(data.get('error') or 'bootstrap redeem failed')
    print('ERR\t%s\t%s' % (cls, msg.replace('\t', ' ')))
    raise SystemExit(1)
code = str(data.get('enrollment_code') or '')
if '.' not in code:
    print('ERR\tBOOTSTRAP_REDEEM_FAILED\tbootstrap response is missing enrollment data')
    raise SystemExit(1)
eid, secret = code.split('.', 1)
if not eid or not secret:
    print('ERR\tBOOTSTRAP_REDEEM_FAILED\tbootstrap response is missing enrollment data')
    raise SystemExit(1)
services = data.get('services')
if not isinstance(services, list):
    print('ERR\tBOOTSTRAP_REDEEM_FAILED\tbootstrap response is missing services')
    raise SystemExit(1)
Path(sys.argv[2]).write_text(json.dumps(services, indent=2) + '\n', encoding='utf-8')
print('OK\t%s\t%s' % (eid, secret))
PY
)" || true

  rm -rf "$req_dir"
  if [[ "$parsed" != OK$'\t'* ]]; then
    error_class="$(printf '%s' "$parsed" | awk -F'\t' 'NR==1{print $2}')"
    error_msg="$(printf '%s' "$parsed" | awk -F'\t' 'NR==1{print $3}')"
    error_class="${error_class:-BOOTSTRAP_REDEEM_FAILED}"
    echo "ERROR: ${error_msg:-bootstrap redeem failed}" >&2
    case "$error_class" in
      BOOTSTRAP_TICKET_EXPIRED)
        echo "The one-time setup command has expired. Ask the administrator for a new command." >&2
        ;;
      BOOTSTRAP_TICKET_BOUND)
        echo "This setup command was already used on another machine." >&2
        ;;
      BOOTSTRAP_TICKET_USED)
        echo "This setup command has already completed enrollment and cannot be reused." >&2
        ;;
      BOOTSTRAP_TICKET_INVALID)
        echo "The one-time setup command is not valid." >&2
        echo "If this machine was enrolled before, ask the administrator to remove its previous Managed Host on the Server (unset managed-host) and issue a new one-time command." >&2
        ;;
    esac
    frp_emit_failure_class "$error_class"
    return 1
  fi
  parsed_id="$(printf '%s' "$parsed" | awk -F'\t' 'NR==1{print $2}')"
  parsed_secret="$(printf '%s' "$parsed" | awk -F'\t' 'NR==1{print $3}')"
  printf -v "$enroll_id_var" '%s' "$parsed_id"
  printf -v "$enroll_secret_var" '%s' "$parsed_secret"
  return 0
}

frp_client_reconcile_fail() {
  local class="$1" msg="$2"
  echo "ERROR: ${msg}" >&2
  frp_emit_failure_class "$class"
  return 1
}

# After accepted server reconciliation: converge local artifacts to the
# authoritative service set. Server release is not undone on local runtime
# failure; callers must report recovery-needed instead of claiming success.
frp_client_apply_reconcile_runtime() {
  local dropped_enabled="${1:-0}" dropped_any="${2:-0}" hostname_changed="${3:-0}"
  local toml token
  if [[ "$dropped_any" != 1 && "$dropped_enabled" != 1 && "$hostname_changed" != 1 ]]; then
    return 0
  fi
  if [[ "$dropped_any" == 1 || "$dropped_enabled" == 1 ]]; then
    toml="$(frp_client_toml_path)"
    if [[ -f "$toml" ]]; then
      token="$(frp_token_from_toml_file "$toml" || true)"
      if [[ -z "$token" ]]; then
        echo "ERROR: cannot regenerate frpc.toml; FRP token is unavailable." >&2
        frp_emit_failure_class CONFIG_GENERATION_FAILED
        echo "RECOVERY_REQUIRED=YES" >&2
        return 1
      fi
      if ! frp_regenerate_toml_from_state "$token"; then
        echo "ERROR: failed to regenerate frpc.toml after server reconciliation." >&2
        frp_emit_failure_class CONFIG_GENERATION_FAILED
        echo "RECOVERY_REQUIRED=YES" >&2
        return 1
      fi
    fi
  fi
  if [[ "$dropped_any" == 1 || "$hostname_changed" == 1 ]]; then
    if ! frp_regenerate_access_from_state; then
      echo "ERROR: failed to regenerate access-info.txt after server reconciliation." >&2
      frp_emit_failure_class CONFIG_GENERATION_FAILED
      echo "RECOVERY_REQUIRED=YES" >&2
      return 1
    fi
  fi
  if [[ "$dropped_enabled" == 1 ]]; then
    # Match apply semantics: zero enabled services → stop (management-only),
    # otherwise restart. Never re-enable/restart an empty proxy set.
    local enabled_count
    enabled_count="$(frp_count_enabled_services "$(frp_client_state_path)" 2>/dev/null || echo 0)"
    if [[ "${enabled_count:-0}" -eq 0 ]]; then
      if ! frp_client_stop; then
        echo "ERROR: failed to stop drlink-client after last enabled service was released." >&2
        frp_emit_failure_class FRPC_STOP_FAILED
        echo "RECOVERY_REQUIRED=YES" >&2
        return 1
      fi
    elif ! frp_client_restart; then
      echo "ERROR: failed to restart drlink-client after server reconciliation." >&2
      frp_emit_failure_class FRPC_RESTART_FAILED
      echo "RECOVERY_REQUIRED=YES" >&2
      return 1
    fi
  fi
  return 0
}

# Reconcile local Agent state against the allocator.
# Arg1: 1 = strict (explicit sync: missing identity is a failure)
#       0/empty = apply/pre-sync (skip quietly when not enrolled)
# Returns 0 for NO_CHANGE and SUCCESS, 1 for FAILURE.
# Sets FRP_RECONCILE_STATUS=NO_CHANGE|SUCCESS|FAILURE
frp_client_reconcile_released_services() {
  local strict="${1:-0}"
  local path allocator_url machine_id hostname_value request timestamp signature nonce response curl_err py key_path mac
  local result_line dropped_enabled=0 dropped_any=0 hostname_changed=0
  FRP_RECONCILE_STATUS=NO_CHANGE
  path="$(frp_client_state_path)"
  [[ -f "$path" ]] || return 0
  if ! frp_load_client_state "$path"; then
    FRP_RECONCILE_STATUS=FAILURE
    return 1
  fi

  if [[ "${FRP_CLIENT_HOOK_RECONCILE_UNREACHABLE:-}" == "1" ]]; then
    FRP_RECONCILE_STATUS=FAILURE
    frp_client_reconcile_fail ALLOCATOR_UNREACHABLE "allocator unreachable"
    return 1
  fi
  if [[ "${FRP_CLIENT_HOOK_RECONCILE_HMAC:-}" == "1" ]]; then
    FRP_RECONCILE_STATUS=FAILURE
    frp_client_reconcile_fail HMAC_VERIFICATION_FAILED "allocator response HMAC verification failed"
    return 1
  fi
  if [[ "${FRP_CLIENT_HOOK_RECONCILE_MALFORMED:-}" == "1" ]]; then
    FRP_RECONCILE_STATUS=FAILURE
    frp_client_reconcile_fail INVALID_RESPONSE "allocator returned a malformed reconcile response"
    return 1
  fi
  if [[ "${FRP_CLIENT_HOOK_RECONCILE_STATE:-}" == "1" ]]; then
    FRP_RECONCILE_STATUS=FAILURE
    frp_client_reconcile_fail STATE_WRITE_FAILED "failed to update local Agent state"
    return 1
  fi

  if [[ -z "${FRP_CLIENT_RECONCILE_REGISTRY_IDS:-}" && -z "${FRP_CLIENT_RECONCILE_RESPONSE:-}" && "${FRP_SKIP_CONNECTIVITY_CHECK:-}" == "1" ]]; then
    return 0
  fi

  if [[ -n "${FRP_CLIENT_RECONCILE_REGISTRY_IDS:-}" || -n "${FRP_CLIENT_RECONCILE_RESPONSE:-}" ]]; then
    if ! result_line="$(
      FRP_LIB_DIR="$_FRP_CLIENT_COMMON_DIR" \
      STATE_PATH="$path" \
      DRAFT_PATH="$(frp_client_draft_path)" \
      CANDIDATE_PATH="${CANDIDATE_FILE:-${FRP_CLIENT_CANDIDATE:-}}" \
      REGISTRY_IDS="${FRP_CLIENT_RECONCILE_REGISTRY_IDS:-}" \
      RAW_RESPONSE="${FRP_CLIENT_RECONCILE_RESPONSE:-}" \
      MGMT_MAC_KEY="$(frp_identity_load_mac 2>/dev/null || true)" \
      PUBLIC_HOSTNAME_PRESENT="${FRP_CLIENT_RECONCILE_PUBLIC_HOSTNAME_PRESENT:-}" \
      PUBLIC_HOSTNAME_VALUE="${FRP_CLIENT_RECONCILE_PUBLIC_HOSTNAME:-}" \
      python3 - <<'PY'
import hashlib, hmac, json, os, sys
from pathlib import Path

def fail(msg, cls='RECONCILE_FAILED', code=1):
    print('ERROR: %s' % msg, file=sys.stderr)
    print('FAILURE_CLASS=%s' % cls, file=sys.stderr)
    raise SystemExit(code)

def apply_public_hostname(state, payload):
    if not isinstance(payload, dict) or 'public_hostname' not in payload:
        return False
    alias = str(payload.get('public_hostname') or '').strip()
    old = str(state.get('public_hostname') or '').strip()
    if alias:
        if old == alias:
            return False
        state['public_hostname'] = alias
        return True
    if old or 'public_hostname' in state:
        state.pop('public_hostname', None)
        return True
    return False

def prune_draft(path, id_set, committed_ids):
    # Drop server-released services from a pending draft/candidate.
    # Keep services that are not yet committed — those are pending adds and
    # cannot appear in registry_service_ids until apply allocates them.
    p = Path(path) if path else None
    if p is None or not p.is_file():
        return
    try:
        draft = json.loads(p.read_text(encoding='utf-8'))
    except Exception:
        return
    services = draft.get('services') or {}
    if not isinstance(services, dict):
        return
    new = {}
    for sid, rec in services.items():
        sid_s = str(sid)
        if sid_s in id_set or sid_s not in committed_ids:
            new[sid] = rec
    if len(new) == len(services):
        return
    if not new:
        try:
            p.unlink()
        except OSError:
            pass
        return
    draft['services'] = new
    p.write_text(json.dumps(draft, indent=2, sort_keys=True) + '\n', encoding='utf-8')

state_path = Path(os.environ['STATE_PATH'])
try:
    state = json.loads(state_path.read_text(encoding='utf-8'))
except Exception:
    fail('client-state.json is not valid JSON', 'STATE_WRITE_FAILED')

payload = None
raw = os.environ.get('RAW_RESPONSE') or ''
if raw:
    try:
        payload = json.loads(raw)
    except Exception:
        fail('allocator returned a malformed reconcile response', 'INVALID_RESPONSE')
    if not isinstance(payload, dict):
        fail('allocator returned a malformed reconcile response', 'INVALID_RESPONSE')
    if payload.get('error'):
        fail('allocator rejected the reconcile request: %s' % payload.get('error'), 'INVALID_RESPONSE')
    secret = os.environ.get('MGMT_MAC_KEY') or ''
    if not secret:
        fail('management response key is missing', 'MANAGEMENT_IDENTITY')
    received = payload.pop('response_hmac', None)
    canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    expected = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    if not received or not hmac.compare_digest(str(received), expected):
        fail('allocator response HMAC verification failed', 'HMAC_VERIFICATION_FAILED')
    if 'registry_service_ids' not in payload:
        fail('allocator returned a malformed reconcile response', 'INVALID_RESPONSE')
    ids = set(str(x) for x in (payload.get('registry_service_ids') or []))
else:
    try:
        ids = set(str(x) for x in json.loads(os.environ.get('REGISTRY_IDS') or '[]'))
    except Exception:
        fail('invalid injected registry service ids', 'INVALID_RESPONSE')
    payload = {}
    if os.environ.get('PUBLIC_HOSTNAME_PRESENT') == '1':
        payload['public_hostname'] = os.environ.get('PUBLIC_HOSTNAME_VALUE') or ''

services = state.get('services') or {}
if not isinstance(services, dict):
    services = {}
dropped_enabled = False
dropped_any = False
committed_ids = set(str(x) for x in services.keys())
for sid in list(services.keys()):
    rec = services.get(sid) or {}
    if sid not in ids:
        dropped_any = True
        if rec.get('enabled', True) is not False:
            dropped_enabled = True
        services.pop(sid, None)
state['services'] = services
hostname_changed = apply_public_hostname(state, payload)
try:
    text = json.dumps(state, indent=2, sort_keys=True) + '\n'
    if text != state_path.read_text(encoding='utf-8'):
        sys.path.insert(0, os.environ['FRP_LIB_DIR'])
        from drlink_agent_proxy import _atomic_private_write
        _atomic_private_write(state_path, text)
except OSError:
    fail('failed to update local Agent state', 'STATE_WRITE_FAILED')
prune_draft(os.environ.get('DRAFT_PATH') or '', ids, committed_ids)
cand = os.environ.get('CANDIDATE_PATH') or ''
if cand and cand != os.environ.get('DRAFT_PATH'):
    prune_draft(cand, ids, committed_ids)
changed = dropped_any or hostname_changed
print('STATUS=%s DROPPED_ENABLED=%s DROPPED_ANY=%s HOSTNAME_CHANGED=%s' % (
    'SUCCESS' if changed else 'NO_CHANGE',
    '1' if dropped_enabled else '0',
    '1' if dropped_any else '0',
    '1' if hostname_changed else '0',
))
PY
    )"; then
      FRP_RECONCILE_STATUS=FAILURE
      return 1
    fi
    FRP_RECONCILE_STATUS="${result_line#STATUS=}"
    FRP_RECONCILE_STATUS="${FRP_RECONCILE_STATUS%% *}"
    [[ "$result_line" == *DROPPED_ENABLED=1* ]] && dropped_enabled=1
    [[ "$result_line" == *DROPPED_ANY=1* ]] && dropped_any=1
    [[ "$result_line" == *HOSTNAME_CHANGED=1* ]] && hostname_changed=1
    if ! frp_client_apply_reconcile_runtime "$dropped_enabled" "$dropped_any" "$hostname_changed"; then
      FRP_RECONCILE_STATUS=FAILURE
      return 1
    fi
    return 0
  fi

  if [[ "$(frp_identity_status)" != enrolled ]]; then
    if [[ "$strict" == "1" ]]; then
      FRP_RECONCILE_STATUS=FAILURE
      frp_client_reconcile_fail MANAGEMENT_IDENTITY "this Agent Host does not have a usable management identity"
      return 1
    fi
    return 0
  fi

  allocator_url="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("allocator_url") or "")' "$path")"
  machine_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("machine_id") or "")' "$path")"
  hostname_value="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("hostname") or "")' "$path")"
  if [[ -z "$allocator_url" || -z "$machine_id" ]]; then
    FRP_RECONCILE_STATUS=FAILURE
    frp_client_reconcile_fail MANAGEMENT_IDENTITY "Agent state is missing allocator URL or machine ID"
    return 1
  fi

  request="$(python3 - "$machine_id" "$hostname_value" <<'PY'
import json, sys
print(json.dumps({
  'machine_id': sys.argv[1],
  'hostname': sys.argv[2],
}, separators=(',', ':')))
PY
)"
  timestamp="$(date +%s)"
  py="$(frp_mgmt_auth_py)" || {
    FRP_RECONCILE_STATUS=FAILURE
    frp_client_reconcile_fail MANAGEMENT_IDENTITY "management signing helpers are unavailable"
    return 1
  }
  key_path="$(frp_client_identity_key_path)" || {
    FRP_RECONCILE_STATUS=FAILURE
    frp_client_reconcile_fail MANAGEMENT_IDENTITY "management identity key is missing"
    return 1
  }
  nonce="$(python3 - "$py" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location('frp_mgmt_auth', sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
print(mod.new_nonce())
PY
)" || {
    FRP_RECONCILE_STATUS=FAILURE
    frp_client_reconcile_fail MANAGEMENT_IDENTITY "failed to create a management nonce"
    return 1
  }
  signature="$(BODY="$request" python3 - "$py" "$key_path" "$machine_id" "$timestamp" "$nonce" <<'PY'
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location('frp_mgmt_auth', sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
key, machine_id, ts, nonce = sys.argv[2:6]
body = os.environ['BODY']
message = mod.signed_message(machine_id, body, ts, nonce)
sys.stdout.write(mod.sign_message(key, message))
PY
)" || {
    FRP_RECONCILE_STATUS=FAILURE
    frp_client_reconcile_fail MANAGEMENT_IDENTITY "failed to sign the reconcile request"
    return 1
  }
  curl_err="$(mktemp)"
  if ! response="$(frp_allocator_curl \
    -X POST \
    -H 'Content-Type: application/json' \
    -H 'X-Mgmt-Auth: 1' \
    -H 'X-Mgmt-Reconcile: 1' \
    -H "X-Timestamp: ${timestamp}" \
    -H "X-Mgmt-Nonce: ${nonce}" \
    -H "X-Mgmt-Signature: ${signature}" \
    --data "$request" \
    "$allocator_url" 2>"$curl_err")"; then
    rm -f "$curl_err"
    FRP_RECONCILE_STATUS=FAILURE
    frp_client_reconcile_fail ALLOCATOR_UNREACHABLE "allocator unreachable"
    return 1
  fi
  rm -f "$curl_err"
  mac="$(frp_identity_load_mac)" || {
    FRP_RECONCILE_STATUS=FAILURE
    frp_client_reconcile_fail MANAGEMENT_IDENTITY "management response key is missing"
    return 1
  }
  if ! result_line="$(
    RAW_RESPONSE="$response" STATE_PATH="$path" FRP_LIB_DIR="$_FRP_CLIENT_COMMON_DIR" \
    DRAFT_PATH="$(frp_client_draft_path)" \
    CANDIDATE_PATH="${CANDIDATE_FILE:-${FRP_CLIENT_CANDIDATE:-}}" \
    MGMT_MAC_KEY="$mac" \
    python3 - <<'PY'
import hashlib, hmac, json, os, sys
from pathlib import Path

def fail(msg, cls='RECONCILE_FAILED', code=1):
    print('ERROR: %s' % msg, file=sys.stderr)
    print('FAILURE_CLASS=%s' % cls, file=sys.stderr)
    raise SystemExit(code)

def apply_public_hostname(state, payload):
    if not isinstance(payload, dict) or 'public_hostname' not in payload:
        return False
    alias = str(payload.get('public_hostname') or '').strip()
    old = str(state.get('public_hostname') or '').strip()
    if alias:
        if old == alias:
            return False
        state['public_hostname'] = alias
        return True
    if old or 'public_hostname' in state:
        state.pop('public_hostname', None)
        return True
    return False

def prune_draft(path, id_set, committed_ids):
    # Drop server-released services from a pending draft/candidate.
    # Keep services that are not yet committed — those are pending adds and
    # cannot appear in registry_service_ids until apply allocates them.
    p = Path(path) if path else None
    if p is None or not p.is_file():
        return
    try:
        draft = json.loads(p.read_text(encoding='utf-8'))
    except Exception:
        return
    services = draft.get('services') or {}
    if not isinstance(services, dict):
        return
    new = {}
    for sid, rec in services.items():
        sid_s = str(sid)
        if sid_s in id_set or sid_s not in committed_ids:
            new[sid] = rec
    if len(new) == len(services):
        return
    if not new:
        try:
            p.unlink()
        except OSError:
            pass
        return
    draft['services'] = new
    p.write_text(json.dumps(draft, indent=2, sort_keys=True) + '\n', encoding='utf-8')

try:
    payload = json.loads(os.environ.get('RAW_RESPONSE') or '')
except Exception:
    fail('allocator returned a malformed reconcile response', 'INVALID_RESPONSE')
if not isinstance(payload, dict):
    fail('allocator returned a malformed reconcile response', 'INVALID_RESPONSE')
if payload.get('error'):
    fail('allocator rejected the reconcile request: %s' % payload.get('error'), 'INVALID_RESPONSE')
secret = os.environ['MGMT_MAC_KEY']
received = payload.pop('response_hmac', None)
canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
expected = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
if not received or not hmac.compare_digest(str(received), expected):
    fail('allocator response HMAC verification failed', 'HMAC_VERIFICATION_FAILED')
if 'registry_service_ids' not in payload:
    fail('allocator returned a malformed reconcile response', 'INVALID_RESPONSE')
ids = set(str(x) for x in (payload.get('registry_service_ids') or []))
state_path = Path(os.environ['STATE_PATH'])
try:
    state = json.loads(state_path.read_text(encoding='utf-8'))
except Exception:
    fail('client-state.json is not valid JSON', 'STATE_WRITE_FAILED')
services = state.get('services') or {}
if not isinstance(services, dict):
    services = {}
dropped_enabled = False
dropped_any = False
committed_ids = set(str(x) for x in services.keys())
for sid in list(services.keys()):
    rec = services.get(sid) or {}
    if sid not in ids:
        dropped_any = True
        if rec.get('enabled', True) is not False:
            dropped_enabled = True
        services.pop(sid, None)
state['services'] = services
hostname_changed = apply_public_hostname(state, payload)
try:
    text = json.dumps(state, indent=2, sort_keys=True) + '\n'
    if text != state_path.read_text(encoding='utf-8'):
        sys.path.insert(0, os.environ['FRP_LIB_DIR'])
        from drlink_agent_proxy import _atomic_private_write
        _atomic_private_write(state_path, text)
except OSError:
    fail('failed to update local Agent state', 'STATE_WRITE_FAILED')
prune_draft(os.environ.get('DRAFT_PATH') or '', ids, committed_ids)
cand = os.environ.get('CANDIDATE_PATH') or ''
if cand and cand != os.environ.get('DRAFT_PATH'):
    prune_draft(cand, ids, committed_ids)
changed = dropped_any or hostname_changed
print('STATUS=%s DROPPED_ENABLED=%s DROPPED_ANY=%s HOSTNAME_CHANGED=%s' % (
    'SUCCESS' if changed else 'NO_CHANGE',
    '1' if dropped_enabled else '0',
    '1' if dropped_any else '0',
    '1' if hostname_changed else '0',
))
PY
  )"; then
    FRP_RECONCILE_STATUS=FAILURE
    return 1
  fi
  FRP_RECONCILE_STATUS="${result_line#STATUS=}"
  FRP_RECONCILE_STATUS="${FRP_RECONCILE_STATUS%% *}"
  [[ "$result_line" == *DROPPED_ENABLED=1* ]] && dropped_enabled=1
  [[ "$result_line" == *DROPPED_ANY=1* ]] && dropped_any=1
  [[ "$result_line" == *HOSTNAME_CHANGED=1* ]] && hostname_changed=1
  if ! frp_client_apply_reconcile_runtime "$dropped_enabled" "$dropped_any" "$hostname_changed"; then
    FRP_RECONCILE_STATUS=FAILURE
    return 1
  fi
}

frp_enrollment_preflight() {
  local allocator_url="$1" enroll_id="$2" enroll_secret="$3" machine_id="$4"
  local preflight_url request timestamp signature response curl_err parsed

  preflight_url="$(python3 - "$allocator_url" <<'PY'
import sys
from urllib.parse import urlsplit, urlunsplit
raw = str(sys.argv[1] or '').strip()
try:
    p = urlsplit(raw)
except ValueError:
    raise SystemExit(1)
if p.scheme.lower() != 'https' or not p.netloc or p.query or p.fragment:
    raise SystemExit(1)
path = p.path.rstrip('/')
if path != '/enroll':
    raise SystemExit(1)
print(urlunsplit((p.scheme, p.netloc, '/enroll/preflight', '', '')))
PY
)" || {
    echo "ERROR: allocator enrollment URL is invalid for preflight" >&2
    return 1
  }

  request="$(python3 - "$machine_id" <<'PY'
import json, sys
print(json.dumps({
    'machine_id': sys.argv[1],
    'purpose': 'fresh-manual-enrollment',
}, separators=(',', ':')))
PY
)"
  timestamp="$(date +%s)"
  signature="$(ENROLL_SECRET="$enroll_secret" TS="$timestamp" BODY="$request" python3 - <<'PY'
import hashlib, hmac, os
secret=os.environ['ENROLL_SECRET'].encode()
message=(os.environ['TS']+'\n'+os.environ['BODY']).encode()
print(hmac.new(secret,message,hashlib.sha256).hexdigest())
PY
)"

  curl_err="$(mktemp)"
  if ! response="$(frp_allocator_curl \
    -X POST \
    -H 'Content-Type: application/json' \
    -H "X-Enrollment-ID: $enroll_id" \
    -H "X-Timestamp: $timestamp" \
    -H "X-Signature: $signature" \
    --data "$request" \
    "$preflight_url" 2>"$curl_err")"; then
    frp_explain_allocator_curl_error "$curl_err"
    rm -f "$curl_err"
    return 1
  fi
  rm -f "$curl_err"

  if RESPONSE="$response" python3 - <<'PYJSON'
import json, os, sys
try:
    data=json.loads(os.environ.get('RESPONSE') or '')
except json.JSONDecodeError:
    print('ERROR: invalid enrollment preflight response', file=sys.stderr)
    raise SystemExit(1)
if not isinstance(data, dict):
    print('ERROR: invalid enrollment preflight response', file=sys.stderr)
    raise SystemExit(1)
if data.get('valid') is True:
    raise SystemExit(0)

error_class=str(data.get('error_class') or 'AUTH_FAILED')
error=str(data.get('error') or 'enrollment preflight failed')
print('ERROR: %s' % error, file=sys.stderr)
if error_class == 'ENROLLMENT_CODE_USED':
    print('This Enrollment Code has already been used.', file=sys.stderr)
    print('Create a new Enrollment Code on the Data Relay Link server and retry.', file=sys.stderr)
elif error_class == 'ENROLLMENT_CODE_EXPIRED':
    print('This Enrollment Code has expired. Create a new Enrollment Code and retry.', file=sys.stderr)
elif error_class == 'ENROLLMENT_CODE_REVOKED':
    print('This Enrollment Code was revoked. Create a new Enrollment Code and retry.', file=sys.stderr)
elif error_class == 'ENROLLMENT_CODE_BOUND':
    print('This Enrollment Code is already bound to another machine.', file=sys.stderr)
raise SystemExit(1)
PYJSON
  then
    return 0
  fi
  return 1
}

frp_enroll_services() {
  local allocator_url="$1" enroll_id="$2" enroll_secret="$3"
  local machine_id="$4" hostname_value="$5" services_file="$6"
  local allocated_file="$7" meta_file="$8"
  local auth_mode="${9:-${FRP_MGMT_AUTH:-enrollment}}"
  local recovery_mode="${10:-0}" compensation_meta="${11:-}"
  local expected_prior_services_sha256="${12:-}"
  FRP_ENROLL_REJECTED=0
  if [[ "$recovery_mode" != 0 ]]; then
    [[ "$auth_mode" == identity ]] || return 1
  fi
  local request timestamp signature response curl_err nonce py key_path pubkey_pem request_url="$allocator_url"
  if [[ "$recovery_mode" == 2 ]]; then
    # Older allocator versions do not know this path and cannot silently
    # execute an ordinary enrollment mutation if downgraded mid-operation.
    request_url="$(python3 - "$allocator_url" <<'PYCOMPURL'
from urllib.parse import urlsplit, urlunsplit
import sys
p = urlsplit(sys.argv[1])
if p.scheme != 'https' or not p.netloc or p.path.rstrip('/') != '/enroll' or p.query or p.fragment:
    raise SystemExit('ERROR: invalid allocator compensation endpoint')
print(urlunsplit((p.scheme, p.netloc, '/enroll/compensate', '', '')))
PYCOMPURL
)" || return 1
  fi
  local verify_rc=0 reconcile_header=0
  [[ "$recovery_mode" != 1 && "$recovery_mode" != 3 ]] || reconcile_header=1
  if [[ "$recovery_mode" == 3 ]]; then
    frp_client_hook_log apply_preflight
  else
    frp_client_hook_log enroll
  fi
  if [[ "${FRP_CLIENT_HOOK_ENROLL_FAIL:-}" == "1" ]]; then
    echo "ERROR: allocator unavailable" >&2
    return 3 # explicit pre-send fixture: no mutation possible
  fi
  if [[ "$recovery_mode" != 3 && -n "${FRP_CLIENT_ENROLL_COUNT_FILE:-}" ]]; then
    python3 - "$FRP_CLIENT_ENROLL_COUNT_FILE" <<'PY'
from pathlib import Path
p = Path(__import__('sys').argv[1])
n = int(p.read_text().strip() or '0') if p.is_file() else 0
p.write_text(str(n + 1) + '\n')
PY
    if [[ "${FRP_CLIENT_HOOK_COMPENSATE_FAIL:-}" == "1" ]]; then
      local enroll_n
      enroll_n="$(tr -d '\n' <"$FRP_CLIENT_ENROLL_COUNT_FILE")"
      if (( enroll_n >= 2 )); then
        echo "ERROR: compensating enrollment failed" >&2
        return 1
      fi
    fi
  fi
  pubkey_pem=""
  if [[ "$auth_mode" != identity ]]; then
    case "$(frp_identity_status)" in
      enrolled|pending)
        pubkey_pem="$(frp_identity_public_pem)" || return 1
        ;;
    esac
  fi
  request="$(python3 - "$machine_id" "$hostname_value" "$services_file" "$pubkey_pem" "$(frp_health_check_py)" "$recovery_mode" "$(frp_client_pending_path)" "$compensation_meta" "$expected_prior_services_sha256" <<'PY'
import importlib.util, json, os, sys
from pathlib import Path
raw=json.loads(Path(sys.argv[3]).read_text(encoding='utf-8'))
spec = importlib.util.spec_from_file_location('frp_health_check', sys.argv[5])
HC = importlib.util.module_from_spec(spec)
spec.loader.exec_module(HC)
if isinstance(raw, dict) and 'services' in raw:
    services=[]
    for sid, item in raw['services'].items():
        rec=dict(item)
        rec['id']=rec.get('id') or sid
        services.append(rec)
else:
    services=raw
enabled=[]
for item in services:
    if item.get('enabled', True) is False:
        continue
    out={
        'id': item['id'],
        'name': item.get('name') or item['id'],
        'protocol': 'tcp',
        'local_ip': item['local_ip'],
        'local_port': item['local_port'],
        'preset': item.get('preset') or 'custom',
    }
    try:
        HC.copy_health_check(item, out)
    except HC.HealthCheckError as exc:
        raise SystemExit('ERROR: %s' % exc)
    enabled.append(out)
payload={
  'machine_id': sys.argv[1],
  'hostname': sys.argv[2],
  'services': enabled,
}
pub=sys.argv[4]
if pub:
    payload['mgmt_pubkey']=pub
    payload['mgmt_alg']='ecdsa-p256-sha256'
op_id=os.environ.get('FRP_CLIENT_OPERATION_ID','').strip()
if op_id:
    payload['operation_id']=op_id
if sys.argv[6] == '1':
    marker = json.loads(Path(sys.argv[7]).read_text(encoding='utf-8'))
    payload['apply_recovery'] = {
        'schema_version': 1,
        'expected_ports': marker['expected_ports'],
        'expected_prior_services_sha256': marker.get('prior_authority_sha256'),
    }
elif sys.argv[6] == '2':
    import re
    meta = json.loads(Path(sys.argv[8]).read_text(encoding='utf-8'))
    digest = meta.get('apply_authority_sha256')
    if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise SystemExit('ERROR: RECOVERY_REQUIRED: Server compensation capability unverified')
    ports = {}
    for item in services:
        port = item.get('remote_port')
        if port is not None:
            if type(port) is not int or not 1 <= port <= 65535:
                raise SystemExit('ERROR: invalid previous reservation')
            ports[item['id']] = port
        elif item.get('enabled', True) is not False:
            raise SystemExit('ERROR: missing previous reservation')
    payload['apply_compensation'] = {'schema_version': 1, 'authority_sha256': digest, 'expected_ports': ports}
elif sys.argv[6] == '3':
    payload['apply_preflight'] = {'schema_version': 1}
if sys.argv[6] == '0' and len(sys.argv) > 9 and sys.argv[9]:
    import re
    if not re.fullmatch(r'[0-9a-f]{64}', sys.argv[9]):
        raise SystemExit('ERROR: RECOVERY_REQUIRED: invalid prior Apply authority digest')
    payload['expected_services_sha256'] = sys.argv[9]
print(json.dumps(payload, separators=(',', ':')))
PY
)" || return 1
  timestamp="$(date +%s)"
  py="$(frp_mgmt_auth_py)" || return 1
  curl_err="$(mktemp)"
  if [[ "$auth_mode" == identity ]]; then
    key_path="$(frp_client_identity_key_path)"
    if [[ "$(frp_identity_status)" != enrolled ]]; then
      echo "ERROR: this Agent does not have a usable management identity." >&2
      rm -f "$curl_err"
      return 1
    fi
    nonce="$(python3 - "$py" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location('frp_mgmt_auth', sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
print(mod.new_nonce())
PY
)"
    signature="$(BODY="$request" python3 - "$py" "$key_path" "$machine_id" "$timestamp" "$nonce" <<'PY'
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location('frp_mgmt_auth', sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
key, machine_id, ts, nonce = sys.argv[2:6]
body = os.environ['BODY']
message = mod.signed_message(machine_id, body, ts, nonce)
sys.stdout.write(mod.sign_message(key, message))
PY
)"
    if ! response="$(frp_allocator_curl \
      -X POST \
      -H 'Content-Type: application/json' \
      -H 'X-Mgmt-Auth: 1' \
      -H "X-Mgmt-Reconcile: ${reconcile_header}" \
      -H "X-Timestamp: ${timestamp}" \
      -H "X-Mgmt-Nonce: ${nonce}" \
      -H "X-Mgmt-Signature: ${signature}" \
      --data "$request" \
      "$request_url" 2>"$curl_err")"; then
      frp_explain_allocator_curl_error "$curl_err"
      rm -f "$curl_err"
      return 1
    fi
    rm -f "$curl_err"
    local mac
    mac="$(frp_identity_load_mac)" || return 1
    if MGMT_MAC_KEY="$mac" RESPONSE="$response" ALLOCATED_FILE="$allocated_file" META_FILE="$meta_file" RECOVERY_MODE="$recovery_mode" RECOVERY_NONCE="$nonce" python3 - <<'PY'
import hashlib,hmac,json,os,sys
from pathlib import Path
secret=os.environ['MGMT_MAC_KEY']
d=json.loads(os.environ['RESPONSE'])
if isinstance(d, dict) and d.get('error'):
    err=str(d.get('error') or '')
    print(f'ERROR: allocator rejected the change: {err}', file=sys.stderr)
    lowered=err.lower()
    if 'revoked' in lowered or 'does not have a management identity' in lowered or 'unknown client identity' in lowered:
        raise SystemExit(2)
    if d.get('error_class') in ('AUTH_FAILED', 'SERVICE_SCOPE_VIOLATION', 'REPLAY_REJECTED'):
        raise SystemExit(3)
    raise SystemExit(1)
received=d.pop('response_hmac',None)
canonical=json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False)
expected=hmac.new(secret.encode(),canonical.encode(),hashlib.sha256).hexdigest()
if not received or not hmac.compare_digest(received,expected):
    raise SystemExit('ERROR: allocator response HMAC verification failed')
if os.environ['RECOVERY_MODE'] == '1':
    common = (d.get('operation_id') == os.environ.get('FRP_CLIENT_OPERATION_ID')
              and d.get('request_nonce') == os.environ['RECOVERY_NONCE'])
    if common and d.get('apply_prior_authority_verified') is True:
        import re
        digest=d.get('services_sha256')
        if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('ERROR: RECOVERY_REQUIRED: Server prior-authority proof omitted its digest')
        meta={
            'frp_server': str(d['frp_server']),
            'frp_server_port': str(d['frp_server_port']),
            'frp_transport': str(d.get('frp_transport') or 'tcp'),
            'prior_authority_sha256': digest,
        }
        if 'public_hostname' in d:
            meta['public_hostname']=str(d.get('public_hostname') or '').strip()
        Path(os.environ['META_FILE']).write_text(json.dumps(meta)+'\n', encoding='utf-8')
        raise SystemExit(4)
    if not (common and d.get('apply_recovery_verified') is True):
        raise SystemExit('ERROR: RECOVERY_REQUIRED: Server did not prove current pending Apply authority')
if os.environ['RECOVERY_MODE'] == '3':
    import re
    digest = d.get('services_sha256')
    if (d.get('apply_preflight_verified') is not True
            or d.get('operation_id') != os.environ.get('FRP_CLIENT_OPERATION_ID')
            or d.get('request_nonce') != os.environ['RECOVERY_NONCE']
            or not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)):
        raise SystemExit('ERROR: RECOVERY_REQUIRED: Server did not prove pre-Apply authority')
    meta={
        'frp_server': str(d['frp_server']),
        'frp_server_port': str(d['frp_server_port']),
        'frp_transport': str(d.get('frp_transport') or 'tcp'),
        'prior_authority_sha256': digest,
    }
    if 'public_hostname' in d:
        meta['public_hostname']=str(d.get('public_hostname') or '').strip()
    Path(os.environ['META_FILE']).write_text(json.dumps(meta)+'\n', encoding='utf-8')
    raise SystemExit(0)
if os.environ['RECOVERY_MODE'] == '2' and d.get('apply_compensation_verified') is not True:
    raise SystemExit('ERROR: RECOVERY_REQUIRED: Server did not verify compensation')
authority = d.get('apply_authority_sha256')
if authority is not None or os.environ['RECOVERY_MODE'] == '2':
    import re
    if (not isinstance(authority, str) or not re.fullmatch(r'[0-9a-f]{64}', authority)
            or d.get('operation_id') != os.environ.get('FRP_CLIENT_OPERATION_ID')
            or d.get('request_nonce') != os.environ['RECOVERY_NONCE']):
        raise SystemExit('ERROR: RECOVERY_REQUIRED: invalid Server authority receipt')
if 'ssh_port' in d or 'https_port' in d:
    raise SystemExit('ERROR: allocator returned a legacy SSH/HTTPS response')
if 'token_ciphertext' in d or 'mgmt_mac_key' in d or d.get('token'):
    raise SystemExit('ERROR: allocator returned unexpected secret material')
services=d.get('services')
if not isinstance(services, list):
    raise SystemExit('ERROR: allocator response is missing services')
transport=str(d.get('frp_transport') or 'tcp').strip().lower() or 'tcp'
if transport not in ('tcp', 'wss'):
    raise SystemExit('ERROR: allocator returned an unsupported FRP transport')
Path(os.environ['ALLOCATED_FILE']).write_text(json.dumps(services)+'\n', encoding='utf-8')
meta={
    'frp_server': str(d['frp_server']),
    'frp_server_port': str(d['frp_server_port']),
    'frp_transport': transport,
    'token_ciphertext': '',
}
if 'public_hostname' in d:
    meta['public_hostname']=str(d.get('public_hostname') or '').strip()
if authority is not None:
    meta['apply_authority_sha256']=authority
Path(os.environ['META_FILE']).write_text(json.dumps(meta)+'\n', encoding='utf-8')
PY
    then
      return 0
    else
      verify_rc=$?
      if [[ "$verify_rc" -eq 2 || "$verify_rc" -eq 3 || "$verify_rc" -eq 4 ]]; then
        return "$verify_rc"
      fi
      return 1
    fi
  fi
  signature="$(ENROLL_SECRET="$enroll_secret" TS="$timestamp" BODY="$request" python3 - <<'PY'
import hashlib,hmac,os
secret=os.environ['ENROLL_SECRET'].encode()
message=(os.environ['TS']+'\n'+os.environ['BODY']).encode()
print(hmac.new(secret,message,hashlib.sha256).hexdigest())
PY
)"
  local entry_proof=()
  if [[ -n "$pubkey_pem" ]]; then
    key_path="$(frp_client_identity_key_path)"
    local proof
    proof="$(BODY="$request" python3 - "$py" "$key_path" "$enroll_id" "$timestamp" <<'PYPROOF'
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location('frp_mgmt_auth', sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
msg = 'drlink-entry-enroll-v1\n%s\n%s\n%s' % (sys.argv[3], sys.argv[4], mod.sha256_hex(os.environ['BODY']))
print(mod.sign_message(sys.argv[2], msg))
PYPROOF
)" || { rm -f "$curl_err"; return 1; }
    entry_proof=(-H "X-Entry-Key-Proof: $proof")
  fi
  if ! response="$(frp_allocator_curl \
    -X POST \
    -H 'Content-Type: application/json' \
    ${entry_proof[@]+"${entry_proof[@]}"} \
    -H "X-Enrollment-ID: ${enroll_id}" \
    -H "X-Timestamp: ${timestamp}" \
    -H "X-Signature: ${signature}" \
    --data "$request" \
    "$allocator_url" 2>"$curl_err")"; then
    frp_explain_allocator_curl_error "$curl_err"
    rm -f "$curl_err"
    return 1
  fi
  rm -f "$curl_err"
  if ENROLL_SECRET="$enroll_secret" RESPONSE="$response" ALLOCATED_FILE="$allocated_file" META_FILE="$meta_file" python3 - <<'PY'
import hashlib,hmac,json,os,sys
from pathlib import Path
secret=os.environ['ENROLL_SECRET']
try:
    d=json.loads(os.environ['RESPONSE'])
except (json.JSONDecodeError, TypeError):
    print('ERROR: allocator returned a malformed enrollment response', file=sys.stderr)
    raise SystemExit(1)
if not isinstance(d, dict):
    print('ERROR: allocator returned an invalid enrollment response', file=sys.stderr)
    raise SystemExit(1)
if d.get('error'):
    print(f"ERROR: allocator rejected enrollment: {d.get('error')}", file=sys.stderr)
    if 'timestamp' in str(d.get('error')):
        print('Set the time of this host (NTP), then run the same command again.', file=sys.stderr)
        raise SystemExit(4)
    if d.get('error_class') in ('AUTH_FAILED', 'SERVICE_SCOPE_VIOLATION', 'ENROLLMENT_CODE_USED', 'ENROLLMENT_CODE_BOUND'):
        raise SystemExit(3)
    raise SystemExit(1)
received=d.pop('response_hmac',None)
canonical=json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False)
expected=hmac.new(secret.encode(),canonical.encode(),hashlib.sha256).hexdigest()
if not received or not hmac.compare_digest(received,expected):
    raise SystemExit('ERROR: allocator response HMAC verification failed')
if 'ssh_port' in d or 'https_port' in d:
    raise SystemExit('ERROR: allocator returned a legacy SSH/HTTPS response')
if 'mgmt_mac_key' in d:
    raise SystemExit('ERROR: allocator returned unexpected secret material')
services=d.get('services')
if not isinstance(services, list):
    raise SystemExit('ERROR: allocator response is missing services')
transport=str(d.get('frp_transport') or 'tcp').strip().lower() or 'tcp'
if transport not in ('tcp', 'wss'):
    raise SystemExit('ERROR: allocator returned an unsupported FRP transport')
Path(os.environ['ALLOCATED_FILE']).write_text(json.dumps(services)+'\n', encoding='utf-8')
token=str(d.get('token_ciphertext') or '')
if not token:
    raise SystemExit('ERROR: allocator response is missing token_ciphertext')
meta={
    'frp_server': str(d['frp_server']),
    'frp_server_port': str(d['frp_server_port']),
    'frp_transport': transport,
    'token_ciphertext': token,
    'mgmt_status': str(d.get('mgmt_status') or ''),
}
if 'public_hostname' in d:
    meta['public_hostname']=str(d.get('public_hostname') or '').strip()
Path(os.environ['META_FILE']).write_text(json.dumps(meta)+'\n', encoding='utf-8')
PY
  then
    :
  else
    verify_rc=$?
    # 3: refused for good. 4: refused, but the same request can succeed later.
    [[ "$verify_rc" -eq 3 ]] && FRP_ENROLL_REJECTED=1
    [[ "$verify_rc" -eq 3 || "$verify_rc" -eq 4 ]] && return 3
    return 1
  fi
  if [[ -n "$pubkey_pem" ]]; then
    frp_identity_derive_and_store_mac "$machine_id" "$enroll_secret" || return 1
  fi
}

frp_decrypt_token() {
  local ciphertext="$1" secret="$2"
  local token py
  py="$(frp_mgmt_auth_py)"
  token="$(printf '%s' "$ciphertext" | FRP_ENROLL_SECRET="$secret" python3 "$py" decrypt-token 2>/dev/null || true)"
  if [[ -z "$token" ]]; then
    echo "ERROR: failed to decrypt FRP token" >&2
    return 1
  fi
  printf '%s' "$token"
}

frp_state_diff_engine() {
  local mode="$1" current="$2" candidate="$3"
  python3 - "$mode" "$current" "$candidate" <<'PY'
import json, sys
from pathlib import Path

mode = sys.argv[1]

def svcs(path):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    services = data.get('services') or {}
    if isinstance(services, list):
        return {item['id']: item for item in services}, data
    return {sid: dict(item, id=item.get('id') or sid) for sid, item in services.items()}, data

def enabled(item):
    return item.get('enabled', True) is not False

def port(item):
    try:
        return int(item.get('local_port') or 0)
    except (TypeError, ValueError):
        return 0

def pair_notes(a, b):
    notes = []
    if enabled(a) and not enabled(b):
        notes.append(('runtime', 'disabled (public port remains reserved)'))
    elif (not enabled(a)) and enabled(b):
        notes.append(('runtime', 're-enabled'))
    if a.get('local_ip') != b.get('local_ip') or port(a) != port(b):
        notes.append((
            'runtime',
            f"Target: {a.get('local_ip')}:{a.get('local_port')} -> {b.get('local_ip')}:{b.get('local_port')}",
        ))
    if (a.get('name') or '') != (b.get('name') or ''):
        notes.append(('local', f"Display name: {a.get('name')} -> {b.get('name')}"))
    if a.get('health_check') != b.get('health_check'):
        notes.append(('runtime', 'health check configuration changed'))
    return notes

cur, cur_data = svcs(sys.argv[2])
new, _new_data = svcs(sys.argv[3])
entries = []
classes = set()
for sid in sorted(set(cur) | set(new)):
    a, b = cur.get(sid), new.get(sid)
    if a is None:
        entries.append({
            'id': sid,
            'kind': '+',
            'cls': 'runtime',
            'notes': [
                f"{b.get('local_ip')}:{b.get('local_port')}",
                'public port: assigned automatically',
            ],
        })
        classes.add('runtime')
        continue
    if b is None:
        entries.append({
            'id': sid,
            'kind': '-',
            'cls': 'runtime',
            'notes': [
                'removed from local configuration',
                'The public port remains reserved on the Data Relay Link server.',
            ],
        })
        classes.add('runtime')
        continue
    notes = pair_notes(a, b)
    if not notes:
        continue
    note_cls = 'runtime' if any(c == 'runtime' for c, _t in notes) else 'local'
    entries.append({
        'id': sid,
        'kind': '~',
        'cls': note_cls,
        'notes': [text for _c, text in notes],
    })
    classes.add(note_cls)

if 'runtime' in classes:
    overall = 'runtime'
elif 'local' in classes:
    overall = 'local'
else:
    overall = 'none'

if mode == 'class':
    print(overall)
    raise SystemExit(0)

if mode == 'pending':
    if overall == 'none':
        raise SystemExit(0)
    print('Pending change saved.')
    print()
    print('Current public workflow:')
    print('  show remote-services')
    print('  set remote-service <NAME> ...')
    print('  unset remote-service <NAME>')
    print('  system synchronize')
    print()
    print('Pending changes:')
    print()
    lines = []
    for item in entries:
        lines.append(f"{item['kind']} {item['id']}")
        for note in item['notes']:
            lines.append(f'  {note}')
    print('\n'.join(lines))
    raise SystemExit(0)

print()
print('Ready to apply')
print('==============')
print()
print('Current:')
if not cur:
    print('  (none)')
else:
    for sid, item in cur.items():
        state = 'enabled' if enabled(item) else 'disabled'
        remote = item.get('remote_port')
        extra = f"    public :{remote}" if remote else '    public : assigned automatically'
        print(f"  {sid}")
        print(f"    {item.get('local_ip')}:{item.get('local_port')}")
        print(extra)
        print(f"    {state}")
print()
print('Changes:')
if not entries:
    print('  (none)')
else:
    lines = []
    for item in entries:
        lines.append(f"  {item['kind']} {item['id']}")
        for note in item['notes']:
            lines.append(f'    {note}')
    print('\n'.join(lines))
print()
if overall == 'local':
    print('These changes affect local connection information only.')
    print('The Data Relay Link server and running proxy do not need to be changed.')
elif overall == 'runtime':
    print('Applying this configuration will restart the Data Relay Link Agent.')
cand_enabled = [sid for sid, item in new.items() if enabled(item)]
if new and not cand_enabled:
    print()
    print('No Remote Services will be enabled after apply.')
    print('The Agent remains registered for management.')
    print('Public port reservations remain on the server until released.')
    print('Use the Server CLI to remove the Remote Service and release its public-port reservation.')
print()
PY
}

frp_state_diff() {
  frp_state_diff_engine pending "$1" "$2"
}

frp_state_change_class() {
  frp_state_diff_engine class "$1" "$2"
}

frp_state_has_no_diff() {
  local cls
  cls="$(frp_state_change_class "$1" "$2")"
  [[ "$cls" == none ]]
}

# Compatibility alias — historical name returned success when there was NO diff.
frp_state_has_diff() {
  frp_state_has_no_diff "$1" "$2"
}

frp_apply_local_metadata() {
  local current="$1" candidate="$2"
  python3 - "$candidate" "$current" <<'PY'
import json, sys
from pathlib import Path
cand = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
cur = json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))
for key in ('allocator_url', 'frp_server', 'frp_server_port', 'frp_transport', 'hostname', 'machine_id', 'host_id', 'schema_version', 'public_hostname'):
    if key in cur and key not in cand:
        cand[key] = cur[key]
    elif key in cur:
        cand.setdefault(key, cur.get(key))
# Drop stale public_hostname when the candidate explicitly cleared it.
if 'public_hostname' in cand and not str(cand.get('public_hostname') or '').strip():
    cand.pop('public_hostname', None)
for sid, rec in (cand.get('services') or {}).items():
    prev = (cur.get('services') or {}).get(sid) or {}
    if rec.get('remote_port') in (None, '') and prev.get('remote_port') not in (None, ''):
        rec['remote_port'] = prev['remote_port']
Path(sys.argv[1]).write_text(json.dumps(cand, indent=2, sort_keys=True) + '\n', encoding='utf-8')
PY
  local server access
  server="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("frp_server",""))' "$candidate")"
  access="$(frp_client_access_path)"
  local tmp_access
  tmp_access="$(mktemp)"
  render_access_info "$tmp_access" "$server" "$candidate"
  frp_backup_client_files >/dev/null
  frp_atomic_write_json_file "$(frp_client_state_path)" "$candidate" 0600
  frp_state_has_secrets "$(frp_client_state_path)" || {
    echo "ERROR: client-state.json must not contain secrets" >&2
    rm -f "$tmp_access"
    return 1
  }
  frp_atomic_copy_file "$access" "$tmp_access" 0644
  rm -f "$tmp_access"
  echo "Applied local changes."
  echo "Allocator contacted : NO"
  echo "frpc restarted      : NO"
}

frp_merge_ports_into_state() {
  python3 - "$1" "$2" "$_FRP_CLIENT_COMMON_DIR" <<'PY'
import json, sys
from pathlib import Path
state_path, alloc_path = Path(sys.argv[1]), Path(sys.argv[2])
state = json.loads(state_path.read_text(encoding='utf-8'))
allocated = json.loads(alloc_path.read_text(encoding='utf-8'))
by_id = {str(item['id']): int(item['remote_port']) for item in allocated}
services = state['services']
enabled_ids = [sid for sid, rec in services.items() if rec.get('enabled', True) is not False]
if set(by_id) != set(enabled_ids):
    raise SystemExit('ERROR: allocator did not return every requested enabled service')
for sid, rec in services.items():
    if rec.get('enabled', True) is False:
        continue
    rec['remote_port'] = by_id[sid]
sys.path.insert(0, sys.argv[3])
from drlink_agent_proxy import _atomic_private_write
_atomic_private_write(state_path, json.dumps(state, indent=2, sort_keys=True) + '\n')
PY
}

frp_backup_client_files() {
  local stamp dest src
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  dest="$(frp_client_backup_dir)/${stamp}"
  mkdir -p "$dest"
  chmod 700 "$(frp_client_backup_dir)" 2>/dev/null || true
  chmod 700 "$dest"
  for src in "$(frp_client_state_path)" "$(frp_client_toml_path)" "$(frp_client_access_path)"; do
    if [[ -f "$src" ]]; then
      install -m 0600 "$src" "$dest/$(basename "$src")"
    fi
  done
  printf '%s' "$dest"
  python3 - "$(frp_client_backup_dir)" "$FRP_CLIENT_BACKUP_KEEP" <<'PY'
import shutil, sys
from pathlib import Path
root = Path(sys.argv[1])
keep = int(sys.argv[2])
if not root.is_dir():
    raise SystemExit(0)
dirs = sorted([p for p in root.iterdir() if p.is_dir()], key=lambda p: p.name)
for extra in dirs[: max(0, len(dirs) - keep)]:
    shutil.rmtree(extra, ignore_errors=True)
PY
}

frp_restore_client_files() {
  local backup="$1"
  [[ -d "$backup" ]] || return 1
  local f dest mode
  for f in client-state.json frpc.toml access-info.txt; do
    if [[ -f "$backup/$f" ]]; then
      case "$f" in
        client-state.json) dest="$(frp_client_state_path)"; mode=0600 ;;
        frpc.toml) dest="$(frp_client_toml_path)"; mode=0600 ;;
        access-info.txt) dest="$(frp_client_access_path)"; mode=0644 ;;
      esac
      frp_atomic_copy_file "$dest" "$backup/$f" "$mode" || return 1
    else
      return 1
    fi
  done
}

frp_lock_pid_alive() {
  local pid="$1"
  [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null
}

# flock-based locking allocates its descriptor with the Bash 4.1+ {var} redirection, which
# macOS system Bash 3.2 does not support (the exec fails at run time). Darwin therefore always
# uses the portable mkdir lock below, even with a Homebrew flock on PATH; other systems use
# flock when it is installed and the same mkdir lock when it is not.
frp_client_flock_usable() {
  [[ "$(uname -s 2>/dev/null)" != Darwin ]] && command -v flock >/dev/null 2>&1
}

frp_lock_dir_age() {
  python3 -c 'import os,sys,time;print(int(time.time()-os.stat(sys.argv[1]).st_mtime))' "$1" 2>/dev/null || echo 0
}

# A mkdir lock is held while its owner PID is alive, or while the creator is
# still publishing the PID (mkdir and the PID write are two steps). A directory
# that never got a PID for 10 s belongs to a creator that died in between.
frp_lock_dir_held() {
  local pid
  pid="$(tr -d '\n' 2>/dev/null <"$1/pid" || true)"
  if [[ -n "$pid" ]]; then
    frp_lock_pid_alive "$pid"
    return
  fi
  [[ "$(frp_lock_dir_age "$1")" -lt 10 ]]
}

# Reclaim a dead owner's mkdir lock by atomic rename so two reclaimers cannot
# both delete a lock the other just created; hand it back if what was moved is
# not the lock that was judged stale.
frp_lock_reclaim_dir() {
  local lock="$1" seen pid moved
  seen="$(tr -d '\n' 2>/dev/null <"$lock/pid" || true)"
  moved="${lock}.stale.$$"
  mv "$lock" "$moved" 2>/dev/null || return 0
  pid="$(tr -d '\n' 2>/dev/null <"$moved/pid" || true)"
  if [[ "$pid" != "$seen" ]] && frp_lock_dir_held "$moved"; then
    mv "$moved" "$lock" 2>/dev/null || true
    return 1
  fi
  rm -rf "$moved"
}

frp_acquire_client_lock() {
  local lock pid attempt=0
  local busy="ERROR: another Data Relay Link Agent management operation is already running."
  lock="$(frp_client_lock_dir)"
  mkdir -p "$(dirname "$lock")"
  if [[ -d "$lock" ]]; then
    if frp_lock_dir_held "$lock" || ! frp_lock_reclaim_dir "$lock"; then
      echo "$busy" >&2
      return 1
    fi
  fi
  if frp_client_flock_usable; then
    # The lock file is never unlinked: a peer that already opened it would
    # otherwise lock a dead inode while a newcomer locks a fresh one.
    while :; do
      if [[ -z "${FRP_CLIENT_LOCK_FD:-}" ]]; then
        exec {FRP_CLIENT_LOCK_FD}>>"$lock"
      fi
      if ! flock -n "$FRP_CLIENT_LOCK_FD"; then
        echo "$busy" >&2
        exec {FRP_CLIENT_LOCK_FD}>&-
        unset FRP_CLIENT_LOCK_FD
        return 1
      fi
      if [[ "/dev/fd/$FRP_CLIENT_LOCK_FD" -ef "$lock" ]]; then
        break
      fi
      # The path was replaced after open (an older release unlinked it).
      exec {FRP_CLIENT_LOCK_FD}>&-
      unset FRP_CLIENT_LOCK_FD
      attempt=$((attempt + 1))
      if [[ "$attempt" -ge 5 ]]; then
        echo "$busy" >&2
        return 1
      fi
    done
    printf '%s\n' "$$" >"${lock}.pid"
    chmod 600 "$lock" 2>/dev/null || true
    return 0
  fi
  if [[ -f "$lock" ]]; then
    pid=""
    if [[ -f "${lock}.pid" ]]; then
      pid="$(tr -d '\n' <"${lock}.pid")"
    fi
    if frp_lock_pid_alive "$pid"; then
      echo "$busy" >&2
      return 1
    fi
    rm -f "$lock" "${lock}.pid"
  fi
  if ! mkdir "$lock" 2>/dev/null; then
    if frp_lock_dir_held "$lock" || ! frp_lock_reclaim_dir "$lock" || ! mkdir "$lock" 2>/dev/null; then
      echo "$busy" >&2
      return 1
    fi
  fi
  printf '%s\n' "$$" >"$lock/pid"
  chmod 700 "$lock" 2>/dev/null || true
}

frp_release_client_lock() {
  local lock owner
  lock="$(frp_client_lock_dir)"
  if [[ -n "${FRP_CLIENT_LOCK_FD:-}" ]]; then
    # Drop the owner marker while still owning the lock, then unlock. The
    # lock file itself stays: it is the stable inode every contender locks.
    rm -f "${lock}.pid"
    flock -u "$FRP_CLIENT_LOCK_FD" 2>/dev/null || true
    exec {FRP_CLIENT_LOCK_FD}>&- 2>/dev/null || true
    unset FRP_CLIENT_LOCK_FD
    return 0
  fi
  if [[ -d "$lock" ]]; then
    owner="$(tr -d '\n' 2>/dev/null <"$lock/pid" || true)"
    if [[ -z "$owner" || "$owner" == "$$" ]]; then
      rm -rf "$lock"
    fi
  fi
}

frp_sha256_file() {
  python3 - "$1" <<'PY'
import hashlib, sys
from pathlib import Path
p = Path(sys.argv[1])
if not p.is_file():
    sys.stdout.write('')
else:
    sys.stdout.write(hashlib.sha256(p.read_bytes()).hexdigest())
PY
}

# Validate the journal before any recovery, replacement or removal. Do not
# interpret an unknown schema as an empty/finished transaction.
frp_pending_validate() {
  local path
  path="$(frp_client_pending_path)" || return 1
  [[ -e "$path" || -L "$path" ]] || return 0
  python3 - "$path" <<'PYPENDING'
import json, os, stat, sys
from pathlib import Path
p = Path(sys.argv[1])
try:
    st = p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_size > 65536 or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise ValueError("unsafe journal")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("not an object")
    if type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        raise ValueError("unsupported schema")
    phase = data.get("phase")
    outcomes = {"prepare": "pending", "server_mutation": "ok", "local_commit": "ok"}
    if not isinstance(phase, str) or phase not in outcomes or data.get("server_mutation") != outcomes[phase]:
        raise ValueError("unsupported phase or outcome")
    op = data.get("operation_id")
    if not isinstance(op, str) or not op or len(op) > 128:
        raise ValueError("invalid operation id")
    ids = data.get("service_ids", [])
    if not isinstance(ids, list) or any(not isinstance(item, str) for item in ids):
        raise ValueError("invalid service ids")
    for key in ("prior_state_sha256", "candidate_state_sha256", "started_at"):
        if key in data and not isinstance(data[key], str):
            raise ValueError("invalid field")
    if "prior_authority_sha256" in data and (
            not isinstance(data["prior_authority_sha256"], str)
            or len(data["prior_authority_sha256"]) != 64
            or any(ch not in "0123456789abcdef" for ch in data["prior_authority_sha256"])):
        raise ValueError("invalid prior authority digest")
except (OSError, ValueError, TypeError) as exc:
    raise SystemExit("ERROR: RECOVERY_REQUIRED: JOURNAL_SCHEMA_UNSUPPORTED: preserve apply-pending.json; " + str(exc))
PYPENDING
}

# Automatic recovery for an apply-pending journal written by an older release.
# Such a journal carries no original candidate and no intent digest, so the
# authenticated Apply recovery can never resume it. The only state that local
# evidence proves complete is: Server mutation acknowledged, local commit phase,
# and client-state.json already byte-identical to the recorded candidate. The
# journal is then purely redundant and is removed. Every other state (including
# any journal that carries its own intent) is left untouched and fail closed.
# The caller holds the Agent management lock. Prints exactly one status line.
frp_pending_recover_legacy() {
  local path state verdict
  path="$(frp_client_pending_path)" || return 1
  state="$(frp_client_state_path)"
  if [[ ! -e "$path" && ! -L "$path" ]]; then
    echo "PENDING_JOURNAL_NONE"
    return 0
  fi
  frp_pending_validate || return 1
  verdict="$(python3 - "$path" "$state" <<'PYLEGACY'
import hashlib, json, re, sys
from pathlib import Path
try:
    marker = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    if "intent_sha256" in marker or "original_candidate" in marker:
        print("NOT_LEGACY")
        raise SystemExit(0)
    if marker.get("phase") != "local_commit" or marker.get("server_mutation") != "ok":
        print("PRESERVE:phase_" + str(marker.get("phase")))
        raise SystemExit(0)
    candidate = marker.get("candidate_state_sha256")
    if not isinstance(candidate, str) or not re.fullmatch(r"[0-9a-f]{64}", candidate):
        print("PRESERVE:candidate_digest_unverifiable")
        raise SystemExit(0)
    if marker.get("prior_state_sha256") == candidate:
        # The state file is written last. When the candidate equals the prior
        # state, a matching digest proves nothing about the earlier steps.
        print("PRESERVE:no_state_change")
        raise SystemExit(0)
    state = Path(sys.argv[2])
    if not state.is_file():
        print("PRESERVE:local_state_missing")
        raise SystemExit(0)
    current = hashlib.sha256(state.read_bytes()).hexdigest()
    print("RECOVER" if current == candidate else "PRESERVE:local_state_not_at_candidate")
except (OSError, ValueError, TypeError, AttributeError):
    print("PRESERVE:unreadable")
PYLEGACY
)" || verdict="PRESERVE:evaluation_failed"
  case "$verdict" in
    RECOVER)
      frp_pending_clear || return 1
      echo "PENDING_JOURNAL_RECOVERED=LEGACY_LOCAL_COMMIT"
      ;;
    NOT_LEGACY)
      echo "PENDING_JOURNAL_NOT_LEGACY"
      ;;
    *)
      echo "PENDING_JOURNAL_PRESERVED=${verdict#PRESERVE:}"
      ;;
  esac
  return 0
}

frp_pending_resume() {
  frp_pending_validate || return 1
  local marker
  marker="$(frp_client_pending_path)"
  [[ -f "$marker" ]] || return 0
  python3 - "$marker" "$1" "$2" <<'PYRESUME'
import hashlib, json, re, sys
from pathlib import Path
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def intent(p):
    data = json.loads(p.read_text(encoding="utf-8"))
    for key in ("frp_server", "frp_server_port", "frp_transport", "public_hostname"):
        data.pop(key, None)
    for rec in data["services"].values():
        rec.pop("remote_port", None)
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
try:
    marker, current, candidate = map(Path, sys.argv[1:])
    m = json.loads(marker.read_text(encoding="utf-8"))
    if not re.fullmatch(r"[0-9a-f]{32}", m["operation_id"]):
        raise ValueError("legacy or invalid operation ID")
    if not m.get("intent_sha256") or intent(candidate) != m["intent_sha256"]:
        raise ValueError("candidate does not match original Apply intent")
    ports = m.get("expected_ports")
    if not isinstance(ports, dict) or any(type(v) is not int or not 1 <= v <= 65535 for v in ports.values()):
        raise ValueError("missing or invalid original reservation evidence")
    candidate_data = json.loads(candidate.read_text(encoding="utf-8"))
    for sid, rec in candidate_data["services"].items():
        port = rec.get("remote_port")
        if sid in ports and port is not None and port != ports[sid]:
            raise ValueError("candidate changes a reserved public port")
        if rec.get("enabled", True) is False and sid in ports and port != ports[sid]:
            raise ValueError("disabled reservation differs")
        if rec.get("enabled", True) is False and sid not in ports and port is not None:
            raise ValueError("unverified disabled reservation")
    allowed = {m["prior_state_sha256"]}
    if m["phase"] == "local_commit":
        allowed.add(m["candidate_state_sha256"])
    if digest(current) not in allowed:
        raise ValueError("local state changed since Apply")
    print(m["operation_id"], m["phase"])
except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
    raise SystemExit("ERROR: RECOVERY_REQUIRED: preserve pending Apply; " + str(exc))
PYRESUME
}

# Restore only the original non-secret candidate from a validated journal.
# The caller holds the Agent management lock and owns the private output file.
frp_pending_extract_candidate() {
  frp_pending_validate || return 1
  python3 - "$(frp_client_pending_path)" "$1" <<'PYEXTRACT'
import hashlib, json, sys
from pathlib import Path
try:
    marker = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    original = marker["original_candidate"]
    if not isinstance(original, dict):
        raise ValueError("missing original candidate")
    raw = json.dumps(original, sort_keys=True, separators=(",", ":")).encode()
    if hashlib.sha256(raw).hexdigest() != marker["original_candidate_sha256"]:
        raise ValueError("original candidate digest mismatch")
    Path(sys.argv[2]).write_text(json.dumps(original, indent=2, sort_keys=True)+"\n", encoding="utf-8")
except (OSError, ValueError, KeyError, TypeError) as exc:
    raise SystemExit("ERROR: RECOVERY_REQUIRED: original candidate unavailable; preserve journal: " + str(exc))
PYEXTRACT
  local rc=$?
  [[ "$rc" == 0 ]] || return "$rc"
  frp_state_has_secrets "$1" || return 1
}

frp_pending_write() {
  local phase="$1" op_id="$2" server_outcome="${3:-pending}"
  local dest current candidate receipt="${4:-}" prior_authority_sha256="${5:-}"
  frp_pending_validate || return 1
  dest="$(frp_client_pending_path)"
  current="$(frp_client_state_path)"
  candidate="${CANDIDATE_FILE:-}"
  if [[ -n "$candidate" && -f "$candidate" ]]; then
    frp_state_has_secrets "$candidate" || return 1
  fi
  python3 - "$dest" "$phase" "$op_id" "$server_outcome" "$current" "$candidate" "$receipt" "$prior_authority_sha256" <<'PY'
import json, os, sys, tempfile, time
from pathlib import Path
dest = Path(sys.argv[1])
phase, op_id, server_outcome = sys.argv[2:5]
current, candidate = Path(sys.argv[5]), Path(sys.argv[6]) if sys.argv[6] else None
prior_authority_sha256 = sys.argv[8]
outcomes = {"prepare": "pending", "server_mutation": "ok", "local_commit": "ok"}
if phase not in outcomes or server_outcome != outcomes[phase] or not op_id or len(op_id) > 128:
    raise SystemExit("ERROR: RECOVERY_REQUIRED: invalid pending Apply transition")
if dest.exists():
    prior = json.loads(dest.read_text(encoding="utf-8"))
    transitions = {"prepare": ("prepare", "server_mutation"),
                   "server_mutation": ("server_mutation", "local_commit"),
                   "local_commit": ("local_commit",)}
    if prior["operation_id"] != op_id or phase not in transitions[prior["phase"]]:
        raise SystemExit("ERROR: RECOVERY_REQUIRED: pending Apply belongs to a different operation or phase")

def sha(path):
    if not path or not path.is_file():
        return ''
    import hashlib
    return hashlib.sha256(path.read_bytes()).hexdigest()

intent_sha256 = ''
service_ids = []
if candidate and candidate.is_file():
    try:
        data = json.loads(candidate.read_text(encoding='utf-8'))
        service_ids = sorted((data.get('services') or {}).keys())
        for key in ('frp_server', 'frp_server_port', 'frp_transport', 'public_hostname'):
            data.pop(key, None)
        for rec in data['services'].values():
            rec.pop('remote_port', None)
        import hashlib
        intent_sha256 = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    except Exception:
        service_ids = []
if dest.exists() and prior.get('intent_sha256') and prior['intent_sha256'] != intent_sha256:
    raise SystemExit('ERROR: RECOVERY_REQUIRED: Apply intent changed during transaction')
expected_ports = {}
if dest.exists():
    expected_ports = prior.get('expected_ports', {})
elif current.is_file():
    for sid, rec in json.loads(current.read_text(encoding='utf-8'))['services'].items():
        port = rec.get('remote_port')
        if port is not None:
            if type(port) is not int or not 1 <= port <= 65535:
                raise SystemExit('ERROR: invalid original reservation')
            expected_ports[sid] = port
if phase == 'server_mutation' and sys.argv[7]:
    allocations = json.loads(Path(sys.argv[7]).read_text(encoding='utf-8'))
    seen = set()
    for rec in allocations:
        sid, port = rec['id'], rec['remote_port']
        if sid in seen or type(port) is not int or not 1 <= port <= 65535:
            raise SystemExit('ERROR: invalid acknowledged reservation')
        seen.add(sid)
        if sid in expected_ports and expected_ports[sid] != port:
            raise SystemExit('ERROR: RECOVERY_REQUIRED: Server reservation changed during Apply')
        expected_ports[sid] = port
if phase == 'local_commit' and candidate and candidate.is_file():
    for sid, rec in json.loads(candidate.read_text(encoding='utf-8'))['services'].items():
        port = rec.get('remote_port')
        if port is None:
            continue
        if type(port) is not int or not 1 <= port <= 65535:
            raise SystemExit('ERROR: invalid acknowledged reservation')
        if sid in expected_ports and expected_ports[sid] != port:
            raise SystemExit('ERROR: RECOVERY_REQUIRED: Server reservation changed during Apply')
        expected_ports[sid] = port
marker = {
    'schema_version': 1,
    'operation_id': op_id,
    'expected_ports': expected_ports,
    'phase': phase,
    'server_mutation': server_outcome,
    'started_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    'service_ids': service_ids,
    'prior_state_sha256': prior['prior_state_sha256'] if dest.exists() else sha(current),
    'candidate_state_sha256': sha(candidate) if candidate else '',
    'intent_sha256': intent_sha256,
}
if prior_authority_sha256:
    import re
    if not re.fullmatch(r'[0-9a-f]{64}', prior_authority_sha256):
        raise SystemExit('ERROR: RECOVERY_REQUIRED: invalid prior Server authority digest')
    marker['prior_authority_sha256'] = prior_authority_sha256
elif dest.exists() and prior.get('prior_authority_sha256'):
    marker['prior_authority_sha256'] = prior['prior_authority_sha256']
# The immutable snapshot is part of the same durable journal write, not a
# temporary session file. Legacy journals remain readable, never fabricated.
if dest.exists():
    if 'original_candidate' in prior:
        marker['original_candidate'] = prior['original_candidate']
        marker['original_candidate_sha256'] = prior['original_candidate_sha256']
elif phase == 'prepare' and candidate and candidate.is_file():
    import hashlib
    original = json.loads(candidate.read_text(encoding='utf-8'))
    marker['original_candidate'] = original
    marker['original_candidate_sha256'] = hashlib.sha256(
        json.dumps(original, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
if len((json.dumps(marker, indent=2, sort_keys=True)+'\n').encode('utf-8')) > 65536:
    raise SystemExit('ERROR: RECOVERY_REQUIRED: pending Apply exceeds journal size limit')
dest.parent.mkdir(parents=True, exist_ok=True)
fd, tmp = tempfile.mkstemp(prefix=dest.name + '.', suffix='.tmp', dir=str(dest.parent))
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        json.dump(marker, fh, indent=2, sort_keys=True)
        fh.write('\n')
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, dest)
    fd = os.open(dest.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        try:
            os.fsync(fd)
        except OSError:
            pass
    finally:
        os.close(fd)
finally:
    if os.path.exists(tmp):
        try:
            os.unlink(tmp)
        except OSError:
            pass
PY
}

frp_pending_clear() {
  frp_pending_validate || return 1
  rm -f "$(frp_client_pending_path)"
}

frp_latest_backup_dir() {
  python3 - "$(frp_client_backup_dir)" <<'PY'
import sys
from pathlib import Path
root = Path(sys.argv[1])
if not root.is_dir():
    raise SystemExit(0)
dirs = sorted([p for p in root.iterdir() if p.is_dir()], key=lambda p: p.name)
if not dirs:
    raise SystemExit(0)
sys.stdout.write(str(dirs[-1]))
PY
}

frp_token_from_toml_file() {
  python3 - "$1" <<'PY'
import re, sys
from pathlib import Path
path = Path(sys.argv[1])
if not path.is_file():
    raise SystemExit(1)
text = path.read_text(encoding='utf-8')
for line in text.splitlines():
    m = re.match(r'^\s*auth\.token\s*=\s*"(.*)"\s*$', line)
    if m:
        sys.stdout.write(m.group(1))
        raise SystemExit(0)
raise SystemExit(1)
PY
}

frp_regenerate_access_from_state() {
  local state server
  if [[ "${FRP_CLIENT_HOOK_ACCESS_REGEN:-}" == "1" ]]; then
    echo "ERROR: simulated access-info regeneration failure" >&2
    return 1
  fi
  state="$(frp_client_state_path)"
  [[ -f "$state" ]] || return 1
  frp_load_client_state "$state" || return 1
  server="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("frp_server",""))' "$state")"
  render_access_info "$(frp_client_access_path)" "$server" "$state"
}

frp_regenerate_toml_from_state() {
  local state token server port host_id enabled_list
  if [[ "${FRP_CLIENT_HOOK_TOML_REGEN:-}" == "1" ]]; then
    echo "ERROR: simulated TOML regeneration failure" >&2
    return 1
  fi
  state="$(frp_client_state_path)"
  [[ -f "$state" ]] || return 1
  frp_load_client_state "$state" || return 1
  token="$1"
  [[ -n "$token" ]] || return 1
  server="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8"))["frp_server"])' "$state")"
  port="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8"))["frp_server_port"])' "$state")"
  host_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8"))["host_id"])' "$state")"
  transport="$(python3 -c 'import json,sys; print((json.load(open(sys.argv[1],encoding="utf-8")).get("frp_transport") or "tcp"))' "$state")"
  enabled_list="$(mktemp)"
  frp_enabled_services_list "$state" >"$enabled_list"
  if ! render_frpc_toml "$(frp_client_toml_path)" "$server" "$port" "$token" "$host_id" "$enabled_list" "$transport"; then
    rm -f "$enabled_list"
    return 1
  fi
  rm -f "$enabled_list"
  return 0
}

frp_artifacts_consistent() {
  python3 - "$(frp_client_state_path)" "$(frp_client_toml_path)" "$(frp_client_access_path)" <<'PY'
import json, re, sys
from pathlib import Path
state_p, toml_p, access_p = (Path(a) for a in sys.argv[1:4])
if not state_p.is_file():
    raise SystemExit(2)
try:
    data = json.loads(state_p.read_text(encoding='utf-8'))
except Exception:
    raise SystemExit(2)
if not isinstance(data, dict) or type(data.get('schema_version')) is not int or data.get('schema_version') != 1:
    raise SystemExit(2)
services = data.get('services') or {}
if not isinstance(services, dict):
    raise SystemExit(2)
toml_text = toml_p.read_text(encoding='utf-8') if toml_p.is_file() else ''
missing_toml = not toml_p.is_file()
missing_access = not access_p.is_file()
enabled = []
for sid, rec in services.items():
    if rec.get('enabled', True) is False:
        continue
    enabled.append(str(rec.get('id') or sid))
missing_proxy = False
for sid in enabled:
    if f'-{sid}"' not in toml_text and f'-{sid}' not in toml_text:
        missing_proxy = True
        break
if missing_toml or missing_access or missing_proxy:
    raise SystemExit(1)
raise SystemExit(0)
PY
}

frp_lifecycle_recover() {
  local state toml access pending backup token rc=0
  state="$(frp_client_state_path)"
  toml="$(frp_client_toml_path)"
  access="$(frp_client_access_path)"
  pending="$(frp_client_pending_path)"
  frp_pending_validate || return 1
  if [[ -f "$pending" ]]; then
    echo "ERROR: RECOVERY_REQUIRED: interrupted Apply requires authenticated Server recovery; preserve the journal." >&2
    frp_emit_failure_class RECOVERY_REQUIRED
    return 2
  fi
  if [[ ! -f "$state" ]]; then
    return 0
  fi
  if ! frp_load_client_state "$state" 2>/dev/null; then
    echo "ERROR: client-state.json is unreadable." >&2
    frp_emit_failure_class REGISTRY_INVALID
    return 1
  fi
  if [[ ! -f "$access" ]]; then
    if frp_regenerate_access_from_state; then
      echo "Regenerated missing access-info.txt from local Agent state."
    else
      echo "ERROR: access-info.txt is missing and could not be regenerated." >&2
      frp_emit_failure_class RECOVERY_REQUIRED
      return 2
    fi
  fi
  if [[ ! -f "$toml" ]]; then
    token=""
    backup="$(frp_latest_backup_dir || true)"
    if [[ -n "$backup" && -f "$backup/frpc.toml" ]]; then
      token="$(frp_token_from_toml_file "$backup/frpc.toml" || true)"
    fi
    if [[ -z "$token" ]]; then
      echo "ERROR: frpc.toml is missing and the FRP token is not available from backups." >&2
      echo "RECOVERY_REQUIRED: restore frpc.toml from backup or re-enroll this Agent." >&2
      frp_emit_failure_class RECOVERY_REQUIRED
      return 2
    fi
    if frp_regenerate_toml_from_state "$token"; then
      echo "Regenerated missing frpc.toml from local Agent state."
    else
      echo "ERROR: frpc.toml is missing and could not be regenerated." >&2
      frp_emit_failure_class RECOVERY_REQUIRED
      return 2
    fi
  fi
  if ! frp_artifacts_consistent; then
    token="$(frp_read_existing_token 2>/dev/null || true)"
    if [[ -z "$token" ]]; then
      backup="$(frp_latest_backup_dir || true)"
      if [[ -n "$backup" && -f "$backup/frpc.toml" ]]; then
        token="$(frp_token_from_toml_file "$backup/frpc.toml" || true)"
      fi
    fi
    if [[ -n "$token" ]] && frp_regenerate_toml_from_state "$token" && frp_regenerate_access_from_state; then
      echo "Repaired local runtime artifacts from client-state.json."
    else
      echo "ERROR: local Agent artifacts are inconsistent." >&2
      frp_emit_failure_class RECOVERY_REQUIRED
      return 2
    fi
  fi
  return 0
}

frp_lifecycle_report() {
  local pending
  pending="$(frp_client_pending_path)"
  if [[ -f "$pending" ]]; then
    echo "Lifecycle        : RECOVERY_REQUIRED"
    python3 - "$pending" <<'PY'
import json, sys
from pathlib import Path
try:
    data = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
except Exception:
    raise SystemExit(0)
phase = data.get('phase') or 'unknown'
op = data.get('operation_id') or ''
print(f"Pending apply    : phase={phase} operation_id={op}")
PY
    return 0
  fi
  if frp_artifacts_consistent; then
    echo "Lifecycle        : consistent"
  else
    echo "Lifecycle        : RECOVERY_REQUIRED"
  fi
}

frp_client_verify_config() {
  local cfg="$1"
  frp_client_hook_log verify
  if [[ "${FRP_CLIENT_HOOK_VERIFY_FAIL:-}" == "1" ]]; then
    echo "ERROR: simulated frpc verify failure" >&2
    return 1
  fi
  local frpc_bin
  frpc_bin="$(frp_client_path /usr/local/bin/frpc)"
  if [[ -x "$frpc_bin" ]]; then
    "$frpc_bin" verify -c "$cfg"
  elif command -v frpc >/dev/null 2>&1; then
    frpc verify -c "$cfg"
  else
    echo "ERROR: frpc is not available to verify the generated config" >&2
    return 1
  fi
}

frp_client_stop() {
  # Fail-closed management-only transition: stop/disable must succeed and be
  # verified. Callers (apply / reconcile) must not report success if the
  # previous frpc generation may still be running after zero enabled services.
  frp_client_hook_log stop
  if [[ "${FRP_CLIENT_HOOK_STOP_FAIL:-}" == "1" ]]; then
    FRP_CLIENT_HOOK_STOP_FAIL=0
    echo "ERROR: simulated client stop failure" >&2
    frp_emit_failure_class FRPC_STOP_FAILED 2>/dev/null || true
    return 1
  fi
  if [[ "${FRP_SKIP_SYSTEMD:-}" == "1" || -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    mkdir -p "$(dirname "$(frp_client_path /var/lib/drlink/update-actions.log)")"
    echo "stop drlink-client" >>"$(frp_client_path /var/lib/drlink/update-actions.log)"
    return 0
  fi
  if frp_is_darwin; then
    if ! frp_macos_launchd_stop; then
      frp_emit_failure_class FRPC_STOP_FAILED 2>/dev/null || true
      return 1
    fi
    return 0
  fi

  # Disable autostart first so a failed stop cannot leave a unit that will
  # come back on reboot while local state already says management-only.
  if ! systemctl disable drlink-client >/dev/null 2>&1; then
    # Already disabled is OK; anything else is a failure unless unit absent.
    if systemctl cat drlink-client >/dev/null 2>&1; then
      local en
      en="$(systemctl is-enabled drlink-client 2>/dev/null || true)"
      case "$en" in
        disabled|static|masked|indirect) ;;
        *)
          echo "ERROR: failed to disable drlink-client autostart (state=$en)." >&2
          frp_emit_failure_class FRPC_STOP_FAILED 2>/dev/null || true
          return 1
          ;;
      esac
    fi
  fi
  if ! systemctl stop drlink-client >/dev/null 2>&1; then
    # If already inactive, stop may return non-zero on some systemd versions.
    if [[ "$(systemctl is-active drlink-client 2>/dev/null || true)" != "inactive" ]]; then
      echo "ERROR: failed to stop drlink-client." >&2
      frp_emit_failure_class FRPC_STOP_FAILED 2>/dev/null || true
      return 1
    fi
  fi
  # Verify inactive and no product-owned frpc remains under the unit.
  local i state
  for i in 1 2 3 4 5 6 7 8 9 10; do
    state="$(systemctl is-active drlink-client 2>/dev/null || true)"
    [[ "$state" == "inactive" || "$state" == "failed" || "$state" == "dead" ]] && break
    sleep 0.2
  done
  state="$(systemctl is-active drlink-client 2>/dev/null || true)"
  if [[ "$state" != "inactive" && "$state" != "failed" && "$state" != "dead" ]]; then
    echo "ERROR: drlink-client is still active after stop (state=$state)." >&2
    frp_emit_failure_class FRPC_STOP_FAILED 2>/dev/null || true
    return 1
  fi
  local mainpid
  mainpid="$(systemctl show -p MainPID --value drlink-client 2>/dev/null || true)"
  if [[ -n "$mainpid" && "$mainpid" != "0" ]]; then
    echo "ERROR: drlink-client MainPID=$mainpid remains after stop." >&2
    frp_emit_failure_class FRPC_STOP_FAILED 2>/dev/null || true
    return 1
  fi
  return 0
}

frp_client_install_lifecycle_unit() {
  local source="${1:-}" dest src
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    frp_macos_lifecycle_install
    return $?
  fi
  dest="$(frp_client_path /etc/systemd/system/drlink-lifecycle.service)"
  mkdir -p "$(dirname "$dest")"
  src=""
  if [[ -n "$source" && -f "$source/client/drlink-lifecycle.service" ]]; then
    src="$source/client/drlink-lifecycle.service"
  elif [[ -n "${_FRP_INSTALL_CLIENT_DIR:-}" && -f "${_FRP_INSTALL_CLIENT_DIR}/client/drlink-lifecycle.service" ]]; then
    src="${_FRP_INSTALL_CLIENT_DIR}/client/drlink-lifecycle.service"
  fi
  [[ -n "$src" ]] || { echo "ERROR: missing drlink-lifecycle.service" >&2; return 1; }
  if declare -F frp_write_compatible_systemd_unit >/dev/null 2>&1; then
    frp_write_compatible_systemd_unit "$src" "$dest"
  else
    install -m 0644 "$src" "$dest"
  fi
}

# Accounts of the Agent services that run without root, and the unit of the
# connection for services published by hostname. The Agent starts that unit
# itself when its Server publishes such a service.
frp_client_prepare_unprivileged() {
  local source="${1:-}" dest
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    return 0
  fi
  [[ -n "$source" ]] || source="${_FRP_INSTALL_CLIENT_DIR:-}"
  dest="$(frp_client_path /etc/systemd/system/drlink-web-client.service)"
  mkdir -p "$(dirname "$dest")"
  frp_write_compatible_systemd_unit "$source/client/drlink-web-client.service" "$dest" || return 1
  if [[ -z "${FRP_CLIENT_TEST_ROOT:-}" && "$EUID" -eq 0 ]]; then
    python3 "$source/lib/frp_service_accounts.py" ensure agent || return 1
  fi
}

frp_client_install_ai_agent_unit() {
  local source="${1:-}"
  local dest src
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    return 0
  fi
  dest="$(frp_client_path /etc/systemd/system/drlink-ai-agent.service)"
  mkdir -p "$(dirname "$dest")"
  src=""
  if [[ -n "$source" && -f "$source/client/drlink-ai-agent.service" ]]; then
    src="$source/client/drlink-ai-agent.service"
  elif [[ -n "${_FRP_INSTALL_CLIENT_DIR:-}" && -f "${_FRP_INSTALL_CLIENT_DIR}/client/drlink-ai-agent.service" ]]; then
    src="${_FRP_INSTALL_CLIENT_DIR}/client/drlink-ai-agent.service"
  fi
  if [[ -n "$src" ]]; then
    if declare -F frp_write_compatible_systemd_unit >/dev/null 2>&1; then
      frp_write_compatible_systemd_unit "$src" "$dest" || return 1
    else
      install -m 0644 "$src" "$dest" || return 1
    fi
    return 0
  fi
  cat >"$dest" <<'EOF'
[Unit]
Description=Data Relay Link AI Agent Worker
After=network-online.target drlink-client.service
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
WatchdogSec=6s
TimeoutStartSec=30s
TimeoutStopSec=2s
LimitCORE=0
ExecStart=/usr/bin/python3 /usr/local/lib/drlink/drlink_ai_agent.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$dest" || return 1
  return 0
}

frp_client_ai_agent_systemd_skipped() {
  [[ "${FRP_SKIP_SYSTEMD:-}" == "1" ]]
}

frp_client_systemctl() {
  local ctl log
  if frp_client_ai_agent_systemd_skipped; then
    return 0
  fi
  ctl="${FRP_SYSTEMCTL_BIN:-}"
  if [[ -z "$ctl" && -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    log="$(frp_client_path /var/lib/drlink/ai-agent-systemd.actions)"
    mkdir -p "$(dirname "$log")"
    printf '%s\n' "$*" >>"$log"
    return 0
  fi
  if [[ -z "$ctl" ]]; then
    ctl="systemctl"
  fi
  "$ctl" "$@" >/dev/null
}

frp_client_unit_file_needs_converge() {
  local source="${1:-}" unit="${2:-}" live src rendered same=0
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    return 1
  fi
  src=""
  if [[ -n "$source" && -n "$unit" && -f "$source/client/$unit" ]]; then
    src="$source/client/$unit"
  fi
  [[ -n "$src" ]] || return 1
  live="$(frp_client_path "/etc/systemd/system/${unit}")"
  [[ -f "$live" ]] || return 0
  rendered="$(mktemp)"
  if ! frp_write_compatible_systemd_unit "$src" "$rendered"; then
    rm -f "$rendered"
    return 0
  fi
  [[ "$(frp_client_digest "$live")" == "$(frp_client_digest "$rendered")" ]] && same=1
  rm -f "$rendered"
  [[ "$same" == 1 ]] && return 1
  return 0
}

frp_client_systemd_state_queryable() {
  if frp_client_ai_agent_systemd_skipped; then
    return 1
  fi
  if [[ -n "${FRP_SYSTEMCTL_BIN:-}" ]]; then
    return 0
  fi
  if [[ -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    return 1
  fi
  return 0
}

frp_client_ai_agent_service_needs_converge() {
  local ctl enabled active
  if ! frp_client_systemd_state_queryable; then
    return 1
  fi
  [[ -f "$(frp_client_path /etc/systemd/system/drlink-ai-agent.service)" ]] || return 1
  ctl="${FRP_SYSTEMCTL_BIN:-systemctl}"
  enabled="$("$ctl" is-enabled drlink-ai-agent 2>/dev/null || true)"
  active="$("$ctl" is-active drlink-ai-agent 2>/dev/null || true)"
  case "$enabled" in
    enabled|static|indirect|alias) ;;
    *) return 0 ;;
  esac
  [[ "$active" == "active" ]] || return 0
  return 1
}

frp_client_ai_agent_unit_needs_converge() {
  local source="${1:-}"
  frp_client_unit_file_needs_converge "$source" "drlink-ai-agent.service" && return 0
  frp_client_ai_agent_service_needs_converge && return 0
  return 1
}

frp_client_lifecycle_unit_needs_converge() {
  local source="${1:-}" ctl enabled active
  frp_client_unit_file_needs_converge "$source" "drlink-lifecycle.service" && return 0
  if ! frp_client_systemd_state_queryable; then
    return 1
  fi
  [[ -f "$(frp_client_path /etc/systemd/system/drlink-lifecycle.service)" ]] || return 0
  ctl="${FRP_SYSTEMCTL_BIN:-systemctl}"
  enabled="$("$ctl" is-enabled drlink-lifecycle 2>/dev/null || true)"
  active="$("$ctl" is-active drlink-lifecycle 2>/dev/null || true)"
  case "$enabled" in enabled|static|indirect|alias) ;; *) return 0 ;; esac
  [[ "$active" == "active" ]] || return 0
  return 1
}

frp_client_macos_lifecycle_needs_converge() {
  if ! { declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; }; then
    return 1
  fi
  [[ -f "$(frp_client_path /etc/systemd/system/drlink-lifecycle.service)" ]] || return 0
  return 1
}

frp_client_linux_units_need_converge() {
  local source="${1:-}"
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    return 1
  fi
  frp_client_unit_file_needs_converge "$source" "drlink-client.service" && return 0
  frp_client_ai_agent_unit_needs_converge "$source" && return 0
  frp_client_lifecycle_unit_needs_converge "$source" && return 0
  return 1
}

frp_client_capture_linux_unit_state() {
  local dest="$1" mode="live" unit live presence enabled active ctl
  if frp_client_ai_agent_systemd_skipped; then
    mode="skipped"
  elif [[ -z "${FRP_SYSTEMCTL_BIN:-}" && -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    mode="recorded"
  fi
  {
    printf 'systemd=%s\n' "$mode"
    if ! { declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; }; then
      for unit in drlink-client drlink-ai-agent drlink-lifecycle; do
        live="$(frp_client_path "/etc/systemd/system/${unit}.service")"
        presence="absent"
        enabled="disabled"
        active="inactive"
        if [[ -f "$live" ]]; then
          presence="present"
          if [[ "$mode" == "live" ]]; then
            ctl="${FRP_SYSTEMCTL_BIN:-systemctl}"
            enabled="$("$ctl" is-enabled "$unit" 2>/dev/null || true)"
            active="$("$ctl" is-active "$unit" 2>/dev/null || true)"
            case "$enabled" in
              enabled|static|indirect|alias) enabled="enabled" ;;
              *) enabled="disabled" ;;
            esac
            [[ "$active" == "active" ]] || active="inactive"
          fi
        fi
        printf '%s %s %s %s\n' "$unit" "$presence" "$enabled" "$active"
      done
      live="$(frp_client_path /etc/systemd/system/frpc.service)"
      if frp_legacy_client_unit_is_product_owned "$live"; then
        install -m 0644 "$live" "${dest}/legacy-frpc.service"
        enabled="disabled"; active="inactive"
        if [[ "$mode" == "live" ]]; then
          ctl="${FRP_SYSTEMCTL_BIN:-systemctl}"
          enabled="$("$ctl" is-enabled frpc.service 2>/dev/null || true)"
          active="$("$ctl" is-active frpc.service 2>/dev/null || true)"
          [[ "$enabled" == "enabled" ]] || enabled="disabled"
          [[ "$active" == "active" ]] || active="inactive"
        fi
        printf 'frpc present %s %s\n' "$enabled" "$active"
      fi
    fi
  } >"${dest}/linux-systemd.state"
}

frp_client_capture_ai_agent_service_state() {
  local dest="$1" live
  frp_client_capture_linux_unit_state "$dest"
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    live="$(frp_client_path /etc/systemd/system/drlink-lifecycle.service)"
    if [[ -f "$live" ]]; then
      install -m 0644 "$live" "${dest}/macos-lifecycle.plist"
      printf '%s\n' present >"${dest}/macos-lifecycle.state"
    else
      printf '%s\n' absent >"${dest}/macos-lifecycle.state"
    fi
  fi
}

# Exit 0 when every connection of the running Agent service is up now.
frp_client_connection_ready() {
  if frp_client_ai_agent_systemd_skipped; then
    return 1
  fi
  python3 - "$(frp_client_lib_dir)" "$(frp_client_toml_path)" <<'PY' >/dev/null 2>&1
import subprocess, sys
sys.path.insert(0, sys.argv[1])
from drlink_frpc_supervisor import live_status
shown = subprocess.check_output(["systemctl", "show", "drlink-client", "-p", "InvocationID"], timeout=10)
sys.exit(0 if live_status(sys.argv[2], shown.decode().strip().partition("=")[2]) else 1)
PY
}

frp_client_wait_connection_ready() {
  local deadline=$((SECONDS + $1))
  until frp_client_connection_ready; do
    (( SECONDS < deadline )) || return 1
    sleep 1
  done
}

frp_client_activate_linux_runtime_units() {
  local restart_client="${1:-0}"
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    return 0
  fi
  if frp_client_ai_agent_systemd_skipped; then
    return 0
  fi
  frp_client_systemctl daemon-reload || return 1
  if [[ "$restart_client" == "1" ]]; then
    frp_retire_legacy_client_unit || return 1
  fi
  # Connectivity lifecycle is a required product signal and must not depend on
  # AI worker health. Start it first and fail closed if it cannot run.
  frp_client_activate_lifecycle_unit || return 1
  frp_client_activate_ai_agent_unit || return 1
  if [[ "$restart_client" == "1" ]] && frp_client_is_paused; then
    echo "This Agent stays paused. The new version starts with: sudo drlink system resume"
  elif [[ "$restart_client" == "1" ]]; then
    frp_client_systemctl enable drlink-client || return 1
    frp_client_systemctl restart drlink-client || return 1
    _frp_client_relay_restarted=1
  fi
  return 0
}

frp_client_activate_ai_agent_unit() {
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    return 0
  fi
  if frp_client_ai_agent_systemd_skipped; then
    return 0
  fi
  frp_client_systemctl daemon-reload || return 1
  frp_client_systemctl enable drlink-ai-agent || return 1
  frp_client_systemctl restart drlink-ai-agent || return 1
  return 0
}

frp_client_activate_lifecycle_unit() {
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    frp_macos_lifecycle_set_enabled enable || return 1
    frp_macos_lifecycle_bootstrap || return 1
    return 0
  fi
  if frp_client_ai_agent_systemd_skipped; then
    return 0
  fi
  frp_client_systemctl daemon-reload || return 1
  frp_client_systemctl enable drlink-lifecycle || return 1
  frp_client_systemctl restart drlink-lifecycle || return 1
  return 0
}

frp_client_systemctl_query() {
  frp_client_systemd_state_queryable || return 1
  "${FRP_SYSTEMCTL_BIN:-systemctl}" "$@"
}

frp_client_restore_one_linux_unit() {
  local unit="$1" presence="$2" enabled="$3" active="$4"
  if [[ "$presence" != "present" && "$(frp_client_systemctl_query show "$unit" -p LoadState --value 2>/dev/null)" == "not-found" ]]; then
    # A snapshot-absent, unloaded unit already has its desired state. ENOENT
    # from disable/stop is not failed rollback. A lingering process still
    # requires a successful stop followed by an inactive-state observation.
    local actual
    actual="$(frp_client_systemctl_query is-active "$unit" 2>/dev/null || true)"
    case "$actual" in
      active|activating|deactivating|reloading)
        frp_client_systemctl stop "$unit" || return 1
        actual="$(frp_client_systemctl_query is-active "$unit" 2>/dev/null || true)"
        ;;
    esac
    case "$actual" in inactive|failed|unknown) return 0 ;; *) return 1 ;; esac
  fi
  if [[ "$presence" != "present" || "$enabled" != "enabled" ]]; then
    frp_client_systemctl disable "$unit" || return 1
  else
    frp_client_systemctl enable "$unit" || return 1
  fi
  if [[ "$presence" == "present" && "$active" == "active" ]]; then
    frp_client_systemctl restart "$unit" || return 1
  else
    frp_client_systemctl stop "$unit" || return 1
  fi
  return 0
}

frp_client_restore_linux_unit_state() {
  local backup="$1" state mode unit presence enabled active
  state="${backup}/linux-systemd.state"
  if [[ ! -f "$state" && -f "${backup}/ai-agent-systemd.state" ]]; then
    state="${backup}/ai-agent-systemd.state"
    [[ -f "$state" ]] || return 0
    if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
      return 0
    fi
    presence="$(awk -F= '$1=="presence"{print $2}' "$state")"
    enabled="$(awk -F= '$1=="enabled"{print $2}' "$state")"
    active="$(awk -F= '$1=="active"{print $2}' "$state")"
    mode="$(awk -F= '$1=="systemd"{print $2}' "$state")"
    [[ "$mode" == "skipped" ]] && return 0
    frp_client_systemctl daemon-reload || return 1
    frp_client_restore_one_linux_unit drlink-ai-agent "$presence" "$enabled" "$active"
    return $?
  fi
  [[ -f "$state" ]] || return 0
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    return 0
  fi
  mode="$(awk -F= '$1=="systemd"{print $2}' "$state")"
  [[ "$mode" == "skipped" ]] && return 0
  frp_client_systemctl daemon-reload || return 1
  while read -r unit presence enabled active; do
    if [[ "$unit" == "frpc" ]]; then
      frp_legacy_client_unit_is_product_owned "${backup}/legacy-frpc.service" || return 1
    else
      [[ "$unit" == "drlink-client" || "$unit" == "drlink-ai-agent" || "$unit" == "drlink-lifecycle" ]] || continue
    fi
    frp_client_restore_one_linux_unit "$unit" "$presence" "$enabled" "$active" || return 1
  done <"$state"
  return 0
}

frp_client_restore_ai_agent_service_state() {
  local backup="$1" state live
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    state="$(cat "${backup}/macos-lifecycle.state" 2>/dev/null || printf absent)"
    live="$(frp_client_path /etc/systemd/system/drlink-lifecycle.service)"
    # Test-root rollback must never touch the host launchd service namespace.
    # Restore exactly the staged plist state and leave runtime activation to
    # real-host paths only.
    if [[ -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
      if [[ "$state" == "present" && -f "${backup}/macos-lifecycle.plist" ]]; then
        install -m 0644 "${backup}/macos-lifecycle.plist" "$live" || return 1
      else
        rm -f "$live" || return 1
      fi
      return 0
    fi
    frp_macos_lifecycle_bootout || true
    if [[ "$state" == "present" && -f "${backup}/macos-lifecycle.plist" ]]; then
      install -m 0644 "${backup}/macos-lifecycle.plist" "$live" || return 1
      frp_macos_lifecycle_set_enabled enable || return 1
      frp_macos_lifecycle_bootstrap || return 1
    else
      rm -f "$live" || return 1
    fi
    return 0
  fi
  frp_client_restore_linux_unit_state "$backup"
}

frp_client_converge_lifecycle_unit() {
  local source="${1:-}"
  frp_client_prepare_unprivileged "$source" || return 1
  frp_client_install_lifecycle_unit "$source" || return 1
  frp_client_activate_lifecycle_unit || return 1
  return 0
}

frp_client_converge_ai_agent_unit() {
  local source="${1:-}"
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    # v2.4 has no durable macOS AI executor. Agent lifecycle is converged
    # independently by frp_client_converge_lifecycle_unit.
    return 0
  fi
  frp_client_install_ai_agent_unit "$source" || return 1
  frp_client_activate_ai_agent_unit || return 1
  return 0
}

frp_client_restart() {
  frp_client_hook_log restart
  if [[ "${FRP_CLIENT_HOOK_RESTART_FAIL:-}" == "1" ]]; then
    FRP_CLIENT_HOOK_RESTART_FAIL=0
    echo "ERROR: simulated service restart failure" >&2
    return 1
  fi
  # Capture generation boundary before restart so readiness waits never accept
  # stale success lines from the previous process generation (journal cursor on
  # Linux; inode+byte-offset logpos cursor on Darwin file logs).
  FRP_PROXY_WAIT_CURSOR="$(frp_client_journal_cursor 2>/dev/null || true)"
  export FRP_PROXY_WAIT_CURSOR
  if [[ "${FRP_SKIP_SYSTEMD:-}" == "1" || -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    return 0
  fi
  if frp_is_darwin; then
    frp_macos_launchd_set_enabled enable || return 1
    if frp_macos_launchd_running; then
      frp_macos_launchd_kickstart || return 1
    else
      frp_macos_launchd_bootstrap || return 1
    fi
  else
    # Upgrade/recovery restart must not leave historical frpc.service co-running.
    # Fail closed: do not start/restart the canonical unit if legacy stop fails.
    if declare -F frp_retire_legacy_client_unit >/dev/null 2>&1; then
      frp_retire_legacy_client_unit || return 1
    fi
    systemctl enable drlink-client >/dev/null && systemctl restart drlink-client
  fi
}

frp_client_supervisor_name() {
  if frp_is_darwin; then
    printf 'launchd'
  else
    printf 'systemd'
  fi
}

frp_client_autostart_enabled() {
  if [[ "${FRP_SKIP_SYSTEMD:-}" == "1" || -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    if [[ "${FRP_CLIENT_TEST_AUTOSTART:-enabled}" == "disabled" ]]; then
      return 1
    fi
    return 0
  fi
  if frp_is_darwin; then
    # Unknown launchctl state must not be advertised as enabled.
    [[ "$(frp_macos_job_enabled "$FRP_MACOS_LAUNCHD_LABEL")" == enabled ]]
    return $?
  fi
  local en
  en="$(systemctl is-enabled drlink-client 2>/dev/null || true)"
  case "$en" in
    enabled|alias|static|indirect) return 0 ;;
    *) return 1 ;;
  esac
}

frp_client_runtime_active() {
  if [[ "${FRP_SKIP_SYSTEMD:-}" == "1" || -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    [[ "${FRP_CLIENT_TEST_RUNTIME:-inactive}" == "active" ]]
    return $?
  fi
  local state
  state="$(frp_client_service_status 2>/dev/null || printf 'unknown')"
  case "$state" in
    active) return 0 ;;
    *) return 1 ;;
  esac
}

frp_client_set_lifecycle_intent() {
  local intent="$1" root lib_dir
  root="$(frp_client_mgmt_origin_root)"
  lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  PYTHONPATH="${lib_dir}${PYTHONPATH:+:$PYTHONPATH}" python3 - "$root" "$intent" <<'PY'
import sys
from drlink_agent_lifecycle import set_lifecycle_intent
set_lifecycle_intent(sys.argv[2], root=sys.argv[1])
PY
}

frp_client_is_paused() {
  local root lib_dir
  root="$(frp_client_mgmt_origin_root)"
  lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  PYTHONPATH="${lib_dir}${PYTHONPATH:+:$PYTHONPATH}" python3 - "$root" <<'PY' 2>/dev/null
import sys
from drlink_agent_lifecycle import load_lifecycle_intent
# A record that cannot be read may say "paused": nothing is started on a guess.
sys.exit(0 if load_lifecycle_intent(sys.argv[1]) != "running" else 1)
PY
}

frp_client_best_effort_lifecycle_disconnect() {
  local root lib_dir
  frp_client_hook_log lifecycle_disconnect
  root="$(frp_client_mgmt_origin_root)"
  lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  PYTHONPATH="${lib_dir}${PYTHONPATH:+:$PYTHONPATH}" python3 - "$root" <<'PY' >/dev/null 2>&1 || true
import sys
from drlink_agent_lifecycle import disconnect_once
disconnect_once(root=sys.argv[1])
PY
  return 0
}

# The separate connection of names published by hostname stops and starts with the Agent.
frp_client_web_connection() {
  local py
  [[ "${FRP_SKIP_SYSTEMD:-}" != "1" && -z "${FRP_CLIENT_TEST_ROOT:-}" ]] || return 0
  py="$(frp_client_path /usr/local/lib/drlink/drlink_web_agent.py)"
  [[ ! -f "$py" ]] || python3 "$py" "$1"
}

frp_client_pause_cmd() {
  local already=0
  if ! frp_client_runtime_active && ! frp_client_autostart_enabled; then
    already=1
  fi
  frp_client_set_lifecycle_intent paused || return 1
  if ! frp_client_stop; then
    frp_client_set_lifecycle_intent running >/dev/null 2>&1 || true
    return 1
  fi
  if ! frp_client_web_connection pause; then
    # The Agent stays paused, as it is. Its worker is stopped, so nothing else ends this connection.
    echo "ERROR: the Agent is paused, but the connection for published hostnames still runs." >&2
    echo "Run: sudo drlink system pause" >&2
    return 1
  fi
  # Match Windows/uninstall lifecycle semantics: once the runtime is stopped,
  # report an authenticated disconnect when the Server is reachable. Offline
  # pause still succeeds; heartbeat expiry is the fail-safe fallback.
  frp_client_best_effort_lifecycle_disconnect
  if [[ "${FRP_SKIP_SYSTEMD:-}" == "1" || -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    FRP_CLIENT_TEST_RUNTIME=inactive
    export FRP_CLIENT_TEST_RUNTIME
    FRP_CLIENT_TEST_AUTOSTART=disabled
    export FRP_CLIENT_TEST_AUTOSTART
  fi
  if [[ "$already" == "1" ]]; then
    echo "Agent is already paused."
    echo "Runtime is stopped and autostart is disabled."
    return 0
  fi
  echo "Agent paused."
  echo "Runtime    : stopped"
  echo "Autostart  : disabled"
  echo "Identity   : preserved"
  echo "Remote Services: preserved"
  echo "Public ports: preserved"
}

frp_client_resume_cmd() {
  local was_active=0 was_auto=0
  frp_client_runtime_active && was_active=1
  frp_client_autostart_enabled && was_auto=1
  if [[ "$was_active" == "1" && "$was_auto" == "1" ]]; then
    echo "Agent is already active."
    echo "Runtime    : active"
    echo "Autostart  : enabled"
    echo "Identity   : preserved"
    return 0
  fi
  if ! frp_client_restart; then
    return 1
  fi
  frp_client_set_lifecycle_intent running || return 1
  frp_client_web_connection resume ||
    echo "WARNING: the connection for published hostnames has not started yet; the Agent tries again within a minute." >&2
  if [[ "${FRP_SKIP_SYSTEMD:-}" == "1" || -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    FRP_CLIENT_TEST_RUNTIME=active
    export FRP_CLIENT_TEST_RUNTIME
    FRP_CLIENT_TEST_AUTOSTART=enabled
    export FRP_CLIENT_TEST_AUTOSTART
  fi
  echo "Agent resumed."
  echo "Runtime    : active"
  echo "Autostart  : enabled"
  echo "Identity   : preserved"
}

frp_client_invalidate_runtime_verification_for_restart() {
  # Clear persisted Agent runtime_verified and push unverified status before a
  # public runtime restart / unit start so Server cannot stay HEALTHY on a
  # stale verification bit. Best-effort: missing DB or offline mgmt must not
  # block restart itself.
  local root lib_dir
  root="$(frp_client_mgmt_origin_root)"
  lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  PYTHONPATH="${lib_dir}${PYTHONPATH:+:$PYTHONPATH}" python3 - "$root" <<'PY' >/dev/null
import sys
from drlink_v24 import invalidate_runtime_verification_for_restart

invalidate_runtime_verification_for_restart(root=sys.argv[1])
PY
}

frp_client_restart_runtime_cmd() {
  # Restart local relay runtime only; do not change autostart enablement.
  if frp_client_is_paused; then
    echo "ERROR: this Agent is paused, so its Remote Services stay closed. Start it with: sudo drlink system resume" >&2
    return 1
  fi
  frp_client_hook_log restart-runtime
  if [[ "${FRP_CLIENT_HOOK_RESTART_FAIL:-}" == "1" ]]; then
    FRP_CLIENT_HOOK_RESTART_FAIL=0
    echo "ERROR: simulated service restart failure" >&2
    return 1
  fi
  # Invalidate before the process boundary so persisted verification cannot
  # survive the public `drlink system restart` shell path.
  frp_client_invalidate_runtime_verification_for_restart || true
  FRP_PROXY_WAIT_CURSOR="$(frp_client_journal_cursor 2>/dev/null || true)"
  export FRP_PROXY_WAIT_CURSOR
  if [[ "${FRP_SKIP_SYSTEMD:-}" == "1" || -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    echo "Agent restarted."
    echo "Identity and public port reservations were preserved."
    return 0
  fi
  if frp_is_darwin; then
    if frp_macos_launchd_running; then
      frp_macos_launchd_kickstart || return 1
    else
      frp_macos_launchd_bootstrap || return 1
    fi
  else
    if declare -F frp_retire_legacy_client_unit >/dev/null 2>&1; then
      frp_retire_legacy_client_unit || return 1
    fi
    if ! systemctl restart drlink-client >/dev/null 2>&1; then
      if [[ "$(systemctl is-active drlink-client 2>/dev/null || true)" != "active" ]]; then
        if ! systemctl start drlink-client >/dev/null 2>&1; then
          echo "ERROR: failed to restart Data Relay Link Agent runtime." >&2
          return 1
        fi
      fi
    fi
  fi
  echo "Agent restarted."
  echo "Identity and public port reservations were preserved."
}

frp_client_autostart_cmd() {
  local mode="${1:-status}"
  case "$mode" in
    status|'')
      local en
      if [[ "${FRP_SKIP_SYSTEMD:-}" == "1" || -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
        en="${FRP_CLIENT_TEST_AUTOSTART:-unknown}"
      elif frp_is_darwin; then
        en="$(frp_macos_job_enabled "$FRP_MACOS_LAUNCHD_LABEL")"
      else
        en="$(systemctl is-enabled drlink-client 2>/dev/null || true)"
      fi
      case "$en" in
        enabled|alias|static|indirect) echo "Autostart : enabled" ;;
        disabled|masked|masked-runtime) echo "Autostart : disabled" ;;
        *) echo "Autostart : unavailable (supervisor state not verified)" ;;
      esac
      echo "Supervisor: $(frp_client_supervisor_name)"
      return 0
      ;;
    enable)
      if [[ "${FRP_SKIP_SYSTEMD:-}" == "1" || -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
        FRP_CLIENT_TEST_AUTOSTART=enabled
        export FRP_CLIENT_TEST_AUTOSTART
        echo "Autostart : enabled"
        echo "Supervisor: $(frp_client_supervisor_name)"
        return 0
      fi
      if frp_is_darwin; then
        frp_macos_launchd_set_enabled enable || return 1
      else
        systemctl enable drlink-client >/dev/null || return 1
      fi
      echo "Autostart : enabled"
      echo "Supervisor: $(frp_client_supervisor_name)"
      return 0
      ;;
    disable)
      if [[ "${FRP_SKIP_SYSTEMD:-}" == "1" || -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
        FRP_CLIENT_TEST_AUTOSTART=disabled
        export FRP_CLIENT_TEST_AUTOSTART
        echo "Autostart : disabled"
        echo "Supervisor: $(frp_client_supervisor_name)"
        return 0
      fi
      if frp_is_darwin; then
        frp_macos_launchd_set_enabled disable || return 1
      else
        systemctl disable drlink-client >/dev/null || {
          local en
          en="$(systemctl is-enabled drlink-client 2>/dev/null || true)"
          case "$en" in
            disabled|static|masked|indirect) ;;
            *)
              echo "ERROR: failed to disable Data Relay Link Agent autostart." >&2
              return 1
              ;;
          esac
        }
      fi
      echo "Autostart : disabled"
      echo "Supervisor: $(frp_client_supervisor_name)"
      return 0
      ;;
    *)
      echo "ERROR: unknown autostart mode: $mode" >&2
      return 2
      ;;
  esac
}

frp_client_service_status() {
  if [[ "${FRP_SKIP_SYSTEMD:-}" == "1" || -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    printf 'test'
  elif frp_is_darwin; then
    frp_macos_launchd_running && printf 'active' || printf 'inactive'
  else
    systemctl is-active drlink-client 2>/dev/null || printf 'unknown'
  fi
}

frp_client_wait_proxies() {
  frp_client_hook_log proxies
  if [[ "${FRP_CLIENT_HOOK_PROXY_FAIL:-}" == "1" ]]; then
    echo "ERROR: frpc did not register every requested proxy successfully" >&2
    return 1
  fi
  if [[ "${FRP_SKIP_SYSTEMD:-}" == "1" || -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    return 0
  fi
  wait_for_proxies "$@"
}

# Per-Agent customer proxy (AP-2): validate -> save -> regenerate frpc.toml ->
# restart -> verify proxies; any failure restores the previous setting.
frp_client_proxy_helper() {
  local py
  py="$(dirname "$(frp_health_check_py)")/drlink_agent_proxy.py"
  if [[ ! -f "$py" ]]; then
    echo "ERROR: Agent proxy support files are missing; update this Agent first." >&2
    return 1
  fi
  printf '%s' "$py"
}

frp_client_web_dir() {
  if frp_is_darwin; then printf '%s-web' "$(frp_client_path /etc/frp)"; else printf '/var/lib/drlink-web'; fi
}

frp_client_proxy_activate() {
  # $1 helper $2 config dir $3 state $4 token ; returns 0 only when the Agent
  # is running with the new proxy setting and every proxy registered.
  local py="$1" dir="$2" state="$3" token="$4" names=() name
  while IFS= read -r name; do
    [[ -n "$name" ]] && names+=("$name")
  done < <(python3 "$py" names --dir "$dir" --state "$state")
  frp_regenerate_toml_from_state "$token" || return 1
  if frp_client_is_paused; then
    echo "This Agent is paused. The setting is stored and takes effect with: sudo drlink system resume" >&2
    return 0
  fi
  frp_client_restart_runtime_cmd >/dev/null || return 1
  # Bash 3.2 / <=4.3 + set -u: an empty "${names[@]}" is an unbound variable.
  frp_client_wait_proxies ${names[@]+"${names[@]}"} || return 1
  # Names published by hostname use a connection of their own on the same way out.
  if [[ -z "${FRP_CLIENT_TEST_ROOT:-}" && -d "$(frp_client_web_dir)" ]] && ! python3 "$(dirname "$py")/drlink_web_agent.py"; then
    echo "WARNING: the connection for published hostnames has not changed yet; the Agent tries again within a minute." >&2
  fi
}

frp_client_persist_customer_proxy() {
  # Record an owner-approved customer proxy carried by Bootstrap/installer.
  # It applies to this Agent only. A login that Bootstrap asked for comes with it.
  local dir="$1" py
  [[ -n "${DRLINK_CUSTOMER_PROXY:-}" ]] || return 0
  py="$(frp_client_proxy_helper)" || return 1
  python3 "$py" candidate --dir "$dir" --from-bootstrap >/dev/null || return 1
  python3 "$py" activate --dir "$dir" || return 1
  python3 "$py" finish --dir "$dir" || true
  echo "Customer proxy recorded for this Agent only."
}

frp_client_install_grant_py() {
  # The Agent-side grant client lives beside the other DRLink python modules.
  local py lib_dir
  py="$(frp_health_check_py)" || return 1
  lib_dir="$(dirname "$py")"
  if [[ ! -f "$lib_dir/drlink_mgmt_sync.py" ]]; then
    echo "ERROR: drlink_mgmt_sync.py is missing; cannot request an installation grant." >&2
    return 1
  fi
  printf '%s\n' "$lib_dir/drlink_mgmt_sync.py"
}

frp_client_install_grant_python() {
  if command -v python3 >/dev/null 2>&1; then
    command -v python3
  elif [[ -x /usr/libexec/platform-python ]]; then
    printf '%s\n' /usr/libexec/platform-python
  else
    echo "ERROR: Python is unavailable for authenticated installation transport; no package download was attempted." >&2
    return 1
  fi
}

frp_client_install_grant_before_enrollment() {
  [[ "$(frp_identity_status 2>/dev/null)" != enrolled ]]
}

frp_client_install_grant_open() {
  # IE-1/IE-2: ask the Server for a scoped, expiring download grant and persist
  # its one-time relay credential in a mode-0600 temporary config file.
  # Prints only "<grant id><TAB><private config path>"; never print the secret.
  local module config python locator="" key="" name=""
  module="$(frp_client_install_grant_py)" || return 1
  python="$(frp_client_install_grant_python)" || return 1
  if [[ -n "${FRP_BOOTSTRAP_LOCATOR:-}" ]] && frp_client_install_grant_before_enrollment; then
    # The setup command is bound to the key of this host; nothing is enrolled yet.
    if ! frp_identity_ensure; then
      echo "ERROR: python3 and openssl are needed before anything else can be installed through the DRLink Server." >&2
      echo "Install them with the package manager of this host and run the same command again." >&2
      return 1
    fi
    locator="$FRP_BOOTSTRAP_LOCATOR"
    key="$(frp_client_identity_key_path)"
    name="$(frp_short_hostname)"
  fi
  config="$(mktemp "${TMPDIR:-/tmp}/drlink-install-grant.XXXXXX")" || return 1
  chmod 600 "$config" || { rm -f "$config"; return 1; }
  if ! MACHINE_ID="${MACHINE_ID:-}" FRP_BOOTSTRAP_TICKET="${FRP_BOOTSTRAP_TICKET:-}" \
      ENTRY_LOCATOR="$locator" ENTRY_KEY="$key" ENTRY_HOSTNAME="$name" \
      "$python" - "$module" "$config" "$@" <<'PY'
import importlib.util
import json
import os
import sys

path, config_path = sys.argv[1:3]
repositories = sys.argv[3:]
# The module imports its siblings from the DRLink library directory.
sys.path.insert(0, os.path.dirname(os.path.abspath(path)))
spec = importlib.util.spec_from_file_location("drlink_mgmt_sync_install_grant", path)
module = importlib.util.module_from_spec(spec)
sys.modules.setdefault("drlink_mgmt_sync_install_grant", module)
spec.loader.exec_module(module)
try:
    grant = None
    if repositories == ["__SERVER_DEFAULTS__"]:
        repositories = None  # what the Server allows for this OS
    if os.environ.get("ENTRY_LOCATOR"):
        grant = module.open_entry_install_grant_on_server(
            locator=os.environ["ENTRY_LOCATOR"], machine_id=os.environ["MACHINE_ID"],
            hostname=os.environ["ENTRY_HOSTNAME"], key_path=os.environ["ENTRY_KEY"],
            os_family=module._install_os_family(),
        )
    elif os.environ.get("FRP_BOOTSTRAP_TICKET"):
        grant = module.open_bootstrap_install_grant_on_server(
            ticket=os.environ["FRP_BOOTSTRAP_TICKET"],
            machine_id=os.environ.get("MACHINE_ID") or
                       open("/etc/frp/client-id", encoding="utf-8").read().strip(),
            os_family=module._install_os_family(),
        )
    else:
        grant = module.open_install_grant_on_server(repositories=repositories)
    management = str(grant.get("management_url") or "")
    if not management.startswith("https://"):
        raise module.MgmtSyncError("The grant has no verified management HTTPS origin")
    ca = module.allocator_ca_path()
    if ca is None:
        raise module.MgmtSyncError("Pinned DRLink Server CA is unavailable")
    customer = module._customer_proxy_for_management()
    proxy = None
    if customer is not None:
        proxy = {"host": customer.host, "port": customer.port}
        if customer.authenticated:
            proxy.update({"username": customer.username, "password": customer.password})
    from urllib.parse import urlparse
    parsed = urlparse(management)
    config = {
        "server_host": parsed.hostname,
        "server_port": parsed.port or 443,
        "server_ca": str(ca),
        "grant_id": grant.get("grant_id"),
        "session_secret": grant.get("session_secret"),
        "customer_proxy": proxy,
    }
    if not config["session_secret"]:
        raise module.MgmtSyncError("The Server returned no authenticated install session")
    with open(config_path, "w", encoding="utf-8") as stream:
        json.dump(config, stream, separators=(",", ":"))
    os.chmod(config_path, 0o600)
except Exception as exc:  # the Server refused, or the grant is unusable
    if isinstance(locals().get("grant"), dict) and grant.get("grant_id"):
        try:
            module.close_install_grant_on_server(grant_id=grant["grant_id"])
        except Exception:
            pass
    try:
        os.unlink(config_path)
    except OSError:
        pass
    sys.stderr.write("ERROR: %s\n" % exc)
    raise SystemExit(1)
sys.stdout.write("%s\t%s\n" % (grant.get("grant_id", ""), config_path))
PY
  then
    rm -f "$config"
    return 1
  fi
}

frp_client_install_grant_close() {
  local module grant_id="${1:-}"
  [[ -n "$grant_id" ]] || return 0
  # Before enrollment this host cannot sign for it; the Server closes the grant with the enrollment.
  [[ -z "${FRP_BOOTSTRAP_LOCATOR:-}" ]] || ! frp_client_install_grant_before_enrollment || return 0
  module="$(frp_client_install_grant_py)" || return 1
  local python
  python="$(frp_client_install_grant_python)" || return 1
  "$python" - "$module" "$grant_id" <<'PY'
import importlib.util
import os
import sys

path, grant_id = sys.argv[1], sys.argv[2]
sys.path.insert(0, os.path.dirname(os.path.abspath(path)))
spec = importlib.util.spec_from_file_location("drlink_mgmt_sync_install_grant", path)
module = importlib.util.module_from_spec(spec)
sys.modules.setdefault("drlink_mgmt_sync_install_grant", module)
spec.loader.exec_module(module)
try:
    module.close_install_grant_on_server(grant_id=grant_id)
except Exception as exc:
    sys.stderr.write("ERROR: %s\n" % exc)
    raise SystemExit(1)
PY
}

frp_client_install_grant_run() {
  # Run installer-owned downloads under one grant: nothing OS-wide, no fallback.
  # Usage: frp_client_install_grant_run <host:port>... -- <command> [args...]
  # Package-manager lifecycle uses __SERVER_DEFAULTS__ from the server-owned OS scope.
  local repositories=() line grant_id config rc=0 transport_py python
  while [[ $# -gt 0 && "$1" != "--" ]]; do
    repositories+=("$1")
    shift
  done
  [[ "${1:-}" == "--" ]] && shift
  if [[ ${#repositories[@]} -eq 0 ]]; then
    echo "ERROR: at least one repository host:port is required. No download was attempted." >&2
    return 2
  fi
  if [[ $# -eq 0 ]]; then
    echo "ERROR: no download command was given. No download was attempted." >&2
    return 2
  fi
  if ! line="$(frp_client_install_grant_open ${repositories[@]+"${repositories[@]}"})"; then
    echo "ERROR: the Server did not grant this installation. No download was attempted." >&2
    return 1
  fi
  grant_id="${line%%$'\t'*}"
  config="${line##*$'\t'}"
  if [[ -z "$config" || "$config" == "$line" || ! -f "$config" ]]; then
    echo "ERROR: the installation grant carries no private relay configuration. No download was attempted." >&2
    frp_client_install_grant_close "$grant_id" || true
    [[ -n "$config" && "$config" != "$line" ]] && rm -f "$config"
    return 1
  fi
  transport_py="$(dirname "$(frp_client_install_grant_py)")/drlink_install_transport.py" || rc=1
  python="$(frp_client_install_grant_python)" || rc=1
  if [[ $rc -eq 0 && -f "$transport_py" ]]; then
    ( trap 'exit 130' INT TERM HUP
      "$python" "$transport_py" --config "$config" -- "$@" ) || rc=$?
  else
    echo "ERROR: authenticated DRLink install transport is unavailable. No download was attempted." >&2
    rc=1
  fi
  frp_client_install_grant_close "$grant_id" || true
  rm -f "$config"
  return "$rc"
}

frp_client_server_artifact_curl() {
  # Server-local qualified artifacts use a loopback CONNECT adapter that can
  # reach only this pinned DRLink origin. The saved customer proxy remains the
  # first hop when configured; repository grants are not widened for this path.
  # A fresh install has no saved Agent state yet; its caller passes the
  # origin it already pinned from the allocator URL and the verified CA.
  local local_info origin ca module python transport_py config rc=0
  if [[ -n "${_FRP_SERVER_ARTIFACT_ORIGIN:-}" && -n "${_FRP_SERVER_ARTIFACT_CA:-}" ]]; then
    origin="$_FRP_SERVER_ARTIFACT_ORIGIN"
    ca="$_FRP_SERVER_ARTIFACT_CA"
  else
    local_info="$(frp_client_server_local_update_origin)" || {
      echo "ERROR: cannot resolve the configured DRLink artifact origin." >&2
      return 1
    }
    IFS=$'\t' read -r origin ca <<<"$local_info"
  fi
  module="$(frp_client_install_grant_py)" || return 1
  python="$(frp_client_install_grant_python)" || return 1
  transport_py="$(dirname "$module")/drlink_install_transport.py"
  [[ -f "$transport_py" ]] || {
    echo "ERROR: authenticated DRLink install transport is unavailable." >&2
    return 1
  }
  config="$(mktemp "${TMPDIR:-/tmp}/drlink-management-transport.XXXXXX")" || return 1
  chmod 600 "$config" || { rm -f "$config"; return 1; }
  if ! "$python" - "$module" "$config" "$origin" "$ca" <<'PY'
import importlib.util
import json
import os
import sys
from urllib.parse import urlparse

module_path, config_path, origin, ca = sys.argv[1:]
sys.path.insert(0, os.path.dirname(os.path.abspath(module_path)))
spec = importlib.util.spec_from_file_location("drlink_mgmt_sync_artifact_proxy", module_path)
module = importlib.util.module_from_spec(spec)
sys.modules.setdefault("drlink_mgmt_sync_artifact_proxy", module)
spec.loader.exec_module(module)
parsed = urlparse(origin)
if parsed.scheme != "https" or not parsed.hostname:
    raise SystemExit("ERROR: DRLink artifact origin is not verified HTTPS")
proxy = module._customer_proxy_for_management(os.environ.get("FRP_CLIENT_TEST_ROOT") or None)
customer = None
if proxy is not None:
    customer = {"host": proxy.host, "port": proxy.port}
    if proxy.authenticated:
        customer.update({"username": proxy.username, "password": proxy.password})
config = {
    "management_only": True,
    "server_host": parsed.hostname,
    "server_port": parsed.port or 443,
    "server_ca": ca,
    "customer_proxy": customer,
}
with open(config_path, "w", encoding="utf-8") as stream:
    json.dump(config, stream, separators=(",", ":"))
os.chmod(config_path, 0o600)
PY
  then
    rm -f "$config"
    return 1
  fi
  "$python" "$transport_py" --config "$config" -- curl --max-redirs 0 "$@" || rc=$?
  rm -f "$config"
  return "$rc"
}

frp_client_proxy_cmd() {
  local action="${1:-show}" py dir state token rc=0
  shift || true
  py="$(frp_client_proxy_helper)" || return 1
  dir="$(dirname "$(frp_client_toml_path)")"
  state="$(frp_client_state_path)"
  case "$action" in
    show|status|'')
      python3 "$py" show --dir "$dir"
      return $?
      ;;
    set)
      if [[ $# -ne 1 ]]; then
        echo "Usage: set proxy <http://host:port>" >&2
        return 2
      fi
      ;;
    unset)
      if [[ $# -ne 0 ]]; then
        echo "Usage: unset proxy" >&2
        return 2
      fi
      ;;
    *)
      echo "Unknown proxy operation. Use: set proxy <URL> | show proxy | unset proxy" >&2
      return 2
      ;;
  esac
  frp_load_client_state "$state" || return 1
  token="$(frp_read_existing_token)" || return 1
  frp_acquire_client_lock || return 1
  if [[ ( "$action" == "set" || "$action" == "unset" ) \
        && -f "$dir/agent-proxy.json.previous" ]]; then
    printf 'RECOVERY_REQUIRED: run: python3 "%s" recover --dir "%s" --mode set; the saved proxy state must be repaired before another change.\n' \
      "$py" "$dir" >&2
    frp_release_client_lock || true
    return 1
  fi
  _FRP_PROXY_PHASE=""
  # An interrupt between "setting stored" and "frpc.toml regenerated" would
  # leave the two disagreeing: restore the previous setting and re-render.
  trap 'frp_client_proxy_signal_exit 130 "$py" "$dir" "$state" "$token"' INT
  trap 'frp_client_proxy_signal_exit 143 "$py" "$dir" "$state" "$token"' TERM
  trap 'frp_client_proxy_signal_exit 129 "$py" "$dir" "$state" "$token"' HUP
  frp_client_proxy_change "$action" "$py" "$dir" "$state" "$token" "$@" || rc=$?
  trap - INT TERM HUP
  _FRP_PROXY_PHASE=""
  frp_release_client_lock
  return "$rc"
}

frp_client_proxy_abort() {
  local py="$1" dir="$2" state="$3" token="$4" recovered=1
  trap '' INT TERM HUP
  echo "Interrupted: restoring the previous proxy setting." >&2
  case "${_FRP_PROXY_PHASE:-}" in
    set|unset)
      if ! frp_client_proxy_recovery_child ignore python3 "$py" recover --dir "$dir" --mode "$_FRP_PROXY_PHASE"; then
        recovered=0
      fi
      ;;
  esac
  if [[ "$recovered" == 1 && -n "${_FRP_PROXY_PHASE:-}" ]]; then
    frp_client_proxy_recovery_child ignore frp_regenerate_toml_from_state "$token" || recovered=0
    if [[ "$recovered" == 1 ]]; then
      frp_client_proxy_recovery_child reset frp_client_restart_runtime_cmd >/dev/null 2>&1 || true
    fi
  fi
  if [[ "$recovered" == 1 ]]; then
    frp_client_proxy_recovery_child ignore python3 "$py" finish --dir "$dir" || true
  else
    # The runtime may still be using the candidate config. Keep .previous and
    # block future set/unset until the operator runs the reported recover command.
    echo "RECOVERY_REQUIRED: proxy recovery did not complete; the runtime may keep the candidate config until repaired. The previous setting is preserved." >&2
  fi
  frp_release_client_lock || true
}

# Recovery must ignore terminal signals through recover and finish so a second
# Ctrl-C cannot interrupt the atomic restore and then delete .previous. Only
# restarting the runtime resets the signals so an operator can stop a stuck restart.
frp_client_proxy_recovery_child() (
  local signal_mode="$1"; shift
  if [[ "$signal_mode" == ignore ]]; then trap '' INT TERM HUP; else trap - INT TERM HUP; fi
  "$@"
)

frp_client_proxy_signal_exit() {
  trap '' INT TERM HUP
  local status="$1"; shift
  frp_client_proxy_abort "$@"
  trap - INT TERM HUP
  exit "$status"
}

frp_client_proxy_change() {
  local action="$1" py="$2" dir="$3" state="$4" token="$5"
  shift 5
  if [[ "$action" == "set" ]]; then
    python3 "$py" candidate --dir "$dir" "$1" || return 1
    if ! python3 "$py" probe --dir "$dir" --state "$state"; then
      python3 "$py" finish --dir "$dir" || true
      echo "No changes were applied." >&2
      return 1
    fi
    _FRP_PROXY_PHASE="set"
    python3 "$py" activate --dir "$dir" || { _FRP_PROXY_PHASE=""; return 1; }
  else
    _FRP_PROXY_PHASE="unset"
    if [[ "$(python3 "$py" clear --dir "$dir")" != "changed" ]]; then
      _FRP_PROXY_PHASE=""
      echo "Customer proxy is already not set (Direct). No changes were applied."
      return 0
    fi
  fi
  if frp_client_proxy_activate "$py" "$dir" "$state" "$token"; then
    _FRP_PROXY_PHASE=""
    python3 "$py" finish --dir "$dir" || true
    echo "Customer proxy updated for this Agent only."
    python3 "$py" show --dir "$dir"
    return 0
  fi
  echo "ERROR: Agent did not become healthy with the new proxy setting; restoring the previous setting." >&2
  # The rollback is one atomic step and must not be split from the phase
  # change below: a "set" recovery after it finished would treat the restored
  # setting as an unconfirmed one and delete it. Ignore signals across both.
  trap '' INT TERM HUP
  python3 "$py" rollback --dir "$dir" || true
  # The setting is back on disk; only frpc.toml and the runtime still follow.
  _FRP_PROXY_PHASE="resync"
  trap 'frp_client_proxy_signal_exit 130 "$py" "$dir" "$state" "$token"' INT
  trap 'frp_client_proxy_signal_exit 143 "$py" "$dir" "$state" "$token"' TERM
  trap 'frp_client_proxy_signal_exit 129 "$py" "$dir" "$state" "$token"' HUP
  if frp_client_proxy_activate "$py" "$dir" "$state" "$token"; then
    echo "Previous proxy setting restored." >&2
  else
    echo "RECOVERY_REQUIRED: previous proxy setting restored on disk but the Agent did not restart cleanly." >&2
  fi
  python3 "$py" finish --dir "$dir" || true
  return 1
}

frp_print_state_services() {
  local _hc_py client_active
  _hc_py="$(frp_health_check_py)" || return 1
  client_active="$(frp_client_service_status 2>/dev/null || printf 'unknown')"
  python3 - "$1" "$_hc_py" "$client_active" <<'PY'
import importlib.util, json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
spec = importlib.util.spec_from_file_location('frp_health_check', sys.argv[2])
HC = importlib.util.module_from_spec(spec)
spec.loader.exec_module(HC)
client_label = HC.client_status_label(sys.argv[3])
services = data.get('services') or {}
if not services:
    print('(none)')
    raise SystemExit(0)
n = 0
ordered = list(services.items())
# Bounded, deadline-capped batch: probing serially would make the worst case
# the sum of every per-service timeout.
targets = HC.target_status_labels(item for _, item in ordered)
for (sid, item), target in zip(ordered, targets):
    n += 1
    enabled = item.get('enabled', True) is not False
    state = 'enabled' if enabled else 'disabled'
    print(f"{n}. {item.get('id') or sid}")
    preset = item.get('preset') or 'custom'
    labels = {'ssh': 'SSH / TCP', 'http': 'HTTP / TCP', 'https': 'HTTPS / TCP'}
    print(f"   Type        : {labels.get(preset, 'Custom TCP')}")
    print(f"   Target      : {item.get('local_ip')}:{item.get('local_port')}")
    remote = item.get('remote_port')
    if remote:
        print(f"   Public port : {remote}")
    print(f"   State       : {state}")
    print(f"   Health      : {HC.format_health_config(item.get('health_check'))}")
    print(f"   AGENT       : {client_label}")
    print(f"   TUNNEL      : {HC.tunnel_status_label(item)}")
    print(f"   TARGET      : {target}")
    print()
PY
}

# --- Project-layer client upgrade (does not re-enroll) --------------------

frp_client_atomic_install() {
  local src="$1" dest="$2" mode="${3:-0755}"
  local dir tmp
  if declare -F frp_require_safe_write_path >/dev/null 2>&1; then
    frp_require_safe_write_path "$dest" || return 1
  fi
  dir="$(dirname "$dest")"
  mkdir -p "$dir" && tmp="$(mktemp "${dir}/.frp-upgrade.XXXXXX")" || return 1
  if ! cp "$src" "$tmp" || ! cmp -s "$src" "$tmp" || ! chmod "$mode" "$tmp"; then
    echo "ERROR: ${dest} could not be written" >&2
    rm -f "$tmp"
    return 1
  fi
  if [[ ${EUID} -eq 0 ]]; then
    chown root:root "$tmp" 2>/dev/null || true
  fi
  mv -f "$tmp" "$dest"
}

frp_client_digest() {
  local file="$1"
  python3 - "$file" <<'PY'
import hashlib, sys
from pathlib import Path
p = Path(sys.argv[1])
if not p.is_file():
    sys.stdout.write("")
else:
    sys.stdout.write(hashlib.sha256(p.read_bytes()).hexdigest())
PY
}

frp_client_upgrade_source_version() {
  local source="$1"
  if [[ -f "${source}/VERSION" ]]; then
    # shellcheck disable=SC1091
    . "${source}/VERSION"
  fi
}

frp_agent_payload_libdir() {
  local here
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  printf '%s' "$here"
}

frp_agent_lib_payload_files() {
  local here
  here="${1:-${_FRP_CLIENT_CANDIDATE_PAYLOAD_LIBDIR:-$(frp_agent_payload_libdir)}}"
  PYTHONPATH="${here}${PYTHONPATH:+:$PYTHONPATH}" python3 -c \
    'from drlink_agent_payload import agent_lib_files; print("\n".join(agent_lib_files()))'
}

frp_client_write_runtime_lineage() {
  local dest_lib source_lib
  dest_lib="$(frp_client_lib_dir)"
  source_lib="${1:-$dest_lib}"
  PYTHONPATH="${dest_lib}${PYTHONPATH:+:$PYTHONPATH}" python3 - "$dest_lib" "$source_lib" <<'PY'
from pathlib import Path
import sys
from drlink_agent_payload import write_installed_manifest, verify_payload_match

dest = Path(sys.argv[1])
source = Path(sys.argv[2])
write_installed_manifest(dest)
problems = verify_payload_match(source, dest)
if problems:
    sys.stderr.write("ERROR: Agent runtime lineage mismatch\n")
    for item in problems:
        sys.stderr.write("  %s\n" % item)
    raise SystemExit(1)
PY
}

frp_client_install_management_files() {
  local source="$1"
  local libdir bindir f
  libdir="$(frp_client_lib_dir)"
  bindir="$(frp_client_path /usr/local/bin)"
  mkdir -p "$libdir" "$bindir"
  [[ -f "${source}/lib/drlink_agent_payload.py" ]] || {
    echo "ERROR: missing ${source}/lib/drlink_agent_payload.py" >&2
    return 1
  }
  [[ -f "${source}/tools/frp-client" ]] || {
    echo "ERROR: missing ${source}/tools/frp-client" >&2
    return 1
  }
  [[ -f "${source}/tools/frpctl" ]] || {
    echo "ERROR: missing ${source}/tools/frpctl" >&2
    return 1
  }
  [[ -f "${source}/tools/drlink" ]] || {
    echo "ERROR: missing ${source}/tools/drlink" >&2
    return 1
  }
  [[ -f "${source}/tools/frp-support-bundle" ]] || {
    echo "ERROR: missing ${source}/tools/frp-support-bundle" >&2
    return 1
  }
  [[ -f "${source}/tools/frp-update" ]] || {
    echo "ERROR: missing ${source}/tools/frp-update" >&2
    return 1
  }
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    [[ -f "${source}/lib/${f}" ]] || {
      echo "ERROR: missing ${source}/lib/${f}" >&2
      return 1
    }
    mkdir -p "${libdir}/$(dirname -- "${f}")"
    install -m 0644 "${source}/lib/${f}" "${libdir}/${f}"
  done < <(PYTHONPATH="${source}/lib${PYTHONPATH:+:$PYTHONPATH}" python3 -c \
    'from drlink_agent_payload import agent_lib_files; print("\n".join(agent_lib_files()))')
  if [[ -f "${source}/uninstall-client.sh" ]]; then
    install -m 0755 "${source}/uninstall-client.sh" "${libdir}/uninstall-client.sh"
  fi
  install -m 0755 "${source}/tools/frp-client" "${bindir}/frp-client"
  install -m 0755 "${source}/tools/frpctl" "${libdir}/frpctl"
  install -m 0755 "${source}/tools/drlink" "${bindir}/drlink"
  # RHEL/Rocky sudo defaults omit /usr/local/bin from secure_path.
  # Keep a copy on the secure_path so `sudo drlink` works after install.
  # macOS SIP forbids writing /usr/bin; brew/prefix PATH already covers sudo.
  if ! frp_is_darwin && [[ "$(frp_client_path /usr/bin)" != "$bindir" ]]; then
    mkdir -p "$(frp_client_path /usr/bin)"
    install -m 0755 "${source}/tools/drlink" "$(frp_client_path /usr/bin/drlink)"
  fi
  install -m 0755 "${source}/tools/frp-support-bundle" "${bindir}/frp-support-bundle"
  install -m 0755 "${source}/tools/frp-update" "${bindir}/frp-update"
  # Keep the prior CLI until upgrade commits; rollback can remove a newly
  # created canonical CLI that was absent in the prior installation.
  if [[ "${_FRP_CLIENT_UPGRADE_MUTATION_STARTED:-0}" != "1" ]]; then
    rm -f "${bindir}/frpctl" "$(frp_client_path /usr/local/sbin/frpctl)" 2>/dev/null || true
  fi
  # Keep a stale /usr/local/sbin/frp-client from shadowing the updated binary.
  if [[ -e "$(frp_client_path /usr/local/sbin/frp-client)" ]]; then
    install -m 0755 "${source}/tools/frp-client" "$(frp_client_path /usr/local/sbin/frp-client)"
  fi
  chmod 0755 "${bindir}/drlink" "${libdir}/frpctl"
  if ! frp_is_darwin && [[ -x "$(frp_client_path /usr/bin/drlink)" ]]; then
    chmod 0755 "$(frp_client_path /usr/bin/drlink)"
  fi
  if [[ -f "${source}/client/${FRP_MACOS_LAUNCHD_LABEL}.plist" ]]; then
    install -m 0644 "${source}/client/${FRP_MACOS_LAUNCHD_LABEL}.plist" \
      "${libdir}/${FRP_MACOS_LAUNCHD_LABEL}.plist"
  fi
  if [[ -f "${source}/client/${FRP_MACOS_LIFECYCLE_LABEL}.plist" ]]; then
    install -m 0644 "${source}/client/${FRP_MACOS_LIFECYCLE_LABEL}.plist" \
      "${libdir}/${FRP_MACOS_LIFECYCLE_LABEL}.plist"
  fi
  if [[ -f "${source}/client/drlink-frpc-launch" ]]; then
    install -m 0755 "${source}/client/drlink-frpc-launch" \
      "${libdir}/drlink-frpc-launch"
  fi
  frp_client_write_runtime_lineage "${source}/lib" || return 1
  frp_client_upgrade_source_version "$source"
  frp_infer_expected_source_ref_from_git_source "$source"
  frp_infer_expected_source_from_release_manifest "$source"
  frp_client_write_version_file
}

frp_client_upgrade_destinations() {
  local f payload_lib="${1:-}"
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    printf '%s\n' "usr/local/lib/drlink/${f}:0644:lib/${f}"
  done < <(frp_agent_lib_payload_files "$payload_lib")
  printf '%s\n' \
    "usr/local/lib/drlink/com.datarelay.drlink.frpc.plist:0644:client/com.datarelay.drlink.frpc.plist" \
    "usr/local/lib/drlink/com.datarelay.drlink.lifecycle.plist:0644:client/com.datarelay.drlink.lifecycle.plist" \
    "usr/local/lib/drlink/drlink-frpc-launch:0755:client/drlink-frpc-launch" \
    "usr/local/lib/drlink/uninstall-client.sh:0755:uninstall-client.sh" \
    "usr/local/bin/frp-client:0755:tools/frp-client" \
    "usr/local/bin/drlink:0755:tools/drlink" \
    "usr/local/lib/drlink/frpctl:0755:tools/frpctl" \
    "usr/local/bin/frp-support-bundle:0755:tools/frp-support-bundle" \
    "usr/local/bin/frp-update:0755:tools/frp-update"
  if ! frp_is_darwin; then
    printf '%s\n' \
      "usr/bin/drlink:0755:tools/drlink" \
      "etc/systemd/system/drlink-client.service:0644:client/drlink-client.service" \
      "etc/systemd/system/drlink-ai-agent.service:0644:client/drlink-ai-agent.service" \
      "etc/systemd/system/drlink-web-client.service:0644:client/drlink-web-client.service" \
      "etc/systemd/system/drlink-lifecycle.service:0644:client/drlink-lifecycle.service"
  fi
}


frp_client_mgmt_origin_root() {
  if [[ -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    printf '%s' "${FRP_CLIENT_TEST_ROOT}"
  else
    printf '%s' "/"
  fi
}

frp_client_mgmt_origin_invoke() {
  # Usage: frp_client_mgmt_origin_invoke migrate|drift|snapshot|restore|verify [dest]
  local cmd="$1" dest="${2:-}" root lib_dir
  root="$(frp_client_mgmt_origin_root)"
  lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  python3 - "$lib_dir/drlink_mgmt_sync.py" "$root" "$cmd" "$dest" <<'PY'
import importlib.util
import sys
from pathlib import Path

path, root, cmd, dest = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.path.insert(0, str(Path(path).resolve().parent))
spec = importlib.util.spec_from_file_location("drlink_mgmt_sync_migrate", path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
if cmd == "migrate":
    print("CHANGED" if mod.migrate_legacy_single443_agent_origin(root) else "UNCHANGED")
elif cmd == "drift":
    print("DRIFT" if mod.legacy_single443_mgmt_origin_drift(root) else "CLEAN")
elif cmd == "snapshot":
    mod.snapshot_mgmt_origin_state(root, dest)
elif cmd == "restore":
    mod.restore_mgmt_origin_state(root, dest)
elif cmd == "verify":
    if not mod.mgmt_origin_state_matches(root, dest):
        raise SystemExit(1)
else:
    raise SystemExit("unknown management-origin command")
PY
}

frp_client_migrate_legacy_single443_mgmt_origin() {
  # Existing WSS Agents enrolled against the private allocator port keep that
  # origin in client-state. Converge it to the public single-443 port without
  # touching management identity, services, or Direct-mode state.
  frp_client_mgmt_origin_invoke migrate
}

frp_client_legacy_single443_mgmt_origin_drift() {
  local result
  result="$(frp_client_mgmt_origin_invoke drift)" || return 2
  if [[ "$result" == "DRIFT" ]]; then
    return 0
  fi
  if [[ "$result" == "CLEAN" ]]; then
    return 1
  fi
  echo "ERROR: unexpected management-origin drift result: ${result}" >&2
  return 2
}

frp_client_upgrade_migrate_allocator_ca() {
  local dest legacy state expected=""
  dest="$(frp_allocator_ca_path)"
  [[ -f "$dest" && "$(grep -c -e '-----BEGIN ' "$dest")" -le 1 ]] && return 0
  state="$(frp_client_state_path)"
  if [[ -f "$state" ]]; then
    expected="$(python3 - "$state" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding='utf-8')).get('allocator_ca_sha256') or '')
PY
)" || return 1
  fi
  if [[ -f "$dest" ]]; then
    # Earlier versions stored all that was in the file next to the certificate they checked.
    frp_atomic_install_allocator_ca "$dest" "$expected" || return 1
    echo "Allocator CA             : kept only the certificate of this Server"
    return 0
  fi
  for legacy in /etc/frp-auto-deploy/allocator-ca.crt /etc/frp/allocator-ca.crt; do
    legacy="$(frp_client_path "$legacy")"
    [[ -f "$legacy" ]] || continue
    # Reuse the enrolled trust anchor verbatim; never fetch/reissue a CA or
    # replace an existing canonical trust anchor during ordinary upgrade.
    frp_atomic_install_allocator_ca "$legacy" "$expected" || return 1
    echo "Allocator CA             : migrated existing enrolled trust"
    return 0
  done
  return 0
}

frp_client_upgrade_reconcile_customer_proxy() {
  # An Agent that recorded a customer proxy while the runtime renderer dropped
  # it keeps an frpc.toml without transport.proxyURL, so frpc dials the FRP
  # server Direct. Nothing re-renders that file after a software upgrade, so
  # the upgrade re-applies a saved proxy that is missing from frpc.toml.
  # A damaged proxy store counts as saved: it must reach the fail-closed
  # renderer instead of being skipped as Direct.
  local toml dir store py state token
  toml="$(frp_client_toml_path)"
  dir="$(dirname "$toml")"
  store="${dir}/agent-proxy.json"
  [[ -e "$store" || -L "$store" ]] || return 0
  [[ -f "$toml" ]] || return 0
  if grep -Eq '^[[:space:]]*transport\.proxyURL[[:space:]]*=' "$toml" 2>/dev/null; then
    return 0
  fi
  echo "Customer proxy           : saved but missing from frpc.toml; re-applying"
  py="$(frp_client_proxy_helper)" || return 1
  state="$(frp_client_state_path)"
  frp_load_client_state "$state" || return 1
  token="$(frp_read_existing_token)" || return 1
  frp_client_proxy_activate "$py" "$dir" "$state" "$token" || return 1
  _frp_client_relay_restarted=1
  echo "Customer proxy           : re-applied to the FRP control connection"
  return 0
}

frp_client_upgrade_project_enrolled_catalog() {
  local libdir="${_FRP_CLIENT_CANDIDATE_PAYLOAD_LIBDIR:-${BASE_DIR:-}/lib}"
  python3 - "$libdir" "$(frp_client_mgmt_origin_root)" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from drlink_control_plane import ControlPlane
import drlink_v24 as v24
root = sys.argv[2]
plane = ControlPlane(root)
try:
    v24.ensure_v2_schema(plane.conn)
    plane.conn.execute('BEGIN IMMEDIATE')
    plane._batch_mode = True
    try:
        rows = v24.project_enrolled_services_into_agent_catalog(plane, root=root)
        plane.conn.commit()
    except Exception:
        plane.conn.rollback()
        raise
    print('Enrolled catalog         : %s missing services projected' % len(rows))
finally:
    plane.close()
PY
}

frp_client_upgrade_validate_existing() {
  local state toml ident frpc
  state="$(frp_client_state_path)"
  toml="$(frp_client_toml_path)"
  [[ -f "$state" ]] || {
    echo "ERROR: no existing Data Relay Link Agent installation was found." >&2
    echo "Use the Agent bootstrap installer to enroll a new Managed Host." >&2
    return 1
  }
  frp_load_client_state "$state" || return 1
  frpc="$(frp_client_path /usr/local/bin/frpc)"
  if [[ ! -x "$frpc" ]] || ! "$frpc" --version >/dev/null 2>&1; then
    frp_emit_failure_class ENGINE_MISSING
    echo "The Relay Engine binary is missing. Run: sudo drlink system update engine" >&2
    return 1
  fi
  if [[ -f "$toml" ]]; then
    frp_client_verify_config "$toml" || return 1
  fi
  ident="$(frp_identity_status)"
  if [[ "$ident" == corrupt ]]; then
    echo "WARNING: this Agent's management identity is unusable." >&2
    echo "Software upgrade will continue without regenerating identity files." >&2
  fi
  return 0
}

frp_client_require_server_compatible_for_upgrade() {
  # Supported mixed-version policy: upgrade server first, then clients.
  # Client candidate must not be newer than the live server project_version.
  local state allocator_url origin health resp server_ver candidate_ver ca
  state="$(frp_client_state_path)"
  [[ -f "$state" ]] || return 0
  allocator_url="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("allocator_url") or "")' "$state" 2>/dev/null || true)"
  [[ -n "$allocator_url" ]] || return 0
  origin="$(frp_allocator_origin_url "$allocator_url" 2>/dev/null)" || return 0
  health="${origin}/healthz"
  resp=""
  ca="$(frp_client_path /etc/drlink/allocator-ca.crt)"
  if [[ ! -f "$ca" ]]; then
    ca="$(frp_client_path /etc/frp/allocator-ca.crt)"
  fi
  if [[ -f "$ca" ]]; then
    # The same way that management takes, a saved customer proxy included.
    resp="$(_FRP_SERVER_ARTIFACT_ORIGIN="$origin" _FRP_SERVER_ARTIFACT_CA="$ca" \
      frp_client_server_artifact_curl --silent --show-error --fail --max-time 15 "$health" 2>&1)" || {
      echo "WARNING: the version of the Server could not be read (${resp##*$'\n'})." >&2
      echo "An Agent must not be newer than its Server: update the Server first." >&2
      return 0
    }
  fi
  [[ -n "$resp" ]] || return 0
  server_ver="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("project_version") or "")' "$resp" 2>/dev/null || true)"
  candidate_ver="${1:-}"
  [[ -n "$server_ver" && -n "$candidate_ver" ]] || return 0
  if python3 - "$server_ver" "$candidate_ver" <<'PY'
import sys
def parse(text):
    parts = []
    for piece in str(text).split('.'):
        if not piece.isdigit():
            return None
        parts.append(int(piece))
    return tuple(parts) if parts else None
server = parse(sys.argv[1])
candidate = parse(sys.argv[2])
if server is None or candidate is None:
    raise SystemExit(0)
raise SystemExit(0 if candidate <= server else 1)
PY
  then
    return 0
  fi
  echo "ERROR: SERVER_VERSION_TOO_OLD" >&2
  echo "Server project version ${server_ver} is older than Agent candidate ${candidate_ver}." >&2
  echo "Upgrade the Server first, then upgrade Agents." >&2
  frp_emit_failure_class SERVER_VERSION_TOO_OLD
  return 1
}

frp_client_check_candidate_execution_floor() {
  local candidate="$1" kind="$2" floor_lib
  floor_lib="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  python3 - "$floor_lib" "$(frp_client_state_path)" "$candidate" "$kind" <<'PYFLOOR'
import sys
sys.path.insert(0,sys.argv[1])
from drlink_v24_runtime import assert_agent_execution_candidate_compatible
from drlink_control_db import ControlPlaneError
try:assert_agent_execution_candidate_compatible(sys.argv[2],sys.argv[3],bundle=sys.argv[4]=="bundle")
except (ControlPlaneError,OSError,ValueError) as exc:raise SystemExit(str(exc))
PYFLOOR
}

frp_client_assert_execution_payload_compatible() {
  local payload="$1" floor_lib
  # Use the running source's existing Agent library. Do not import staged code.
  floor_lib="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  python3 - "$floor_lib" "$(frp_client_state_path)" "$payload" <<'PYFLOOR'
import sys
sys.path.insert(0,sys.argv[1])
from drlink_v24_runtime import assert_agent_execution_payload_compatible
from drlink_control_db import ControlPlaneError
try:assert_agent_execution_payload_compatible(sys.argv[2],sys.argv[3])
except (ControlPlaneError,OSError,ValueError) as exc:raise SystemExit(str(exc))
PYFLOOR
}

frp_client_upgrade_validate_staged() {
  local staged="$1" rel mode src dest
  frp_client_assert_execution_payload_compatible "$staged" || return 1
  while IFS=: read -r rel mode src; do
    [[ -n "$rel" ]] || continue
    dest="${staged}/${rel}"
    [[ -f "$dest" ]] || {
      echo "ERROR: staged update is missing ${rel}" >&2
      return 1
    }
  done < <(frp_client_upgrade_destinations)
  bash -n "${staged}/usr/local/bin/frp-client" || return 1
  bash -n "${staged}/usr/local/bin/drlink" || return 1
  bash -n "${staged}/usr/local/lib/drlink/frpctl" || return 1
  bash -n "${staged}/usr/local/bin/frp-update" || return 1
  bash -n "${staged}/usr/local/lib/drlink/frp-client-common.sh" || return 1
  bash -n "${staged}/usr/local/lib/drlink/frp-common.sh" || return 1
  bash -n "${staged}/usr/local/lib/drlink/frp-doctor-common.sh" || return 1
  bash -n "${staged}/usr/local/lib/drlink/uninstall-client.sh" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/frp_mgmt_auth.py" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/frp_health_check.py" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/frp_doctor.py" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/frp_support_bundle.py" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/frp_ctl_grammar.py" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/frp_cli_catalog.py" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/frp_version_identity.py" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/frp_service_profiles.py" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/drlink_cli.py" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/drlink_cli_json.py" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/frp_ctl_repl.py" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/drlink_mgmt_sync.py" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/drlink_agent_proxy.py" || return 1
  python3 -m py_compile "${staged}/usr/local/lib/drlink/drlink_install_transport.py" || return 1
  python3 -m py_compile "${staged}/usr/local/bin/frp-support-bundle" || return 1
  rm -rf "${staged}/usr/local/lib/drlink/__pycache__" \
    "${staged}/usr/local/lib/drlink/"*.pyc 2>/dev/null || true
  [[ -x "${staged}/usr/local/bin/frp-client" ]] || {
    echo "ERROR: staged frp-client is not executable" >&2
    return 1
  }
  [[ -x "${staged}/usr/local/bin/drlink" ]] || {
    echo "ERROR: staged drlink is not executable" >&2
    return 1
  }
  [[ -x "${staged}/usr/local/lib/drlink/frpctl" ]] || {
    echo "ERROR: staged internal frpctl backend is not executable" >&2
    return 1
  }
  [[ -x "${staged}/usr/local/bin/frp-support-bundle" ]] || {
    echo "ERROR: staged frp-support-bundle is not executable" >&2
    return 1
  }
  [[ -x "${staged}/usr/local/bin/frp-update" ]] || {
    echo "ERROR: staged frp-update is not executable" >&2
    return 1
  }
  if [[ "${FRP_CLIENT_UPGRADE_HOOK_FAIL:-}" == "validate" ]]; then
    echo "ERROR: simulated staged update validation failure" >&2
    return 1
  fi
  return 0
}

frp_client_upgrade_backup_tools() {
  local stamp dest live rel mode src backup_file
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  dest="$(frp_client_upgrade_backup_root)/${stamp}"
  mkdir -p "$dest"
  chmod 700 "$(frp_client_upgrade_backup_root)" 2>/dev/null || true
  chmod 700 "$dest"
  # An all-absent inventory is still a current-format snapshot. Preserve the
  # layout marker so restore does not mistake it for a legacy basename dump.
  mkdir -p "${dest}/files"
  while IFS=: read -r rel mode src; do
    [[ -n "$rel" ]] || continue
    live="$(frp_client_path "/${rel}")"
    backup_file="${dest}/files/${rel}"
    if [[ -f "$live" ]]; then
      mkdir -p "$(dirname "$backup_file")"
      install -m "$mode" "$live" "$backup_file"
      printf 'present %s\n' "$rel" >>"${dest}/manifest"
    else
      printf 'absent %s\n' "$rel" >>"${dest}/manifest"
    fi
  done < <(frp_client_upgrade_destinations)
  live="$(frp_client_version_file)"
  if [[ -f "$live" ]]; then
    install -m 0644 "$live" "${dest}/version"
    printf 'present version\n' >>"${dest}/manifest"
  else
    printf 'absent version\n' >>"${dest}/manifest"
  fi
  frp_client_capture_ai_agent_service_state "$dest"
  frp_client_mgmt_origin_invoke snapshot "${dest}/mgmt-origin-state" || return 1
  live="$(frp_allocator_ca_path)"
  if [[ -f "$live" ]]; then
    install -m 0644 "$live" "${dest}/allocator-ca.before"
  else
    touch "${dest}/allocator-ca.absent"
  fi
  python3 - "$(frp_client_upgrade_backup_root)" "$FRP_CLIENT_UPGRADE_BACKUP_KEEP" <<'PY'
import shutil, sys
from pathlib import Path
root = Path(sys.argv[1])
keep = int(sys.argv[2])
if not root.is_dir():
    raise SystemExit(0)
dirs = sorted([p for p in root.iterdir() if p.is_dir()], key=lambda p: p.name)
for extra in dirs[: max(0, len(dirs) - keep)]:
    shutil.rmtree(extra, ignore_errors=True)
PY
  printf '%s' "$dest"
}

frp_client_upgrade_validate_legacy_snapshot() {
  local backup="$1" inventory
  inventory="$(frp_client_upgrade_destinations)" || return 1
  python3 - "$backup" "$inventory" <<'PY'
import sys
from pathlib import Path, PurePosixPath

root = Path(sys.argv[1])
current = {line.split(":", 1)[0] for line in sys.argv[2].splitlines() if line}
manifest = root / "manifest"
if not manifest.is_file():
    raise SystemExit("ERROR: legacy snapshot manifest is missing")
seen = {}
listed = set()
for raw in manifest.read_text(encoding="utf-8").splitlines():
    if not raw:
        continue
    try:
        state, rel = raw.split(" ", 1)
    except ValueError:
        raise SystemExit("ERROR: legacy snapshot manifest entry is malformed")
    if state not in {"present", "absent"} or not rel:
        raise SystemExit("ERROR: legacy snapshot manifest entry is malformed")
    path = PurePosixPath(rel)
    if path.is_absolute() or ".." in path.parts:
        raise SystemExit("ERROR: legacy snapshot path is unsafe")
    if rel in listed:
        raise SystemExit("ERROR: legacy snapshot repeats a manifest path")
    listed.add(rel)
    if rel == "version":
        if state == "present" and not (root / "version").is_file():
            raise SystemExit("ERROR: legacy snapshot version file is missing")
        continue
    if state != "present":
        continue
    if rel not in current:
        raise SystemExit("ERROR: legacy snapshot contains an unmanaged path")
    name = path.name
    if name in seen and seen[name] != rel:
        raise SystemExit("ERROR: legacy snapshot has ambiguous duplicate basenames")
    seen[name] = rel
    if not (root / name).is_file():
        raise SystemExit("ERROR: legacy snapshot file is missing: " + name)
PY
}

frp_client_upgrade_restore_tools() {
  local backup="$1" live rel mode src backup_file
  [[ -d "$backup" ]] || return 1
  # Tools backups always write a manifest. FRP binary backups must never be
  # treated as management-tool snapshots (they would delete live tools).
  if [[ ! -f "${backup}/manifest" ]]; then
    echo "ERROR: snapshot is not a management-tools backup (missing manifest)." >&2
    return 1
  fi
  # Older helpers stored files by basename. Preflight every recorded present
  # path and reject duplicate basename mappings before any live-file mutation.
  if [[ ! -d "${backup}/files" ]] && ! frp_client_upgrade_validate_legacy_snapshot "$backup"; then
    echo "ERROR: legacy Agent snapshot cannot be mapped safely; installed files were not changed." >&2
    return 1
  fi
  if [[ "${FRP_CLIENT_UPGRADE_HOOK_ROLLBACK_FAIL:-}" == "1" ]]; then
    echo "ERROR: simulated update rollback failure" >&2
    return 1
  fi
  while IFS=: read -r rel mode src; do
    [[ -n "$rel" ]] || continue
    live="$(frp_client_path "/${rel}")"
    if [[ -d "${backup}/files" ]]; then
      backup_file="${backup}/files/${rel}"
      if [[ -f "$backup_file" ]]; then
        mkdir -p "$(dirname "$live")"
        install -m "$mode" "$backup_file" "$live"
      else
        rm -f "$live"
      fi
    else
      backup_file="${backup}/${rel##*/}"
      local state
      state="$(awk -v r="$rel" '$2==r {print $1; exit}' "${backup}/manifest")"
      if [[ "$state" == present && -f "$backup_file" ]]; then
        mkdir -p "$(dirname "$live")"
        install -m "$mode" "$backup_file" "$live"
      else
        rm -f "$live"
      fi
    fi
  done < <(frp_client_upgrade_destinations)
  live="$(frp_client_version_file)"
  if [[ -f "${backup}/version" ]]; then
    mkdir -p "$(dirname "$live")"
    install -m 0644 "${backup}/version" "$live"
  else
    rm -f "$live"
  fi
  frp_client_mgmt_origin_invoke restore "${backup}/mgmt-origin-state" || return 1
  if [[ -f "${backup}/legacy-frpc.service" ]]; then
    frp_legacy_client_unit_is_product_owned "${backup}/legacy-frpc.service" || return 1
    install -m 0644 "${backup}/legacy-frpc.service" "$(frp_client_path /etc/systemd/system/frpc.service)" || return 1
  fi
  live="$(frp_allocator_ca_path)"
  if [[ -f "${backup}/allocator-ca.before" ]]; then
    install -m 0644 "${backup}/allocator-ca.before" "$live" || return 1
  elif [[ -f "${backup}/allocator-ca.absent" ]]; then
    rm -f "$live" || return 1
  fi
  return 0
}

frp_client_upgrade_verify_restored() {
  local backup="$1" live rel mode src state backup_file
  [[ -f "${backup}/manifest" ]] || return 1
  if [[ ! -d "${backup}/files" ]] && ! frp_client_upgrade_validate_legacy_snapshot "$backup"; then
    return 1
  fi
  while IFS=: read -r rel mode src; do
    [[ -n "$rel" ]] || continue
    live="$(frp_client_path "/${rel}")"
    state="$(awk -v r="$rel" '$2==r {print $1; exit}' "${backup}/manifest")"
    if [[ -d "${backup}/files" ]]; then
      backup_file="${backup}/files/${rel}"
    else
      backup_file="${backup}/${rel##*/}"
    fi
    case "$state" in
      present)
        [[ -f "$live" && "$(frp_client_digest "$live")" == "$(frp_client_digest "$backup_file")" ]] \
          || return 1
        ;;
      absent|"")
        [[ ! -e "$live" ]] || return 1
        ;;
      *)
        return 1
        ;;
    esac
  done < <(frp_client_upgrade_destinations)
  live="$(frp_client_version_file)"
  state="$(awk '$2=="version" {print $1; exit}' "${backup}/manifest")"
  case "$state" in
    present)
      [[ -f "$live" && "$(frp_client_digest "$live")" == "$(frp_client_digest "${backup}/version")" ]] \
        || return 1
      ;;
    absent)
      [[ ! -e "$live" ]] || return 1
      ;;
    *)
      return 1
      ;;
  esac
  live="$(frp_allocator_ca_path)"
  if [[ -f "${backup}/allocator-ca.before" ]]; then
    [[ -f "$live" && "$(frp_client_digest "$live")" == "$(frp_client_digest "${backup}/allocator-ca.before")" ]] || return 1
  elif [[ -f "${backup}/allocator-ca.absent" ]]; then
    [[ ! -e "$live" ]] || return 1
  fi
  frp_client_mgmt_origin_invoke verify "${backup}/mgmt-origin-state" || return 1
}

frp_client_upgrade_post_mutation_guard() {
  [[ "${FRP_CLIENT_UPGRADE_HOOK_FAIL:-}" == "unbound-after-install" ]] || return 0
  echo "ERROR: simulated unexpected post-mutation abort" >&2
  return 1
}

_frp_client_upgrade_err() {
  local ec="${1:-$?}"
  if [[ "${_FRP_CLIENT_UPGRADE_MUTATION_STARTED:-0}" == "1" && \
        "${_FRP_CLIENT_UPGRADE_IN_ROLLBACK:-0}" != "1" && \
        "${_FRP_CLIENT_UPGRADE_ROLLBACK_DONE:-0}" != "1" && \
        -n "${_FRP_CLIENT_UPGRADE_BACKUP:-}" ]]; then
    frp_client_upgrade_rollback "$_FRP_CLIENT_UPGRADE_BACKUP" FILE_COMMIT_FAILED || true
  fi
  return "$ec"
}

# Arm the update ERR trap. With `set -E` bash (notably macOS bash 3.2) also runs
# ERR traps inside command substitutions and other subshells. A legitimate
# non-zero return there (for example `$(frp_macos_managed_python)` reporting "no
# managed runtime") must not roll back inside that subshell: the rollback status
# would be captured into the substituted value (a corrupt launchd plist
# ProgramArguments entry) and the staged tree would be deleted. The action only
# runs in the shell that armed the trap.
frp_client_upgrade_arm_err_trap() {
  # The staged path is kept in a global and expanded only when the trap fires,
  # so it is never spliced into the trap string (no quoting/injection surface).
  _FRP_CLIENT_UPGRADE_STAGED="$1"
  _FRP_CLIENT_UPGRADE_TRAP_SUBSHELL="${BASH_SUBSHELL:-0}"
  trap '_frp_ec=$?; if [[ "${BASH_SUBSHELL:-0}" == "${_FRP_CLIENT_UPGRADE_TRAP_SUBSHELL:-0}" ]]; then _frp_client_upgrade_err "$_frp_ec"; if [[ -n "${_FRP_CLIENT_UPGRADE_STAGED:-}" ]]; then rm -rf "$_FRP_CLIENT_UPGRADE_STAGED"; fi; return 1; fi' ERR
}

frp_client_upgrade_rollback() {
  local backup="$1" failure_class="${2:-FILE_COMMIT_FAILED}"
  if [[ "${_FRP_CLIENT_UPGRADE_ROLLBACK_DONE:-0}" == "1" ]]; then
    return "${_FRP_CLIENT_UPGRADE_ROLLBACK_RC:-1}"
  fi
  if [[ "${_FRP_CLIENT_UPGRADE_IN_ROLLBACK:-0}" == "1" ]]; then
    return 1
  fi
  _FRP_CLIENT_UPGRADE_IN_ROLLBACK=1
  if frp_client_assert_execution_payload_compatible "$backup/files" \
    && frp_client_upgrade_restore_tools "$backup" \
    && frp_client_upgrade_verify_restored "$backup" \
    && frp_client_restore_ai_agent_service_state "$backup"; then
    echo "UPGRADE_ROLLBACK=PASS"
    frp_emit_failure_class "$failure_class"
    frp_txn_clear client
    _FRP_CLIENT_UPGRADE_ROLLBACK_RC=0
    _FRP_CLIENT_UPGRADE_ROLLBACK_DONE=1
    _FRP_CLIENT_UPGRADE_IN_ROLLBACK=0
    return 0
  fi
  echo "UPGRADE_ROLLBACK=FAIL"
  frp_emit_failure_class UPDATE_ROLLBACK_FAILED
  echo "RECOVERY_REQUIRED" >&2
  frp_emit_update_rollback_recovery_guidance
  echo "PENDING_MARKER_CLEARED=NO"
  _FRP_CLIENT_UPGRADE_ROLLBACK_RC=1
  _FRP_CLIENT_UPGRADE_ROLLBACK_DONE=1
  _FRP_CLIENT_UPGRADE_IN_ROLLBACK=0
  return 1
}

frp_client_upgrade_stage() {
  local source="$1" staged="$2" rel mode src rows
  mkdir -p "$staged" || return 1
  rows="$(frp_client_upgrade_destinations "${source}/lib")" && [[ -n "$rows" ]] || return 1
  while IFS=: read -r rel mode src; do
    [[ -n "$rel" ]] || continue
    [[ -f "${source}/${src}" ]] || {
      echo "ERROR: update source is missing ${src}" >&2
      return 1
    }
    if ! mkdir -p "$(dirname "${staged}/${rel}")" || ! install -m "$mode" "${source}/${src}" "${staged}/${rel}" ||
        ! cmp -s "${source}/${src}" "${staged}/${rel}"; then
      echo "ERROR: ${src} could not be prepared in ${staged}; nothing was changed." >&2
      return 1
    fi
  done <<<"$rows"
}

frp_client_upgrade_install_staged() {
  local staged="$1" live rel mode src rendered rows
  local replaced=0
  rows="$(frp_client_upgrade_destinations "${staged}/usr/local/lib/drlink")" && [[ -n "$rows" ]] || return 1
  while IFS=: read -r rel mode src; do
    [[ -n "$rel" ]] || continue
    live="$(frp_client_path "/${rel}")"
    case "$rel" in
      etc/systemd/system/drlink-*.service)
        # Staged packages carry portable unit *templates*. EL8's distro
        # /usr/bin/python3 is 3.6 and cannot import current management code.
        # Render the previously selected compatible Python binary at the
        # atomic install boundary; otherwise an upgrade overwrites the
        # correct units with /usr/bin/python3 and reports false convergence.
        rendered="$(mktemp)" || return 1
        if ! frp_write_compatible_systemd_unit "${staged}/${rel}" "$rendered"; then
          rm -f "$rendered"
          return 1
        fi
        if ! frp_client_atomic_install "$rendered" "$live" "$mode"; then
          rm -f "$rendered"
          return 1
        fi
        rm -f "$rendered"
        ;;
      *)
        frp_client_atomic_install "${staged}/${rel}" "$live" "$mode" || return 1
        ;;
    esac
    replaced=$((replaced + 1))
    if [[ "$replaced" -eq 1 && "${FRP_CLIENT_UPGRADE_HOOK_FAIL:-}" == "install" ]]; then
      echo "ERROR: simulated tool install failure" >&2
      return 1
    fi
  # The install list must come from the staged (new) payload manifest. The live
  # manifest is the previous release's and omits files the new release adds;
  # reading it here would skip them, and verify (after the manifest is replaced)
  # would then fail and roll back every update across such a release boundary.
  done <<<"$rows"
  return 0
}

frp_client_upgrade_verify() {
  local ident_before="$1"
  local live rel mode src
  while IFS=: read -r rel mode src; do
    [[ -n "$rel" ]] || continue
    live="$(frp_client_path "/${rel}")"
    [[ -f "$live" ]] || {
      echo "ERROR: upgraded file missing: ${live}" >&2
      return 1
    }
  done < <(frp_client_upgrade_destinations)
  [[ -x "$(frp_client_path /usr/local/bin/frp-client)" ]] || return 1
  [[ -x "$(frp_client_path /usr/local/bin/drlink)" ]] || return 1
  [[ -x "$(frp_client_path /usr/local/lib/drlink/frpctl)" ]] || return 1
  local frpc
  frpc="$(frp_client_path /usr/local/bin/frpc)"
  if [[ ! -x "$frpc" ]] || ! "$frpc" --version >/dev/null 2>&1; then
    frp_emit_failure_class ENGINE_MISSING
    echo "The Relay Engine binary is missing. Run: sudo drlink system update engine" >&2
    return 1
  fi
  # The prior CLI remains usable through every failure point. Successful
  # upgrade retires it only after version/state/catalog verification commits.
  frp_load_client_state "$(frp_client_state_path)" || return 1
  if [[ -f "$(frp_client_toml_path)" ]]; then
    frp_client_verify_config "$(frp_client_toml_path)" || return 1
  fi
  if [[ "$ident_before" == enrolled && "$(frp_identity_status)" != enrolled ]]; then
    echo "ERROR: management identity was not preserved" >&2
    return 1
  fi
  if [[ "${FRP_CLIENT_UPGRADE_HOOK_FAIL:-}" == "verify" ]]; then
    echo "ERROR: simulated post-upgrade verification failure" >&2
    return 1
  fi
  frp_client_write_runtime_lineage "$(frp_client_lib_dir)" || return 1
  return 0
}

frp_client_installed_agent_payload_damaged() {
  local libdir
  libdir="$(frp_client_lib_dir)"
  python3 - "$libdir" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
manifest = root / "runtime-sha256.json"
try:
    sys.path.insert(0, str(root))
    from drlink_agent_payload import agent_lib_files
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    expected = payload["files"]
    if payload.get("schema") != 1 or not isinstance(expected, dict):
        raise ValueError("invalid manifest")
    if set(expected) != set(agent_lib_files()):
        raise ValueError("invalid manifest")
    for rel, digest in expected.items():
        if not isinstance(rel, str) or Path(rel).is_absolute() or ".." in Path(rel).parts:
            raise ValueError("invalid path")
        path = root / rel
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit(0)
except Exception:
    raise SystemExit(0)
raise SystemExit(1)
PY
}

frp_client_apply_upgrade() {
  local source="${1:-}"
  local check_only="${2:-0}"
  local previous target staged backup ident_before ident_after
  local installed_bundle target_bundle update_needed=1 agent_files_damaged=0
  local state_before toml_before access_before key_before pub_before mac_before
  local frp_before frp_after legacy_journal_status

  if [[ -z "$source" || ! -d "$source" ]]; then
    echo "ERROR: update source directory is required" >&2
    return 1
  fi
  if [[ ${EUID} -ne 0 && -z "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    echo "ERROR: run with sudo" >&2
    return 1
  fi

  frp_client_check_candidate_execution_floor "$source" source || return 1
  # Serialize against apply/sync/frp-update and other client mutations.
  frp_acquire_client_lock || return 1
  _frp_client_upgrade_release_lock() {
    frp_release_client_lock
    if [[ -n "${_FRP_CLIENT_UPGRADE_PRESERVATION_FD:-}" ]]; then
      # Literal descriptor: Bash 3.2 (macOS) has no {var} redirection.
      exec 8>&-
      unset _FRP_CLIENT_UPGRADE_PRESERVATION_FD
    fi
  }
  # shellcheck disable=SC2064
  trap '_frp_client_upgrade_release_lock' RETURN

  if [[ -f "$source/tools/frp_hostname_preflight.py" ]]; then
    if ! python3 "$source/tools/frp_hostname_preflight.py" \
      --db "$(frp_client_path /var/lib/drlink/drlink.db)"; then
      echo "HOSTNAME_POLICY_PREFLIGHT=WARNING preflight failed; existing rows preserved" >&2
    fi
  fi

  local kind="${_FRP_CLIENT_UPDATE_KIND:-bundle}"
  local candidate_meta candidate_channel="unknown" candidate_ref="unknown"
  local candidate_head=""
  local installed_channel installed_ref expected_channel="" expected_ref=""
  local target_channel_out target_ref_out target_bundle_out

  _FRP_CLIENT_UPGRADE_ROLLBACK_DONE=0
  _FRP_CLIENT_UPGRADE_ROLLBACK_RC=0
  _FRP_CLIENT_UPGRADE_IN_ROLLBACK=0
  _FRP_CLIENT_UPGRADE_MUTATION_STARTED=0
  _FRP_CLIENT_UPGRADE_SET_E=0
  # Client upgrade owns the client transaction marker only.
  FRP_TXN_ROLE=client
  export FRP_TXN_ROLE
  frp_txn_validate_role client || return 1
  frp_txn_require_no_engine_recovery client || return 1
  frp_client_upgrade_validate_existing || return 1
  if [[ "$check_only" != 1 ]]; then
    # A journal from the release being replaced cannot be resumed by the new
    # one; clear it only when local evidence proves it complete.
    # An unsafe or unsupported journal keeps blocking Apply, but it never
    # blocked an upgrade and must not now: the new release has to be installable.
    legacy_journal_status="$(frp_pending_recover_legacy)" || legacy_journal_status="PENDING_JOURNAL_PRESERVED=unsafe_or_unsupported"
    [[ "$legacy_journal_status" == PENDING_JOURNAL_NONE ]] || echo "$legacy_journal_status" >&2
    frp_txn_adopt_legacy_marker client || return 1
  fi
  if [[ "$check_only" == 1 ]] && { [[ -f "$(frp_txn_marker_path client)" ]] ||
      [[ -f "$(frp_txn_legacy_marker_path)" && "$(frp_txn_validate_marker "$(frp_txn_legacy_marker_path)")" == client ]]; }; then
    echo "ERROR: RECOVERY_REQUIRED: interrupted Agent update; check-only does not perform recovery." >&2
    return 1
  fi
  if [[ -f "$(frp_txn_marker_path client)" ]]; then
    echo "A previous software update was interrupted."
    local recovered="" op=""
    op="$(frp_txn_field operation)"
    recovered="$(frp_txn_field snapshot_path)"
    if [[ "$op" == "client-frp-update" ]]; then
      echo "ERROR: RECOVERY_REQUIRED: finish the interrupted engine update with drlink system update engine; product update cannot clear its journal." >&2
      return 1
    else
      if [[ -z "$recovered" || ! -d "$recovered" ]]; then
        echo "ERROR: pending Agent software update does not name a usable snapshot; refusing to guess the newest backup." >&2
        frp_emit_failure_class RECOVERY_REQUIRED
        return 1
      fi
      if ! frp_client_upgrade_restore_tools "$recovered" \
        || ! frp_client_upgrade_verify_restored "$recovered" \
        || ! frp_client_restore_ai_agent_service_state "$recovered"; then
        echo "ERROR: interrupted update could not be rolled back automatically." >&2
        frp_emit_failure_class RECOVERY_REQUIRED
        return 1
      fi
      echo "Restored the previous management files from backup."
      frp_txn_clear client
    fi
  fi

  previous="$(frp_client_installed_project_version)"
  installed_bundle="$(frp_client_installed_bundle_sha256)"
  installed_channel="$(frp_client_installed_release_channel)"
  installed_ref="$(frp_client_installed_source_ref)"
  target_bundle="$(frp_client_external_bundle_sha256)"
  expected_channel="$(frp_client_explicit_expected_channel || true)"
  expected_ref="${FRP_EXPECTED_SOURCE_REF:-}"
  frp_before="$(frp_client_installed_frp_version)"
  ident_before="$(frp_identity_status)"

  if [[ "$kind" != "source" && -z "$target_bundle" ]]; then
    frp_client_report_identity "$previous" "unknown" \
      "$installed_channel" "unknown" "$installed_ref" "unknown" \
      "$installed_bundle" "unknown"
    echo "FRP version               : ${FRP_VERSION}"
    echo
    frp_client_emit_legacy_secure_bridge
    return 1
  fi
  if [[ "$kind" != "source" ]] && ! frp_client_has_trustworthy_release_line \
      && [[ -z "$expected_channel" ]]; then
    frp_client_report_identity "$previous" "unknown" \
      "$installed_channel" "unknown" "$installed_ref" "unknown" \
      "$installed_bundle" "${target_bundle:-unknown}"
    echo "FRP version               : ${FRP_VERSION}"
    echo
    frp_client_emit_legacy_secure_bridge
    return 1
  fi

  if ! candidate_meta="$(frp_validate_release_source_metadata "$source" \
      "$expected_ref" "$expected_channel")"; then
    frp_emit_failure_class WRONG_METADATA
    return 1
  fi
  target="$(printf '%s' "$candidate_meta" | awk -F'\t' '{print $1}')"
  candidate_channel="$(printf '%s' "$candidate_meta" | awk -F'\t' '{print $2}')"
  candidate_ref="$(printf '%s' "$candidate_meta" | awk -F'\t' '{print $3}')"
  if [[ "$kind" == "source" && -z "$expected_ref" && "$candidate_channel" == "development" ]]; then
    local checkout_ref=""
    checkout_ref="$(frp_git_head_source_ref "$source" 2>/dev/null || true)"
    if [[ "$checkout_ref" =~ ^[0-9a-fA-F]{40}$ ]]; then
      candidate_ref="$(printf '%s' "$checkout_ref" | tr '[:upper:]' '[:lower:]')"
    fi
  fi
  candidate_head="$(frp_client_candidate_source_head "$source" "$candidate_ref")"
  PROJECT_VERSION="$target"
  frp_client_upgrade_source_version "$source"
  PROJECT_VERSION="$target"

  # Mixed-version policy: server first. Block Client N against Server N-1.
  if [[ "${FRP_CLIENT_SKIP_SERVER_VERSION_GATE:-}" != "1" ]]; then
    frp_client_require_server_compatible_for_upgrade "$target" || return 1
  fi

  target_channel_out="$candidate_channel"
  target_ref_out="$candidate_ref"
  target_bundle_out="${target_bundle:-unknown}"
  frp_client_report_identity "$previous" "$target" \
    "$installed_channel" "$target_channel_out" \
    "$installed_ref" "$target_ref_out" \
    "$installed_bundle" "$target_bundle_out"
  echo "FRP version               : ${FRP_VERSION}"
  echo

  if [[ "$previous" != "legacy / unknown" ]]; then
    local vcmp
    vcmp="$(frp_version_compare "$previous" "$target")"
    if [[ "$vcmp" == "gt" ]]; then
      echo "ERROR: installed project version ${previous} is newer than this bundle (${target})." >&2
      echo "Refusing to downgrade." >&2
      frp_emit_failure_class DOWNGRADE_REFUSED
      return 1
    fi
    if [[ "$vcmp" == "eq" ]]; then
      if [[ -n "$target_bundle" && "$installed_bundle" == "$target_bundle" ]]; then
        update_needed=0
      else
        update_needed=1
      fi
    fi
  fi

  if frp_client_installed_agent_payload_damaged; then
    agent_files_damaged=1
    frp_emit_failure_class AGENT_FILES_DAMAGED
    echo "Installed Agent files are missing or damaged; repairing from the qualified DRLink Server bundle." >&2
  fi
  if [[ "$agent_files_damaged" == "1" ]]; then
    update_needed=1
  fi

  if ! { declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; }; then
    if [[ "$update_needed" == "0" ]] && frp_client_linux_units_need_converge "$source"; then
      update_needed=1
    fi
  fi
  # Same-bundle convergence must still repair a legacy :6099 management origin.
  # Direct mode and an already-public origin stay on the early return.
  if [[ "$update_needed" == "0" ]]; then
    local origin_drift_rc=0
    frp_client_legacy_single443_mgmt_origin_drift || origin_drift_rc=$?
    if [[ "$origin_drift_rc" -eq 2 ]]; then
      echo "ERROR: could not inspect the management origin." >&2
      return 1
    fi
    if [[ "$origin_drift_rc" -eq 0 ]]; then
      update_needed=1
    fi
  fi
  # A matching bundle SHA must still repair stale SOURCE_REF/SOURCE_HEAD.
  # The next check is not-needed only after that identity matches.
  if [[ "$update_needed" == "0" ]] && ! frp_client_provenance_identity_matches \
      "$installed_ref" "$candidate_ref" "$candidate_head"; then
    update_needed=1
  fi

  if [[ "$check_only" == "1" ]]; then
    if [[ "$update_needed" == "0" ]]; then
      echo "Update                    : not needed"
    else
      echo "Update                    : available"
    fi
    echo "State mutation           : NO"
    echo
    echo "A software update does not require an Enrollment Code."
    echo "Agent state, public ports, and management identity are preserved."
    return 0
  fi

  if [[ "$update_needed" == "0" ]]; then
    echo "Update                    : not needed"
    return 0
  fi

  # The freshly installed lifecycle worker can reconcile pending intent when
  # its unit restarts. Exclude those writes throughout the protected snapshot
  # window. Both lock inodes remain stable across operations.
  local preservation_lock
  preservation_lock="$(frp_client_path /etc/frp/client-software-upgrade.lock)"
  # Bash 3.2 (macOS system Bash) cannot allocate descriptors with
  # brace-variable redirection, so the barrier uses the literal descriptor 8; nothing else
  # in the Agent management scripts opens descriptor 8.
  _FRP_CLIENT_UPGRADE_PRESERVATION_FD=8
  exec 8>>"$preservation_lock"
  chmod 0600 "$preservation_lock"
  if ! python3 - "$_FRP_CLIENT_UPGRADE_PRESERVATION_FD" <<'PY'
import fcntl, os, sys, time
# A persistent worker may already be inside a reconciliation pass. Wait for
# that pass to release the barrier; process liveness is not quiescence.
# Acquire before taking any protected-state snapshot, and fail closed if a
# stuck pass does not finish within the bounded coordination window. A pass
# over a populated Agent can exceed 30 seconds, especially during recovery.
wait_seconds = 180
if os.environ.get('FRP_CLIENT_TEST_ROOT'):
    wait_seconds = float(os.environ.get('FRP_TEST_CLIENT_UPGRADE_LOCK_WAIT_SECONDS', wait_seconds))
deadline = time.monotonic() + wait_seconds
while True:
    try:
        fcntl.flock(int(sys.argv[1]), fcntl.LOCK_EX | fcntl.LOCK_NB)
        break
    except BlockingIOError:
        if time.monotonic() >= deadline:
            sys.stderr.write('ERROR: Agent lifecycle reconciliation is running; retry the software upgrade.\n')
            raise SystemExit(1)
        time.sleep(0.05)
PY
  then
    return 1
  fi

  echo "Checking existing Agent state..."
  state_before="$(frp_client_digest "$(frp_client_state_path)")"
  toml_before="$(frp_client_digest "$(frp_client_toml_path)")"
  access_before="$(frp_client_digest "$(frp_client_access_path)")"
  key_before="$(frp_client_digest "$(frp_client_identity_key_path)")"
  pub_before="$(frp_client_digest "$(frp_client_identity_pub_path)")"
  mac_before="$(frp_client_digest "$(frp_client_identity_mac_path)")"

  staged="$(mktemp -d)"
  backup=""
  # shellcheck disable=SC2064
  trap 'rm -rf "'"$staged"'"; _frp_client_upgrade_release_lock' RETURN

  # Keep one candidate-owned payload catalog through staging, backup, install,
  # verification and rollback. The installed catalog can change mid-upgrade.
  local _FRP_CLIENT_CANDIDATE_PAYLOAD_LIBDIR="${source}/lib"
  echo "Staging new management files..."
  frp_client_upgrade_stage "$source" "$staged" || return 1

  echo "Validating staged files..."
  if ! frp_client_upgrade_validate_staged "$staged"; then
    echo "ERROR: staged update failed validation; existing installation was not changed." >&2
    echo "UPGRADE_ROLLBACK=NOT_REQUIRED"
    return 1
  fi

  echo "Backing up replaceable project files..."
  backup="$(frp_client_upgrade_backup_tools)" || return 1
  FRP_TXN_SNAPSHOT_PATH="$backup" \
  FRP_TXN_RELEASE_CHANNEL="$candidate_channel" \
  FRP_TXN_SOURCE_REF="$candidate_ref" \
  FRP_TXN_BUNDLE_SHA256="${target_bundle:-}" \
  FRP_TXN_MUTATION_STARTED=true \
    frp_txn_write client-update commit "$previous" "$target" || return 1
  _FRP_CLIENT_UPGRADE_MUTATION_STARTED=1
  _FRP_CLIENT_UPGRADE_BACKUP="$backup"
  frp_client_upgrade_arm_err_trap "$staged"
  if [[ "$-" != *E* ]]; then
    set -E
    _FRP_CLIENT_UPGRADE_SET_E=1
  fi

  # A missing or stale client unit restarts the relay only when a systemd
  # manager can apply it. Filesystem-only updates still install the unit
  # and must not report a relay restart.
  _restart_client_unit=0
  if ! { declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; }; then
    if frp_client_systemd_state_queryable \
      && frp_client_unit_file_needs_converge "$source" "drlink-client.service"; then
      _restart_client_unit=1
    fi
  fi
  _connection_before=0
  if [[ "$_restart_client_unit" == "1" ]] && frp_client_connection_ready; then
    _connection_before=1
  fi

  echo "Installing management files..."
  if ! frp_client_upgrade_install_staged "$staged"; then
    echo "ERROR: tool install failed; restoring previous management files." >&2
    frp_client_upgrade_rollback "$backup" FILE_COMMIT_FAILED || return 2
    return 1
  fi
  _ai_agent_converged=0
  _lifecycle_converged=0
  _frp_client_relay_restarted=0
  if ! frp_client_upgrade_migrate_allocator_ca; then
    echo "ERROR: failed to migrate enrolled allocator trust; restoring management files." >&2
    frp_client_upgrade_rollback "$backup" STATE_PRESERVATION_FAILED || return 2
    return 1
  fi
  if declare -F frp_is_darwin >/dev/null 2>&1 && frp_is_darwin; then
    if ! frp_client_converge_lifecycle_unit "$source"; then
      echo "ERROR: failed to converge macOS Agent lifecycle worker; restoring previous management files." >&2
      frp_client_upgrade_rollback "$backup" HEALTH_CHECK_FAILED || return 2
      return 1
    fi
    _lifecycle_converged=1
  else
    if ! frp_client_prepare_unprivileged "$source" ||
       ! frp_client_activate_linux_runtime_units "$_restart_client_unit"; then
      echo "ERROR: failed to converge Linux Agent units; restoring previous management files." >&2
      frp_client_upgrade_rollback "$backup" HEALTH_CHECK_FAILED || return 2
      return 1
    fi
    # A working connection must work again before the update counts as done.
    if [[ "$_connection_before" == "1" ]] && ! frp_client_wait_connection_ready 60; then
      echo "ERROR: the Agent did not reconnect after the update; restoring the previous version." >&2
      frp_client_upgrade_rollback "$backup" HEALTH_CHECK_FAILED || return 2
      return 1
    fi
    _ai_agent_converged=1
    _lifecycle_converged=1
  fi
  if ! frp_client_upgrade_post_mutation_guard; then
    echo "ERROR: unexpected post-mutation failure; restoring previous management files." >&2
    frp_client_upgrade_rollback "$backup" FILE_COMMIT_FAILED || return 2
    return 1
  fi

  echo "Verifying upgrade..."
  if ! frp_client_upgrade_verify "$ident_before"; then
    echo "ERROR: post-upgrade verification failed; restoring previous management files." >&2
    frp_client_upgrade_rollback "$backup" HEALTH_CHECK_FAILED || return 2
    return 1
  fi

  echo "Writing project version..."
  if [[ "${FRP_CLIENT_UPGRADE_HOOK_FAIL:-}" == "version" ]]; then
    echo "ERROR: simulated version/build-info write failure" >&2
    frp_client_upgrade_rollback "$backup" BUILD_INFO_WRITE_FAILED || return 2
    return 1
  fi
  if ! FRP_RELEASE_CHANNEL="$candidate_channel" \
      FRP_EXPECTED_SOURCE_REF="$candidate_ref" \
      FRP_EXPECTED_SOURCE_HEAD="$candidate_head" \
      FRP_BUNDLE_SHA256="${target_bundle:-}" \
      FRP_VERSION_REQUIRE_VERIFIED_BUNDLE=1 \
      PROJECT_VERSION="$target" \
      frp_client_write_version_file; then
    echo "ERROR: failed to write version file; restoring previous management files." >&2
    frp_client_upgrade_rollback "$backup" BUILD_INFO_WRITE_FAILED || return 2
    return 1
  fi

  if [[ "$(frp_client_digest "$(frp_client_state_path)")" != "$state_before" ]]; then
    echo "ERROR: client-state.json changed during software upgrade; restoring tools." >&2
    frp_client_upgrade_rollback "$backup" STATE_PRESERVATION_FAILED || return 2
    return 1
  fi
  if [[ -n "$toml_before" && "$(frp_client_digest "$(frp_client_toml_path)")" != "$toml_before" ]]; then
    echo "ERROR: frpc.toml changed during software upgrade; restoring tools." >&2
    frp_client_upgrade_rollback "$backup" STATE_PRESERVATION_FAILED || return 2
    return 1
  fi
  if [[ -n "$access_before" && "$(frp_client_digest "$(frp_client_access_path)")" != "$access_before" ]]; then
    echo "ERROR: access-info.txt changed during software upgrade; restoring tools." >&2
    frp_client_upgrade_rollback "$backup" STATE_PRESERVATION_FAILED || return 2
    return 1
  fi
  if [[ -n "$key_before" && "$(frp_client_digest "$(frp_client_identity_key_path)")" != "$key_before" ]]; then
    echo "ERROR: management identity changed during software upgrade; restoring tools." >&2
    frp_client_upgrade_rollback "$backup" STATE_PRESERVATION_FAILED || return 2
    return 1
  fi
  if [[ -n "$pub_before" && "$(frp_client_digest "$(frp_client_identity_pub_path)")" != "$pub_before" ]]; then
    echo "ERROR: management public identity changed during software upgrade; restoring tools." >&2
    frp_client_upgrade_rollback "$backup" STATE_PRESERVATION_FAILED || return 2
    return 1
  fi
  if [[ -n "$mac_before" && "$(frp_client_digest "$(frp_client_identity_mac_path)")" != "$mac_before" ]]; then
    echo "ERROR: management identity MAC changed during software upgrade; restoring tools." >&2
    frp_client_upgrade_rollback "$backup" STATE_PRESERVATION_FAILED || return 2
    return 1
  fi

  local mgmt_origin_result
  if ! mgmt_origin_result="$(frp_client_migrate_legacy_single443_mgmt_origin)"; then
    echo "ERROR: failed to converge single-443 management origin; restoring tools." >&2
    frp_client_upgrade_rollback "$backup" STATE_PRESERVATION_FAILED || return 2
    return 1
  fi
  if [[ "$mgmt_origin_result" == "CHANGED" ]]; then
    echo "Management origin        : converged to single-443 public port"
  else
    echo "Management origin        : unchanged"
  fi
  if [[ "${FRP_CLIENT_UPGRADE_HOOK_FAIL:-}" == "after-mgmt-origin" ]]; then
    echo "ERROR: simulated failure after management-origin migration" >&2
    frp_client_upgrade_rollback "$backup" STATE_PRESERVATION_FAILED || return 2
    return 1
  fi
  if [[ -n "$key_before" && "$(frp_client_digest "$(frp_client_identity_key_path)")" != "$key_before" ]]; then
    echo "ERROR: management identity changed while converging management origin; restoring tools." >&2
    frp_client_upgrade_rollback "$backup" STATE_PRESERVATION_FAILED || return 2
    return 1
  fi

  if ! frp_client_upgrade_project_enrolled_catalog; then
    echo "ERROR: enrolled services could not be projected into the Agent catalog." >&2
    frp_client_upgrade_rollback "$backup" STATE_PRESERVATION_FAILED || return 2
    return 1
  fi
  if ! frp_client_upgrade_reconcile_customer_proxy; then
    echo "ERROR: the saved customer proxy could not be applied to the FRP control connection." >&2
    echo "The Agent keeps the saved customer proxy and never falls back to Direct; restore the proxy route, then update again." >&2
    frp_client_upgrade_rollback "$backup" STATE_PRESERVATION_FAILED || return 2
    return 1
  fi
  ident_after="$(frp_identity_label)"
  frp_after="${FRP_VERSION}"
  rm -f "$(frp_client_path /usr/local/bin/frpctl)" "$(frp_client_path /usr/local/sbin/frpctl)" 2>/dev/null || true
  _FRP_CLIENT_UPGRADE_MUTATION_STARTED=0
  trap - ERR
  if [[ "${_FRP_CLIENT_UPGRADE_SET_E:-0}" == "1" ]]; then
    set +E
  fi
  frp_txn_clear client
  frp_audit_emit client_update.completed
  echo
  echo "Upgrade complete."
  echo "Project version : ${previous} -> ${target}"
  echo "Release channel : ${candidate_channel}"
  echo "Source ref      : ${candidate_ref}"
  if [[ -n "$target_bundle" ]]; then
    echo "Bundle SHA256   : ${target_bundle}"
  fi
  if [[ "$previous" == "$target" ]]; then
    echo "Same-version update : refreshed management files"
  fi
  if [[ "$frp_before" == "$frp_after" ]]; then
    echo "FRP version     : ${frp_after} (unchanged)"
  else
    echo "FRP version     : ${frp_before} -> ${frp_after}"
  fi
  echo "Agent state     : preserved"
  echo "Management ID   : ${ident_after}"
  if [[ "${_frp_client_relay_restarted:-0}" == "1" ]]; then
    echo "frpc restarted  : YES"
  else
    echo "frpc restarted  : NO"
  fi
  if [[ "${_ai_agent_converged:-0}" == "1" ]]; then
    echo "AI agent service : converged"
  fi
  if [[ "${_lifecycle_converged:-0}" == "1" ]]; then
    echo "Agent lifecycle service : converged"
  fi
  echo "Enrollment Code : NOT REQUIRED"
  return 0
}

frp_verify_client_update_artifact() {
  local archive="$1"
  local sums_file="${2:-}"
  local artifact_name="${3:-dist/bootstrap-client.sh}"
  local manifest_expected="${4:-}"
  local expected=""
  expected="${FRP_CLIENT_UPDATE_SHA256:-}"
  if [[ -z "$expected" && -n "${FRP_RELEASE_SHA256SUMS_FILE:-}" ]]; then
    sums_file="${FRP_RELEASE_SHA256SUMS_FILE}"
  fi
  if [[ -z "$expected" && -n "$sums_file" && -f "$sums_file" ]]; then
    expected="$(awk -v name="$artifact_name" '$2==name {print $1; exit}' "$sums_file")"
  fi
  if [[ -z "$expected" ]]; then
    echo "ERROR: update integrity metadata does not contain ${artifact_name}" >&2
    frp_emit_failure_class INTEGRITY_FAILED
    return 1
  fi
  expected="$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]]; then
    echo "ERROR: malformed SHA256 in Agent software update integrity metadata" >&2
    frp_emit_failure_class INTEGRITY_FAILED
    return 1
  fi
  if [[ -n "$manifest_expected" ]]; then
    manifest_expected="$(printf '%s' "$manifest_expected" | tr '[:upper:]' '[:lower:]')"
    if [[ ! "$manifest_expected" =~ ^[0-9a-f]{64}$ || "$expected" != "$manifest_expected" ]]; then
      echo "ERROR: qualified artifact manifest and SHA256SUMS disagree for ${artifact_name}" >&2
      frp_emit_failure_class INTEGRITY_FAILED
      return 1
    fi
  fi
  if ! frp_verify_sha256 "$expected" "$archive" >/dev/null; then
    echo "ERROR: downloaded Agent software update failed SHA256 verification" >&2
    frp_emit_failure_class INTEGRITY_FAILED
    return 1
  fi
  FRP_VERIFIED_CLIENT_UPDATE_SHA256="$expected"
  return 0
}

frp_client_server_local_update_origin() {
  local state allocator_url origin ca
  state="$(frp_client_state_path)"
  [[ -f "$state" ]] || return 1
  # Product update must resolve its download origin before apply-time state
  # migration runs. Treat only explicit WSS transport as single-443 evidence;
  # Direct/TCP on port 443 is intentionally ambiguous and remains unchanged.
  # This is read-only so "system update product --check" never mutates state.
  allocator_url="$(python3 - "$state" <<'PY' 2>/dev/null || true
import json
import sys
from urllib.parse import urlparse, urlunparse

try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(0)

url = str(data.get("allocator_url") or "").strip()
transport = str(data.get("frp_transport") or "").strip().lower()
try:
    public_port = int(data.get("frp_server_port"))
except (TypeError, ValueError):
    public_port = 0

parsed = urlparse(url)
try:
    current_port = parsed.port
except ValueError:
    current_port = None

if (
    transport == "wss"
    and parsed.scheme.lower() == "https"
    and parsed.hostname
    and current_port == 6099
    and 1 <= public_port <= 65535
    and public_port != 6099
):
    host = parsed.hostname
    if ":" in host:
        host = "[%s]" % host
    netloc = host if public_port == 443 else "%s:%s" % (host, public_port)
    url = urlunparse(
        (parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment)
    )

print(url)
PY
)"
  [[ -n "$allocator_url" ]] || return 1
  origin="$(frp_allocator_origin_url "$allocator_url" 2>/dev/null)" || return 1
  ca="$(frp_allocator_ca_path)"
  [[ -f "$ca" ]] || return 1
  printf '%s\t%s\n' "$origin" "$ca"
}

frp_client_parse_qualified_update_manifest() {
  local manifest="$1"
  python3 - "$manifest" <<'PY'
import json, re, sys
from pathlib import Path

try:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception as exc:
    raise SystemExit(f"ERROR: invalid qualified artifact manifest: {exc}")

if data.get("qualification_status") != "PASS":
    raise SystemExit("ERROR: qualified artifact manifest is not PASS")

channel = str(data.get("channel") or "").strip().lower()
if channel == "dev":
    channel = "development"
if channel not in {"development", "preview", "stable"}:
    raise SystemExit("ERROR: qualified artifact manifest has invalid release channel")

source_ref = str(
    data.get("immutable_source_ref")
    or data.get("git_ref")
    or data.get("source_head")
    or ""
).strip()
if not re.fullmatch(r"[0-9a-fA-F]{40}|v[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?", source_ref):
    raise SystemExit("ERROR: qualified artifact manifest has invalid immutable source ref")

artifact = None
for item in data.get("artifacts") or []:
    if isinstance(item, dict) and item.get("relative_path") == "agent/bootstrap-client.sh":
        artifact = item
        break
if artifact is None:
    raise SystemExit("ERROR: qualified artifact manifest is missing agent/bootstrap-client.sh")

sha = str(artifact.get("sha256") or "").lower()
if not re.fullmatch(r"[0-9a-f]{64}", sha):
    raise SystemExit("ERROR: qualified artifact manifest has invalid Agent SHA256")

artifact_head = str(artifact.get("source_head") or "").strip()
if artifact_head and re.fullmatch(r"[0-9a-fA-F]{40}", source_ref):
    if artifact_head.lower() != source_ref.lower():
        raise SystemExit("ERROR: qualified Agent artifact source HEAD does not match manifest source ref")

print(f"{channel}\t{source_ref}\t{sha}")
PY
}

frp_client_verify_fresh_source_provenance() {
  # The embedded manifest identifies the content parent. A generated-only
  # candidate is identified by the pinned Server's qualified outer bundle.
  local origin installer="${FRP_INSTALLER_URL:-}" work metadata channel source_ref digest ca expected_channel
  if [[ -z "$installer" ]]; then
    if [[ -n "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
      return 0
    fi
    echo "ERROR: fresh Agent installs require the configured DRLink Server's qualified installer URL." >&2
    return 1
  fi
  origin="$(frp_allocator_origin_url "$ALLOCATOR_URL")" || return 1
  if [[ "$installer" != "$origin/artifacts/agent/bootstrap-client.sh" ]]; then
    echo "ERROR: fresh Agent installs must use the configured DRLink Server's local qualified installer." >&2
    return 1
  fi
  [[ -f "${FRP_BUNDLE_FILE:-}" ]] || {
    echo "ERROR: fresh Server-local install requires the downloaded bundle file" >&2
    return 1
  }
  ca="${1:-$(frp_allocator_ca_path)}"
  work="$(mktemp -d)" || return 1
  if ! _FRP_SERVER_ARTIFACT_ORIGIN="$origin" _FRP_SERVER_ARTIFACT_CA="$ca" \
      frp_client_server_artifact_curl -fsSL --proto '=https' --cacert "$ca" \
      "$origin/artifacts/manifest.json" -o "$work/manifest.json" \
      || ! _FRP_SERVER_ARTIFACT_ORIGIN="$origin" _FRP_SERVER_ARTIFACT_CA="$ca" \
      frp_client_server_artifact_curl -fsSL --proto '=https' --cacert "$ca" \
      "$origin/artifacts/SHA256SUMS" -o "$work/SHA256SUMS"; then
    rm -rf "$work"
    return 1
  fi
  metadata="$(frp_client_parse_qualified_update_manifest "$work/manifest.json")" || { rm -rf "$work"; return 1; }
  IFS=$'\t' read -r channel source_ref digest <<<"$metadata"
  expected_channel="$(frp_client_explicit_expected_channel || true)"
  if [[ -n "$expected_channel" && "$expected_channel" != "$channel" ]]; then
    rm -rf "$work"
    echo "ERROR: fresh qualified artifact release channel does not match requested channel" >&2
    return 1
  fi
  # Do not let update-only checksum overrides replace the pinned fresh metadata.
  if ! FRP_CLIENT_UPDATE_SHA256='' FRP_RELEASE_SHA256SUMS_FILE='' \
      frp_verify_client_update_artifact "$FRP_BUNDLE_FILE" "$work/SHA256SUMS" agent/bootstrap-client.sh "$digest"; then
    rm -rf "$work"
    return 1
  fi
  rm -rf "$work"
  if [[ -n "${FRP_EXPECTED_SOURCE_REF:-}" && "$FRP_EXPECTED_SOURCE_REF" != "$source_ref" ]] \
      || [[ -n "${FRP_EXPECTED_SOURCE_HEAD:-}" && "$source_ref" =~ ^[0-9a-fA-F]{40}$ && "$FRP_EXPECTED_SOURCE_HEAD" != "$source_ref" ]]; then
    echo "ERROR: fresh qualified artifact source does not match requested source" >&2
    return 1
  fi
  export FRP_RELEASE_CHANNEL="$channel" FRP_EXPECTED_RELEASE_CHANNEL="$channel"
  export FRP_EXPECTED_SOURCE_REF="$source_ref" FRP_BUNDLE_SHA256="$digest"
  if [[ "$source_ref" =~ ^[0-9a-fA-F]{40}$ ]]; then
    export FRP_EXPECTED_SOURCE_HEAD="$source_ref"
  fi
}

frp_client_fetch_and_upgrade() {
  local source="${1:-}"
  local check_only="${2:-0}"
  local tmp archive metadata manifest channel source_ref explicit_channel=""
  local server_local=0 origin="" ca="" manifest_expected="" manifest_info="" installed_channel="" local_info="" rc=0
  if [[ -n "$source" ]]; then
    if [[ -z "${FRP_CLIENT_TEST_ROOT:-}" ]] && frp_client_has_enrolled_local_state; then
      echo "ERROR: enrolled Agent updates must use qualified artifacts from the configured DRLink Server; local source updates are refused." >&2
      frp_emit_failure_class DOWNLOAD_FAILED
      return 1
    fi
    _FRP_CLIENT_UPDATE_KIND=source frp_client_apply_upgrade "$source" "$check_only"
    return $?
  fi
  if [[ "${_FRP_CLIENT_UPDATE_URL_EXPLICIT:-0}" == "1" \
        || "${_FRP_CLIENT_UPDATE_METADATA_URL_EXPLICIT:-0}" == "1" ]]; then
    echo "NOTICE: explicit external Agent update URLs are ignored; updates come from the DRLink Server." >&2
  fi
  if [[ "${FRP_CLIENT_UPGRADE_HOOK_DOWNLOAD_FAIL:-}" == "1" ]]; then
    echo "ERROR: failed to download the Agent software update bundle" >&2
    return 1
  fi
  if [[ ${EUID} -ne 0 && -z "${FRP_CLIENT_TEST_ROOT:-}" ]]; then
    echo "ERROR: run with sudo" >&2
    return 1
  fi

  explicit_channel="$(frp_client_explicit_expected_channel || true)"
  if frp_client_has_enrolled_local_state; then
    if ! frp_client_has_trustworthy_release_line && [[ -z "$explicit_channel" ]]; then
      frp_client_report_identity \
        "$(frp_client_installed_project_version)" "unknown" \
        "$(frp_client_installed_release_channel)" "unknown" \
        "$(frp_client_installed_source_ref)" "unknown" \
        "$(frp_client_installed_bundle_sha256)" "unknown"
      frp_client_emit_legacy_secure_bridge
      return 1
    fi
  fi

  tmp="$(mktemp -d)"
  archive="${tmp}/bootstrap-client.sh"
  metadata="${tmp}/SHA256SUMS"
  manifest="${tmp}/manifest.json"
  trap 'rm -rf "'"$tmp"'"' RETURN

  if frp_client_has_enrolled_local_state; then
    local_info="$(frp_client_server_local_update_origin)" || {
      echo "ERROR: enrolled Agent cannot resolve its Server-local qualified artifact origin" >&2
      frp_emit_failure_class INTEGRITY_FAILED
      return 1
    }
    IFS=$'\t' read -r origin ca <<<"$local_info"

    echo "Downloading qualified update metadata from DRLink Server..."
    frp_client_server_artifact_curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 10 --max-time 3600 --speed-limit 1024 --speed-time 60 --cacert "$ca" \
      -o "$manifest" "${origin}/artifacts/manifest.json" || {
      echo "ERROR: failed to download Server-local qualified artifact manifest" >&2
      frp_emit_failure_class INTEGRITY_FAILED
      return 1
    }
    manifest_info="$(frp_client_parse_qualified_update_manifest "$manifest")" || {
      frp_emit_failure_class INTEGRITY_FAILED
      return 1
    }
    IFS=$'\t' read -r channel source_ref manifest_expected <<<"$manifest_info"

    installed_channel="$(frp_client_known_release_channel "$(frp_client_installed_release_channel)" 2>/dev/null || true)"
    if [[ -n "$installed_channel" && "$installed_channel" != "$channel" ]]; then
      echo "ERROR: Server-local qualified artifact channel ${channel} does not match installed channel ${installed_channel}" >&2
      frp_emit_failure_class INTEGRITY_FAILED
      return 1
    fi
    if [[ -n "$explicit_channel" && "$explicit_channel" != "$channel" ]]; then
      echo "ERROR: Server-local qualified artifact channel ${channel} does not match expected channel ${explicit_channel}" >&2
      frp_emit_failure_class INTEGRITY_FAILED
      return 1
    fi
    if [[ -n "${FRP_EXPECTED_SOURCE_REF:-}" ]] \
        && ! frp_client_provenance_token_equal "$FRP_EXPECTED_SOURCE_REF" "$source_ref"; then
      echo "ERROR: Server-local qualified artifact source ref ${source_ref} does not match expected ${FRP_EXPECTED_SOURCE_REF}" >&2
      frp_emit_failure_class INTEGRITY_FAILED
      return 1
    fi

    frp_client_server_artifact_curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 10 --max-time 3600 --speed-limit 1024 --speed-time 60 --cacert "$ca" \
      -o "$metadata" "${origin}/artifacts/SHA256SUMS" || {
      echo "ERROR: failed to download Server-local update integrity metadata" >&2
      frp_emit_failure_class INTEGRITY_FAILED
      return 1
    }
    frp_client_server_artifact_curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 10 --max-time 3600 --speed-limit 1024 --speed-time 60 --cacert "$ca" \
      -o "$archive" "${origin}/artifacts/agent/bootstrap-client.sh" || {
      echo "ERROR: failed to download Server-local Agent software update bundle" >&2
      frp_emit_failure_class DOWNLOAD_FAILED
      return 1
    }
    if ! frp_verify_client_update_artifact \
      "$archive" "$metadata" "agent/bootstrap-client.sh" "$manifest_expected"; then
      return 1
    fi
    server_local=1
  else
    echo "ERROR: Agent updates require enrolled Server-local qualified artifacts; no external download was attempted." >&2
    frp_emit_failure_class DOWNLOAD_FAILED
    return 1
  fi

  if ! frp_client_check_candidate_execution_floor "$archive" bundle; then
    frp_emit_failure_class INTEGRITY_FAILED
    return 1
  fi
  chmod 0755 "$archive"
  if [[ "$server_local" == "1" ]]; then
    echo "Applying qualified update from DRLink Server..."
  else
    echo "Applying update from downloaded bundle..."
  fi
  if [[ "$check_only" == "1" ]]; then
    if TMPDIR="$tmp" FRP_BUNDLE_SHA256="$FRP_VERIFIED_CLIENT_UPDATE_SHA256" \
      FRP_BUNDLE_FILE="$archive" FRP_RELEASE_CHANNEL="$channel" \
      FRP_EXPECTED_RELEASE_CHANNEL="$channel" \
      FRP_EXPECTED_SOURCE_REF="$source_ref" \
      _FRP_CLIENT_UPDATE_KIND=bundle \
      bash "$archive" --upgrade --check; then
      rc=0
    else
      rc=$?
    fi
  else
    if TMPDIR="$tmp" FRP_BUNDLE_SHA256="$FRP_VERIFIED_CLIENT_UPDATE_SHA256" \
      FRP_BUNDLE_FILE="$archive" FRP_RELEASE_CHANNEL="$channel" \
      FRP_EXPECTED_RELEASE_CHANNEL="$channel" \
      FRP_EXPECTED_SOURCE_REF="$source_ref" \
      _FRP_CLIENT_UPDATE_KIND=bundle \
      bash "$archive" --upgrade; then
      rc=0
    else
      rc=$?
    fi
  fi
  # The nested installer may install a RETURN trap while applying the bundle;
  # clean the outer downloaded bundle explicitly on both success and failure.
  rm -rf "$tmp"
  return "$rc"
}

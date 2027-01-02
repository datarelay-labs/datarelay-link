#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[[ -f "$BASE_DIR/lib/frp-common.sh" ]] || { echo "ERROR: missing project file: $BASE_DIR/lib/frp-common.sh" >&2; exit 1; }
# shellcheck source=lib/frp-common.sh
. "$BASE_DIR/lib/frp-common.sh"
frp_export_drlink_env_aliases

for f in \
  "$BASE_DIR/VERSION" \
  "$BASE_DIR/server/frp-port-allocator.py" \
  "$BASE_DIR/server/frp-access-plugin.py" \
  "$BASE_DIR/server/frp-egress-gateway.py" \
  "$BASE_DIR/server/drlink-tcp-egress.py" \
  "$BASE_DIR/server/migrate_token.py" \
  "$BASE_DIR/server/drlink-server.service" \
  "$BASE_DIR/server/drlink-allocator.service" \
  "$BASE_DIR/lib/frp_service_accounts.py" \
  "$BASE_DIR/lib/drlink_web_manager.py" \
  "$BASE_DIR/lib/drlink_web_authority.py" \
  "$BASE_DIR/lib/drlink_web_publication.py" \
  "$BASE_DIR/lib/drlink_web_files.py" \
  "$BASE_DIR/lib/drlink_dns.py" \
  "$BASE_DIR/lib/drlink_dns01.py" \
  "$BASE_DIR/lib/drlink_web_check.py" \
  "$BASE_DIR/lib/drlink_web_names.py" \
  "$BASE_DIR/server/drlink-relay-launch" \
  "$BASE_DIR/server/drlink-frontend.cil" \
  "$BASE_DIR/server/drlink-access.service" \
  "$BASE_DIR/server/drlink-egress.service" \
  "$BASE_DIR/server/drlink-tcp-egress.service" \
  "$BASE_DIR/server/drlink-frontend.service" \
  "$BASE_DIR/lib/frp_access_control.py" \
  "$BASE_DIR/lib/frp_egress_control.py" \
  "$BASE_DIR/lib/frp_egress_runtime.py" \
  "$BASE_DIR/lib/frp_service_profiles.py" \
  "$BASE_DIR/lib/frp_mgmt_auth.py" \
  "$BASE_DIR/lib/frp_pki.py" \
  "$BASE_DIR/lib/frp_frontend.py" \
  "$BASE_DIR/lib/frp_install_txn.py" \
  "$BASE_DIR/lib/frp_software_rollback.py" \
  "$BASE_DIR/lib/frp-server-upgrade.sh" \
  "$BASE_DIR/lib/frp_client_registry.py" \
  "$BASE_DIR/lib/frp_audit.py" \
  "$BASE_DIR/lib/frp_project_files.py" \
  "$BASE_DIR/lib/frp_control_locks.py" \
  "$BASE_DIR/lib/frp_server_config.py" \
  "$BASE_DIR/lib/server-project-files.manifest" \
  "$BASE_DIR/lib/frp-doctor-common.sh" \
  "$BASE_DIR/lib/frp_doctor.py" \
  "$BASE_DIR/lib/frp_support_bundle.py" \
  "$BASE_DIR/lib/frp_ctl_grammar.py" \
  "$BASE_DIR/lib/frp_cli_catalog.py" \
  "$BASE_DIR/lib/frp_version_identity.py" \
  "$BASE_DIR/lib/frp_cli_final_commands.json" \
  "$BASE_DIR/lib/drlink_control_db.py" \
  "$BASE_DIR/lib/drlink_control_plane.py" \
  "$BASE_DIR/lib/drlink_transitions.py" \
  "$BASE_DIR/lib/drlink_references.py" \
  "$BASE_DIR/lib/drlink_rule_expiry.py" \
  "$BASE_DIR/lib/drlink_expiry_relay.py" \
  "$BASE_DIR/lib/drlink_backup_seal.py" \
  "$BASE_DIR/lib/drlink_execution_exceptions.py" \
  "$BASE_DIR/lib/drlink_execution_accounts.py" \
  "$BASE_DIR/lib/drlink_ai_access_setup.py" \
  "$BASE_DIR/lib/drlink_ai_readiness.py" \
  "$BASE_DIR/lib/drlink_server_setup.py" \
  "$BASE_DIR/lib/drlink_web_enrollment.py" \
  "$BASE_DIR/lib/drlink_control_cli.py" \
  "$BASE_DIR/lib/drlink_service_diagnosis.py" \
  "$BASE_DIR/lib/drlink_mgmt_sync.py" \
  "$BASE_DIR/lib/drlink_agent_proxy.py" \
  "$BASE_DIR/lib/drlink_install_transport.py" \
  "$BASE_DIR/lib/drlink_install_grant.py" \
  "$BASE_DIR/lib/drlink_runtime_policy.py" \
  "$BASE_DIR/lib/drlink_ai_agent.py" \
  "$BASE_DIR/lib/drlink_mcp_runtime.py" \
  "$BASE_DIR/lib/drlink_mcp_bridge.py" \
  "$BASE_DIR/lib/drlink_mcp_server_executor.py" \
  "$BASE_DIR/lib/drlink_mcp_full_control.py" \
  "$BASE_DIR/lib/drlink_mcp_tls.py" \
  "$BASE_DIR/lib/drlink_mcp_tls_renew.py" \
  "$BASE_DIR/server/drlink-mcp-bridge.service" \
  "$BASE_DIR/server/drlink-mcp-tls-renew.service" \
  "$BASE_DIR/server/drlink-mcp-tls-renew.timer" \
  "$BASE_DIR/lib/drlink_cli.py" \
  "$BASE_DIR/lib/drlink_cli_json.py" \
  "$BASE_DIR/lib/frp_ctl_repl.py" \
  "$BASE_DIR/lib/frp_machine_id.py" \
  "$BASE_DIR/lib/frp_bounded_server.py" \
  "$BASE_DIR/lib/drlink_db_watch.py" \
  "$BASE_DIR/lib/frp_public_suffix.py" \
  "$BASE_DIR/lib/frp_policy_fingerprint.py" \
  "$BASE_DIR/lib/drlink_qualified_artifacts.py" \
  "$BASE_DIR/lib/data/public_suffix_list.dat" \
  "$BASE_DIR/release-manifest.json" \
  "$BASE_DIR/tools/frp-create-client" \
  "$BASE_DIR/tools/frp-enrollments" \
  "$BASE_DIR/tools/frp-enrollment-revoke" \
  "$BASE_DIR/tools/frp-enrollment-purge" \
  "$BASE_DIR/tools/frp-enroll-bulk" \
  "$BASE_DIR/tools/frp-groups" \
  "$BASE_DIR/tools/frp-group-set" \
  "$BASE_DIR/tools/frp-server-set" \
  "$BASE_DIR/tools/frp-project-update" \
  "$BASE_DIR/tools/frp-backup" \
  "$BASE_DIR/tools/frp-restore" \
  "$BASE_DIR/tools/frp-support-bundle" \
  "$BASE_DIR/tools/frp-update" \
  "$BASE_DIR/tools/frp-upstream" \
  "$BASE_DIR/tools/frpctl" \
  "$BASE_DIR/tools/drlink"; do
  [[ -f "$f" ]] || { echo "ERROR: missing project file: $f" >&2; exit 1; }
done

# shellcheck source=lib/frp-server-upgrade.sh
. "$BASE_DIR/lib/frp-server-upgrade.sh"

# Derive FRP_EXPECTED_SOURCE_REF from bootstrap/installer URL provenance when set.
frp_infer_expected_source_ref

DEFAULT_CLIENT_INSTALLER_URL="$(frp_default_client_installer_url)"
DEFAULT_WINDOWS_CLIENT_INSTALLER_URL="$(frp_default_windows_client_installer_url)"
# Historical owner/repo, concatenated only to recognize obsolete project URLs.
LEGACY_CLIENT_INSTALLER_OWNER='RickLee-kr'
LEGACY_CLIENT_INSTALLER_REPO='frp-auto-deploy'
# Former GitHub product identity before datarelay-labs/datarelay-link.
FORMER_CLIENT_INSTALLER_OWNER='xdr-labs'
FORMER_CLIENT_INSTALLER_REPO='frp-auto-deploy'
# Renamed product repository under the current org (pre datarelay-link).
RENAMED_CLIENT_INSTALLER_OWNER='datarelay-labs'
RENAMED_CLIENT_INSTALLER_REPO='frp-auto-deploy'

frp_server_fs() {
  local p="$1"
  if [[ -n "${FRP_SERVER_TEST_ROOT:-}" ]]; then
    printf '%s' "${FRP_SERVER_TEST_ROOT}${p}"
  else
    printf '%s' "$p"
  fi
}

frp_server_test_mode() {
  [[ -n "${FRP_SERVER_TEST_ROOT:-}" ]]
}

frp_server_config_path() {
  if [[ -n "${FRP_SERVER_CONFIG:-}" ]]; then
    printf '%s' "$FRP_SERVER_CONFIG"
  else
    frp_server_fs /etc/drlink/config.json
  fi
}

frp_apply_server_local_installer_urls() {
  local linux_url windows_url
  linux_url="$(frp_server_local_agent_url "$FRP_ALLOCATOR_PUBLIC_URL" linux)" || {
    frp_qualified_artifact_missing linux any
    return 1
  }
  windows_url="$(frp_server_local_agent_url "$FRP_ALLOCATOR_PUBLIC_URL" windows)" || {
    frp_qualified_artifact_missing windows amd64
    return 1
  }
  CLIENT_INSTALLER_URL="$linux_url"
  WINDOWS_CLIENT_INSTALLER_URL="$windows_url"
  if ! frp_validate_https_url "$CLIENT_INSTALLER_URL"; then
    echo "ERROR: client_installer_url must be a valid https:// URL" >&2
    exit 1
  fi
  if ! frp_validate_https_url "$WINDOWS_CLIENT_INSTALLER_URL"; then
    echo "ERROR: windows_client_installer_url must be a valid https:// URL" >&2
    exit 1
  fi
}

frp_server_install_qualified_artifacts() {
  frp_install_qualified_artifacts_from "$BASE_DIR"
}

frp_valid_https_url() {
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

frp_valid_tcp_port() {
  local port="${1:-}"
  [[ "$port" =~ ^[1-9][0-9]*$ ]] || return 1
  (( 10#$port >= 1 && 10#$port <= 65535 ))
}

frp_format_https_url() {
  local host="$1" port="$2" path="${3:-/enroll}"
  # Bracket IPv6 literals for URL authority (hostname/IPv4 unchanged).
  python3 -c '
import ipaddress, sys
host, port, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
text = str(host or "").strip()
if text.startswith("[") and text.endswith("]"):
    authority = text
else:
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        authority = text
    else:
        authority = ("[%s]" % text) if isinstance(parsed, ipaddress.IPv6Address) else text
if port == 443:
    print("https://%s%s" % (authority, path), end="")
else:
    print("https://%s:%s%s" % (authority, port, path), end="")
' "$host" "$port" "$path"
}

frp_pki_dir() {
  if [[ -n "${FRP_PKI_DIR:-}" ]]; then
    printf '%s' "$FRP_PKI_DIR"
  else
    frp_server_fs /etc/drlink/pki
  fi
}

frp_server_install_manifest_files() {
  local lib_dir="$1" sbin_dir="$2" bin_dir="$3" rel mode src dest_path rows
  rows="$(frp_server_upgrade_destinations "$BASE_DIR")" && [[ -n "$rows" ]] || return 1
  while IFS=: read -r rel mode src; do
    case "$rel" in
      usr/local/lib/drlink/*) dest_path="${lib_dir}/${rel#usr/local/lib/drlink/}" ;;
      usr/local/sbin/*) dest_path="${sbin_dir}/${rel#usr/local/sbin/}" ;;
      usr/local/bin/*) dest_path="${bin_dir}/${rel#usr/local/bin/}" ;;
      usr/bin/*) dest_path="$(frp_server_fs "/$rel")" ;;
      *) continue ;;
    esac
    if ! mkdir -p "$(dirname "$dest_path")" || ! install -m "$mode" "$BASE_DIR/$src" "$dest_path" ||
        ! cmp -s "$BASE_DIR/$src" "$dest_path"; then
      echo "ERROR: ${dest_path} could not be installed" >&2
      return 1
    fi
  done <<<"$rows"
}

frp_normalize_deployment_mode() {
  local raw="${1:-direct}"
  raw="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]')"
  raw="${raw//-/}"
  raw="${raw//_/}"
  case "$raw" in
    single443|enterprise|enterprisesingle443)
      printf '%s' 'single443'
      ;;
    direct|'')
      printf '%s' 'direct'
      ;;
    *)
      echo "ERROR: FRP_DEPLOYMENT_MODE must be direct or single443" >&2
      return 1
      ;;
  esac
}

frp_mode_is_single443() {
  [[ "${FRP_DEPLOYMENT_MODE:-direct}" == "single443" ]]
}

frp_confirm_mode_switch() {
  local from_mode="$1" to_mode="$2"
  echo
  echo "WARNING: switching deployment mode from ${from_mode} to ${to_mode} is a cutover." >&2
  echo "WARNING: Agent Hosts using the previous Link Control transport will disconnect." >&2
  echo "WARNING: first export each Agent configuration: sudo drlink system export configuration agent.yaml" >&2
  echo "WARNING: follow the explicit Agent uninstall/re-enrollment/reapply workflow in docs/DEPLOYMENT_MODES.md." >&2
  echo "WARNING: this is not a zero-downtime migration." >&2
  if frp_has_tty; then
    local answer=""
    read -r -p "Type SWITCH to confirm this maintenance-window cutover: " answer </dev/tty || true
    if [[ "$answer" != "SWITCH" ]]; then
      echo "ERROR: mode switch was not confirmed" >&2
      return 1
    fi
    return 0
  fi
  case "${FRP_CONFIRM_MODE_SWITCH:-}" in
    1|yes|YES|true|TRUE) return 0 ;;
  esac
  echo "ERROR: set FRP_CONFIRM_MODE_SWITCH=yes for a non-interactive mode switch" >&2
  return 1
}

frp_nginx_bin() {
  if [[ -n "${FRP_NGINX_BIN:-}" && -x "${FRP_NGINX_BIN}" ]]; then
    printf '%s' "$FRP_NGINX_BIN"
    return 0
  fi
  if [[ -x /usr/sbin/nginx ]]; then
    printf '%s' /usr/sbin/nginx
    return 0
  fi
  command -v nginx 2>/dev/null || true
}

frp_nginx_stream_module_path() {
  local candidate
  if [[ -n "${DRLINK_NGINX_STREAM_MODULE:-}" && -f "$DRLINK_NGINX_STREAM_MODULE" ]]; then
    printf '%s' "$DRLINK_NGINX_STREAM_MODULE"
    return 0
  fi
  # nginx 1.14 of Enterprise Linux 8 has a stream module that cannot read TLS
  # server names, so the module must also know the directive.
  for candidate in /usr/lib/nginx/modules/ngx_stream_module.so \
    /usr/lib64/nginx/modules/ngx_stream_module.so \
    /usr/lib/x86_64-linux-gnu/nginx/modules/ngx_stream_module.so; do
    grep -qs ssl_preread "$candidate" || continue
    printf '%s' "$candidate"
    return 0
  done
  return 1
}

frp_el8_choose_nginx_stream() {
  # The default nginx of Enterprise Linux 8 (1.14) cannot publish web services.
  # Called only while no nginx is installed; a module stream that the operator
  # already enabled is refused by the package manager and stays as it is.
  local bin stream
  frp_el8_family && [[ "${PACKAGE_MANAGER:-}" == dnf ]] || return 0
  bin="$(frp_package_manager_bin dnf)"
  for stream in 1.24 1.22 1.20; do
    frp_install_package_manager_command "$bin" -y module enable "nginx:${stream}" && return 0
  done
  return 0
}

frp_offer_nginx_stream_module() {
  # Web publishing can be enabled later without another install. The base
  # single443 frontend does not need this module, so a miss is only reported.
  frp_nginx_stream_module_path >/dev/null && return 0
  frp_server_test_mode && return 0
  if [[ -z "${PACKAGE_MANAGER:-}" ]]; then
    frp_detect_package_manager || return 0
  fi
  case "${PACKAGE_MANAGER:-}" in
    apt) (install_dependencies_apt libnginx-mod-stream) || true ;;
    dnf) (install_dependencies_dnf nginx-mod-stream) || true ;;
    yum) (install_dependencies_yum nginx-mod-stream) || true ;;
  esac
  if ! frp_nginx_stream_module_path >/dev/null; then
    echo "WARNING: no nginx stream module that reads TLS server names; install one before 'set server web-publishing enabled'" >&2
    if frp_el8_family; then
      echo "WARNING: on Enterprise Linux 8 it is part of the nginx:1.24 module stream" >&2
    fi
  fi
  return 0
}

frp_ensure_nginx_stream_module() {
  local module
  if ! python3 - "$(frp_server_fs /etc/drlink/config.json)" <<'PY' >/dev/null 2>&1
import json, sys
try:
    cfg = json.load(open(sys.argv[1], encoding='utf-8'))
except (OSError, ValueError):
    cfg = {}
raise SystemExit(0 if cfg.get('web_publishing') is True else 1)
PY
  then
    frp_offer_nginx_stream_module
    return 0
  fi
  module="$(frp_nginx_stream_module_path || true)"
  [[ -n "$module" ]] && return 0
  if frp_server_test_mode; then
    return 0
  fi
  if [[ -z "${PACKAGE_MANAGER:-}" ]]; then
    frp_detect_package_manager
  fi
  case "${PACKAGE_MANAGER:-}" in
    apt) install_dependencies_apt libnginx-mod-stream ;;
    dnf) install_dependencies_dnf nginx-mod-stream ;;
    yum) install_dependencies_yum nginx-mod-stream ;;
    *)
      echo "ERROR: nginx stream module is required for shared-443 Remote Service hostnames" >&2
      return 1
      ;;
  esac
  if ! frp_nginx_stream_module_path >/dev/null; then
    echo "ERROR: nginx stream module package installed without a compatible module" >&2
    return 1
  fi
}

frp_nginx_ownership_path() {
  frp_server_fs /var/lib/drlink/nginx-ownership
}

frp_nginx_package_is_installed() {
  local status=""
  if [[ -n "${FRP_INSTALL_HOOK_NGINX_PACKAGE_INSTALLED:-}" ]]; then
    [[ "${FRP_INSTALL_HOOK_NGINX_PACKAGE_INSTALLED}" == "1" ]]
    return
  fi
  if frp_server_test_mode; then
    return 1
  fi
  case "${PACKAGE_MANAGER:-}" in
    apt)
      status="$(dpkg-query -W -f '${Status}' nginx 2>/dev/null || true)"
      [[ "$status" == *'install ok installed'* ]]
      return
      ;;
    dnf|yum)
      rpm -q nginx >/dev/null 2>&1
      return
      ;;
  esac
  if command -v dpkg-query >/dev/null 2>&1; then
    status="$(dpkg-query -W -f '${Status}' nginx 2>/dev/null || true)"
    [[ "$status" == *'install ok installed'* ]]
    return
  fi
  if command -v rpm >/dev/null 2>&1; then
    rpm -q nginx >/dev/null 2>&1
    return
  fi
  return 1
}

frp_distro_nginx_is_active() {
  if [[ -n "${FRP_INSTALL_HOOK_NGINX_SERVICE_ACTIVE:-}" ]]; then
    [[ "${FRP_INSTALL_HOOK_NGINX_SERVICE_ACTIVE}" == "1" ]]
    return
  fi
  if frp_server_skip_systemd; then
    return 1
  fi
  command -v systemctl >/dev/null 2>&1 || return 1
  frp_server_systemctl is-active --quiet nginx.service
}

frp_distro_nginx_is_enabled() {
  if [[ -n "${FRP_INSTALL_HOOK_NGINX_SERVICE_ENABLED:-}" ]]; then
    [[ "${FRP_INSTALL_HOOK_NGINX_SERVICE_ENABLED}" == "1" ]]
    return
  fi
  if frp_server_skip_systemd; then
    return 1
  fi
  command -v systemctl >/dev/null 2>&1 || return 1
  frp_server_systemctl is-enabled --quiet nginx.service
}

frp_distro_nginx_unit_exists() {
  if frp_server_skip_systemd; then
    return 1
  fi
  command -v systemctl >/dev/null 2>&1 || return 1
  frp_server_systemctl cat nginx.service >/dev/null 2>&1
}

frp_nginx_is_single443_reinstall() {
  local existing
  existing="$(frp_normalize_deployment_mode "${EXISTING_DEPLOYMENT_MODE:-direct}")" || existing=direct
  [[ "$existing" == "single443" ]]
}

frp_nginx_snapshot_state() {
  FRP_NGINX_PACKAGE_WAS_INSTALLED=0
  FRP_NGINX_SERVICE_WAS_ACTIVE=0
  FRP_NGINX_SERVICE_WAS_ENABLED=0
  if frp_nginx_package_is_installed; then
    FRP_NGINX_PACKAGE_WAS_INSTALLED=1
  fi
  if frp_distro_nginx_is_active; then
    FRP_NGINX_SERVICE_WAS_ACTIVE=1
  fi
  if frp_distro_nginx_is_enabled; then
    FRP_NGINX_SERVICE_WAS_ENABLED=1
  fi
  # nginx-core, nginx-extras, a vendor package or a build of the operator: an
  # nginx.service that is there now is not ours, whatever its package is called.
  if [[ "$FRP_NGINX_SERVICE_WAS_ACTIVE$FRP_NGINX_SERVICE_WAS_ENABLED" != "00" ]] || frp_distro_nginx_unit_exists; then
    FRP_NGINX_PACKAGE_WAS_INSTALLED=1
  fi
  # An installation that was cut off between adding the package and disabling its
  # autostart left this record: that nginx.service is still ours to clean up.
  local record
  record="$(frp_nginx_ownership_path)"
  if [[ "$(frp_read_kv_file "$record" NGINX_PACKAGE_INSTALLED_BY_PROJECT)" == 1 &&
        "$(frp_read_kv_file "$record" NGINX_DISTRO_DISABLED_BY_PROJECT)" == 0 ]]; then
    FRP_NGINX_PACKAGE_WAS_INSTALLED=0
  fi
}

frp_nginx_emit_preexisting_conflict() {
  echo "ERROR: pre-existing nginx.service is active/enabled." >&2
  echo "ERROR: Enterprise single-443 uses a project-owned nginx instance." >&2
  echo "ERROR: stop/reconfigure the existing nginx service before switching modes." >&2
  if [[ "$(frp_normalize_deployment_mode "${EXISTING_DEPLOYMENT_MODE:-direct}")" == "direct" ]]; then
    echo "ERROR: existing Direct deployment was not modified." >&2
  fi
}

frp_nginx_preflight() {
  frp_mode_is_single443 || return 0
  frp_nginx_snapshot_state
  # Reinstall of project-owned single-443: distro nginx.service is not
  # drlink-frontend.service and does not stand in its way.
  if frp_nginx_is_single443_reinstall; then
    return 0
  fi
  if [[ "$FRP_NGINX_PACKAGE_WAS_INSTALLED" == "1" ]] && \
     { [[ "$FRP_NGINX_SERVICE_WAS_ACTIVE" == "1" ]] || [[ "$FRP_NGINX_SERVICE_WAS_ENABLED" == "1" ]]; }; then
    frp_nginx_emit_preexisting_conflict
    return 1
  fi
  return 0
}

frp_nginx_stop_disable_distro() {
  echo "nginx.service came with the nginx package that this installation added; it is stopped and disabled."
  if frp_server_skip_systemd; then
    frp_server_record_action "stop nginx.service"
    frp_server_record_action "disable nginx.service"
    return 0
  fi
  frp_server_systemctl stop nginx.service >/dev/null 2>&1 || true
  frp_server_systemctl disable nginx.service >/dev/null 2>&1 || true
  if frp_distro_nginx_is_active || frp_distro_nginx_is_enabled; then
    echo "ERROR: nginx.service could not be stopped and disabled." >&2
    return 1
  fi
}

frp_nginx_write_ownership() {
  local path installed_by=0 disabled_by=0
  path="$(frp_nginx_ownership_path)"
  installed_by="${FRP_NGINX_PACKAGE_INSTALLED_BY_PROJECT:-0}"
  disabled_by="${FRP_NGINX_DISTRO_DISABLED_BY_PROJECT:-0}"
  frp_atomic_write "$path" 0600 <<EOF
NGINX_PACKAGE_PREEXISTING=${FRP_NGINX_PACKAGE_WAS_INSTALLED:-0}
NGINX_SERVICE_WAS_ACTIVE=${FRP_NGINX_SERVICE_WAS_ACTIVE:-0}
NGINX_SERVICE_WAS_ENABLED=${FRP_NGINX_SERVICE_WAS_ENABLED:-0}
NGINX_PACKAGE_INSTALLED_BY_PROJECT=${installed_by}
NGINX_DISTRO_DISABLED_BY_PROJECT=${disabled_by}
EOF
}

frp_nginx_reconcile_distro_unit() {
  frp_mode_is_single443 || return 0
  FRP_NGINX_PACKAGE_INSTALLED_BY_PROJECT=0
  FRP_NGINX_DISTRO_DISABLED_BY_PROJECT=0
  if [[ "${FRP_NGINX_PACKAGE_WAS_INSTALLED:-0}" != "1" ]]; then
    # Case A: this install brought in the nginx package. Distro nginx.service
    # often auto-starts on TCP/80; stop and disable it. Use drlink-frontend only.
    frp_nginx_stop_disable_distro || return 1
    FRP_NGINX_PACKAGE_INSTALLED_BY_PROJECT=1
    FRP_NGINX_DISTRO_DISABLED_BY_PROJECT=1
  elif frp_nginx_is_single443_reinstall; then
    # Case D: the first installation left nginx.service off, so one that is on
    # now belongs to the operator. The record of the first installation stays.
    if frp_distro_nginx_is_active || frp_distro_nginx_is_enabled; then
      echo "NOTE: nginx.service of this host is not part of Data Relay Link (it uses drlink-frontend.service) and stays as it is."
    fi
    [[ ! -f "$(frp_nginx_ownership_path)" ]] || return 0
  fi
  # Case B: package already installed and nginx.service was inactive/disabled.
  # Leave it that way. Do not enable or start distro nginx.service.
  frp_nginx_write_ownership
}

frp_tcp_port_is_listening() {
  local port="$1" raw=""
  [[ "$port" =~ ^[1-9][0-9]*$ ]] || return 1
  if ! command -v ss >/dev/null 2>&1; then
    return 1
  fi
  raw="$(ss -H -lnt 2>/dev/null || ss -lnt 2>/dev/null || true)"
  printf '%s\n' "$raw" | awk -v p="$port" '
    $1 ~ /^(State|Netid)$/ { next }
    {
      addr=$4
      gsub(/\]$/, "", addr)
      sub(/^.*:/, "", addr)
      if (addr == p) found=1
    }
    END { exit found ? 0 : 1 }
  '
}

# Who listens on a TCP port of this machine, for a message. Nothing is ever stopped.
frp_tcp_port_user() {
  local port="$1" found="" entry
  for entry in ${FRP_INSTALL_HOOK_PORT_USERS:-}; do
    [[ "${entry%%:*}" == "$port" ]] && { printf '%s' "${entry#*:}"; return 0; }
  done
  found="$(ss -H -lntp "sport = :${port}" 2>/dev/null | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | sort -u | head -n 3 | paste -sd, - || true)"
  printf '%s' "${found:-another program}"
}

# Only a new installation: an existing one holds its own ports.
frp_install_port_busy() {
  local port="$1" entry
  [[ "${EXISTING_SERVER_CONFIG:-}" != "1" ]] || return 1
  for entry in ${FRP_INSTALL_HOOK_PORT_USERS:-}; do
    [[ "${entry%%:*}" == "$port" ]] && return 0
  done
  frp_server_skip_systemd && return 1
  frp_tcp_port_is_listening "$port"
}

frp_free_install_port() {
  local port
  for port in "$@"; do
    frp_install_port_busy "$port" || { printf '%s' "$port"; return 0; }
  done
  printf '%s' "$1"
}

# Asks for a port and, at a terminal, asks again while something else uses it.
prompt_free_port() {
  local label="$1" default="$2" var="$3"
  shift 3
  local given="${!var:-}"
  while true; do
    prompt "$label" "$default" "$var"
    if [[ -n "$given" ]] || ! frp_has_tty || ! frp_install_port_busy "${!var}"; then
      return 0
    fi
    default="$(frp_free_install_port "$@")"
    # None of them is free: the check before the installation says what to do.
    ! frp_install_port_busy "$default" || return 0
    echo "TCP/${!var} is used by $(frp_tcp_port_user "${!var}") on this machine. It keeps running; choose another Port, for example ${default}."
    printf -v "$var" '%s' ""
  done
}

frp_print_deployment_modes() {
  cat <<'EOF'

Deployment mode
---------------
Choose by the network of your Managed Hosts and by who connects.

  1) Direct [default]
     The Managed Hosts can reach this Server on more than one TCP Port, for
     example inside your own network, and no AI client on the Internet is needed.
     Link Control uses TCP/443, enrollment and management use TCP/6099. When
     TCP/443 is used by another service, another free Port works as well.

  2) Enterprise single-443
     The Managed Hosts may go out only by HTTPS on TCP/443, or ChatGPT or Claude
     connects through MCP. Link Control, enrollment and management share one
     HTTPS Port, TCP/443. No other service of this machine can use that Port.

These are the Ports that Managed Hosts use to reach this Server. A published
service such as SSH or RDP is something else: in both modes it gets a Port of its
own on this Server (6000-6098) for the people who connect to it.

The mode can be changed later by the reviewed procedure in
docs/DEPLOYMENT_MODES.md. The Managed Hosts are then enrolled again.

EOF
}

frp_explain_443_for_single443() {
  local port="$1"
  echo "TCP/${port} is used by $(frp_tcp_port_user "$port") on this machine, and Enterprise single-443 needs it for itself."
  echo "Nothing was changed and that service keeps running. You can:"
  echo "  - choose Direct, which works with another Port;"
  echo "  - move that service to another Port or machine yourself, then run this installation again;"
  echo "  - install the Link Server on a machine or IP address whose TCP/${port} is free."
}

# Before anything is changed: every port that the new Server opens has to be free.
frp_install_port_preflight() {
  local entry name port variable failed=0
  local -a wanted=()
  if frp_mode_is_single443; then
    if frp_install_port_busy "$FRP_CONTROL_PUBLIC_PORT"; then
      echo "ERROR: TCP/${FRP_CONTROL_PUBLIC_PORT} is already in use by another service." >&2
      frp_explain_443_for_single443 "$FRP_CONTROL_PUBLIC_PORT" >&2
      failed=1
    fi
  fi
  wanted+=("Link Control|$FRP_CONTROL_LISTEN_PORT|FRP_CONTROL_LISTEN_PORT")
  wanted+=("Enrollment and management|$FRP_ALLOCATOR_LISTEN_PORT|FRP_ALLOCATOR_LISTEN_PORT")
  wanted+=("Internet Access|$FRP_EGRESS_LISTEN_PORT|FRP_EGRESS_LISTEN_PORT")
  for entry in "${wanted[@]}"; do
    IFS='|' read -r name port variable <<<"$entry"
    frp_install_port_busy "$port" || continue
    echo "ERROR: ${name} needs TCP/${port}, which is used by $(frp_tcp_port_user "$port") on this machine." >&2
    echo "ERROR: that service keeps running. Choose another Port for ${name}: run the installation again with ${variable}=<free port>." >&2
    failed=1
  done
  [[ "$failed" == 0 ]] || echo "ERROR: nothing was installed or changed." >&2
  return "$failed"
}

frp_frontend_port_preflight() {
  local port occupant_ok=0
  frp_mode_is_single443 || return 0
  port="${FRP_CONTROL_PUBLIC_PORT:-}"
  if [[ "${FRP_INSTALL_HOOK_FRONTEND_PORT_BUSY:-}" == "1" ]]; then
    echo "ERROR: TCP/${port} is already in use by another service." >&2
    echo "ERROR: Enterprise single-443 needs this public port for the HTTPS/WSS frontend." >&2
    echo "ERROR: existing Direct deployment was not modified." >&2
    return 1
  fi
  if frp_server_skip_systemd; then
    return 0
  fi
  if ! frp_tcp_port_is_listening "$port"; then
    return 0
  fi
  # Direct frps already bound on this local port: cutover will restart it onto the backend port.
  if [[ "$(frp_normalize_deployment_mode "${EXISTING_DEPLOYMENT_MODE:-direct}")" == "direct" && \
        "${EXISTING_CONTROL_LISTEN_PORT:-}" == "$port" ]]; then
    occupant_ok=1
  fi
  # Reinstall of an existing single-443 frontend that already owns the port.
  if [[ "$(frp_normalize_deployment_mode "${EXISTING_DEPLOYMENT_MODE:-direct}")" == "single443" ]]; then
    occupant_ok=1
  fi
  if [[ "$occupant_ok" == "1" ]]; then
    return 0
  fi
  echo "ERROR: TCP/${port} is already in use by another service." >&2
  echo "ERROR: Enterprise single-443 needs this public port for the HTTPS/WSS frontend." >&2
  if [[ -n "${EXISTING_DEPLOYMENT_MODE:-}" ]]; then
    echo "ERROR: existing Direct deployment was not modified." >&2
  fi
  if command -v systemctl >/dev/null 2>&1 && frp_server_systemctl is-active --quiet nginx 2>/dev/null; then
    echo "ERROR: distro nginx.service is active; stop or rebind it before using drlink-frontend.service." >&2
  fi
  return 1
}

frp_ensure_nginx() {
  local bin
  bin="$(frp_nginx_bin)"
  if [[ -n "$bin" && -x "$bin" ]]; then
    FRP_NGINX_BIN="$bin"
    frp_ensure_nginx_stream_module
    return 0
  fi
  if frp_server_test_mode; then
    FRP_NGINX_BIN="${FRP_NGINX_BIN:-/usr/sbin/nginx}"
    return 0
  fi
  MISSING_COMMANDS=(nginx)
  if [[ -z "${PACKAGE_MANAGER:-}" ]]; then
    frp_detect_package_manager
  fi
  if [[ -z "${PACKAGE_MANAGER:-}" ]]; then
    echo "ERROR: nginx is required for Enterprise single-443 mode" >&2
    return 1
  fi
  frp_packages_for_missing "$PACKAGE_MANAGER"
  if [[ "${FRP_NGINX_PACKAGE_WAS_INSTALLED:-0}" != 1 ]]; then
    # The package starts nginx.service at once. Written first, so that a run
    # after an interruption knows whose service that is.
    FRP_NGINX_PACKAGE_INSTALLED_BY_PROJECT=1 FRP_NGINX_DISTRO_DISABLED_BY_PROJECT=0 \
      frp_nginx_write_ownership || return 1
  fi
  case "$PACKAGE_MANAGER" in
    apt) install_dependencies_apt "${PACKAGES[@]}" ;;
    dnf)
      frp_el8_choose_nginx_stream
      install_dependencies_dnf "${PACKAGES[@]}"
      ;;
    yum) install_dependencies_yum "${PACKAGES[@]}" ;;
    *)
      echo "ERROR: unsupported package manager: ${PACKAGE_MANAGER}" >&2
      return 1
      ;;
  esac
  bin="$(frp_nginx_bin)"
  if [[ -z "$bin" || ! -x "$bin" ]]; then
    echo "ERROR: nginx could not be installed: the nginx binary was not found" >&2
    # Nothing was added, not even the unit: an nginx that is there at the next run is not ours.
    if [[ "${FRP_NGINX_PACKAGE_WAS_INSTALLED:-0}" != 1 ]] && ! frp_distro_nginx_unit_exists; then
      rm -f "$(frp_nginx_ownership_path)"
    fi
    return 1
  fi
  FRP_NGINX_BIN="$bin"
  frp_ensure_nginx_stream_module
}

frp_valid_public_host() {
  local host="${1:-}"
  [[ -n "$host" ]] || return 1
  if [[ "$host" == *$'\n'* || "$host" == *$'\r'* || "$host" == *$'\t'* || "$host" == *' '* ]]; then
    return 1
  fi
  if [[ "$host" == *';'* || "$host" == *'|'* || "$host" == *'&'* || "$host" == *'$'* || "$host" == *'`'* || "$host" == *'<'* || "$host" == *'>'* || "$host" == *"'"* || "$host" == *'"'* || "$host" == *'\\'* || "$host" == *'/'* ]]; then
    return 1
  fi
  return 0
}

frp_valid_public_ip_literal() {
  local value="${1:-}"
  python3 - "$value" <<'PY'
import ipaddress, sys
text = (sys.argv[1] or '').strip()
if text.startswith('[') and text.endswith(']'):
    text = text[1:-1]
try:
    ipaddress.ip_address(text)
except ValueError:
    raise SystemExit(1)
raise SystemExit(0)
PY
}

frp_valid_public_hostname() {
  local value="${1:-}"
  [[ -n "$value" ]] || return 0
  python3 - "$BASE_DIR/lib/frp_server_config.py" "$value" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location('frp_server_config', sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
try:
    mod.validate_public_hostname(sys.argv[2], required=True)
except Exception:
    raise SystemExit(1)
raise SystemExit(0)
PY
}

frp_has_tty() {
  [[ -e /dev/tty && -r /dev/tty && -w /dev/tty ]] || return 1
  { true </dev/tty >/dev/tty; } 2>/dev/null || return 1
  return 0
}

prompt() {
  local label="$1" default="$2" var="$3"
  local current="${!var:-}"
  if [[ -n "$current" ]]; then return 0; fi
  local value="" prompt_text
  # Keep the immutable prompt text visually separate from the editable value.
  # Use readline (-e) with -p so Backspace never walks into the prompt prefix.
  if [[ -n "$default" ]]; then
    prompt_text="${label} [${default}]: "
  else
    prompt_text="${label}: "
  fi
  if frp_has_tty; then
    IFS= read -e -r -p "$prompt_text" value </dev/tty || true
  fi
  printf -v "$var" '%s' "${value:-$default}"
}

require_value() {
  local var="$1" label="$2"
  if [[ -z "${!var:-}" ]]; then
    echo "ERROR: ${label} is required." >&2
    echo "Set ${var} for non-interactive install, or enter it when prompted." >&2
    exit 1
  fi
}

# Overridable wrappers so installer tests can mock systemd/curl/sleep.
frp_server_systemctl() {
  systemctl "$@"
}

frp_server_curl() {
  curl "$@"
}

frp_server_journalctl() {
  journalctl "$@"
}

frp_server_sleep() {
  sleep "$@"
}

frp_allocator_ready_timeout_sec() {
  local timeout="${FRP_ALLOCATOR_READY_TIMEOUT_SEC:-30}"
  if [[ ! "$timeout" =~ ^[1-9][0-9]*$ ]]; then
    timeout=30
  fi
  printf '%s' "$timeout"
}

frp_allocator_ready_interval_sec() {
  local interval="${FRP_ALLOCATOR_READY_INTERVAL_SEC:-1}"
  if [[ ! "$interval" =~ ^[0-9]+([.][0-9]+)?$ ]] || [[ "$interval" == "0" || "$interval" == "0.0" ]]; then
    interval=1
  fi
  printf '%s' "$interval"
}

frp_print_unit_diagnostics() {
  local unit="$1"
  echo >&2
  echo "----- systemctl status ${unit} -----" >&2
  frp_server_systemctl status "$unit" --no-pager -l >&2 || true
  echo >&2
  echo "----- journalctl -u ${unit} -----" >&2
  frp_server_journalctl -u "$unit" -n 50 --no-pager >&2 || true
}

frp_wait_unit_active() {
  local unit="$1"
  local timeout interval start now
  timeout="$(frp_allocator_ready_timeout_sec)"
  interval="$(frp_allocator_ready_interval_sec)"
  start="$(date +%s)"
  while true; do
    if frp_server_systemctl is-active --quiet "$unit"; then
      return 0
    fi
    now="$(date +%s)"
    if (( now - start >= timeout )); then
      echo "ERROR: ${unit} did not become active within ${timeout} seconds" >&2
      frp_print_unit_diagnostics "$unit"
      return 1
    fi
    frp_server_sleep "$interval"
  done
}

frp_wait_unit_steady() {
  # A program that ends right after its start is "active" for a moment and "active" again after systemd's restart.
  local unit="$1" pid
  frp_wait_unit_active "$unit" || return 1
  pid="$(frp_server_systemctl show -p MainPID --value "$unit" 2>/dev/null || true)"
  frp_server_sleep 3
  if frp_server_systemctl is-active --quiet "$unit" &&
      [[ "$(frp_server_systemctl show -p MainPID --value "$unit" 2>/dev/null || true)" == "$pid" ]]; then
    return 0
  fi
  echo "ERROR: ${unit} started and ended again" >&2
  frp_print_unit_diagnostics "$unit"
  return 1
}

frp_wait_allocator_ready() {
  local port="${1:-${FRP_ALLOCATOR_LISTEN_PORT:-${FRP_ALLOCATOR_PORT:-6099}}}"
  local timeout interval start now url announced=0 ca
  timeout="$(frp_allocator_ready_timeout_sec)"
  interval="$(frp_allocator_ready_interval_sec)"
  url="https://127.0.0.1:${port}/healthz"
  ca="${FRP_ALLOCATOR_READY_CA:-$(frp_pki_dir)/ca.crt}"
  start="$(date +%s)"

  while true; do
    if ! frp_server_systemctl is-active --quiet drlink-allocator; then
      echo "ERROR: drlink-allocator.service stopped before becoming ready" >&2
      frp_print_unit_diagnostics drlink-allocator
      return 1
    fi
    if frp_server_curl -fsS --connect-timeout 2 --max-time 5 --cacert "$ca" "$url" >/dev/null 2>&1; then
      return 0
    fi
    now="$(date +%s)"
    if (( now - start >= timeout )); then
      echo "ERROR: the HTTPS service of the Link Server did not become ready within ${timeout} seconds" >&2
      frp_print_unit_diagnostics drlink-allocator
      return 1
    fi
    if [[ "$announced" == "0" ]]; then
      echo "Waiting for the HTTPS service of the Link Server on ${url} ..."
      announced=1
    fi
    frp_server_sleep "$interval"
  done
}

frp_wait_http_ready() {
  # UNIT LABEL URL: the unit answers /healthz with 200, or it stopped, or the time is over. One request a try.
  local unit="$1" label="$2" url="$3" timeout interval start reply code body
  timeout="$(frp_allocator_ready_timeout_sec)"
  interval="$(frp_allocator_ready_interval_sec)"
  start="$(date +%s)"
  frp_wait_unit_active "$unit" || return 1
  while true; do
    reply="$(frp_server_curl -sS -w '\n%{http_code}' --connect-timeout 2 --max-time 5 "$url" 2>/dev/null || true)"
    code="${reply##*$'\n'}"
    body="${reply%$'\n'*}"
    [[ "$code" != "200" ]] || return 0
    if ! frp_server_systemctl is-active --quiet "$unit"; then
      echo "ERROR: ${label} stopped before /healthz answered" >&2
      break
    fi
    if (( $(date +%s) - start >= timeout )); then
      echo "ERROR: ${label} /healthz was not ready within ${timeout}s (last HTTP ${code:-000}, expected 200)" >&2
      break
    fi
    frp_server_sleep "$interval"
  done
  [[ -z "$body" || "$body" == "$code" ]] || echo "ERROR: ${label} /healthz body: ${body}" >&2
  frp_print_unit_diagnostics "$unit"
  return 1
}

frp_server_prepare_host() {
  frp_require_bash || exit 1
  frp_detect_architecture || exit 1
  if frp_server_test_mode; then
    return 0
  fi
  frp_detect_platform
  frp_detect_package_manager
  frp_print_detected_linux
  echo
  frp_require_systemd || {
    frp_emit_failure_class INSTALL_PRECHECK_FAILED
    exit 1
  }
  FRP_DEPENDENCY_ROLE=server
  if [[ "${FRP_INSTALL_HOOK_DEP_FAIL:-}" == "1" ]]; then
    echo "ERROR: simulated package manager failure" >&2
    frp_emit_failure_class DEPENDENCY_INSTALL_FAILED
    exit 1
  fi
  if ! ensure_dependencies; then
    frp_emit_failure_class DEPENDENCY_INSTALL_FAILED
    exit 1
  fi
  frp_require_python || {
    frp_emit_failure_class INSTALL_PRECHECK_FAILED
    exit 1
  }
}

load_existing_server_config() {
  local path loaded
  path="$(frp_server_config_path)"
  EXISTING_PUBLIC_IP=""
  EXISTING_CONTROL_PORT=""
  EXISTING_CONTROL_PUBLIC_PORT=""
  EXISTING_CONTROL_LISTEN_PORT=""
  EXISTING_PORT_START=""
  EXISTING_PORT_END=""
  EXISTING_ALLOCATOR_PORT=""
  EXISTING_ALLOCATOR_PUBLIC_PORT=""
  EXISTING_ALLOCATOR_LISTEN_PORT=""
  EXISTING_ALLOCATOR_URL=""
  EXISTING_CLIENT_INSTALLER_URL=""
  EXISTING_WINDOWS_CLIENT_INSTALLER_URL=""
  EXISTING_DEPLOYMENT_MODE=""
  EXISTING_SERVER_CONFIG=""
  EXISTING_PUBLIC_HOSTNAME=""
  EXISTING_BOOTSTRAP_HOSTNAME=""
  EXISTING_PUBLIC_URL_HOST=""
  EXISTING_EGRESS_LISTEN_ADDR=""
  EXISTING_EGRESS_LISTEN_PORT=""
  EXISTING_EGRESS_CONTROL_FILE=""
  EXISTING_EGRESS_CONN_LOG_FILE=""
  # Missing config is a supported fresh-install path.
  [[ -e "$path" ]] || return 0
  if [[ ! -r "$path" ]]; then
    echo "ERROR: existing server config is not readable: $path" >&2
    echo "Refusing to continue; fix permissions or restore from backup." >&2
    return 1
  fi
  # Authoritative config that exists must parse as a JSON object. Malformed or
  # wrong-type config must fail closed — never look like a fresh install.
  if ! loaded="$(python3 - "$path" <<'PY'
import json, shlex, sys
from pathlib import Path
path = Path(sys.argv[1])
try:
    raw = path.read_text(encoding='utf-8')
except OSError as exc:
    print('ERROR: failed to read server config %s: %s' % (path, exc), file=sys.stderr)
    raise SystemExit(1)
try:
    cfg = json.loads(raw)
except json.JSONDecodeError as exc:
    print(
        'ERROR: existing server config is malformed JSON: %s (%s)' % (path, exc),
        file=sys.stderr,
    )
    print(
        'Refusing to treat corrupted authoritative config as a fresh install.',
        file=sys.stderr,
    )
    raise SystemExit(1)
if not isinstance(cfg, dict):
    print(
        'ERROR: existing server config must be a JSON object: %s (got %s)'
        % (path, type(cfg).__name__),
        file=sys.stderr,
    )
    print(
        'Refusing to treat corrupted authoritative config as a fresh install.',
        file=sys.stderr,
    )
    raise SystemExit(1)
print('EXISTING_SERVER_CONFIG=1')
mapping = {
    'public_host': 'EXISTING_PUBLIC_IP',
    'public_ip': 'EXISTING_PUBLIC_IP',
    'public_hostname': 'EXISTING_PUBLIC_HOSTNAME',
    'bootstrap_hostname': 'EXISTING_BOOTSTRAP_HOSTNAME',
    'public_url_host': 'EXISTING_PUBLIC_URL_HOST',
    'enrollment_public_host': 'EXISTING_PUBLIC_URL_HOST',
    'control_port': 'EXISTING_CONTROL_PORT',
    'frp_control_public_port': 'EXISTING_CONTROL_PUBLIC_PORT',
    'frp_control_listen_port': 'EXISTING_CONTROL_LISTEN_PORT',
    'port_start': 'EXISTING_PORT_START',
    'port_end': 'EXISTING_PORT_END',
    'listen_port': 'EXISTING_ALLOCATOR_LISTEN_PORT',
    'allocator_listen_port': 'EXISTING_ALLOCATOR_LISTEN_PORT',
    'allocator_public_port': 'EXISTING_ALLOCATOR_PUBLIC_PORT',
    'client_installer_url': 'EXISTING_CLIENT_INSTALLER_URL',
    'windows_client_installer_url': 'EXISTING_WINDOWS_CLIENT_INSTALLER_URL',
    'deployment_mode': 'EXISTING_DEPLOYMENT_MODE',
    'egress_listen_addr': 'EXISTING_EGRESS_LISTEN_ADDR',
    'egress_listen_port': 'EXISTING_EGRESS_LISTEN_PORT',
    'egress_control_file': 'EXISTING_EGRESS_CONTROL_FILE',
    'egress_conn_log_file': 'EXISTING_EGRESS_CONN_LOG_FILE',
}
# public_ip is the control endpoint; public_host is a legacy synonym.
# Prefer public_ip when both exist so a stale public_host cannot override IP.
order = [
    'public_host', 'public_ip', 'public_hostname', 'bootstrap_hostname',
    'public_url_host', 'enrollment_public_host',
    'control_port', 'frp_control_public_port', 'frp_control_listen_port',
    'port_start', 'port_end',
    'listen_port', 'allocator_listen_port', 'allocator_public_port',
    'client_installer_url', 'windows_client_installer_url',
    'deployment_mode',
    'egress_listen_addr', 'egress_listen_port',
    'egress_control_file', 'egress_conn_log_file',
]
seen = {}
for key in order:
    envname = mapping[key]
    value = cfg.get(key)
    if value is None or value == '':
        continue
    seen[envname] = str(value)
if 'EXISTING_DEPLOYMENT_MODE' not in seen:
    # Pre-2.1 configs omit deployment_mode. An existing server is Direct.
    seen['EXISTING_DEPLOYMENT_MODE'] = 'direct'
for envname, value in seen.items():
    print(f'{envname}={shlex.quote(value)}')
url = str(cfg.get('allocator_public_url') or '').strip()
if url.lower().startswith('https://'):
    print('EXISTING_ALLOCATOR_URL=' + shlex.quote(url))
PY
)"; then
    return 1
  fi
  eval "$loaded"
}

resolve_server_settings() {
  local user_set_mode=0 user_control_public=0 user_control_listen=0
  local user_alloc_public=0 user_alloc_listen=0 user_alloc_url=0
  local existing_mode="" choice="" control_default=443

  if [[ -n "${FRP_DEPLOYMENT_MODE:-}" ]]; then
    user_set_mode=1
  fi
  if [[ -n "${FRP_CONTROL_PUBLIC_PORT:-}" || -n "${FRP_CONTROL_PORT:-}" ]]; then
    user_control_public=1
  fi
  if [[ -n "${FRP_CONTROL_LISTEN_PORT:-}" ]]; then
    user_control_listen=1
  fi
  # A single FRP_CONTROL_PORT sets both public and listen (legacy).
  if [[ -n "${FRP_CONTROL_PORT:-}" && -z "${FRP_CONTROL_LISTEN_PORT:-}" && -z "${FRP_CONTROL_PUBLIC_PORT:-}" ]]; then
    user_control_listen=1
  fi
  if [[ -n "${FRP_ALLOCATOR_PUBLIC_PORT:-}" ]]; then
    user_alloc_public=1
  fi
  if [[ -n "${FRP_ALLOCATOR_LISTEN_PORT:-}" || -n "${FRP_ALLOCATOR_PORT:-}" ]]; then
    user_alloc_listen=1
  fi
  if [[ -n "${FRP_ALLOCATOR_PUBLIC_URL:-}" || -n "${FRP_ALLOCATOR_URL:-}" ]]; then
    user_alloc_url=1
  fi

  if [[ -z "${FRP_PUBLIC_IP:-}" && -n "${FRP_PUBLIC_HOST:-}" ]]; then
    FRP_PUBLIC_IP="$FRP_PUBLIC_HOST"
  fi
  if [[ -z "${FRP_ALLOCATOR_PUBLIC_URL:-}" && -n "${FRP_ALLOCATOR_URL:-}" ]]; then
    FRP_ALLOCATOR_PUBLIC_URL="$FRP_ALLOCATOR_URL"
  fi

  FRP_PUBLIC_IP="${FRP_PUBLIC_IP:-${EXISTING_PUBLIC_IP:-}}"
  FRP_PUBLIC_HOST="${FRP_PUBLIC_HOST:-$FRP_PUBLIC_IP}"
  # Remember whether the operator/test supplied the hostname (including empty).
  # An explicit empty value means "use the public IP only" and must not prompt.
  local public_hostname_explicit=0
  if [[ -n "${FRP_PUBLIC_HOSTNAME+x}" ]]; then
    public_hostname_explicit=1
  fi
  FRP_PUBLIC_HOSTNAME="${FRP_PUBLIC_HOSTNAME-${EXISTING_PUBLIC_HOSTNAME:-}}"
  FRP_BOOTSTRAP_HOSTNAME="${FRP_BOOTSTRAP_HOSTNAME:-${EXISTING_BOOTSTRAP_HOSTNAME:-}}"
  FRP_INTERNAL_IP="${FRP_INTERNAL_IP:-}"
  FRP_PORT_START="${FRP_PORT_START:-${EXISTING_PORT_START:-}}"
  FRP_PORT_END="${FRP_PORT_END:-${EXISTING_PORT_END:-}}"
  # Re-infer after env/existing installer URLs are visible so exact-SHA RC
  # installs persist SOURCE_REF and matching default client installer URLs.
  # Precedence: explicit env URL provenance → local git HEAD → config URLs →
  # channel default. Git HEAD must beat a stale premature vPROJECT_VERSION
  # URL left in config from an earlier pretags install.
  frp_infer_expected_source_ref
  frp_infer_expected_source_ref_from_git_source "$BASE_DIR"
  frp_infer_expected_source_from_release_manifest "$BASE_DIR"
  DEFAULT_CLIENT_INSTALLER_URL="$(frp_default_client_installer_url)"
  DEFAULT_WINDOWS_CLIENT_INSTALLER_URL="$(frp_default_windows_client_installer_url)"
  CLIENT_INSTALLER_URL="$DEFAULT_CLIENT_INSTALLER_URL"
  WINDOWS_CLIENT_INSTALLER_URL="$DEFAULT_WINDOWS_CLIENT_INSTALLER_URL"
  FRP_MODE_SWITCH=0

  # Public vs listen: dedicated vars win; a single legacy FRP_CONTROL_PORT or
  # existing control_port is used for both only when the split was never set
  # (pre-P2.8 they were always equal).
  if [[ -z "${FRP_CONTROL_PUBLIC_PORT:-}" ]]; then
    FRP_CONTROL_PUBLIC_PORT="${EXISTING_CONTROL_PUBLIC_PORT:-}"
  fi
  if [[ -z "${FRP_CONTROL_LISTEN_PORT:-}" ]]; then
    FRP_CONTROL_LISTEN_PORT="${EXISTING_CONTROL_LISTEN_PORT:-}"
  fi
  if [[ -z "${FRP_CONTROL_PUBLIC_PORT:-}" && -z "${FRP_CONTROL_LISTEN_PORT:-}" ]]; then
    FRP_CONTROL_PUBLIC_PORT="${FRP_CONTROL_PORT:-${EXISTING_CONTROL_PORT:-}}"
    FRP_CONTROL_LISTEN_PORT="${FRP_CONTROL_PORT:-${EXISTING_CONTROL_PORT:-}}"
  fi
  if [[ -z "${FRP_CONTROL_PUBLIC_PORT:-}" && -n "${FRP_CONTROL_LISTEN_PORT:-}" ]]; then
    FRP_CONTROL_PUBLIC_PORT="$FRP_CONTROL_LISTEN_PORT"
  fi
  if [[ -z "${FRP_CONTROL_LISTEN_PORT:-}" && -n "${FRP_CONTROL_PUBLIC_PORT:-}" ]]; then
    FRP_CONTROL_LISTEN_PORT="$FRP_CONTROL_PUBLIC_PORT"
  fi

  if [[ -z "${FRP_ALLOCATOR_LISTEN_PORT:-}" ]]; then
    FRP_ALLOCATOR_LISTEN_PORT="${FRP_ALLOCATOR_PORT:-${EXISTING_ALLOCATOR_LISTEN_PORT:-${EXISTING_ALLOCATOR_PORT:-}}}"
  fi
  if [[ -z "${FRP_ALLOCATOR_PUBLIC_PORT:-}" ]]; then
    FRP_ALLOCATOR_PUBLIC_PORT="${EXISTING_ALLOCATOR_PUBLIC_PORT:-}"
  fi

  local detected_public="${DETECTED_PUBLIC_IP:-}"
  local detected_internal="${DETECTED_INTERNAL_IP:-}"

  echo
  echo "Data Relay Link Server Setup"
  echo "============================"
  echo

  if [[ -z "$FRP_PUBLIC_IP" ]]; then
    if frp_has_tty; then
      echo "The address by which Agents reach this Server. ? asks https://ifconfig.me for it."
      prompt "Public IP" "$detected_public" FRP_PUBLIC_IP
      if [[ "$FRP_PUBLIC_IP" == "?" ]]; then
        FRP_PUBLIC_IP=""
        detected_public="$(curl -4 -fsS --max-time 5 https://ifconfig.me 2>/dev/null || true)"
        [[ -n "$detected_public" ]] || echo "https://ifconfig.me gave no answer."
        prompt "Public IP" "$detected_public" FRP_PUBLIC_IP
      fi
    fi
  fi
  require_value FRP_PUBLIC_IP "Public IP (FRP_PUBLIC_IP or FRP_PUBLIC_HOST)"
  if ! frp_valid_public_host "$FRP_PUBLIC_IP"; then
    echo "ERROR: Public IP contains invalid characters" >&2
    exit 1
  fi
  # Fresh installs require an IP literal. Existing deployments may still use a
  # legacy hostname as the control endpoint; do not break reinstall/upgrade.
  if [[ "${EXISTING_SERVER_CONFIG:-}" != "1" ]]; then
    if ! frp_valid_public_ip_literal "$FRP_PUBLIC_IP"; then
      echo "ERROR: Public IP must be an IPv4 or IPv6 address" >&2
      echo "Optional DNS aliases are configured separately as Public DNS hostname." >&2
      exit 1
    fi
  fi
  FRP_PUBLIC_HOST="$FRP_PUBLIC_IP"

  if [[ "$public_hostname_explicit" != "1" && -z "${FRP_PUBLIC_HOSTNAME}" ]]; then
    if frp_has_tty && [[ "${EXISTING_SERVER_CONFIG:-}" != "1" ]]; then
      echo
      echo "Optional DNS name pointing to this server's public IP."
      echo
      echo "Example:"
      echo "  link.example.com"
      echo
      echo "Press Enter to leave Public DNS hostname not configured."
      echo
      echo "Data Relay Link does not create the address records of your names. Only an"
      echo "optional wildcard certificate makes a temporary TXT record, and removes it."
      prompt "Public DNS hostname [optional]" "" FRP_PUBLIC_HOSTNAME
      echo
      if [[ -n "${FRP_PUBLIC_HOSTNAME}" ]]; then
        echo "Public DNS hostname: ${FRP_PUBLIC_HOSTNAME}"
      else
        echo "Public DNS hostname: not configured"
      fi
    fi
  fi
  if [[ -n "${FRP_PUBLIC_HOSTNAME}" ]]; then
    if ! frp_valid_public_hostname "$FRP_PUBLIC_HOSTNAME"; then
      echo "ERROR: Public DNS hostname is invalid" >&2
      echo "Use a bare DNS name such as link.example.com (no scheme, port, or path)." >&2
      exit 1
    fi
  fi

  # When a Public DNS hostname is configured, establish which public identity
  # Enrollment HTTPS / bootstrap URLs use. Control identity stays on the IP.
  # Choice is made once at install and persisted as public_url_host.
  # A new address or name takes the place of the stored one it replaces.
  if [[ -n "${EXISTING_PUBLIC_URL_HOST:-}" ]]; then
    if [[ "$EXISTING_PUBLIC_URL_HOST" == "${EXISTING_PUBLIC_IP:-}" ]]; then
      EXISTING_PUBLIC_URL_HOST="$FRP_PUBLIC_HOST"
    elif [[ "$EXISTING_PUBLIC_URL_HOST" == "${EXISTING_PUBLIC_HOSTNAME:-}" ]]; then
      EXISTING_PUBLIC_URL_HOST="${FRP_PUBLIC_HOSTNAME:-$FRP_PUBLIC_HOST}"
    fi
  fi
  FRP_ENROLLMENT_PUBLIC_HOST="${FRP_ENROLLMENT_PUBLIC_HOST:-${EXISTING_PUBLIC_URL_HOST:-}}"
  if [[ -z "${FRP_ENROLLMENT_PUBLIC_HOST}" ]]; then
    if [[ -n "${FRP_PUBLIC_HOSTNAME}" ]]; then
      if frp_has_tty && [[ "${EXISTING_SERVER_CONFIG:-}" != "1" ]] && \
         [[ -z "${FRP_ALLOCATOR_PUBLIC_URL:-}" && -z "${EXISTING_ALLOCATOR_URL:-}" ]]; then
        echo
        echo "Enrollment address"
        echo "------------------"
        echo "The enrollment commands that this Server creates name this address, and"
        echo "Agents use it to enroll and to reach the management service. Choose once;"
        echo "it is not asked again. It is not the publication domain of web services,"
        echo "and a Bootstrap hostname is a separate, optional setting."
        echo
        echo "1) Public IP"
        echo "   ${FRP_PUBLIC_IP}"
        echo "2) Public DNS hostname"
        echo "   ${FRP_PUBLIC_HOSTNAME}"
        echo
        local enroll_choice=""
        while true; do
          enroll_choice=""
          prompt "Select 1 or 2" "2" enroll_choice
          case "${enroll_choice//[[:space:]]/}" in
            1) FRP_ENROLLMENT_PUBLIC_HOST="$FRP_PUBLIC_IP" ;;
            2) FRP_ENROLLMENT_PUBLIC_HOST="$FRP_PUBLIC_HOSTNAME" ;;
            *) echo "Enter 1 or 2."; continue ;;
          esac
          break
        done
      else
        # Non-interactive / reinstall without persisted identity: prefer DNS hostname.
        FRP_ENROLLMENT_PUBLIC_HOST="$FRP_PUBLIC_HOSTNAME"
      fi
    else
      FRP_ENROLLMENT_PUBLIC_HOST="$FRP_PUBLIC_IP"
    fi
  fi
  # Canonical alias used when writing config.json.
  FRP_PUBLIC_URL_HOST="$FRP_ENROLLMENT_PUBLIC_HOST"

  local internal_default="${FRP_INTERNAL_IP:-${detected_internal:-}}"
  prompt "Internal server IP (display only)" "$internal_default" FRP_INTERNAL_IP

  existing_mode="$(frp_normalize_deployment_mode "${EXISTING_DEPLOYMENT_MODE:-direct}")" || exit 1
  if [[ "$user_set_mode" != "1" ]]; then
    FRP_DEPLOYMENT_MODE="$existing_mode"
    # Mode prompt is for a genuine fresh install only. A pre-2.1 config.json
    # without deployment_mode is an existing Direct server, not a first install.
    if frp_has_tty && [[ "${EXISTING_SERVER_CONFIG:-}" != "1" ]]; then
      frp_print_deployment_modes
      while true; do
        choice=""
        prompt "Select 1 or 2" "1" choice
        case "$choice" in
          1|direct|DIRECT) FRP_DEPLOYMENT_MODE=direct ;;
          2|single443|SINGLE443) FRP_DEPLOYMENT_MODE=single443 ;;
          *) echo "Enter 1 or 2."; continue ;;
        esac
        if [[ "$FRP_DEPLOYMENT_MODE" == single443 ]] && frp_install_port_busy "${FRP_CONTROL_PUBLIC_PORT:-443}"; then
          echo
          frp_explain_443_for_single443 "${FRP_CONTROL_PUBLIC_PORT:-443}"
          echo
          continue
        fi
        break
      done
    fi
  fi
  FRP_DEPLOYMENT_MODE="$(frp_normalize_deployment_mode "$FRP_DEPLOYMENT_MODE")" || exit 1
  if [[ "${EXISTING_SERVER_CONFIG:-}" == "1" && "$existing_mode" != "$FRP_DEPLOYMENT_MODE" ]]; then
    frp_confirm_mode_switch "$existing_mode" "$FRP_DEPLOYMENT_MODE" || exit 1
    FRP_MODE_SWITCH=1
  fi

  if [[ "$FRP_MODE_SWITCH" == "1" && "$user_alloc_url" != "1" ]]; then
    FRP_ALLOCATOR_PUBLIC_URL=""
    EXISTING_ALLOCATOR_URL=""
  fi

  if frp_mode_is_single443; then
    if [[ "$user_control_public" != "1" && -z "${FRP_CONTROL_PUBLIC_PORT:-}" ]]; then
      FRP_CONTROL_PUBLIC_PORT=443
    fi
    if [[ "$user_alloc_public" != "1" ]]; then
      if [[ -z "${FRP_ALLOCATOR_PUBLIC_PORT:-}" || "$FRP_MODE_SWITCH" == "1" ]]; then
        FRP_ALLOCATOR_PUBLIC_PORT="${FRP_CONTROL_PUBLIC_PORT:-443}"
      fi
    fi
    if [[ "$user_control_listen" != "1" ]]; then
      if [[ -z "${FRP_CONTROL_LISTEN_PORT:-}" || "$FRP_MODE_SWITCH" == "1" || \
            "${FRP_CONTROL_LISTEN_PORT}" == "${FRP_CONTROL_PUBLIC_PORT:-443}" ]]; then
        FRP_CONTROL_LISTEN_PORT="${FRP_SINGLE443_BACKEND_PORT}"
      fi
    fi
    if [[ "$user_alloc_listen" != "1" && -z "${FRP_ALLOCATOR_LISTEN_PORT:-}" ]]; then
      FRP_ALLOCATOR_LISTEN_PORT=6099
    fi
  elif [[ "$FRP_MODE_SWITCH" == "1" ]]; then
    if [[ "$user_control_public" != "1" ]]; then
      FRP_CONTROL_PUBLIC_PORT=443
    fi
    if [[ "$user_control_listen" != "1" ]]; then
      FRP_CONTROL_LISTEN_PORT="${FRP_CONTROL_PUBLIC_PORT:-443}"
    fi
    if [[ "$user_alloc_public" != "1" ]]; then
      FRP_ALLOCATOR_PUBLIC_PORT=6099
    fi
    if [[ "$user_alloc_listen" != "1" ]]; then
      FRP_ALLOCATOR_LISTEN_PORT=6099
    fi
  fi

  echo
  echo "Data Relay Link Control"
  echo "-----------------------"
  if frp_mode_is_single443; then
    prompt "Public control port" "${FRP_CONTROL_PUBLIC_PORT:-443}" FRP_CONTROL_PUBLIC_PORT
    prompt_free_port "Internal Relay Engine backend port" "${FRP_CONTROL_LISTEN_PORT:-${FRP_SINGLE443_BACKEND_PORT}}" FRP_CONTROL_LISTEN_PORT \
      "$FRP_SINGLE443_BACKEND_PORT" 7001 7002
  else
    if [[ -z "${FRP_CONTROL_PUBLIC_PORT:-}${FRP_CONTROL_LISTEN_PORT:-}" ]] && frp_has_tty && frp_install_port_busy 443; then
      echo "TCP/443 is used by $(frp_tcp_port_user 443) on this machine. It keeps running; Link Control takes another Port."
      control_default="$(frp_free_install_port 8443 7443 9443)"
    fi
    prompt "Public control port" "${FRP_CONTROL_PUBLIC_PORT:-${control_default}}" FRP_CONTROL_PUBLIC_PORT
    prompt_free_port "Internal listen port" "${FRP_CONTROL_LISTEN_PORT:-${FRP_CONTROL_PUBLIC_PORT:-443}}" FRP_CONTROL_LISTEN_PORT 443 8443 7443 9443
  fi

  echo
  echo "Enrollment / Management HTTPS"
  echo "-----------------------------"
  if frp_mode_is_single443; then
    prompt "Public HTTPS port" "${FRP_ALLOCATOR_PUBLIC_PORT:-${FRP_CONTROL_PUBLIC_PORT:-443}}" FRP_ALLOCATOR_PUBLIC_PORT
    prompt_free_port "Internal backend port" "${FRP_ALLOCATOR_LISTEN_PORT:-6099}" FRP_ALLOCATOR_LISTEN_PORT 6099 6109 6119
  else
    prompt "Public HTTPS port" "${FRP_ALLOCATOR_PUBLIC_PORT:-${FRP_ALLOCATOR_LISTEN_PORT:-6099}}" FRP_ALLOCATOR_PUBLIC_PORT
    prompt_free_port "Internal listen port" "${FRP_ALLOCATOR_LISTEN_PORT:-${FRP_ALLOCATOR_PUBLIC_PORT:-6099}}" FRP_ALLOCATOR_LISTEN_PORT 6099 6109 6119
  fi

  echo
  echo "Remote Service Ports"
  echo "--------------------"
  prompt "Range start" "${FRP_PORT_START:-6000}" FRP_PORT_START
  prompt "Range end" "${FRP_PORT_END:-6098}" FRP_PORT_END

  FRP_CONTROL_PORT="$FRP_CONTROL_LISTEN_PORT"
  FRP_ALLOCATOR_PORT="$FRP_ALLOCATOR_LISTEN_PORT"
  if [[ -z "${FRP_ALLOCATOR_PUBLIC_PORT:-}" ]]; then
    FRP_ALLOCATOR_PUBLIC_PORT="$FRP_ALLOCATOR_LISTEN_PORT"
  fi
  if [[ -z "${FRP_ALLOCATOR_LISTEN_PORT:-}" ]]; then
    FRP_ALLOCATOR_LISTEN_PORT="$FRP_ALLOCATOR_PUBLIC_PORT"
  fi

  if frp_mode_is_single443; then
    FRP_LISTEN_HOST=127.0.0.1
    FRP_CONTROL_BIND_ADDR=127.0.0.1
    FRP_TRANSPORT=wss
    if [[ "$FRP_CONTROL_PUBLIC_PORT" != "$FRP_ALLOCATOR_PUBLIC_PORT" ]]; then
      echo "ERROR: Enterprise single-443 mode requires Link Control and enrollment/management to share the same public TCP port" >&2
      exit 1
    fi
    if [[ "$FRP_CONTROL_PUBLIC_PORT" != "443" ]]; then
      echo "WARNING: Enterprise firewalls that allow TLS only on TCP/443 may still reset TLS on ${FRP_CONTROL_PUBLIC_PORT}." >&2
    fi
  else
    FRP_LISTEN_HOST=0.0.0.0
    FRP_CONTROL_BIND_ADDR=0.0.0.0
    FRP_TRANSPORT=tcp
  fi

  # FRP control identity stays on FRP_PUBLIC_HOST (public IP).
  # Enrollment HTTPS uses the operator-selected enrollment public identity
  # (Public DNS hostname when chosen, otherwise the public IP).
  local derived_url enrollment_host
  enrollment_host="${FRP_ENROLLMENT_PUBLIC_HOST:-$FRP_PUBLIC_HOST}"
  derived_url="$(frp_format_https_url "$enrollment_host" "$FRP_ALLOCATOR_PUBLIC_PORT" /enroll)"

  # Normalize a bare hostname (or host:port) into the enrollment HTTPS URL when
  # the operator supplied an incomplete FRP_ALLOCATOR_PUBLIC_URL / FRP_ALLOCATOR_URL.
  if [[ -n "${FRP_ALLOCATOR_PUBLIC_URL:-}" ]]; then
    if [[ "${FRP_ALLOCATOR_PUBLIC_URL}" != *"://"* ]]; then
      local bare="${FRP_ALLOCATOR_PUBLIC_URL}"
      bare="${bare%%/*}"
      if [[ "$bare" == *":"* ]]; then
        FRP_ALLOCATOR_PUBLIC_URL="$(frp_format_https_url "${bare%%:*}" "${bare##*:}" /enroll)"
      else
        FRP_ALLOCATOR_PUBLIC_URL="$(frp_format_https_url "$bare" "$FRP_ALLOCATOR_PUBLIC_PORT" /enroll)"
      fi
    fi
    if [[ "${FRP_ALLOCATOR_PUBLIC_URL,,}" == http://* ]]; then
      echo "ERROR: enrollment URL must be HTTPS; plain HTTP is not supported" >&2
      exit 1
    fi
  elif [[ -n "${EXISTING_ALLOCATOR_URL:-}" ]]; then
    FRP_ALLOCATOR_PUBLIC_URL="$EXISTING_ALLOCATOR_URL"
    if [[ "$EXISTING_ALLOCATOR_URL" != "$derived_url" ]] &&
        { [[ -n "${EXISTING_PUBLIC_IP:-}" && "$FRP_PUBLIC_IP" != "$EXISTING_PUBLIC_IP" ]] ||
          [[ "$FRP_PUBLIC_HOSTNAME" != "${EXISTING_PUBLIC_HOSTNAME:-}" ]] ||
          [[ "$user_alloc_public" == "1" && "$FRP_ALLOCATOR_PUBLIC_PORT" != "${EXISTING_ALLOCATOR_PUBLIC_PORT:-}" ]]; }; then
      FRP_ALLOCATOR_PUBLIC_URL="$derived_url"
      echo "Enrollment URL changes from ${EXISTING_ALLOCATOR_URL} to ${derived_url}."
      echo "Agents that were installed with the old address keep it: it must still reach this Server, or enroll them again."
    fi
  else
    # Public IP/hostname + allocator port + /enroll already determine the URL.
    # Do not re-ask for information the installer already knows.
    FRP_ALLOCATOR_PUBLIC_URL="$derived_url"
  fi
  require_value FRP_ALLOCATOR_PUBLIC_URL "Enrollment URL (FRP_ALLOCATOR_PUBLIC_URL or FRP_ALLOCATOR_URL)"
  if [[ "${FRP_ALLOCATOR_PUBLIC_URL,,}" == http://* ]]; then
    echo "ERROR: enrollment URL must be HTTPS; plain HTTP is not supported" >&2
    exit 1
  fi
  if ! frp_valid_https_url "$FRP_ALLOCATOR_PUBLIC_URL"; then
    echo "ERROR: Enrollment URL must be an https:// URL with a host" >&2
    echo "Example: ${derived_url}" >&2
    exit 1
  fi
  if frp_mode_is_single443; then
    local url_port
    url_port="$(python3 - "$FRP_ALLOCATOR_PUBLIC_URL" <<'PY'
from urllib.parse import urlparse
import sys
parsed = urlparse(sys.argv[1])
print(parsed.port or (443 if parsed.scheme == 'https' else 80))
PY
)"
    if [[ "$url_port" != "$FRP_ALLOCATOR_PUBLIC_PORT" ]]; then
      echo "ERROR: single-443 enrollment URL port (${url_port}) must match public port ${FRP_ALLOCATOR_PUBLIC_PORT}" >&2
      exit 1
    fi
  fi

  local port_name
  for port_name in FRP_CONTROL_PUBLIC_PORT FRP_CONTROL_LISTEN_PORT \
    FRP_ALLOCATOR_PUBLIC_PORT FRP_ALLOCATOR_LISTEN_PORT FRP_PORT_START FRP_PORT_END; do
    if ! frp_valid_tcp_port "${!port_name}"; then
      echo "ERROR: ${port_name} must be an integer TCP port between 1 and 65535" >&2
      exit 1
    fi
  done
  if (( 10#$FRP_PORT_START > 10#$FRP_PORT_END )); then
    echo "ERROR: invalid service port range" >&2
    exit 1
  fi
  if (( 10#$FRP_CONTROL_LISTEN_PORT == 10#$FRP_ALLOCATOR_LISTEN_PORT )); then
    echo "ERROR: local port collision: Link Control listen port and enrollment and management listen port cannot share ${FRP_CONTROL_LISTEN_PORT}" >&2
    exit 1
  fi
  if (( 10#$FRP_ALLOCATOR_LISTEN_PORT >= 10#$FRP_PORT_START && 10#$FRP_ALLOCATOR_LISTEN_PORT <= 10#$FRP_PORT_END )); then
    echo "ERROR: enrollment and management listen port must be outside the Remote Service Port range" >&2
    exit 1
  fi
  if (( 10#$FRP_CONTROL_LISTEN_PORT >= 10#$FRP_PORT_START && 10#$FRP_CONTROL_LISTEN_PORT <= 10#$FRP_PORT_END )); then
    echo "ERROR: Link Control listen port must be outside the Remote Service Port range" >&2
    exit 1
  fi
  # Preserve existing Controlled Egress listen settings on reinstall unless
  # the operator explicitly provided FRP_EGRESS_* before resolution.
  local user_egress_port=0 user_egress_addr=0
  if [[ -n "${FRP_EGRESS_LISTEN_PORT:-}" ]]; then
    user_egress_port=1
  fi
  if [[ -n "${FRP_EGRESS_LISTEN_ADDR:-}" ]]; then
    user_egress_addr=1
  fi
  if [[ "$user_egress_port" -eq 0 && -n "${EXISTING_EGRESS_LISTEN_PORT:-}" ]]; then
    FRP_EGRESS_LISTEN_PORT="$EXISTING_EGRESS_LISTEN_PORT"
  fi
  if [[ "$user_egress_addr" -eq 0 && -n "${EXISTING_EGRESS_LISTEN_ADDR:-}" ]]; then
    FRP_EGRESS_LISTEN_ADDR="$EXISTING_EGRESS_LISTEN_ADDR"
  fi
  FRP_EGRESS_LISTEN_PORT="${FRP_EGRESS_LISTEN_PORT:-6102}"
  FRP_EGRESS_LISTEN_ADDR="${FRP_EGRESS_LISTEN_ADDR:-0.0.0.0}"
  if ! frp_valid_tcp_port "$FRP_EGRESS_LISTEN_PORT"; then
    echo "ERROR: FRP_EGRESS_LISTEN_PORT must be an integer TCP port between 1 and 65535" >&2
    exit 1
  fi
  if (( 10#$FRP_EGRESS_LISTEN_PORT >= 10#$FRP_PORT_START && 10#$FRP_EGRESS_LISTEN_PORT <= 10#$FRP_PORT_END )); then
    echo "ERROR: Internet Access listen port must be outside the Remote Service Port range" >&2
    exit 1
  fi
  if (( 10#$FRP_EGRESS_LISTEN_PORT == 10#$FRP_CONTROL_LISTEN_PORT || 10#$FRP_EGRESS_LISTEN_PORT == 10#$FRP_ALLOCATOR_LISTEN_PORT )); then
    echo "ERROR: Internet Access listen port collides with another infrastructure listener" >&2
    exit 1
  fi
  # Refuse published service ranges that collide with the Fixed TCP Egress pool
  # (default 6200-6299; overridable via existing config tcp_relay_port_*).
  local _infra_ports="$BASE_DIR/lib/frp_infrastructure_ports.py"
  if [[ ! -f "$_infra_ports" ]]; then
    _infra_ports="$(frp_server_fs /usr/local/lib/drlink/frp_infrastructure_ports.py)"
  fi
  [[ -f "$_infra_ports" ]] || {
    echo "ERROR: missing frp_infrastructure_ports.py for Fixed TCP pool validation" >&2
    exit 1
  }
  local _frontend_port=""
  if frp_mode_is_single443; then
    _frontend_port="$FRP_CONTROL_PUBLIC_PORT"
    if (( 10#$FRP_CONTROL_LISTEN_PORT == 10#$FRP_CONTROL_PUBLIC_PORT )); then
      echo "ERROR: Link Control backend port cannot be the public frontend port ${FRP_CONTROL_PUBLIC_PORT}" >&2
      exit 1
    fi
    if (( 10#$FRP_ALLOCATOR_LISTEN_PORT == 10#$FRP_ALLOCATOR_PUBLIC_PORT )); then
      echo "ERROR: enrollment and management backend port cannot be the public frontend port ${FRP_ALLOCATOR_PUBLIC_PORT}" >&2
      exit 1
    fi
  fi
  FRP_TCP_RELAY_PORTS="$(python3 - "$_infra_ports" "$FRP_PORT_START" "$FRP_PORT_END" "$(frp_server_config_path)" \
    "$FRP_EGRESS_LISTEN_PORT" "$FRP_CONTROL_LISTEN_PORT" "$FRP_ALLOCATOR_LISTEN_PORT" "$_frontend_port" <<'PY'
import importlib.util, json, sys
from pathlib import Path

mod_path = Path(sys.argv[1])
start, end = int(sys.argv[2]), int(sys.argv[3])
cfg_path = Path(sys.argv[4])
cfg = {"port_start": start, "port_end": end}
if cfg_path.is_file():
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            for key in ("tcp_relay_port_start", "tcp_relay_port_end", "access_plugin_addr"):
                if key in raw:
                    cfg[key] = raw[key]
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        pass
spec = importlib.util.spec_from_file_location("frp_infrastructure_ports", str(mod_path))
if spec is None or spec.loader is None:
    sys.stderr.write("ERROR: unable to load frp_infrastructure_ports.py\n")
    raise SystemExit(1)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
try:
    mod.assert_service_range_not_overlapping_tcp_relay_pool(cfg)
    first, last = mod.tcp_relay_port_range(cfg)
    taken = {mod.cfg_access_plugin_port(cfg): "the access check", mod.MCP_BRIDGE_PORT: "the MCP bridge"}
    names = ("Internet Access listen port", "Link Control listen port", "enrollment and management listen port", "public frontend port")
    for name, raw in zip(names, sys.argv[5:9]):
        if not raw:
            continue
        port = int(raw)
        if first <= port <= last:
            raise RuntimeError("%s %d is in the Fixed TCP range %d-%d" % (name, port, first, last))
        if start <= port <= end:
            raise RuntimeError("%s %d must be outside the Remote Service Port range %d-%d" % (name, port, start, end))
        if port in taken:
            raise RuntimeError("%s %d is used by another service of this product: %s" % (name, port, taken[port]))
        taken[port] = "the " + name
except Exception as exc:
    sys.stderr.write("ERROR: %s\n" % exc)
    raise SystemExit(1)
print(first, last)
PY
)" || exit 1
  frp_install_port_preflight || exit 1
  FRP_TCP_RELAY_PORT_START="${FRP_TCP_RELAY_PORTS% *}"
  FRP_TCP_RELAY_PORT_END="${FRP_TCP_RELAY_PORTS#* }"
  if ! frp_mode_is_single443 && [[ "$FRP_CONTROL_PUBLIC_PORT" == "$FRP_ALLOCATOR_PUBLIC_PORT" ]]; then
    echo "WARNING: Link Control and enrollment/management public ports are both ${FRP_CONTROL_PUBLIC_PORT}." >&2
    echo "WARNING: two distinct raw TCP services cannot normally share the same public IP:port without an external proxy." >&2
  fi

  # Managed Hosts consume Agent + FRP from this Server. Public GitHub URLs are
  # not the runtime install source. Explicit FRP_*_INSTALLER_URL env wins.
  frp_apply_server_local_installer_urls
}

write_server_config() {
  local path pki
  path="$(frp_server_config_path)"
  pki="$(frp_pki_dir)"
  mkdir -p "$(dirname "$path")"
  FRP_DEPLOYMENT_MODE="${FRP_DEPLOYMENT_MODE:-direct}"
  FRP_LISTEN_HOST="${FRP_LISTEN_HOST:-0.0.0.0}"
  FRP_CONTROL_BIND_ADDR="${FRP_CONTROL_BIND_ADDR:-0.0.0.0}"
  FRP_TRANSPORT="${FRP_TRANSPORT:-tcp}"
  # Preserve custom Controlled Egress listener settings on reinstall unless
  # the operator explicitly overrides via environment.
  if [[ -z "${FRP_EGRESS_LISTEN_ADDR:-}" && -n "${EXISTING_EGRESS_LISTEN_ADDR:-}" ]]; then
    FRP_EGRESS_LISTEN_ADDR="$EXISTING_EGRESS_LISTEN_ADDR"
  fi
  if [[ -z "${FRP_EGRESS_LISTEN_PORT:-}" && -n "${EXISTING_EGRESS_LISTEN_PORT:-}" ]]; then
    FRP_EGRESS_LISTEN_PORT="$EXISTING_EGRESS_LISTEN_PORT"
  fi
  if [[ -z "${FRP_EGRESS_CONTROL_FILE:-}" && -n "${EXISTING_EGRESS_CONTROL_FILE:-}" ]]; then
    FRP_EGRESS_CONTROL_FILE="$EXISTING_EGRESS_CONTROL_FILE"
  fi
  if [[ -z "${FRP_EGRESS_CONN_LOG_FILE:-}" && -n "${EXISTING_EGRESS_CONN_LOG_FILE:-}" ]]; then
    FRP_EGRESS_CONN_LOG_FILE="$EXISTING_EGRESS_CONN_LOG_FILE"
  fi
  export FRP_DEPLOYMENT_MODE FRP_LISTEN_HOST FRP_CONTROL_BIND_ADDR FRP_TRANSPORT
  export FRP_EGRESS_LISTEN_ADDR FRP_EGRESS_LISTEN_PORT
  export FRP_EGRESS_CONTROL_FILE FRP_EGRESS_CONN_LOG_FILE
  python3 - "$path" \
    "$FRP_PUBLIC_HOST" \
    "$FRP_CONTROL_PUBLIC_PORT" \
    "$FRP_CONTROL_LISTEN_PORT" \
    "$FRP_PORT_START" \
    "$FRP_PORT_END" \
    "$FRP_ALLOCATOR_PUBLIC_PORT" \
    "$FRP_ALLOCATOR_LISTEN_PORT" \
    "$FRP_ALLOCATOR_PUBLIC_URL" \
    "$CLIENT_INSTALLER_URL" \
    "$WINDOWS_CLIENT_INSTALLER_URL" \
    "$pki" \
    "${FRP_PUBLIC_HOSTNAME:-}" \
    "${FRP_BOOTSTRAP_HOSTNAME:-}" \
    "${FRP_PUBLIC_URL_HOST:-${FRP_ENROLLMENT_PUBLIC_HOST:-}}" "$BASE_DIR/lib" <<'PY' || return 1
import json, os, sys, tempfile
from pathlib import Path
path = Path(sys.argv[1])
pki = sys.argv[12]
host = sys.argv[2]
hostname = (sys.argv[13] if len(sys.argv) > 13 else '').strip()
bootstrap_hostname = (sys.argv[14] if len(sys.argv) > 14 else '').strip()
public_url_host = (sys.argv[15] if len(sys.argv) > 15 else '').strip()
sys.path.insert(0, sys.argv[16])
from frp_server_config import load_config, preserve_reinstall_web_config, atomic_write_config
existing = load_config(path) if path.is_file() else {}
if path.is_symlink():
    raise ValueError("Server configuration ownership unavailable")

def _preserved(key, env_name, default):
    env_val = os.environ.get(env_name)
    if env_val not in (None, ''):
        return env_val
    prev = existing.get(key)
    if prev not in (None, ''):
        return prev
    return default

egress_listen_port_raw = _preserved(
    'egress_listen_port', 'FRP_EGRESS_LISTEN_PORT', '6102'
)
try:
    egress_listen_port = int(egress_listen_port_raw)
except (TypeError, ValueError):
    egress_listen_port = 6102
cfg = {
    'public_host': host,
    'public_ip': host,
    'frp_control_public_port': int(sys.argv[3]),
    'frp_control_listen_port': int(sys.argv[4]),
    'port_start': int(sys.argv[5]),
    'port_end': int(sys.argv[6]),
    'listen_host': os.environ.get('FRP_LISTEN_HOST') or '0.0.0.0',
    'frp_control_bind_addr': os.environ.get('FRP_CONTROL_BIND_ADDR') or '0.0.0.0',
    'frp_proxy_bind_addr': '0.0.0.0',
    'deployment_mode': os.environ.get('FRP_DEPLOYMENT_MODE') or 'direct',
    'frp_transport': os.environ.get('FRP_TRANSPORT') or 'tcp',
    'allocator_public_port': int(sys.argv[7]),
    'allocator_listen_port': int(sys.argv[8]),
    'listen_port': int(sys.argv[8]),
    'allocator_public_url': sys.argv[9],
    'registry_file': '/var/lib/drlink/runtime/client-inventory.json',
    'enrollments_dir': '/var/lib/drlink/enrollments',
    'bootstrap_dir': '/var/lib/drlink/bootstrap',
    'enrollment_retention_days': 30,
    'token_file': '/etc/frp/server_token',
    'control_db_file': '/var/lib/drlink/drlink.db',
    'access_conn_log_file': '/var/log/drlink/access/connections.jsonl',
    'egress_conn_log_file': str(_preserved(
        'egress_conn_log_file',
        'FRP_EGRESS_CONN_LOG_FILE',
        '/var/log/drlink/egress/connections.jsonl',
    )),
    'egress_listen_addr': str(_preserved(
        'egress_listen_addr', 'FRP_EGRESS_LISTEN_ADDR', '0.0.0.0'
    )),
    'egress_listen_port': egress_listen_port,
    'access_plugin_addr': '127.0.0.1:6101',
    'access_plugin_path': '/access-auth',
    'client_installer_url': sys.argv[10],
    'windows_client_installer_url': sys.argv[11],
    'tls_ca_cert': pki.rstrip('/') + '/ca.crt',
    'tls_server_cert': pki.rstrip('/') + '/server.crt',
    'tls_server_key': pki.rstrip('/') + '/server.key',
}
if hostname:
    cfg['public_hostname'] = hostname
if bootstrap_hostname:
    cfg['bootstrap_hostname'] = bootstrap_hostname.lower()
if public_url_host:
    cfg['public_url_host'] = public_url_host
cfg = preserve_reinstall_web_config(existing,cfg)
if path == Path('/etc/drlink/config.json'):
    from frp_control_locks import acquire_lifecycle_lock
    with acquire_lifecycle_lock(Path('/')):
        if path.is_file() and load_config(path)!=existing:
            raise ValueError("Server configuration changed during reinstall review")
        try:
            atomic_write_config(path,cfg)
        except ValueError as exc:
            raise SystemExit("ERROR: %s" % exc)
    raise SystemExit(0)
payload = json.dumps(cfg, indent=2, sort_keys=True) + '\n'
path.parent.mkdir(parents=True, exist_ok=True)
fd, tmp = tempfile.mkstemp(prefix=path.name + '.', suffix='.tmp', dir=str(path.parent))
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
finally:
    if os.path.exists(tmp):
        try:
            os.unlink(tmp)
        except OSError:
            pass
PY
  chmod 600 "$path"
  # Re-apply egress ACLs after chmod/replace (inode change drops named-user ACL).
  # Best-effort when setfacl/user is unavailable (fixture trees, non-root).
  python3 - "$path" "${BASE_DIR}/lib/frp_server_config.py" <<'PY' || true
import importlib.util, sys
from pathlib import Path
cfg_path = Path(sys.argv[1])
mod_path = Path(sys.argv[2])
if not mod_path.is_file():
    raise SystemExit(0)
spec = importlib.util.spec_from_file_location("frp_server_config", str(mod_path))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
if hasattr(mod, "_reapply_config_egress_permissions"):
    mod._reapply_config_egress_permissions(cfg_path)
PY
}

frps_toml_content() {
  if frp_mode_is_single443; then
    cat <<EOF2
bindAddr = "${FRP_CONTROL_BIND_ADDR:-127.0.0.1}"
bindPort = ${FRP_CONTROL_LISTEN_PORT}
proxyBindAddr = "0.0.0.0"

auth.method = "token"
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "/etc/frp/server_token"

transport.tls.force = false

allowPorts = [
  { start = ${FRP_PORT_START}, end = ${FRP_PORT_END} },
  { start = ${FRP_TCP_RELAY_PORT_START}, end = ${FRP_TCP_RELAY_PORT_END} }
]

[[httpPlugins]]
name = "frp-access"
addr = "127.0.0.1:6101"
path = "/access-auth"
ops = ["NewUserConn"]
EOF2
  else
    cat <<EOF2
bindPort = ${FRP_CONTROL_LISTEN_PORT}

auth.method = "token"
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "/etc/frp/server_token"

transport.tls.force = true

allowPorts = [
  { start = ${FRP_PORT_START}, end = ${FRP_PORT_END} },
  { start = ${FRP_TCP_RELAY_PORT_START}, end = ${FRP_TCP_RELAY_PORT_END} }
]

[[httpPlugins]]
name = "frp-access"
addr = "127.0.0.1:6101"
path = "/access-auth"
ops = ["NewUserConn"]
EOF2
  fi
}

# Keep the existing file when the generated content and mode already match, so
# that an identical reinstall gives no reason to restart a serving frps.
write_frps_toml() {
  local dest="$1" tmp
  tmp="$(mktemp)" || return 1
  frps_toml_content >"$tmp" || { rm -f "$tmp"; return 1; }
  if [[ -f "$dest" ]] && cmp -s "$tmp" "$dest" && [[ "$(stat -c %a "$dest" 2>/dev/null)" == 600 ]]; then
    rm -f "$tmp"
    return 0
  fi
  frp_atomic_write "$dest" 0600 <"$tmp"
  local rc=$?
  rm -f "$tmp"
  return "$rc"
}

# Read-only check of the active MCP TLS intent against proposed Agent roles.
# The same SNI cannot present distinct public and private CA leaves by HTTP path.
frp_server_check_endpoint_tls_roles() {
  [[ "$FRP_DEPLOYMENT_MODE" == single443 ]] || return 0
  local root
  root="$(frp_server_fs /)"
  [[ -f "$root/var/lib/drlink/tls/mcp/active/meta.json" ]] || return 0
  python3 - "$BASE_DIR/lib" "$root" "$FRP_ALLOCATOR_PUBLIC_URL" "$FRP_PUBLIC_HOST" "$FRP_CONTROL_PUBLIC_PORT" <<'PYROLES'
import sys
sys.path.insert(0, sys.argv[1])
from drlink_mcp_tls import frontend_tls_material
from frp_frontend import validate_pinned_endpoint_roles
material = frontend_tls_material(sys.argv[2])
try:
    validate_pinned_endpoint_roles(
        allocator_url=sys.argv[3], control_host=sys.argv[4],
        frontend_port=int(sys.argv[5]), mcp_hostname=material.get("hostname"),
        mcp_mode=material.get("mode"))
except ValueError as exc:
    print("ERROR: " + str(exc), file=sys.stderr)
    raise SystemExit(1)
PYROLES
}

write_frontend_config() {
  local dest="$1" pki run_dir log_dir temp_root
  local mcp_host="" mcp_cert="" mcp_key="" acme_root=""
  local mcp_meta mcp_mode="" mcp_selector=""
  pki="$(frp_pki_dir)"
  run_dir="$(frp_server_fs /run/drlink)"
  log_dir="$(frp_server_fs /var/log/drlink)"
  temp_root="$(frp_server_fs /var/lib/drlink/nginx)"
  # Running services without root pass through the first three: a directory that
  # exists keeps the access it gives them.
  local d
  for d in "$run_dir" "$run_dir/frontend" "$log_dir"; do
    [[ -d "$d" ]] || { mkdir -p "$d" && chmod 700 "$d"; } || return 1
  done
  mkdir -p "$temp_root/body" "$temp_root/proxy" "$temp_root/fastcgi" "$temp_root/uwsgi" "$temp_root/scgi"
  chmod 700 "$temp_root"
  mcp_cert="$(frp_server_fs /var/lib/drlink/tls/mcp/active/fullchain.pem)"
  mcp_key="$(frp_server_fs /var/lib/drlink/tls/mcp/active/privkey.pem)"
  mcp_meta="$(frp_server_fs /var/lib/drlink/tls/mcp/active/meta.json)"
  if [[ -f "$mcp_cert" && -f "$mcp_key" && -f "$mcp_meta" ]]; then
    mcp_selector="$(python3 - "$BASE_DIR/lib" "$(frp_server_fs /)" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from drlink_mcp_tls import frontend_tls_material
material = frontend_tls_material(sys.argv[2])
print(material.get('hostname') or '', material.get('mode') or '')
PY
)" || return 1
    read -r mcp_host mcp_mode <<<"$mcp_selector"
    if [[ "$mcp_mode" == AUTO_ACME ]]; then
      acme_root="$(frp_server_fs /var/lib/drlink/tls/mcp/acme-www)"
      mkdir -p "$acme_root/.well-known/acme-challenge"
      chmod 755 "$acme_root" 2>/dev/null || true
    fi
    if [[ -z "$mcp_host" ]]; then
      mcp_cert=""
      mcp_key=""
    fi
  else
    mcp_cert=""
    mcp_key=""
    mcp_host=""
    acme_root=""
  fi
  python3 "$BASE_DIR/lib/frp_frontend.py" \
    --dest "$dest" \
    --public-host "$FRP_PUBLIC_HOST" \
    --frontend-port "$FRP_CONTROL_PUBLIC_PORT" \
    --allocator-listen-port "$FRP_ALLOCATOR_LISTEN_PORT" \
    --control-listen-port "$FRP_CONTROL_LISTEN_PORT" \
    --ca-cert "${pki}/ca.crt" \
    --server-cert "${pki}/server.crt" \
    --server-key "${pki}/server.key" \
    --pid-path "${run_dir}/frontend/nginx.pid" \
    --error-log stderr \
    --temp-root "$temp_root" \
    --external-root "$(frp_server_fs /)" \
    ${mcp_host:+--mcp-tls-hostname "$mcp_host"} \
    ${mcp_cert:+--mcp-tls-cert "$mcp_cert"} \
    ${mcp_key:+--mcp-tls-key "$mcp_key"} \
    ${acme_root:+--acme-webroot "$acme_root"}
}

write_frontend_unit() {
  local dest="$1" src bin unit
  src="$BASE_DIR/server/drlink-frontend.service"
  bin="$(frp_nginx_bin)"
  [[ -n "$bin" ]] || bin=/usr/sbin/nginx
  unit="$(mktemp)"
  python3 - "$src" "$unit" "$bin" <<'PY'
from pathlib import Path
import sys
text = Path(sys.argv[1]).read_text(encoding='utf-8')
bin_path = sys.argv[3]
text = text.replace('ExecStart=/usr/sbin/nginx', 'ExecStart=' + bin_path)
Path(sys.argv[2]).write_text(text, encoding='utf-8')
PY
  local rc=$?
  [[ "$rc" -ne 0 ]] || frp_write_compatible_systemd_unit "$unit" "$dest" || rc=1
  rm -f "$unit"
  return "$rc"
}

frp_frontend_validate_config() {
  local conf="${1:-}" bin check port py
  if [[ -z "$conf" ]]; then
    conf="$(frp_server_fs /etc/drlink/frontend.conf)"
  fi
  if [[ ! -f "$conf" ]]; then
    echo "ERROR: nginx frontend configuration is missing" >&2
    return 1
  fi
  py="$BASE_DIR/lib/frp_frontend.py"
  if [[ ! -f "$py" ]]; then
    py="$(frp_server_fs /usr/local/lib/drlink/frp_frontend.py)"
  fi
  bin="$(frp_nginx_bin)"
  if [[ -z "$bin" || ! -x "$bin" ]]; then
    if frp_server_skip_systemd; then
      return 0
    fi
    echo "ERROR: nginx is required to validate the single-443 frontend" >&2
    return 1
  fi
  # The check also creates the temporary directories the configuration names.
  if ! frp_server_test_mode && [[ "$EUID" -eq 0 ]]; then
    python3 "$py" --prepare-runtime || return 1
  fi
  # nginx -t binds listen sockets. Never target production TCP/443: isolated
  # tests get EACCES, and live reinstall/migration hit EADDRINUSE while frps
  # or the running frontend still owns the public port.
  check="$(mktemp)"
  port=$((49152 + RANDOM % 14000))
  if ! python3 "$py" --syntax-check-from "$conf" --dest "$check" --syntax-check-port "$port"; then
    rm -f "$check"
    echo "ERROR: nginx frontend configuration could not be prepared for validation" >&2
    return 1
  fi
  chmod 600 "$check"
  if ! "$bin" -t -c "$check" >/dev/null 2>&1; then
    echo "ERROR: nginx frontend configuration is invalid" >&2
    "$bin" -t -c "$check" >&2 || true
    rm -f "$check"
    return 1
  fi
  rm -f "$check"
  return 0
}

frp_server_lock_path() {
  frp_host_role_lock_path
}

frp_acquire_server_lock() {
  local lock pid
  # Fixture installs run sequentially in one shell; skip host flock there.
  # A test that supplies an explicit temporary shared-role lock exercises the
  # same cross-process exclusion as a native install without touching /run.
  if frp_server_test_mode && [[ -z "${DRLINK_HOST_ROLE_LOCK_FILE:-}" ]]; then
    return 0
  fi
  lock="$(frp_server_lock_path)"
  mkdir -p "$(dirname "$lock")"
  if command -v flock >/dev/null 2>&1; then
    if [[ -z "${FRP_SERVER_LOCK_FD:-}" ]]; then
      exec {FRP_SERVER_LOCK_FD}>>"$lock"
    fi
    if ! flock -n "$FRP_SERVER_LOCK_FD"; then
      echo "ERROR: another server install or lifecycle operation is already running." >&2
      exec {FRP_SERVER_LOCK_FD}>&-
      unset FRP_SERVER_LOCK_FD
      return 1
    fi
    printf '%s\n' "$$" >"${lock}.pid"
    chmod 600 "$lock" 2>/dev/null || true
    return 0
  fi
  frp_acquire_host_role_directory_lock "$lock"
}

frp_release_server_lock() {
  local lock
  frp_release_tls_maintenance_lock
  if frp_server_test_mode && [[ -z "${DRLINK_HOST_ROLE_LOCK_FILE:-}" ]]; then
    return 0
  fi
  lock="$(frp_server_lock_path)"
  if [[ -n "${FRP_SERVER_LOCK_FD:-}" ]]; then
    flock -u "$FRP_SERVER_LOCK_FD" 2>/dev/null || true
    { exec {FRP_SERVER_LOCK_FD}>&-; } 2>/dev/null || true
    unset FRP_SERVER_LOCK_FD
    rm -f "${lock}.pid"
  fi
  if [[ -d "${lock}.dir" ]]; then
    local dir_owner
    dir_owner="$(cat "${lock}.dir/pid" 2>/dev/null || true)"
    if [[ "$dir_owner" == "$$" ]]; then
      rm -rf "${lock}.dir"
    fi
  fi
}

frp_server_lock_return_trap() {
  # bash RETURN traps fire for every nested function; only unlock when
  # frp_server_main itself is returning. This handler runs as its own function,
  # so FUNCNAME[0] is the handler and FUNCNAME[1] is the function returning.
  if [[ "${FUNCNAME[1]:-}" == "frp_server_main" ]]; then
    frp_release_server_lock
  fi
}

frp_server_snapshot_root() {
  printf '%s' "${FRP_SERVER_TEST_ROOT:-/}"
}

frp_server_create_snapshot() {
  local dest="$1" py
  py="$BASE_DIR/lib/frp_install_txn.py"
  mkdir -p "$dest"
  chmod 700 "$dest"
  python3 "$py" snapshot --root "$(frp_server_snapshot_root)" --dest "$dest"
}

frp_server_rollback_snapshot() {
  local dest="${FRP_INSTALL_SNAPSHOT:-}" py
  [[ -n "$dest" && -d "$dest" ]] || return 0
  if [[ "${FRP_SERVER_UPGRADE_HOOK_ROLLBACK_SYSTEMD:-}" == "1" ]]; then
    echo "ERROR: simulated systemd service-state restoration failure" >&2
    return 1
  fi
  py="$BASE_DIR/lib/frp_install_txn.py"
  if [[ ! -f "$py" ]]; then
    py="$(frp_server_fs /usr/local/lib/drlink/frp_install_txn.py)"
  fi
  # Bash 4.2 (Amazon Linux 2) treats empty "${arr[@]}" as unbound under set -u.
  if ! frp_server_skip_systemd && ! frp_server_test_mode; then
    python3 "$py" restore --root "$(frp_server_snapshot_root)" --dest "$dest" --apply-services
  elif [[ -n "${FRP_INSTALL_TXN_HOOK_SYSTEMCTL:-}" ]]; then
    python3 "$py" restore --root "$(frp_server_snapshot_root)" --dest "$dest" --apply-services
  else
    python3 "$py" restore --root "$(frp_server_snapshot_root)" --dest "$dest"
  fi
}

frp_server_fail_after_mutation() {
  local class="$1"
  shift
  echo "ERROR: $*" >&2
  if ! frp_server_rollback_snapshot ||
      { [[ -n "${external_baseline:-}" && -s "$external_baseline" ]] &&
        ! python3 "$BASE_DIR/lib/frp_frontend.py" --external-root "$(frp_server_fs /)" \
           --external-health-verify "$external_baseline" --external-health-rollback; }; then
    echo "UPGRADE_ROLLBACK=FAIL"
    echo "RECOVERY_REQUIRED=YES"
    echo "PENDING_MARKER_CLEARED=NO"
    frp_emit_failure_class UPDATE_ROLLBACK_FAILED
    frp_server_end_tmp
    return 1
  fi
  frp_restore_previous_artifacts "${FRP_INSTALL_SNAPSHOT:-}"
  frp_emit_failure_class "$class"
  frp_txn_clear server
  frp_server_end_tmp
  return 1
}

frp_verify_frontend_proxy_health() {
  local py ca expected
  if [[ "${FRP_INSTALL_HOOK_FRONTEND_PROXY_FAIL:-}" == "1" ]]; then
    echo "ERROR: simulated frontend proxy verification failure" >&2
    return 1
  fi
  if frp_server_skip_systemd; then
    return 0
  fi
  if [[ "${FRP_INSTALLED_RUNTIME_LOADED:-0}" != "1" || -z "${FRP_PUBLIC_HOST:-}" || -z "${FRP_CONTROL_PUBLIC_PORT:-}" ]]; then
    frp_load_installed_server_runtime || return 1
  fi
  py="$BASE_DIR/lib/frp_frontend.py"
  if [[ ! -f "$py" ]]; then
    py="$(frp_server_fs /usr/local/lib/drlink/frp_frontend.py)"
  fi
  ca="${FRP_INSTALLED_CA_CERT:-$(frp_pki_dir)/ca.crt}"
  expected="${CA_FINGERPRINT:-}"
  python3 "$py" --verify-proxy \
    --public-host "$FRP_PUBLIC_HOST" \
    --frontend-port "$FRP_CONTROL_PUBLIC_PORT" \
    --ca-cert "$ca" \
    --expected-fingerprint "$expected"
}

frp_server_health_frontend() {
  if [[ "${FRP_INSTALL_HOOK_HEALTH_FAIL:-}" == "1" ]]; then
    echo "ERROR: simulated health check failure" >&2
    return 1
  fi
  frp_frontend_validate_config || return 1
  if ! frp_verify_frontend_proxy_health; then
    echo "ERROR: verified frontend proxy health check failed" >&2
    return 1
  fi
  if frp_server_skip_systemd; then
    return 0
  fi
  frp_wait_unit_active drlink-frontend
}

frp_ensure_server_pki() {
  local pki url_host extra
  pki="$(frp_pki_dir)"
  mkdir -p "$pki"
  chmod 700 "$pki"
  url_host="$(python3 - "$FRP_ALLOCATOR_PUBLIC_URL" <<'PY'
import sys
url = sys.argv[1].strip()
if not url.lower().startswith('https://'):
    raise SystemExit(1)
rest = url[8:]
rest = rest.split('/', 1)[0]
if rest.startswith('['):
    end = rest.find(']')
    print(rest[1:end])
elif ':' in rest:
    print(rest.rsplit(':', 1)[0])
else:
    print(rest)
PY
)"
  extra=()
  if [[ -n "$url_host" && "$url_host" != "$FRP_PUBLIC_HOST" ]]; then
    extra+=(--url-host "$url_host")
  fi
  if ((${#extra[@]} > 0)); then
    python3 "$BASE_DIR/lib/frp_pki.py" ensure \
      --pki-dir "$pki" \
      --public-host "$FRP_PUBLIC_HOST" \
      "${extra[@]}"
  else
    python3 "$BASE_DIR/lib/frp_pki.py" ensure \
      --pki-dir "$pki" \
      --public-host "$FRP_PUBLIC_HOST"
  fi
}

# A successful Server install does not imply the entry route or downstream
# authenticated installer is ready. This preflight runs after services are healthy
# and before the operator is instructed to create the first Zero-Touch ticket.
# It never creates enrollment credentials or changes TLS/NGINX config.
frp_report_zero_touch_readiness() {
  local result="" command_path="$BASE_DIR/tools/frp-create-client"
  FRP_ZERO_TOUCH_READINESS=NOT_READY
  if frp_server_test_mode; then
    FRP_ZERO_TOUCH_READINESS=NOT_CHECKED
    printf 'Zero-Touch HTTPS readiness: NOT_CHECKED (isolated installation test)\n'
    return 0
  fi
  if [[ ! -f "$command_path" ]]; then
    echo 'Zero-Touch HTTPS readiness: NOT_READY (preflight tool missing)'
    return 0
  fi
  if result="$(timeout 16 python3 "$command_path" --preflight-zero-touch --platform linux 2>&1)"; then
    FRP_ZERO_TOUCH_READINESS=READY
    echo 'Zero-Touch HTTPS readiness: READY (read-only, no ticket issued)'
  else
    echo 'Zero-Touch HTTPS readiness: NOT_READY (no ticket issued)'
    printf '  %s\n' "$result"
    echo '  Check the configured HTTPS entry authority and root locator route.'
    echo '  Check the CA of this Server, installer reachability and downstream TLS trust.'
    echo '  Recheck before issuing a ticket: sudo drlink set enrollment zero-touch'
  fi
}

# The Server is installed either way; whether it can enroll hosts now is a fact of its own.
frp_print_next_steps() {
  echo
  echo "Everyday management (start here):"
  echo "  sudo drlink"
  echo "  Then type help or ? inside the CLI."
  echo
  if [[ "${FRP_ZERO_TOUCH_READINESS:-}" == NOT_READY ]]; then
    echo "The Server is installed, but it cannot enroll hosts by Zero-Touch yet."
    echo "  1. Correct what is named above under Zero-Touch HTTPS readiness."
    echo "  2. Check the Server: sudo drlink system diagnostics"
    echo "  3. Then connect the first Managed Host:"
    echo "  sudo drlink set enrollment zero-touch"
  else
    echo "Connect the first Managed Host (Zero-Touch preferred):"
    echo "  sudo drlink set enrollment zero-touch"
    echo "  # or: sudo drlink set enrollment manual"
  fi
  cat <<EOF

Useful checks:
  sudo drlink show status
  sudo drlink system diagnostics
  sudo drlink show managed-hosts
  sudo drlink help

Backup:
  sudo drlink system backup

============================================================
EOF
}

frp_print_nat_summary() {
  local control_target alloc_target frontend_note=""
  if [[ -n "${FRP_INTERNAL_IP:-}" ]]; then
    control_target="${FRP_INTERNAL_IP}:${FRP_CONTROL_LISTEN_PORT}"
    alloc_target="${FRP_INTERNAL_IP}:${FRP_ALLOCATOR_LISTEN_PORT}"
  else
    control_target="this Data Relay Link server (TCP/${FRP_CONTROL_LISTEN_PORT})"
    alloc_target="this Data Relay Link server (TCP/${FRP_ALLOCATOR_LISTEN_PORT})"
  fi
  if frp_mode_is_single443; then
    cat <<EOF2

Network / firewall requirements (Enterprise single-443)
=======================================================

Public inbound:
  TCP/${FRP_CONTROL_PUBLIC_PORT}  HTTPS: enrollment, management and Link Control over WSS
  TCP/${FRP_PORT_START}-${FRP_PORT_END}  published services (1:1)

From the internal hosts that use Internet Access, only when it is used:
  TCP/${FRP_EGRESS_LISTEN_PORT}  Internet Access proxy
  TCP/${FRP_TCP_RELAY_PORT_START}-${FRP_TCP_RELAY_PORT_END}  Fixed TCP Service Objects

Do not expose the backend of enrollment and management (TCP/${FRP_ALLOCATOR_LISTEN_PORT}) or
the Link Control backend (TCP/${FRP_CONTROL_LISTEN_PORT}) on the public interface.

This installer does not change cloud security lists, host iptables, or UFW.
Open the public ports above on the network path to this server.

TCP connect succeeding while TLS ClientHello is reset on a non-443 port is a
common enterprise DPI symptom. Do not downgrade enrollment to HTTP; use
this single-443 mode instead.

EOF2
    return 0
  fi
  cat <<EOF2

Network / NAT Requirements
==========================

Data Relay Link Control
  Public:
    TCP ${FRP_PUBLIC_HOST}:${FRP_CONTROL_PUBLIC_PORT}

  Forward to:
    ${control_target}

Enrollment HTTPS
  Public:
    TCP ${FRP_PUBLIC_HOST}:${FRP_ALLOCATOR_PUBLIC_PORT}
    ${FRP_ALLOCATOR_PUBLIC_URL}
EOF2
  if [[ -n "${FRP_PUBLIC_HOSTNAME:-}" ]]; then
    local enroll_host
    enroll_host="$(python3 - "$FRP_ALLOCATOR_PUBLIC_URL" <<'PY'
from urllib.parse import urlparse
import sys
print(urlparse(sys.argv[1]).hostname or '')
PY
)"
    cat <<EOF2
  Public DNS hostname: ${FRP_PUBLIC_HOSTNAME}
  Enrollment identity: ${enroll_host:-unknown}
  Fallback Public IP : ${FRP_PUBLIC_HOST}
EOF2
  fi
  cat <<EOF2

  Forward to:
    ${alloc_target}

Remote Services
  Public:
    TCP ${FRP_PORT_START}-${FRP_PORT_END}

  Forward to:
    same TCP port numbers on this Data Relay Link server (1:1)

Internet Access (only when it is used, from the internal hosts that use it)
    TCP ${FRP_EGRESS_LISTEN_PORT}  proxy
    TCP ${FRP_TCP_RELAY_PORT_START}-${FRP_TCP_RELAY_PORT_END}  Fixed TCP Service Objects

EOF2
  if [[ -z "${FRP_INTERNAL_IP:-}" ]]; then
    echo "Local bind address could not be detected automatically."
    echo "Link Control target listen port: ${FRP_CONTROL_LISTEN_PORT}"
    echo "Enrollment and management listen port: ${FRP_ALLOCATOR_LISTEN_PORT}"
    echo "Forward those ports to this Data Relay Link server."
    echo
  fi
  if [[ "$FRP_CONTROL_PUBLIC_PORT" == "$FRP_CONTROL_LISTEN_PORT" && "$FRP_ALLOCATOR_PUBLIC_PORT" == "$FRP_ALLOCATOR_LISTEN_PORT" ]]; then
    echo "Public and internal ports match; no NAT remapping is required for Link Control or for enrollment and management."
    echo
  fi
}

frp_server_begin_tmp() {
  # TMPDIR belongs to the caller and may be exported to later lifecycle tools.
  # Keep our disposable staging path separate so cleanup cannot poison it.
  FRP_SERVER_TMPDIR="$(frp_secure_mktemp_dir)" || return 1
  FRP_SERVER_SAVED_EXIT_TRAP="$(trap -p EXIT || true)"
  # shellcheck disable=SC2064
  trap "rm -rf -- $(printf '%q' "$FRP_SERVER_TMPDIR")" EXIT
}

frp_server_end_tmp() {
  if [[ -n "${FRP_SERVER_TMPDIR:-}" && -d "$FRP_SERVER_TMPDIR" ]]; then
    rm -rf -- "$FRP_SERVER_TMPDIR"
  fi
  unset FRP_SERVER_TMPDIR
  if [[ -n "${FRP_SERVER_SAVED_EXIT_TRAP:-}" ]]; then
    eval "$FRP_SERVER_SAVED_EXIT_TRAP"
  else
    trap - EXIT
  fi
}

frp_server_prepare_mcp_executor() {
  # Test roots must never create accounts or touch real machine ACLs.
  frp_server_test_mode && return 0
  [[ ${EUID} -eq 0 ]] || return 0
  local helper
  helper="$(frp_server_fs /usr/local/lib/drlink/operator-native-mcp-full-control.py)"
  [[ -f "$helper" ]] || return 0
  # Preparation is independent of the operator's execution opt-in; preserve
  # existing drop-ins and do not fail unrelated Server installation.
  if ! python3 "$helper" --prepare-default; then
    echo "WARNING: default local MCP execution environment not prepared; existing permissions unchanged." >&2
  fi
  return 0
}

frp_server_selinux_policy() {
  # Hosts with SELinux: let the confined nginx reach this product's local services.
  local policy="$BASE_DIR/server/drlink-frontend.cil" marker digest d
  frp_server_test_mode && return 0
  command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled || return 0
  [[ -f "$policy" ]] || policy=/usr/local/lib/drlink/drlink-frontend.cil
  marker=/var/lib/drlink/selinux-policy.sha256
  digest="$(frp_file_sha256 "$policy")" || return 1
  if [[ "$(cat "$marker" 2>/dev/null)" != "$digest" ]] || ! semodule -l | grep -q '^drlink-frontend\b'; then
    echo "Loading SELinux policy module drlink-frontend..."
    if ! semodule -i "$policy"; then
      echo "ERROR: the SELinux policy module for the frontend could not be loaded" >&2
      return 1
    fi
    printf '%s\n' "$digest" >"$marker"
    chmod 600 "$marker"
  fi
  mkdir -p -m 0700 /var/lib/drlink/nginx || return 1
  for d in /var/lib/drlink/nginx /run/drlink/frontend /run/drlink-frontend /run/drlink-relay \
    /usr/local/lib/drlink/drlink-relay-launch; do
    [[ ! -e "$d" ]] || restorecon -R "$d" || return 1
  done
}

frp_server_ensure_sandbox_dirs() {
  # Persistent paths listed in unit ReadWritePaths must exist before systemd
  # starts the allocator/frontend. Missing dirs cause status=226/NAMESPACE.
  local etc_frp etc_proj var_lib var_log run_dir lib_dir
  etc_frp="$(frp_server_fs /etc/frp)"
  etc_proj="$(frp_server_fs /etc/drlink)"
  var_lib="$(frp_server_fs /var/lib/drlink)"
  var_log="$(frp_server_fs /var/log/drlink)"
  run_dir="$(frp_server_fs /run/drlink)"
  lib_dir="$(frp_server_fs /usr/local/lib/drlink)"
  local d
  for d in "$etc_frp" "$etc_proj" "$var_lib" "$var_log" "$run_dir" "$var_log/access" "$var_log/egress"; do
    [[ -d "$d" ]] || { mkdir -p "$d" && chmod 700 "$d"; } || return 1
  done
  # Migrate legacy flat conn logs into service subdirs when safe.
  if [[ -f "$var_log/egress-conn.jsonl" && ! -e "$var_log/egress/connections.jsonl" ]]; then
    mv -f "$var_log/egress-conn.jsonl" "$var_log/egress/connections.jsonl" 2>/dev/null || true
  fi
  if [[ -f "$var_log/access-conn.jsonl" && ! -e "$var_log/access/connections.jsonl" ]]; then
    mv -f "$var_log/access-conn.jsonl" "$var_log/access/connections.jsonl" 2>/dev/null || true
  fi
  if [[ ${EUID} -eq 0 ]]; then
    local lib_src="$BASE_DIR/lib"
    [[ -f "$lib_src/frp_service_accounts.py" ]] || lib_src="$lib_dir"
    frp_server_test_mode || python3 "$lib_src/frp_service_accounts.py" ensure server || return 1
    chown root:root "$etc_frp" || return 1
    chmod 700 "$etc_frp" || return 1
    # Only shipped program files are here. The services without root list and
    # read them through group drlink-run; other accounts have no access.
    if getent group drlink-run >/dev/null 2>&1; then
      python3 - "$lib_src" "$lib_dir" <<'PY' || return 1
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import frp_egress_control
lib = Path(sys.argv[2])
frp_egress_control.share_program_files(
    d for d in (lib, lib / "data", lib / "native", *sorted((lib / "native").glob("*"))) if d.is_dir())
PY
    elif ! frp_server_test_mode; then
      echo "ERROR: system group drlink-run is missing" >&2
      return 1
    fi
    (set -C; : >"$var_log/access/connections.jsonl") 2>/dev/null || true  # only a new file; never through a link
    chown -R drlink-access:drlink-access "$var_log/access" || return 1
    chmod 0750 "$var_log/access" || return 1
    mkdir -p "$run_dir/egress"
    chown drlink-egress:drlink-egress "$run_dir/egress" || return 1
    chmod 0700 "$run_dir/egress" || return 1
    # The configuration, the Control DB and their directories: readable through
    # group drlink-state, writable by root only.
    python3 - "$lib_src" <<'PY' || return 1
import sys
sys.path.insert(0, sys.argv[1])
import frp_egress_control
frp_egress_control.reapply_egress_runtime_permissions()
PY
    # HTTP-01: the frontend's nginx workers must reach the challenge directory
    # below /var/lib/drlink without listing it.
    local nginx_user granted=0
    if command -v setfacl >/dev/null 2>&1; then
      for nginx_user in www-data nginx nobody; do
        if getent passwd "$nginx_user" >/dev/null 2>&1; then
          setfacl -m "u:${nginx_user}:--x" "$var_lib" 2>/dev/null && granted=1
          break
        fi
      done
    fi
    [[ "$granted" == 1 ]] || chmod 0711 "$var_lib" || return 1
    frp_server_selinux_policy || return 1
    for d in "$var_log" "$run_dir"; do
      if ! frp_service_user_can_traverse "$d"; then
        echo "ERROR: $d is not reachable for services without root" >&2
        return 1
      fi
    done
  fi
}

frp_service_user_can_traverse() {
  # Exit 0 only when drlink-egress can execute/traverse the directory.
  # Missing python or a failed probe is not success: callers then apply 0710.
  local path="$1"
  if ! command -v python3 >/dev/null 2>&1; then
    return 1
  fi
  python3 - "$path" <<'PY'
import os, sys, pwd
path = sys.argv[1]
if os.geteuid() != 0:
    sys.exit(1)
try:
    pw = pwd.getpwnam("drlink-egress")
except KeyError:
    sys.exit(1)
if os.fork() == 0:
    try:
        os.initgroups(pw.pw_name, pw.pw_gid)
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
        ok = os.access(path, os.X_OK)
    except OSError:
        ok = False
    os._exit(0 if ok else 1)
_pid, status = os.wait()
sys.exit(0 if os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0 else 1)
PY
}

frp_server_skip_systemd() {
  frp_server_test_mode || [[ "${FRP_INSTALL_HOOK_SKIP_SYSTEMD:-}" == "1" ]]
}

frp_server_record_action() {
  local log
  log="$(frp_server_fs /var/lib/drlink/install-actions.log)"
  mkdir -p "$(dirname "$log")"
  printf '%s\n' "$1" >>"$log"
}

# Web publishing. All of them stay off until 'set server web-publishing enabled'.
FRP_WEB_UNITS=(drlink-relay.socket drlink-relay.service drlink-web-authority.socket drlink-web-authority.service
  drlink-web-manager.socket drlink-web-manager.service)

frp_server_converge_web() {
  # Follow the stored setting after files or state were replaced. Without web
  # publishing this does nothing.
  local py="$BASE_DIR/lib/drlink_web_manager.py"
  frp_server_skip_systemd && return 0
  [[ -f "$py" ]] || py="$(frp_server_fs /usr/local/lib/drlink/drlink_web_manager.py)"
  python3 "$py" --converge "$@"
}

frp_server_enable_units() {
  if frp_server_skip_systemd; then
    if frp_mode_is_single443; then
      frp_server_record_action "enable drlink-server drlink-access drlink-egress drlink-tcp-egress drlink-allocator drlink-frontend drlink-mcp-bridge"
    else
      frp_server_record_action "enable drlink-server drlink-access drlink-egress drlink-tcp-egress drlink-allocator drlink-mcp-bridge"
      frp_server_record_action "disable drlink-frontend"
    fi
    if [[ "${FRP_INSTALL_HOOK_ENABLE_FAIL:-}" == "1" ]]; then
      echo "ERROR: simulated systemctl enable failure" >&2
      return 1
    fi
    return 0
  fi
  if frp_mode_is_single443; then
    frp_server_systemctl enable drlink-server drlink-access drlink-egress drlink-tcp-egress drlink-allocator drlink-frontend drlink-mcp-bridge >/dev/null
  else
    frp_server_systemctl enable drlink-server drlink-access drlink-egress drlink-tcp-egress drlink-allocator drlink-mcp-bridge >/dev/null
    frp_server_systemctl disable --now drlink-frontend >/dev/null 2>&1 || true
  fi
  frp_server_systemctl enable --now drlink-mcp-tls-renew.timer >/dev/null 2>&1 || true
}

frp_server_stop_frontend() {
  # Before its unit file is removed: systemd does not stop a unit that it no longer knows.
  if frp_server_skip_systemd; then
    frp_server_record_action "stop drlink-frontend"
    return 0
  fi
  frp_server_systemctl disable --now drlink-frontend >/dev/null 2>&1 || true
  ! frp_server_systemctl is-active --quiet drlink-frontend
}

frp_server_note_runtime_generation() {
  # Record the bytes the restarted process loaded. Later updates compare this
  # stamp to the file on disk so a rewrite with the same content is not stale.
  local unit="$1" src stamp
  case "$unit" in
    drlink-mcp-bridge)
      src="$(frp_server_fs /usr/local/lib/drlink/drlink_mcp_bridge.py)"
      ;;
    drlink-frontend)
      src="$(frp_server_fs /etc/drlink/frontend.conf)"
      ;;
    *)
      return 0
      ;;
  esac
  [[ -f "$src" ]] || return 0
  stamp="$(frp_server_fs "/var/lib/drlink/runtime-active/${unit}.sha")"
  mkdir -p "$(dirname "$stamp")"
  frp_file_sha256 "$src" >"$stamp"
}

frp_server_mcp_runtime_digest() {
  # What a running drlink-mcp-bridge has loaded: its unit and the files it is made of.
  local lib_dir="$1" helper
  {
    frp_file_sha256 "$(frp_server_fs /etc/systemd/system/drlink-mcp-bridge.service)"
    for helper in "${FRP_MCP_BRIDGE_RUNTIME_HELPERS[@]}"; do
      printf '\n%s ' "$helper"
      frp_file_sha256 "${lib_dir}/${helper}"
    done
  } | sha256sum
}

frp_server_unit_is_down() {
  frp_server_skip_systemd && return 1
  ! frp_server_systemctl is-active --quiet "$1"
}

frp_server_restart_unit() {
  local unit="$1"
  if frp_server_skip_systemd; then
    frp_server_record_action "restart ${unit}"
    if [[ "${FRP_INSTALL_HOOK_START_FAIL:-}" == "1" ]]; then
      echo "ERROR: simulated systemd start failure" >&2
      return 1
    fi
    frp_server_note_runtime_generation "$unit"
    return 0
  fi
  frp_server_systemctl restart "$unit" || return 1
  frp_server_note_runtime_generation "$unit"
}

frp_server_reload_frontend() {
  if frp_server_skip_systemd; then
    frp_server_restart_unit drlink-frontend
    return $?
  fi
  if frp_server_systemctl is-active --quiet drlink-frontend; then
    python3 "$BASE_DIR/lib/frp_frontend.py" --external-root "$(frp_server_fs /)" --reload-frontend || return 1
    frp_server_note_runtime_generation drlink-frontend
  else
    frp_server_restart_unit drlink-frontend
  fi
}

frp_server_health_frps() {
  if [[ "${FRP_INSTALL_HOOK_HEALTH_FAIL:-}" == "1" ]]; then
    echo "ERROR: simulated health check failure" >&2
    return 1
  fi
  if frp_server_skip_systemd; then
    return 0
  fi
  frp_wait_unit_steady drlink-server
}

frp_server_health_allocator() {
  local port="$1"
  if [[ "${FRP_INSTALL_HOOK_HEALTH_FAIL:-}" == "1" ]]; then
    echo "ERROR: simulated health check failure" >&2
    return 1
  fi
  if frp_server_skip_systemd; then
    return 0
  fi
  frp_wait_allocator_ready "$port"
}

frp_server_health_mcp_bridge() {
  # MCP bridge readiness: unit active AND GET /healthz == 200.
  if [[ "${FRP_INSTALL_HOOK_HEALTH_FAIL:-}" == "1" ]]; then
    echo "ERROR: simulated health check failure" >&2
    return 1
  fi
  if [[ "${FRP_INSTALL_HOOK_MCP_HEALTH_FAIL:-}" == "1" ]]; then
    echo "ERROR: simulated MCP bridge health check failure" >&2
    return 1
  fi
  if frp_server_skip_systemd; then
    return 0
  fi
  frp_wait_http_ready drlink-mcp-bridge "MCP bridge" "http://127.0.0.1:6103/healthz"
}

frp_server_health_access() {
  # Access plugin readiness: unit active AND GET /healthz == 200.
  local addr
  if [[ "${FRP_INSTALL_HOOK_HEALTH_FAIL:-}" == "1" ]]; then
    echo "ERROR: simulated health check failure" >&2
    return 1
  fi
  if frp_server_skip_systemd; then
    return 0
  fi
  addr="${FRP_ACCESS_PLUGIN_ADDR:-127.0.0.1:6101}"
  if [[ -r "$(frp_server_fs /etc/drlink/config.json)" ]]; then
    addr="$(python3 - "$(frp_server_fs /etc/drlink/config.json)" <<'PY' 2>/dev/null || true
import json, sys
from pathlib import Path
try:
    cfg = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(0)
print(str(cfg.get("access_plugin_addr") or "127.0.0.1:6101").strip())
PY
)"
  fi
  [[ -n "$addr" ]] || addr="127.0.0.1:6101"
  frp_wait_http_ready drlink-access "access plugin" "http://${addr}/healthz"
}

frp_server_health_egress() {
  # Egress gateway readiness: unit active. Isolated from inbound FRP health.
  if [[ "${FRP_INSTALL_HOOK_EGRESS_HEALTH_FAIL:-}" == "1" ]]; then
    echo "ERROR: simulated egress health check failure" >&2
    return 1
  fi
  if frp_server_skip_systemd; then
    return 0
  fi
  frp_wait_unit_steady drlink-egress
}

frp_server_health_tcp_egress() {
  # Fixed TCP Egress readiness: unit active. Isolated from inbound FRP health.
  if [[ "${FRP_INSTALL_HOOK_TCP_EGRESS_HEALTH_FAIL:-}" == "1" ]]; then
    echo "ERROR: simulated Fixed TCP relay health check failure" >&2
    return 1
  fi
  if frp_server_skip_systemd; then
    return 0
  fi
  frp_wait_unit_steady drlink-tcp-egress
}

frp_server_install_frp_binary() {
  local dest archive extracted
  dest="$(frp_server_fs /usr/local/bin/frps)"
  if [[ "${FRP_INSTALL_HOOK_DOWNLOAD_FAIL:-}" == "1" ]]; then
    echo "ERROR: failed to download Relay Engine (FRP) archive" >&2
    frp_emit_failure_class DOWNLOAD_FAILED
    return 1
  fi
  if [[ -n "${FRP_INSTALL_HOOK_NEW_BINARY:-}" ]]; then
    [[ -x "${FRP_INSTALL_HOOK_NEW_BINARY}" ]] || {
      echo "ERROR: fixture binary is missing" >&2
      frp_emit_failure_class STAGING_FAILED
      return 1
    }
    if [[ "${FRP_INSTALL_HOOK_CHECKSUM_FAIL:-}" == "1" ]]; then
      echo "ERROR: SHA256 checksum mismatch" >&2
      frp_emit_failure_class INTEGRITY_FAILED
      return 1
    fi
    frp_validate_frp_binary "${FRP_INSTALL_HOOK_NEW_BINARY}" "$FRP_VERSION" "$FRP_ARCH" || {
      frp_emit_failure_class INTEGRITY_FAILED
      return 1
    }
    frp_atomic_install "${FRP_INSTALL_HOOK_NEW_BINARY}" "$dest" 0755 || {
      frp_emit_failure_class FILE_COMMIT_FAILED
      return 1
    }
    return 0
  fi

  if [[ -x "$dest" ]]; then
    if [[ "$(frp_parse_binary_version "$dest")" == "$FRP_VERSION" ]]; then
      echo "Existing frps ${FRP_VERSION} reused."
      return 0
    fi
  fi

  archive="$(frp_server_fs /usr/local/share/drlink/artifacts)/frp/${FRP_VERSION}/frp_${FRP_VERSION}_linux_${FRP_ARCH}.tar.gz"
  if [[ ! -f "$archive" ]]; then
    frp_qualified_artifact_missing linux "$FRP_ARCH"
    frp_emit_failure_class DOWNLOAD_FAILED
    return 1
  fi
  echo "Installing qualified Relay Engine (FRP) ${FRP_VERSION} (${FRP_ARCH}) from Server-local artifacts ..."
  printf '%s  %s\n' "$EXPECTED_SHA" "$archive" | sha256sum -c - || {
    frp_emit_failure_class INTEGRITY_FAILED
    return 1
  }
  extracted="$(frp_extract_frp_member "$archive" "$FRP_SERVER_TMPDIR" frps)" || {
    frp_emit_failure_class STAGING_FAILED
    return 1
  }
  frp_validate_frp_binary "$extracted" "$FRP_VERSION" "$FRP_ARCH" || {
    frp_emit_failure_class INTEGRITY_FAILED
    return 1
  }
  # Final path remains /usr/local/bin/frps (prefixed only in isolated tests).
  frp_atomic_install "$extracted" "$dest" 0755 || {
    frp_emit_failure_class FILE_COMMIT_FAILED
    return 1
  }
}

frp_server_require_inventory() {
  # Only this file holds the management identity of each Agent. An empty one in
  # its place would settle the loss as normal and free the ports of the Hosts.
  python3 - "$BASE_DIR/lib" "$(frp_server_fs /)" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import drlink_upgrade_reconcile as ur
try:
    ur.require_inventory(sys.argv[2])
except ur.InventoryUnverified as exc:
    sys.exit("ERROR: %s" % exc)
PY
}

frp_server_main() {
  if [[ ${EUID} -ne 0 ]] && ! frp_server_test_mode; then
    echo "ERROR: run with sudo" >&2
    return 1
  fi
  # Enforce the host's single product role before locking or any installer
  # state change. Recheck under the shared role lock to close the race with an
  # Agent installer that may complete between this read and lock acquisition.
  if ! frp_require_single_host_role server; then
    frp_emit_failure_class INSTALL_PRECHECK_FAILED
    return 1
  fi
  frp_txn_validate_role server || return 1
  frp_txn_require_no_engine_recovery server || return 1

  # Server install/reinstall owns the server transaction marker only.
  FRP_TXN_ROLE=server
  export FRP_TXN_ROLE
  if ! frp_acquire_server_lock; then
    return 1
  fi
  trap 'frp_server_lock_return_trap' RETURN
  frp_acquire_tls_maintenance_lock "$(frp_server_fs /var/lib/drlink/mcp-tls-issuance.lock)" || return 1

  if ! frp_require_single_host_role server; then
    frp_emit_failure_class INSTALL_PRECHECK_FAILED
    return 1
  fi
  # Identity migration for upgrades from pre-rename legacy product installs.
  frp_migrate_legacy_product_paths || return 1

  # 'set -e' does not act in here: every caller tests the result. So each step
  # that changes something is checked by hand.
  frp_server_prepare_host || return 1

  DETECTED_PUBLIC_IP="${DETECTED_PUBLIC_IP:-}"
  DETECTED_INTERNAL_IP="$(frp_detect_internal_ip)"

  if ! frp_server_require_inventory; then
    frp_emit_failure_class RECOVERY_REQUIRED
    return 1
  fi
  if ! load_existing_server_config || ! resolve_server_settings; then
    frp_emit_failure_class INSTALL_PRECHECK_FAILED
    return 1
  fi
  if ! frp_server_check_endpoint_tls_roles; then
    frp_emit_failure_class ENDPOINT_TLS_ROLE_CONFLICT
    return 1
  fi

  if frp_mode_is_single443; then
    if ! frp_nginx_preflight; then
      frp_emit_failure_class INSTALL_PRECHECK_FAILED
      return 1
    fi
    if ! frp_ensure_nginx; then
      frp_emit_failure_class DEPENDENCY_INSTALL_FAILED
      return 1
    fi
    if ! frp_nginx_reconcile_distro_unit || ! frp_frontend_port_preflight; then
      frp_emit_failure_class INSTALL_PRECHECK_FAILED
      return 1
    fi
  fi

  if [[ -z "${FRP_ARCH:-}" ]]; then
    frp_detect_architecture || return 1
  fi

  local etc_frp etc_proj var_lib version_file token_file frps_toml
  local registry_file control_db_file legacy_registry backups_dir lib_dir unit_frps unit_alloc unit_access unit_egress unit_tcp_egress unit_mcp_bridge unit_frontend sbin_dir bin_dir
  local frontend_conf toml_backup
  etc_frp="$(frp_server_fs /etc/frp)"
  etc_proj="$(frp_server_fs /etc/drlink)"
  var_lib="$(frp_server_fs /var/lib/drlink)"
  version_file="$(frp_server_fs /etc/drlink/version)"
  token_file="$(frp_server_fs /etc/frp/server_token)"
  frps_toml="$(frp_server_fs /etc/frp/frps.toml)"
  frontend_conf="$(frp_server_fs /etc/drlink/frontend.conf)"
  registry_file="$(frp_server_fs /var/lib/drlink/runtime/client-inventory.json)"
  control_db_file="$(frp_server_fs /var/lib/drlink/drlink.db)"
  legacy_registry="$(frp_server_fs /var/lib/drlink/registry.json)"
  backups_dir="$(frp_server_fs /var/lib/drlink/backups)"
  lib_dir="$(frp_server_fs /usr/local/lib/drlink)"
  unit_frps="$(frp_server_fs /etc/systemd/system/drlink-server.service)"
  unit_alloc="$(frp_server_fs /etc/systemd/system/drlink-allocator.service)"
  unit_access="$(frp_server_fs /etc/systemd/system/drlink-access.service)"
  unit_egress="$(frp_server_fs /etc/systemd/system/drlink-egress.service)"
  unit_tcp_egress="$(frp_server_fs /etc/systemd/system/drlink-tcp-egress.service)"
  unit_mcp_bridge="$(frp_server_fs /etc/systemd/system/drlink-mcp-bridge.service)"
  unit_frontend="$(frp_server_fs /etc/systemd/system/drlink-frontend.service)"
  sbin_dir="$(frp_server_fs /usr/local/sbin)"
  bin_dir="$(frp_server_fs /usr/local/bin)"

  local existing_install=0
  if [[ -f "$(frp_server_config_path)" || -s "$token_file" || -f "$registry_file" || -f "$legacy_registry" || -f "$control_db_file" ]]; then
    existing_install=1
  fi
  # The record of an installation or update that did not finish: its files may be
  # in place without a restart, so a comparison of files says nothing.
  local unfinished_run=0
  if [[ -f "$(frp_txn_marker_path server)" || -f "$(frp_txn_legacy_marker_path)" ]]; then
    unfinished_run=1
  fi
  local previous_project
  previous_project="$(frp_read_kv_file "$version_file" PROJECT_VERSION)"
  if [[ -n "$previous_project" ]]; then
    local vcmp
    vcmp="$(frp_version_compare "$previous_project" "$PROJECT_VERSION")"
    if [[ "$vcmp" == "gt" ]]; then
      echo "ERROR: installed project version ${previous_project} is newer than this bundle (${PROJECT_VERSION})." >&2
      echo "Refusing to downgrade. Use the matching release or restore from backup." >&2
      return 1
    fi
  fi

  local hash_frps_before hash_toml_before hash_unit_frps_before hash_unit_alloc_before
  local hash_unit_access_before hash_access_plugin_before hash_access_lib_before
  local hash_unit_egress_before hash_egress_gateway_before hash_egress_lib_before
  local hash_unit_tcp_egress_before hash_tcp_egress_before hash_egress_runtime_before
  local hash_frontend_conf_before hash_unit_frontend_before
  local hash_alloc_helpers_before=() alloc_helper_rel
  local policy_module_rel hash_policy_modules_before=()
  local access_helper_rel egress_helper_rel
  local hash_access_helpers_before=() hash_egress_helpers_before=()
  local mcp_runtime_before need_mcp_restart=0
  mcp_runtime_before="$(frp_server_mcp_runtime_digest "$lib_dir")"
  hash_frps_before="$(frp_file_sha256 "$(frp_server_fs /usr/local/bin/frps)")"
  hash_toml_before="$(frp_file_sha256 "$frps_toml")"
  hash_unit_frps_before="$(frp_file_sha256 "$unit_frps")"
  hash_unit_alloc_before="$(frp_file_sha256 "$unit_alloc")"
  hash_unit_access_before="$(frp_file_sha256 "$unit_access")"
  hash_access_plugin_before="$(frp_file_sha256 "${lib_dir}/frp-access-plugin.py")"
  hash_access_lib_before="$(frp_file_sha256 "${lib_dir}/frp_access_control.py")"
  hash_unit_egress_before="$(frp_file_sha256 "$unit_egress")"
  hash_egress_gateway_before="$(frp_file_sha256 "${lib_dir}/frp-egress-gateway.py")"
  hash_egress_lib_before="$(frp_file_sha256 "${lib_dir}/frp_egress_control.py")"
  hash_unit_tcp_egress_before="$(frp_file_sha256 "$unit_tcp_egress")"
  hash_tcp_egress_before="$(frp_file_sha256 "${lib_dir}/drlink-tcp-egress.py")"
  hash_egress_runtime_before="$(frp_file_sha256 "${lib_dir}/frp_egress_runtime.py")"
  # Policy modules imported by the access plugin and both egress gateways. A
  # running service keeps the code it loaded at start, so a change here must
  # restart them or an upgraded policy rule would not be enforced.

  for policy_module_rel in "${FRP_POLICY_RUNTIME_MODULES[@]}"; do
    hash_policy_modules_before+=("$(frp_file_sha256 "${lib_dir}/${policy_module_rel}")")
  done
  # Any Python module imported by the allocator must be listed in FRP_ALLOCATOR_RUNTIME_HELPERS.
  for alloc_helper_rel in frp-port-allocator.py "${FRP_ALLOCATOR_RUNTIME_HELPERS[@]}"; do
    hash_alloc_helpers_before+=("$(frp_file_sha256 "${lib_dir}/${alloc_helper_rel}")")
  done
  # Direct reinstall must use the same import/asset closure as project-update.
  for access_helper_rel in "${FRP_ACCESS_RUNTIME_HELPERS[@]}"; do
    hash_access_helpers_before+=("$(frp_file_sha256 "${lib_dir}/${access_helper_rel}")")
  done
  for egress_helper_rel in "${FRP_EGRESS_RUNTIME_HELPERS[@]}"; do
    hash_egress_helpers_before+=("$(frp_file_sha256 "${lib_dir}/${egress_helper_rel}")")
  done
  hash_frontend_conf_before="$(frp_file_sha256 "$frontend_conf")"
  hash_unit_frontend_before="$(frp_file_sha256 "$unit_frontend")"

  # Capture existing listeners before restarting an existing frps. On first migration,
  # this preserves ports such as 6000/6001 already used by unmanaged clients.
  ACTIVE_PORTS="$(frp_listening_tcp_ports_in_range "$FRP_PORT_START" "$FRP_PORT_END")"

  if ! frp_mode_is_single443 && [[ -f "$frontend_conf" || -e "$(frp_server_fs /etc/drlink/frontend-external-vhosts.json)" ]]; then
    local external_intent
    external_intent="$(python3 "$BASE_DIR/lib/frp_frontend.py" --external-root "$(frp_server_fs /)" --external-intent-digest)" || return 1
    if [[ "$external_intent" != "ABSENT" ]]; then
      echo "ERROR: relocate operator HTTPS ingress before leaving shared frontend mode." >&2
      return 1
    fi
  fi
  FRP_INSTALL_SNAPSHOT="${backups_dir}/pre-install-snapshot"
  frp_server_create_snapshot "$FRP_INSTALL_SNAPSHOT" || return 1

  frp_server_begin_tmp || return 1
  local external_baseline=""
  if frp_mode_is_single443 && ! frp_server_skip_systemd; then
    external_baseline="$FRP_INSTALL_SNAPSHOT/external-ingress-before.json"
    if ! (umask 077; python3 "$BASE_DIR/lib/frp_frontend.py" --external-root "$(frp_server_fs /)" \
        --external-health-snapshot >"$external_baseline" && sync -f "$external_baseline"); then
      frp_server_end_tmp
      echo "ERROR: external ingress baseline unavailable; previous configuration preserved." >&2
      return 1
    fi
  fi
  frp_txn_write install commit "${previous_project}" "${PROJECT_VERSION}" || return 1

  if ! frp_server_install_qualified_artifacts; then
    frp_server_fail_after_mutation STAGING_FAILED "the Agent packages could not be installed."
    return 1
  fi
  if ! frp_server_install_frp_binary; then
    frp_server_fail_after_mutation STAGING_FAILED "the Relay Engine could not be installed."
    return 1
  fi

  # On a Server in service the shared directories keep the group access that its
  # services without root need; closing them here refused new connections.
  local private_dirs=("$etc_frp" "${var_lib}/enrollments" "${var_lib}/bootstrap" "$backups_dir")
  [[ "$existing_install" == 1 ]] || private_dirs+=("$etc_proj" "$var_lib" "${var_lib}/runtime")
  if ! mkdir -p "$lib_dir" "$sbin_dir" "$bin_dir" "$(dirname "$unit_frps")" "$etc_proj" ||
      ! mkdir -p -m 0700 "${var_lib}/runtime" "${private_dirs[@]}" ||
      ! chmod 700 "${private_dirs[@]}" ||
      ! frp_server_ensure_sandbox_dirs; then
    frp_server_fail_after_mutation FILE_COMMIT_FAILED "the directories and accounts of the Server could not be prepared; the reason is above."
    return 1
  fi

  TOKEN_ACTION=""
  TOKEN_PRESERVED="N/A"
  TOKEN_BACKUP=""
  if ! migrate_out="$(python3 "$BASE_DIR/server/migrate_token.py" ensure --etc-dir "$etc_frp" --backup)"; then
    frp_server_fail_after_mutation FILE_COMMIT_FAILED "the Link Control token could not be kept or created; the reason is above."
    return 1
  fi
  while IFS= read -r line; do
    case "$line" in
      TOKEN_ACTION=*|TOKEN_PRESERVED=*|TOKEN_BACKUP=*)
        printf -v "${line%%=*}" '%s' "${line#*=}"
        ;;
    esac
  done <<< "$migrate_out"
  if [[ ! -s "$token_file" ]] || ! chmod 600 "$token_file"; then
    frp_server_fail_after_mutation FILE_COMMIT_FAILED "Link Control token is missing after migration"
    return 1
  fi

  toml_backup=""
  if [[ -f "$frps_toml" ]]; then
    toml_backup="${backups_dir}/frps.toml.pre-install"
    if ! install -m 0600 "$frps_toml" "$toml_backup" || ! cmp -s "$frps_toml" "$toml_backup"; then
      frp_server_fail_after_mutation FILE_COMMIT_FAILED "frps.toml could not be backed up"
      return 1
    fi
  fi

  if ! write_frps_toml "$frps_toml"; then
    frp_server_fail_after_mutation STAGING_FAILED "frps.toml could not be written"
    return 1
  fi
  "$(frp_server_fs /usr/local/bin/frps)" verify -c "$frps_toml" || {
    frp_server_fail_after_mutation STAGING_FAILED "generated frps.toml failed verification"
    return 1
  }

  write_server_config || {
    frp_server_fail_after_mutation STAGING_FAILED "the Server configuration cannot be taken over; the reason is above"
    return 1
  }
  if ! pki_out="$(frp_ensure_server_pki)"; then
    frp_server_fail_after_mutation FILE_COMMIT_FAILED "the certificates of the Server could not be prepared; the reason is above."
    return 1
  fi
  CA_FINGERPRINT=""
  PKI_ACTION=""
  while IFS= read -r line; do
    case "$line" in
      PKI_ACTION=*|CA_FINGERPRINT=*|TLS_CA_CERT=*|TLS_SERVER_CERT=*|TLS_SERVER_KEY=*)
        printf -v "${line%%=*}" '%s' "${line#*=}"
        ;;
    esac
  done <<< "$pki_out"
  [[ -n "$CA_FINGERPRINT" ]] || { frp_server_fail_after_mutation FILE_COMMIT_FAILED "the CA fingerprint of this Server is missing"; return 1; }

  REGISTRY_ACTION=""
  MIGRATED_CLIENTS="0"
  PRESERVED_PORTS="0"
  # The registry.json of 2.3 becomes the inventory once, by the rule of the update path.
  if ! python3 - "$BASE_DIR/lib" "$(frp_server_fs /)" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import drlink_upgrade_reconcile as ur
try:
    ur.take_over_legacy_inventory(sys.argv[2])
    ur.require_inventory(sys.argv[2])  # right before an empty one would be created
except ur.InventoryUnverified as exc:
    sys.exit("ERROR: %s" % exc)
PY
  then
    frp_server_fail_after_mutation FILE_COMMIT_FAILED "the inventory of the Managed Hosts is missing, or registry.json of the previous version could not be taken over"
    return 1
  fi
  if ! registry_out="$(python3 "$BASE_DIR/server/migrate_token.py" init-registry \
    --registry "$registry_file" \
    --ports "$ACTIVE_PORTS" \
    --port-start "$FRP_PORT_START" \
    --port-end "$FRP_PORT_END" \
    --allocator-port "$FRP_ALLOCATOR_PORT")"; then
    echo "ERROR: ${registry_file} cannot be used. Restore it from a backup: sudo drlink system restore <PATH>" >&2
    frp_server_fail_after_mutation FILE_COMMIT_FAILED "the inventory of the Managed Hosts could not be read or created"
    return 1
  fi
  while IFS= read -r line; do
    case "$line" in
      REGISTRY_ACTION=*|MIGRATED_CLIENTS=*|PRESERVED_PORTS=*)
        printf -v "${line%%=*}" '%s' "${line#*=}"
        ;;
    esac
  done <<< "$registry_out"
  if [[ ! -f "$registry_file" ]] || ! chmod 600 "$registry_file"; then
    frp_server_fail_after_mutation FILE_COMMIT_FAILED "client-inventory.json is missing"
    return 1
  fi

  # Initialize SQLite control plane (authoritative). Obsolete JSON policy stores
  # are not created on fresh installs.
  if ! python3 - "$var_lib" "$BASE_DIR/lib/drlink_control_db.py" "$BASE_DIR/lib/drlink_control_plane.py" <<'PY'
import importlib.util
import sys
from pathlib import Path
root = Path(sys.argv[1])
db_mod = Path(sys.argv[2])
plane_mod = Path(sys.argv[3])
lib_dir = str(db_mod.parent)
if lib_dir not in sys.path:
    sys.path.insert(0, lib_dir)
spec = importlib.util.spec_from_file_location("drlink_control_db", str(db_mod))
db = importlib.util.module_from_spec(spec)
sys.modules["drlink_control_db"] = db
spec.loader.exec_module(db)
deploy = Path(db.deploy_root_from_db_path(root / "drlink.db"))
spec = importlib.util.spec_from_file_location("drlink_control_plane", str(plane_mod))
plane_mod_obj = importlib.util.module_from_spec(spec)
sys.modules["drlink_control_plane"] = plane_mod_obj
spec.loader.exec_module(plane_mod_obj)
plane = plane_mod_obj.ControlPlane(str(deploy))
try:
    status = plane.status()
    if not status.get("db_healthy"):
        raise SystemExit("control DB unhealthy after init")
    # Re-running the installer may advance schema/config revision without going
    # through a normal control-plane mutation. Runtime policy generations must
    # never be left one revision behind when access/egress services restart.
    if status.get("mismatch"):
        plane.compile_runtime()
        status = plane.status()
    if status.get("mismatch"):
        raise SystemExit("runtime generation mismatch after init")
finally:
    plane.close()
print("CONTROL_DB_OK")
PY
  then
    frp_server_fail_after_mutation FILE_COMMIT_FAILED "failed to initialize drlink.db control plane"
    return 1
  fi

  # The control plane was just created (fresh install) or advanced. The Egress
  # gateway runs as drlink-egress and reads drlink.db plus the Internet Access
  # projection, but the files above are created root-only. Re-grant the same
  # least-privilege read access the update path applies (named-user ACL or
  # root:drlink-egress 0640); otherwise the gateway cannot open the DB and the
  # effective Internet Access policy is reported unhealthy.
  if [[ -f "$BASE_DIR/lib/frp_egress_control.py" ]]; then
    if ! python3 - "$BASE_DIR/lib/frp_egress_control.py" "$var_lib/drlink.db" <<'PY'
import importlib.util
import sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("frp_egress_control", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
db = Path(sys.argv[2])
mod.reapply_egress_runtime_permissions(
    control_db_path=db if db.is_file() else None,
    parents=True,
)
print("CONTROL_DB_PERMS_OK")
PY
    then
      frp_server_fail_after_mutation FILE_COMMIT_FAILED "failed to grant drlink-egress read access to drlink.db"
      return 1
    fi
  fi

  # Ensure Controlled Egress listen keys exist on upgrades without reintroducing
  # obsolete egress-control.json authority paths.
  if [[ -f "$(frp_server_fs /etc/drlink/config.json)" ]] && ! python3 - "$(frp_server_fs /etc/drlink/config.json)" <<'PY'
import json, sys, tempfile, os
from pathlib import Path
path = Path(sys.argv[1])
cfg = json.loads(path.read_text(encoding="utf-8"))
changed = False
defaults = {
    "registry_file": "/var/lib/drlink/runtime/client-inventory.json",
    "control_db_file": "/var/lib/drlink/drlink.db",
    "egress_conn_log_file": "/var/log/drlink/egress/connections.jsonl",
    "egress_listen_addr": "0.0.0.0",
    "egress_listen_port": 6102,
}
# Drop obsolete JSON authority keys from current config.
for obsolete in (
    "access_control_file",
    "egress_control_file",
    "service_profiles_file",
):
    if obsolete in cfg:
        cfg.pop(obsolete, None)
        changed = True
if str(cfg.get("registry_file") or "").endswith("/registry.json"):
    cfg["registry_file"] = defaults["registry_file"]
    changed = True
for key, value in defaults.items():
    if key not in cfg or cfg.get(key) in (None, ""):
        cfg[key] = value
        changed = True
if changed:
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(cfg, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass
PY
  then
    frp_server_fail_after_mutation FILE_COMMIT_FAILED "config.json could not be brought to this version"
    return 1
  fi

  # Obsolete access-control / service-profiles / egress-control JSON stores are
  # not created. Canonical authority is drlink.db only.

  local unit_file
  if ! frp_server_install_manifest_files "$lib_dir" "$sbin_dir" "$bin_dir"; then
    frp_server_fail_after_mutation STAGING_FAILED "product files could not be installed; the previous ones were restored."
    return 1
  fi
  for unit_file in drlink-server.service drlink-allocator.service "${FRP_WEB_UNITS[@]}" drlink-web-lane@.service \
      drlink-access.service drlink-egress.service drlink-tcp-egress.service drlink-mcp-bridge.service \
      drlink-mcp-tls-renew.service drlink-mcp-tls-renew.timer; do
    if ! frp_write_compatible_systemd_unit "$BASE_DIR/server/$unit_file" "$(frp_server_fs "/etc/systemd/system/$unit_file")"; then
      frp_server_fail_after_mutation STAGING_FAILED "$unit_file could not be installed; the previous files were restored."
      return 1
    fi
  done
  if frp_mode_is_single443; then
    local frontend_candidate
    frontend_candidate="$(mktemp)"
    if ! write_frontend_config "$frontend_candidate" || ! frp_frontend_validate_config "$frontend_candidate" ||
        ! frp_atomic_install "$frontend_candidate" "$frontend_conf" 0600; then
      rm -f "$frontend_candidate"
      frp_server_fail_after_mutation STAGING_FAILED "frontend configuration invalid; previous frontend preserved."
      return 1
    fi
    rm -f "$frontend_candidate"
    if ! write_frontend_unit "$unit_frontend"; then
      frp_server_fail_after_mutation STAGING_FAILED "drlink-frontend.service could not be installed; the previous files were restored."
      return 1
    fi
  else
    if ! frp_server_stop_frontend; then
      frp_server_fail_after_mutation SERVICE_START_FAILED "drlink-frontend still runs and keeps its port; the previous configuration was restored."
      return 1
    fi
    if ! rm -f "$unit_frontend" "$frontend_conf"; then
      frp_server_fail_after_mutation FILE_COMMIT_FAILED "the files of drlink-frontend could not be removed"
      return 1
    fi
  fi

  local need_frps_restart=0 need_alloc_restart=0 need_access_restart=0 need_egress_restart=0 need_tcp_egress_restart=0 need_frontend_restart=0
  if [[ "$existing_install" != "1" || "$unfinished_run" == "1" ]]; then
    need_frps_restart=1
    need_alloc_restart=1
    need_access_restart=1
    need_egress_restart=1
    need_tcp_egress_restart=1
    if frp_mode_is_single443; then
      need_frontend_restart=1
    fi
  else
    if [[ "$(frp_file_sha256 "$(frp_server_fs /usr/local/bin/frps)")" != "$hash_frps_before" ]]; then
      need_frps_restart=1
    fi
    if [[ "$(frp_file_sha256 "$frps_toml")" != "$hash_toml_before" ]]; then
      need_frps_restart=1
    fi
    if [[ "$(frp_file_sha256 "$unit_frps")" != "$hash_unit_frps_before" ]]; then
      need_frps_restart=1
    fi
    if [[ "$(frp_file_sha256 "$unit_alloc")" != "$hash_unit_alloc_before" ]]; then
      need_alloc_restart=1
    fi
    local _alloc_idx=0
    for alloc_helper_rel in frp-port-allocator.py "${FRP_ALLOCATOR_RUNTIME_HELPERS[@]}"; do
      if [[ "$(frp_file_sha256 "${lib_dir}/${alloc_helper_rel}")" != "${hash_alloc_helpers_before[_alloc_idx]}" ]]; then
        need_alloc_restart=1
      fi
      _alloc_idx=$((_alloc_idx + 1))
    done
    if [[ "$(frp_file_sha256 "$unit_access")" != "$hash_unit_access_before" ]]; then
      need_access_restart=1
    fi
    if [[ "$(frp_file_sha256 "${lib_dir}/frp-access-plugin.py")" != "$hash_access_plugin_before" ]]; then
      need_access_restart=1
    fi
    if [[ "$(frp_file_sha256 "${lib_dir}/frp_access_control.py")" != "$hash_access_lib_before" ]]; then
      need_access_restart=1
    fi
    if [[ "$(frp_file_sha256 "$unit_egress")" != "$hash_unit_egress_before" ]]; then
      need_egress_restart=1
    fi
    if [[ "$(frp_file_sha256 "${lib_dir}/frp-egress-gateway.py")" != "$hash_egress_gateway_before" ]]; then
      need_egress_restart=1
    fi
    if [[ "$(frp_file_sha256 "${lib_dir}/frp_egress_control.py")" != "$hash_egress_lib_before" ]]; then
      need_egress_restart=1
      need_tcp_egress_restart=1
    fi
    if [[ "$(frp_file_sha256 "$unit_tcp_egress")" != "$hash_unit_tcp_egress_before" ]]; then
      need_tcp_egress_restart=1
    fi
    if [[ "$(frp_file_sha256 "${lib_dir}/drlink-tcp-egress.py")" != "$hash_tcp_egress_before" ]]; then
      need_tcp_egress_restart=1
    fi
    if [[ "$(frp_file_sha256 "${lib_dir}/frp_egress_runtime.py")" != "$hash_egress_runtime_before" ]]; then
      need_egress_restart=1
      need_tcp_egress_restart=1
    fi
    local _policy_idx=0
    for policy_module_rel in "${FRP_POLICY_RUNTIME_MODULES[@]}"; do
      if [[ "$(frp_file_sha256 "${lib_dir}/${policy_module_rel}")" != "${hash_policy_modules_before[_policy_idx]}" ]]; then
        need_access_restart=1
        need_egress_restart=1
        need_tcp_egress_restart=1
      fi
      _policy_idx=$((_policy_idx + 1))
    done
    local _access_idx=0 _egress_idx=0
    for access_helper_rel in "${FRP_ACCESS_RUNTIME_HELPERS[@]}"; do
      if [[ "$(frp_file_sha256 "${lib_dir}/${access_helper_rel}")" != "${hash_access_helpers_before[_access_idx]}" ]]; then
        need_access_restart=1
      fi
      _access_idx=$((_access_idx + 1))
    done
    for egress_helper_rel in "${FRP_EGRESS_RUNTIME_HELPERS[@]}"; do
      if [[ "$(frp_file_sha256 "${lib_dir}/${egress_helper_rel}")" != "${hash_egress_helpers_before[_egress_idx]}" ]]; then
        need_egress_restart=1
        need_tcp_egress_restart=1
      fi
      _egress_idx=$((_egress_idx + 1))
    done
    if [[ "${PKI_ACTION:-}" == "reissued-server" || "${PKI_ACTION:-}" == "generated" ]]; then
      need_alloc_restart=1
      if frp_mode_is_single443; then
        need_frontend_restart=1
      fi
    fi
    if frp_mode_is_single443; then
      if [[ "$(frp_file_sha256 "$frontend_conf")" != "$hash_frontend_conf_before" ]]; then
        need_frontend_restart=1
      fi
      if [[ "$(frp_file_sha256 "$unit_frontend")" != "$hash_unit_frontend_before" ]]; then
        need_frontend_restart=1
      fi
    fi
    if [[ "${FRP_MODE_SWITCH:-0}" == "1" ]]; then
      need_frps_restart=1
      need_alloc_restart=1
      need_access_restart=1
      need_egress_restart=1
      need_tcp_egress_restart=1
      if frp_mode_is_single443; then
        need_frontend_restart=1
      fi
    fi
    # A complete installation has its services running, whatever stopped them.
    ! frp_server_unit_is_down drlink-server || need_frps_restart=1
    ! frp_server_unit_is_down drlink-allocator || need_alloc_restart=1
    ! frp_server_unit_is_down drlink-access || need_access_restart=1
    ! frp_server_unit_is_down drlink-egress || need_egress_restart=1
    ! frp_server_unit_is_down drlink-tcp-egress || need_tcp_egress_restart=1
    if frp_mode_is_single443 && frp_server_unit_is_down drlink-frontend; then
      need_frontend_restart=1
    fi
  fi

  if ! frp_server_ensure_sandbox_dirs; then
    frp_server_fail_after_mutation FILE_COMMIT_FAILED "the directories and accounts of the services could not be prepared; the reason is above."
    return 1
  fi
  frp_server_prepare_mcp_executor
  if ! frp_server_skip_systemd; then
    systemctl daemon-reload || {
      frp_server_fail_after_mutation SYSTEMD_RELOAD_FAILED "systemd daemon-reload failed"
      return 1
    }
  else
    frp_server_record_action "daemon-reload"
  fi

  if ! frp_server_enable_units; then
    frp_server_fail_after_mutation SYSTEMD_ENABLE_FAILED "systemd enable failed; installation is not complete."
    return 1
  fi
  frp_migrate_legacy_systemd_units || true

  if frp_mode_is_single443; then
    if ! frp_frontend_validate_config; then
      frp_server_fail_after_mutation STAGING_FAILED "frontend configuration is invalid; the Link Server was not restarted."
      return 1
    fi
  fi

  if [[ "$need_access_restart" == "1" ]]; then
    if ! frp_server_restart_unit drlink-access; then
      frp_server_fail_after_mutation SERVICE_START_FAILED "drlink-access failed to start; installation is not complete."
      return 1
    fi
  fi
  if [[ "$need_egress_restart" == "1" ]]; then
    if ! frp_server_restart_unit drlink-egress; then
      frp_server_fail_after_mutation SERVICE_START_FAILED "drlink-egress failed to start; installation is not complete."
      return 1
    fi
  fi
  if [[ "$need_tcp_egress_restart" == "1" ]]; then
    if ! frp_server_restart_unit drlink-tcp-egress; then
      frp_server_fail_after_mutation SERVICE_START_FAILED "drlink-tcp-egress failed to start; installation is not complete."
      return 1
    fi
  fi
  if [[ "$need_frps_restart" == "1" ]]; then
    if ! frp_server_restart_unit drlink-server; then
      frp_server_fail_after_mutation SERVICE_START_FAILED "frps failed to start; installation is not complete."
      return 1
    fi
  fi
  if [[ "$need_alloc_restart" == "1" ]]; then
    if ! frp_server_restart_unit drlink-allocator; then
      frp_server_fail_after_mutation SERVICE_START_FAILED "drlink-allocator failed to start; previous semantic configuration restored."
      return 1
    fi
  fi
  if [[ "$need_frontend_restart" == "1" ]]; then
    local frontend_activation=frp_server_restart_unit
    if [[ "$existing_install" == "1" && "${FRP_MODE_SWITCH:-0}" != "1" &&
          "$(frp_file_sha256 "$unit_frontend")" == "$hash_unit_frontend_before" ]]; then
      frontend_activation=frp_server_reload_frontend
    fi
    if ! "$frontend_activation" drlink-frontend; then
      frp_server_fail_after_mutation SERVICE_START_FAILED "drlink-frontend activation failed; previous semantic configuration restored."
      return 1
    fi
  fi
  if [[ "$existing_install" != "1" || "$unfinished_run" == "1" || "${FRP_MODE_SWITCH:-0}" == "1" ||
        "$(frp_server_mcp_runtime_digest "$lib_dir")" != "$mcp_runtime_before" ]] ||
      frp_server_unit_is_down drlink-mcp-bridge; then
    need_mcp_restart=1
  fi
  if [[ "$need_mcp_restart" == "1" ]] && ! frp_server_restart_unit drlink-mcp-bridge; then
    frp_server_fail_after_mutation SERVICE_START_FAILED "drlink-mcp-bridge failed to start; installation is not complete."
    return 1
  fi

  # "Installation complete" is said of running services, restarted here or not.
  if ! frp_server_health_frps; then
    frp_server_fail_after_mutation HEALTH_CHECK_FAILED "frps health check failed; previous semantic configuration restored."
    return 1
  fi
  if ! frp_server_health_allocator "$FRP_ALLOCATOR_LISTEN_PORT"; then
    frp_server_fail_after_mutation HEALTH_CHECK_FAILED "enrollment health check failed; previous semantic configuration restored."
    return 1
  fi
  if ! frp_server_health_access; then
    frp_server_fail_after_mutation HEALTH_CHECK_FAILED "access plugin health check failed; previous semantic configuration restored."
    return 1
  fi
  if ! frp_server_health_egress; then
    frp_server_fail_after_mutation HEALTH_CHECK_FAILED "egress gateway health check failed; previous semantic configuration restored."
    return 1
  fi
  if ! frp_server_health_tcp_egress; then
    frp_server_fail_after_mutation HEALTH_CHECK_FAILED "Fixed TCP relay health check failed; previous semantic configuration restored."
    return 1
  fi
  if frp_mode_is_single443; then
    if ! frp_server_health_frontend; then
      frp_server_fail_after_mutation HEALTH_CHECK_FAILED "verified frontend proxy health check failed; previous semantic configuration restored."
      return 1
    fi
  fi

  if ! frp_server_converge_web; then
    frp_server_fail_after_mutation SERVICE_START_FAILED "web publishing did not come back; previous semantic configuration restored."
    return 1
  fi
  if [[ -n "$external_baseline" && -s "$external_baseline" ]]; then
    if ! python3 "$BASE_DIR/lib/frp_frontend.py" --external-root "$(frp_server_fs /)" \
        --external-health-verify "$external_baseline"; then
      frp_server_fail_after_mutation HEALTH_CHECK_FAILED "external ingress regression; previous semantic configuration restored."
      return 1
    fi
  fi

  # Version metadata is written only after a successful install/reinstall.
  frp_infer_expected_source_ref
  frp_infer_expected_source_ref_from_git_source "$BASE_DIR"
  frp_infer_expected_source_from_release_manifest "$BASE_DIR"
  if ! frp_write_version_file "$(frp_server_fs /etc/drlink/version)"; then
    frp_server_fail_after_mutation FILE_COMMIT_FAILED "the installed version could not be recorded"
    return 1
  fi
  if ! frp_txn_clear server; then
    echo "ERROR: the installation record could not be closed; run the installer again." >&2
    frp_emit_failure_class RECOVERY_REQUIRED
    frp_server_end_tmp
    return 1
  fi
  frp_prune_backup_dirs "$backups_dir" "$FRP_BACKUP_KEEP" || true
  frp_server_end_tmp
  FRP_INSTALL_SNAPSHOT=""

  cat <<EOF2

============================================================
 Data Relay Link server installation complete
============================================================

Project version   : ${PROJECT_VERSION}
Relay Engine (FRP): ${FRP_VERSION}
Deployment mode   : ${FRP_DEPLOYMENT_MODE}
Public IP         : ${FRP_PUBLIC_IP}
Public hostname   : ${FRP_PUBLIC_HOSTNAME:-not configured}
Bootstrap hostname: ${FRP_BOOTSTRAP_HOSTNAME:-automatic (public FQDN or pinned-CA IP, if qualified)}
Enrollment HTTPS  : ${FRP_ALLOCATOR_PUBLIC_URL}
Link Control      : TCP/${FRP_CONTROL_PUBLIC_PORT}
Link Control via  : ${FRP_TRANSPORT}
Link Control local: TCP/${FRP_CONTROL_LISTEN_PORT} (${FRP_CONTROL_BIND_ADDR})
Enrollment local  : TCP/${FRP_ALLOCATOR_LISTEN_PORT} (${FRP_LISTEN_HOST})
Service range     : TCP/${FRP_PORT_START}-${FRP_PORT_END}
TLS CA SHA256     : ${CA_FINGERPRINT}
EOF2
  if [[ -n "$ACTIVE_PORTS" ]]; then
    echo "Preserved existing ports as reserved: $ACTIVE_PORTS"
  fi
  if [[ "$TOKEN_PRESERVED" == "PASS" ]]; then
    echo "Existing Link Control token preserved: TOKEN_PRESERVED=PASS"
  elif [[ "$TOKEN_ACTION" == "generated" ]]; then
    echo "Generated a new Link Control token for this fresh install."
  fi
  if [[ -n "$TOKEN_BACKUP" ]]; then
    echo "Existing frps.toml backed up with mode 600"
  fi
  if [[ "${PKI_ACTION:-}" == "reused" ]]; then
    echo "Existing CA of this Server preserved."
  elif [[ "${PKI_ACTION:-}" == "reissued-server" ]]; then
    echo "Reissued the Server certificate of enrollment and management using the existing CA."
  elif [[ "${PKI_ACTION:-}" == "generated" ]]; then
    echo "Generated a private CA and the Server certificate of enrollment and management."
  fi
  if [[ "$existing_install" == "1" && "${need_frps_restart}${need_alloc_restart}${need_access_restart}${need_egress_restart}${need_tcp_egress_restart}${need_frontend_restart}${need_mcp_restart}" == "0000000" ]]; then
    echo "Runtime services were not restarted (project files only)."
  fi
  frp_print_nat_summary
  frp_report_zero_touch_readiness
  frp_print_next_steps
}

frp_server_usage() {
  cat <<'EOF'
Usage:
  sudo ./install-server.sh
  sudo ./install-server.sh --upgrade [--check|--dry-run] [--source DIR]   (--check changes nothing)
  ./install-server.sh --help

Options:
  -h, --help   Show this help and exit without changing the system.
EOF
}

# Executed-as-program path must ignore leaked FRP_SERVER_SOURCED from sourced tests.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    frp_server_usage
    exit 0
  elif [[ "${1:-}" == "--upgrade" || "${1:-}" == "upgrade" ]]; then
    shift
    FRP_SERVER_UPGRADE_CHECK=0
    FRP_SERVER_UPGRADE_SOURCE="$BASE_DIR"
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --check|--dry-run) FRP_SERVER_UPGRADE_CHECK=1; shift ;;
        --source)
          if [[ $# -lt 2 || "$2" == --* ]]; then
            echo "ERROR: --source requires a directory" >&2
            exit 2
          fi
          FRP_SERVER_UPGRADE_SOURCE="$2"
          shift 2
          ;;
        *) echo "ERROR: unknown server upgrade option: $1" >&2; exit 2 ;;
      esac
    done
    frp_server_apply_project_upgrade "$FRP_SERVER_UPGRADE_SOURCE" "$FRP_SERVER_UPGRADE_CHECK" || exit $?
  elif [[ $# -gt 0 ]]; then
    echo "ERROR: unknown option: $1" >&2
    frp_server_usage >&2
    exit 2
  else
    frp_server_main || exit $?
  fi
fi

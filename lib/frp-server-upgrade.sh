#!/usr/bin/env bash
# Safe, non-interactive management-software upgrade for an installed server.

FRP_SERVER_UPGRADE_BACKUP_KEEP="${FRP_SERVER_UPGRADE_BACKUP_KEEP:-5}"
# Any Python module imported by the allocator must be listed here so project
# updates and install restarts pick up runtime helper changes.
FRP_ALLOCATOR_RUNTIME_HELPERS=(
  frp_mgmt_auth.py
  frp_pki.py
  frp_client_registry.py
  frp_enrollment_lifecycle.py
  frp_zero_touch.py
  frp_audit.py
  drlink_runtime_policy.py
  drlink_control_db.py
  drlink_control_plane.py
  drlink_transitions.py
  drlink_references.py
  drlink_rule_expiry.py
  drlink_expiry_relay.py
  drlink_execution_exceptions.py
  drlink_execution_accounts.py
  drlink_ai_access_setup.py
  drlink_ai_readiness.py
  drlink_server_setup.py
  drlink_web_enrollment.py
  drlink_mgmt_sync.py
  drlink_agent_proxy.py
  drlink_install_transport.py
  drlink_install_grant.py
  drlink_v24.py
  drlink_upgrade_reconcile.py
  drlink_qualified_artifacts.py
  drlink_agent_lifecycle.py
  drlink_agent_jobs.py
  drlink_ai_agent.py
  drlink_configuration_bundle.py
  drlink_db_watch.py
  drlink_frpc_supervisor.py
  drlink_mcp_full_control.py
  drlink_mcp_runtime.py
  drlink_mcp_tls.py
  drlink_v24_bundle.py
  drlink_v24_runtime.py
  frp_access_control.py
  frp_bounded_server.py
  frp_control_locks.py
  frp_doctor.py
  frp_egress_control.py
  frp_frontend.py
  frp_infrastructure_ports.py
  frp_public_suffix.py
  frp_server_config.py
  frp_version_identity.py
  frp_hostname.py
  frp_egress_runtime.py
  frp_policy_fingerprint.py
  frp_state_paths.py
  drlink_web_agent.py
  drlink_web_authority.py
  drlink_web_files.py
  drlink_dns.py
  drlink_dns01.py
  drlink_web_check.py
  drlink_web_names.py
  drlink_web_manager.py
  drlink_web_publication.py
)
# Long-running Access plugin import closure (server/frp-access-plugin.py loads
# its helpers by path, and they import each other, including lazily). The
# process keeps every imported module in memory, so any change restarts it.
FRP_ACCESS_RUNTIME_HELPERS=(
  drlink_agent_lifecycle.py
  drlink_agent_jobs.py
  drlink_ai_agent.py
  drlink_configuration_bundle.py
  drlink_control_db.py
  drlink_control_plane.py
  drlink_transitions.py
  drlink_references.py
  drlink_db_watch.py
  drlink_expiry_relay.py
  drlink_execution_exceptions.py
  drlink_execution_accounts.py
  drlink_ai_access_setup.py
  drlink_ai_readiness.py
  drlink_server_setup.py
  drlink_web_enrollment.py
  drlink_frpc_supervisor.py
  drlink_mcp_full_control.py
  drlink_mcp_runtime.py
  drlink_mcp_tls.py
  drlink_mgmt_sync.py
  drlink_rule_expiry.py
  drlink_runtime_policy.py
  drlink_upgrade_reconcile.py
  drlink_v24.py
  drlink_v24_bundle.py
  drlink_v24_runtime.py
  frp_access_control.py
  frp_bounded_server.py
  frp_client_registry.py
  frp_control_locks.py
  frp_doctor.py
  frp_egress_control.py
  frp_frontend.py
  frp_infrastructure_ports.py
  frp_mgmt_auth.py
  frp_public_suffix.py
  frp_server_config.py
  frp_version_identity.py
  frp_hostname.py
  drlink_agent_proxy.py
  drlink_install_grant.py
  drlink_install_transport.py
  frp_egress_runtime.py
  frp_pki.py
  frp_policy_fingerprint.py
  frp_state_paths.py
  drlink_web_agent.py
  drlink_web_authority.py
  drlink_web_files.py
  drlink_dns.py
  drlink_dns01.py
  drlink_web_check.py
  drlink_web_names.py
  drlink_web_manager.py
  drlink_web_publication.py
)
# Long-running Egress gateway and TCP egress import closure (shared: both
# processes load frp_egress_control/frp_egress_runtime and the policy modules).
FRP_EGRESS_RUNTIME_HELPERS=(
  drlink_agent_lifecycle.py
  drlink_agent_jobs.py
  drlink_ai_agent.py
  drlink_configuration_bundle.py
  drlink_control_db.py
  drlink_control_plane.py
  drlink_transitions.py
  drlink_references.py
  drlink_db_watch.py
  drlink_expiry_relay.py
  drlink_execution_exceptions.py
  drlink_execution_accounts.py
  drlink_ai_access_setup.py
  drlink_ai_readiness.py
  drlink_server_setup.py
  drlink_web_enrollment.py
  drlink_frpc_supervisor.py
  drlink_mcp_full_control.py
  drlink_mcp_runtime.py
  drlink_mcp_tls.py
  drlink_mgmt_sync.py
  drlink_rule_expiry.py
  drlink_runtime_policy.py
  drlink_upgrade_reconcile.py
  drlink_v24.py
  drlink_v24_bundle.py
  drlink_v24_runtime.py
  frp_access_control.py
  frp_bounded_server.py
  frp_client_registry.py
  frp_control_locks.py
  frp_doctor.py
  frp_egress_control.py
  frp_egress_runtime.py
  frp_frontend.py
  frp_infrastructure_ports.py
  frp_mgmt_auth.py
  frp_policy_fingerprint.py
  frp_public_suffix.py
  frp_server_config.py
  frp_version_identity.py
  frp_hostname.py
  drlink_agent_proxy.py
  drlink_install_grant.py
  drlink_install_transport.py
  drlink_egress_broker.py
  drlink_egress_handoff.py
  drlink_egress_worker.py
  native/x86_64-unknown-linux-gnu/drlink-egress-worker
  native/x86_64-unknown-linux-gnu/libdrlink_egress.so
  native/x86_64-unknown-linux-gnu/runtime-build.json
  native/aarch64-unknown-linux-gnu/drlink-egress-worker
  native/aarch64-unknown-linux-gnu/libdrlink_egress.so
  native/aarch64-unknown-linux-gnu/runtime-build.json
  frp_pki.py
  frp_state_paths.py
  drlink_web_agent.py
  drlink_web_authority.py
  drlink_web_files.py
  drlink_dns.py
  drlink_dns01.py
  drlink_web_check.py
  drlink_web_names.py
  drlink_web_manager.py
  drlink_web_publication.py
)
# Policy modules imported by the access plugin and both egress gateways. These
# services keep the code they loaded at start, so a change to any file listed
# here must restart all three or the new policy logic is not enforced.
FRP_POLICY_RUNTIME_MODULES=(
  drlink_runtime_policy.py
  drlink_control_db.py
  drlink_control_plane.py
  drlink_transitions.py
  drlink_references.py
  drlink_rule_expiry.py
  drlink_expiry_relay.py
  drlink_execution_exceptions.py
  drlink_execution_accounts.py
  drlink_ai_access_setup.py
  drlink_ai_readiness.py
  drlink_server_setup.py
  drlink_web_enrollment.py
  drlink_v24.py
  frp_policy_fingerprint.py
)
# Rust native MCP is the only public listener; these modules are retained for
# the authenticated local Control Plane adapter import closure it invokes.
FRP_MCP_BRIDGE_RUNTIME_HELPERS=(
  drlink_mcp_bridge.py
  drlink_mcp_server_executor.py
  drlink_mcp_full_control.py
    drlink_agent_jobs.py
  drlink_ai_agent.py
  drlink_control_db.py
  drlink_control_plane.py
  drlink_transitions.py
  drlink_references.py
  drlink_rule_expiry.py
  drlink_expiry_relay.py
  drlink_execution_exceptions.py
  drlink_execution_accounts.py
  drlink_ai_access_setup.py
  drlink_ai_readiness.py
  drlink_server_setup.py
  drlink_web_enrollment.py
  frp_client_registry.py
  drlink_v24.py
  drlink_mcp_tls.py
  frp_server_config.py
  drlink_mgmt_sync.py
  drlink_agent_proxy.py
  drlink_install_transport.py
  drlink_install_grant.py
  drlink_upgrade_reconcile.py
  drlink_agent_lifecycle.py
  drlink_configuration_bundle.py
  drlink_db_watch.py
  drlink_frpc_supervisor.py
  drlink_mcp_runtime.py
  drlink_runtime_policy.py
  drlink_v24_bundle.py
  drlink_v24_runtime.py
  frp_access_control.py
  frp_bounded_server.py
  frp_control_locks.py
  frp_doctor.py
  frp_egress_control.py
  frp_frontend.py
  frp_infrastructure_ports.py
  frp_mgmt_auth.py
  frp_public_suffix.py
  frp_version_identity.py
  frp_hostname.py
  drlink-mcp-server
  drlink_mcp_control.py
  native/x86_64-unknown-linux-gnu/drlink-mcp-server
  native/x86_64-unknown-linux-gnu/libdrlink_mcp_runtime.so
  native/x86_64-unknown-linux-gnu/mcp-server-build.json
  native/x86_64-unknown-linux-gnu/runtime-build.json
  native/aarch64-unknown-linux-gnu/drlink-mcp-server
  native/aarch64-unknown-linux-gnu/libdrlink_mcp_runtime.so
  native/aarch64-unknown-linux-gnu/mcp-server-build.json
  native/aarch64-unknown-linux-gnu/runtime-build.json
  frp_egress_runtime.py
  frp_pki.py
  frp_policy_fingerprint.py
  frp_state_paths.py
  drlink_web_agent.py
  drlink_web_authority.py
  drlink_web_files.py
  drlink_dns.py
  drlink_dns01.py
  drlink_web_check.py
  drlink_web_names.py
  drlink_web_manager.py
  drlink_web_publication.py
)
FRP_RELAY_RUNTIME_FILES=(
  etc/systemd/system/drlink-relay.service
  etc/systemd/system/drlink-relay.socket
  usr/local/lib/drlink/drlink-relay-launch
  usr/local/lib/drlink/native/x86_64-unknown-linux-gnu/drlink-relay
  usr/local/lib/drlink/native/aarch64-unknown-linux-gnu/drlink-relay
)
_FRP_UPGRADE_MUTATION_STARTED=0
_FRP_UPGRADE_ROLLBACK_DONE=0
_FRP_UPGRADE_ROLLBACK_RC=0
_FRP_UPGRADE_IN_ROLLBACK=0
_FRP_UPGRADE_ERRTRACE_WAS=0

_frp_project_files_py() {
  if [[ -n "${BASE_DIR:-}" && -f "$BASE_DIR/lib/frp_project_files.py" ]]; then
    printf '%s' "$BASE_DIR/lib/frp_project_files.py"
  elif [[ -f /usr/local/lib/drlink/frp_project_files.py ]]; then
    printf '%s' /usr/local/lib/drlink/frp_project_files.py
  else
    local here
    here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    printf '%s' "${here}/frp_project_files.py"
  fi
}

frp_server_upgrade_destinations() {
  local extra=()
  if frp_server_upgrade_is_single443; then
    extra+=(--single443)
  fi
  if [[ -n "${1:-}" ]]; then
    extra+=(--source "$1")
  elif [[ -n "${BASE_DIR:-}" ]]; then
    extra+=(--source "$BASE_DIR")
  fi
  python3 "$(_frp_project_files_py)" destinations "${extra[@]}"
}

frp_install_qualified_artifacts_from() {
  local source="${1:-${BASE_DIR:-}}"
  local dest agent_linux agent_windows py
  dest="$(frp_server_fs /usr/local/share/drlink/artifacts)"
  py="${source}/lib/drlink_qualified_artifacts.py"
  if [[ ! -f "$py" ]]; then
    py="$(frp_server_fs /usr/local/lib/drlink/drlink_qualified_artifacts.py)"
  fi
  agent_linux=""
  agent_windows=""
  if [[ -f "${source}/dist/bootstrap-client.sh" ]]; then
    agent_linux="${source}/dist/bootstrap-client.sh"
  elif [[ -f "${source}/artifacts/agent/bootstrap-client.sh" ]]; then
    agent_linux="${source}/artifacts/agent/bootstrap-client.sh"
  fi
  if [[ -f "${source}/dist/bootstrap-client.ps1" ]]; then
    agent_windows="${source}/dist/bootstrap-client.ps1"
  elif [[ -f "${source}/artifacts/agent/bootstrap-client.ps1" ]]; then
    agent_windows="${source}/artifacts/agent/bootstrap-client.ps1"
  fi
  if [[ ! -f "$py" || -z "$agent_linux" || -z "$agent_windows" ]]; then
    python3 "${py:-$(frp_qualified_artifacts_py)}" missing-error \
      --platform linux --architecture any >&2 || true
    echo "No changes were applied." >&2
    return 1
  fi
  frp_infer_expected_source_ref_from_git_source "$source"
  frp_infer_expected_source_from_release_manifest "$source"
  python3 "$py" install \
    --source "$source" --dest "$dest" \
    --agent-linux "$agent_linux" --agent-windows "$agent_windows" \
    ${FRP_INSTALL_SNAPSHOT:+--snapshot "$FRP_INSTALL_SNAPSHOT"}
}

frp_restore_previous_artifacts() {
  # The Agent packages that this update or installation replaced, if it came that far.
  local snapshot="$1" py="${BASE_DIR:-}/lib/drlink_qualified_artifacts.py"
  [[ -n "$snapshot" && -f "$py" ]] || return 0
  python3 "$py" restore-previous --dest "$(frp_server_fs /usr/local/share/drlink/artifacts)" --snapshot "$snapshot" ||
    echo "WARNING: the previous Agent packages could not be restored; install this release again before enrolling Agents." >&2
}

frp_server_upgrade_is_single443() {
  python3 - "$(frp_server_fs /etc/drlink/config.json)" <<'PY'
import json
import sys
from pathlib import Path
try:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(1)
raise SystemExit(0 if data.get("deployment_mode", "direct") == "single443" else 1)
PY
}

frp_load_installed_server_runtime() {
  # Persisted installed-server configuration. Distinct from installer input globals.
  local config version_file line
  config="$(frp_server_fs /etc/drlink/config.json)"
  version_file="$(frp_server_fs /etc/drlink/version)"
  [[ -f "$config" ]] || {
    echo "ERROR: installed server configuration is missing" >&2
    return 1
  }
  while IFS= read -r line; do
    case "$line" in
      FRP_DEPLOYMENT_MODE=*|FRP_PUBLIC_HOST=*|FRP_CONTROL_PUBLIC_PORT=*|FRP_CONTROL_LISTEN_PORT=*|FRP_ALLOCATOR_PUBLIC_URL=*|FRP_ALLOCATOR_LISTEN_PORT=*|FRP_INSTALLED_CA_CERT=*|CA_FINGERPRINT=*|FRP_INSTALLED_PROJECT_VERSION=*|FRP_INSTALLED_RELEASE_CHANNEL=*|FRP_INSTALLED_SOURCE_REF=*|FRP_INSTALLED_SOURCE_HEAD=*|FRP_INSTALLED_BUNDLE_SHA256=*)
        printf -v "${line%%=*}" '%s' "${line#*=}"
        ;;
    esac
  done < <(
    python3 - "$config" "$version_file" "$(frp_pki_dir)/ca.crt" "${BASE_DIR:-}/lib/frp_pki.py" <<'PY'
import json, sys
from pathlib import Path

config_path, version_path, ca_path, pki_mod = sys.argv[1:]
data = json.loads(Path(config_path).read_text(encoding="utf-8"))
values = {}
if Path(version_path).is_file():
    for line in Path(version_path).read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()

def emit(key, value):
    print("%s=%s" % (key, value if value is not None else ""))

emit("FRP_DEPLOYMENT_MODE", data.get("deployment_mode") or "direct")
emit("FRP_PUBLIC_HOST", data.get("public_host") or data.get("public_ip") or "")
emit("FRP_CONTROL_PUBLIC_PORT", data.get("frp_control_public_port") or "")
emit("FRP_CONTROL_LISTEN_PORT", data.get("frp_control_listen_port") or "")
emit("FRP_ALLOCATOR_PUBLIC_URL", data.get("allocator_public_url") or "")
emit(
    "FRP_ALLOCATOR_LISTEN_PORT",
    data.get("allocator_listen_port", data.get("listen_port", 6099)),
)
ca = data.get("tls_ca_cert") or ca_path
emit("FRP_INSTALLED_CA_CERT", ca)
fp = ""
try:
    import importlib.util
    spec = importlib.util.spec_from_file_location("frp_pki", pki_mod)
    if spec and spec.loader and Path(pki_mod).is_file() and Path(ca).is_file():
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        fp = mod.fingerprint_from_cert_file(ca)
except Exception:
    fp = ""
emit("CA_FINGERPRINT", fp)
emit("FRP_INSTALLED_PROJECT_VERSION", values.get("PROJECT_VERSION", ""))
emit("FRP_INSTALLED_RELEASE_CHANNEL", values.get("RELEASE_CHANNEL", ""))
emit("FRP_INSTALLED_SOURCE_REF", values.get("SOURCE_REF", ""))
emit("FRP_INSTALLED_SOURCE_HEAD", values.get("SOURCE_HEAD", ""))
emit("FRP_INSTALLED_BUNDLE_SHA256", values.get("BUNDLE_SHA256", ""))
PY
  )
  if [[ -z "${FRP_PUBLIC_HOST:-}" ]]; then
    echo "ERROR: persisted public_host is missing from the installed configuration" >&2
    return 1
  fi
  if [[ -z "${FRP_CONTROL_PUBLIC_PORT:-}" ]]; then
    echo "ERROR: persisted frp_control_public_port is missing from the installed configuration" >&2
    return 1
  fi
  FRP_INSTALLED_RUNTIME_LOADED=1
  export FRP_DEPLOYMENT_MODE FRP_PUBLIC_HOST FRP_CONTROL_PUBLIC_PORT \
    FRP_CONTROL_LISTEN_PORT FRP_ALLOCATOR_PUBLIC_URL FRP_ALLOCATOR_LISTEN_PORT \
    FRP_INSTALLED_CA_CERT CA_FINGERPRINT
}

frp_server_upgrade_tree_digest() {
  python3 - "$@" <<'PY'
import hashlib
import sqlite3
import sys
from pathlib import Path
from urllib.parse import quote

h = hashlib.sha256()
for raw in sorted(sys.argv[1:]):
    path = Path(raw)
    h.update((raw + "\0").encode())
    if path.is_file():
        h.update(b"F")
        # The main SQLite file can omit committed WAL rows, or change during
        # a checkpoint with identical state. Protect the entire logical DB
        # (including schema/version metadata), not its physical page layout.
        with path.open("rb") as source:
            sqlite_db = path.name == "drlink.db" and source.read(16) == b"SQLite format 3\0"
        if sqlite_db:
            conn = sqlite3.connect("file:" + quote(str(path.resolve())) + "?mode=ro", uri=True)
            try:
                conn.execute("BEGIN")
                h.update(b"SQLITE_CONTENT\0")
                for pragma in ("application_id", "user_version", "journal_mode"):
                    h.update((pragma + "=" + str(conn.execute("PRAGMA " + pragma).fetchone()) + "\0").encode())
                # SQL dumps truncate TEXT at embedded NUL. Hash complete typed
                # values instead, with row order independent of page layout.
                schema = conn.execute(
                    "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
                ).fetchall()
                h.update(repr(schema).encode())
                for kind, name, _, _ in schema:
                    if kind != "table":
                        continue
                    table = '"' + name.replace('"', '""') + '"'
                    rows = [hashlib.sha256(repr(tuple(
                        (type(value).__name__, value) for value in row
                    )).encode()).digest() for row in conn.execute("SELECT * FROM " + table)]
                    h.update(repr((name, len(rows))).encode())
                    for row_digest in sorted(rows):
                        h.update(row_digest)
            finally:
                conn.close()
        else:
            h.update(path.read_bytes())
    elif path.is_dir():
        h.update(b"D")
        for child in sorted(p for p in path.rglob("*") if p.is_file()):
            h.update((str(child.relative_to(path)) + "\0").encode())
            h.update(child.read_bytes())
    else:
        h.update(b"M")
print(h.hexdigest())
PY
}

frp_server_local_source_tree_digest() {
  # Local --source build identity only. Hash staged content and paths relative
  # to the staging root so a new temporary directory does not change identity.
  # Protected-state comparisons keep frp_server_upgrade_tree_digest().
  python3 - "$@" <<'PY'
import hashlib
import sys
from pathlib import Path

h = hashlib.sha256()
for raw in sys.argv[1:]:
    path = Path(raw)
    if not path.is_dir():
        raise SystemExit("local-source digest requires a staging directory")
    h.update(b"D")
    files = sorted(
        (p for p in path.rglob("*") if p.is_file()),
        key=lambda p: p.relative_to(path).as_posix(),
    )
    for child in files:
        rel = child.relative_to(path).as_posix()
        h.update((rel + "\0").encode())
        h.update(child.read_bytes())
print(h.hexdigest())
PY
}

frp_server_upgrade_acquire_db_guard() {
  # Lifecycle flock does not cover authenticated Agent SQLite writers. Hold
  # the existing DB writer lock only while installing files/checking state;
  # WAL readers keep working, and migrations run after this guard releases.
  # The allocator writes enrollment files under its registry lock, which it takes before the DB lock.
  local db ready read_fd write_fd
  db="$(frp_server_fs /var/lib/drlink/drlink.db)"
  [[ -f "$db" ]] || return 0
  coproc FRP_UPGRADE_DB_GUARD {
    python3 -c '
import fcntl, select, sqlite3, sys, time
from pathlib import Path
from urllib.parse import quote
conn = None
try:
    lock = open(sys.argv[2], "a") if Path(sys.argv[2]).parent.is_dir() else None
    deadline = time.monotonic() + 8
    while lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() > deadline:
                raise RuntimeError("an enrollment is still running")
            time.sleep(0.05)
    conn = sqlite3.connect("file:" + quote(str(Path(sys.argv[1]).resolve())) + "?mode=rw",
                           uri=True, timeout=8, isolation_level=None)
    conn.execute("BEGIN IMMEDIATE")
    print("READY", flush=True)
    if not select.select([sys.stdin], [], [], 120)[0]:
        raise RuntimeError("protected-state guard timed out")
    sys.stdin.readline()  # Explicit release or EOF when the owner exits.
except Exception as exc:
    print("ERROR: protected-state DB guard: %s" % exc, file=sys.stderr)
    raise SystemExit(1)
finally:
    if conn is not None:
        if conn.in_transaction:
            conn.rollback()
        conn.close()
' "$db" "$(frp_server_fs /var/lib/drlink/runtime)/registry.lock"
  }
  _FRP_UPGRADE_DB_GUARD_PID="$FRP_UPGRADE_DB_GUARD_PID"
  read_fd="${FRP_UPGRADE_DB_GUARD[0]}"
  write_fd="${FRP_UPGRADE_DB_GUARD[1]}"
  # Keep a stable descriptor even after Bash removes the coprocess array.
  exec {_FRP_UPGRADE_DB_GUARD_WRITE_FD}>&"$write_fd"
  exec {write_fd}>&-
  if ! read -r -t 20 ready <&"$read_fd" || [[ "$ready" != "READY" ]]; then
    exec {read_fd}<&-
    frp_server_upgrade_release_db_guard || true
    echo "ERROR: could not serialize protected server state before file install" >&2
    return 1
  fi
  exec {read_fd}<&-
}

frp_server_upgrade_release_db_guard() {
  local rc=0
  if [[ -n "${_FRP_UPGRADE_DB_GUARD_WRITE_FD:-}" ]]; then
    printf 'RELEASE\n' >&"$_FRP_UPGRADE_DB_GUARD_WRITE_FD" 2>/dev/null || true
    exec {_FRP_UPGRADE_DB_GUARD_WRITE_FD}>&-
    unset _FRP_UPGRADE_DB_GUARD_WRITE_FD
  fi
  if [[ -n "${_FRP_UPGRADE_DB_GUARD_PID:-}" ]]; then
    wait "$_FRP_UPGRADE_DB_GUARD_PID" || rc=$?
    unset _FRP_UPGRADE_DB_GUARD_PID
  fi
  return "$rc"
}

frp_server_upgrade_release_locks() {
  frp_server_upgrade_release_db_guard || true
  frp_release_server_lock
}

frp_server_upgrade_preserved_digest() {
  # Include every manifest "protected" path under /var/lib/drlink plus
  # runtime binaries/config that must survive project-update. Deriving the
  # state-file set from the manifest keeps newly added protected resources
  # covered automatically.
  local -a paths=(
    "$(frp_server_fs /usr/local/bin/frps)"
    "$(frp_server_fs /etc/frp/frps.toml)"
    "$(frp_server_fs /etc/frp/server_token)"
    "$(frp_server_fs /etc/drlink/config.json)"
    "$(frp_server_fs /etc/drlink/pki)"
    "$(frp_server_fs /var/lib/drlink/enrollments)"
    "$(frp_server_fs /var/lib/drlink/bootstrap)"
    "$(frp_server_fs /var/lib/drlink/nginx-ownership)"
  )
  local manifest_mod="" protected=""
  if [[ -n "${BASE_DIR:-}" && -f "$BASE_DIR/lib/frp_project_files.py" ]]; then
    manifest_mod="$BASE_DIR/lib/frp_project_files.py"
  elif [[ -f "$(frp_server_fs /usr/local/lib/drlink/frp_project_files.py)" ]]; then
    manifest_mod="$(frp_server_fs /usr/local/lib/drlink/frp_project_files.py)"
  fi
  if [[ -n "$manifest_mod" ]]; then
    protected="$(python3 - "$manifest_mod" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("frp_project_files", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
for rel in mod.protected_exact():
    print(rel)
PY
)" && [[ -n "$protected" ]] || return 1
    while IFS= read -r rel; do
      paths+=("$(frp_server_fs "/$rel")")
    done <<<"$protected"
  else
    paths+=(
      "$(frp_server_fs /var/lib/drlink/registry.json)"
      "$(frp_server_fs /var/lib/drlink/access-control.json)"
      "$(frp_server_fs /var/lib/drlink/egress-control.json)"
      "$(frp_server_fs /var/lib/drlink/service-profiles.json)"
    )
  fi
  frp_server_upgrade_tree_digest "${paths[@]}"
}

frp_server_upgrade_allocator_port() {
  local cfg
  if [[ -n "${FRP_ALLOCATOR_LISTEN_PORT:-}" ]]; then
    printf '%s' "$FRP_ALLOCATOR_LISTEN_PORT"
    return 0
  fi
  cfg="$(frp_server_fs /etc/drlink/config.json)"
  if [[ ! -f "$cfg" && -f "$(frp_server_fs /etc/frp-auto-deploy/config.json)" ]]; then
    cfg="$(frp_server_fs /etc/frp-auto-deploy/config.json)"
  fi
  python3 - "$cfg" <<'PY'
import json
import sys
from pathlib import Path
try:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    value = data.get("allocator_listen_port", data.get("listen_port", 6099))
    print(int(value))
except Exception:
    print(6099)
PY
}

frp_server_upgrade_validate_source_metadata() {
  local source="$1"
  local expected_ref="${2:-${FRP_EXPECTED_SOURCE_REF:-}}"
  local expected_channel="${3:-${FRP_EXPECTED_RELEASE_CHANNEL:-}}"
  frp_validate_release_source_metadata "$source" "$expected_ref" "$expected_channel"
}

frp_server_display_or_unknown() {
  local v="${1:-}"
  if [[ -z "$v" ]]; then
    printf '%s' "unknown"
  else
    printf '%s' "$v"
  fi
}

frp_server_provenance_token_equal() {
  local left="$1" right="$2"
  if [[ "$left" =~ ^[0-9a-fA-F]{40}$ && "$right" =~ ^[0-9a-fA-F]{40}$ ]]; then
    [[ "$(printf '%s' "$left" | tr '[:upper:]' '[:lower:]')" == "$(printf '%s' "$right" | tr '[:upper:]' '[:lower:]')" ]]
    return
  fi
  [[ "$left" == "$right" ]]
}

# 0 only when persisted source provenance matches the validated candidate.
# Matching bundle bytes do not satisfy a different exact-source request.
frp_server_provenance_identity_matches() {
  local installed_ref="$1" candidate_ref="$2" candidate_head="$3"
  local installed_head="${FRP_INSTALLED_SOURCE_HEAD:-}"
  frp_server_provenance_token_equal "$installed_ref" "$candidate_ref" || return 1
  if [[ "$candidate_head" =~ ^[0-9a-fA-F]{40}$ ]]; then
    frp_server_provenance_token_equal "$installed_head" "$candidate_head" || return 1
  fi
  return 0
}

frp_server_verified_bundle_sha256() {  # Production remote identity: SHA256SUMS digest passed as FRP_BUNDLE_SHA256.
  # A self-hash of the running candidate is not external verification.
  local digest=""
  if [[ "${FRP_BUNDLE_SHA256:-}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    digest="$(printf '%s' "$FRP_BUNDLE_SHA256" | tr '[:upper:]' '[:lower:]')"
    printf '%s' "$digest"
    return 0
  fi
  return 1
}

frp_server_target_build_identity() {
  local staged="$1" digest=""
  if digest="$(frp_server_verified_bundle_sha256)"; then
    printf '%s' "$digest"
    return 0
  fi
  # Local --source (tests/development): staged project-tree digest is
  # build identity only. It is not a substitute for SHA256SUMS verification.
  frp_server_local_source_tree_digest "$staged"
}

frp_server_report_identity() {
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

frp_server_upgrade_stage() {
  local source="$1" staged="$2" rel mode src rows
  if [[ "$staged" != /?* ]]; then
    echo "ERROR: the update has no directory to prepare the files in; nothing was changed." >&2
    return 1
  fi
  mkdir -p "$staged" || return 1
  rows="$(frp_server_upgrade_destinations "$source")" && [[ -n "$rows" ]] || {
    echo "ERROR: the list of product files could not be read; nothing was changed." >&2
    return 1
  }
  while IFS=: read -r rel mode src; do
    [[ -f "${source}/${src}" ]] || {
      echo "ERROR: update source is missing ${src}" >&2
      return 1
    }
    mkdir -p "$(dirname "${staged}/${rel}")" || return 1
    install -m "$mode" "${source}/${src}" "${staged}/${rel}" && cmp -s "${source}/${src}" "${staged}/${rel}" || return 1
  done <<<"$rows"
}

frp_server_upgrade_check_execution_floor() {
  local staged="$1" floor_lib
  # This running updater owns compatibility; the candidate is inspected only
  # as data, not executed to decide its own eligibility.
  floor_lib="$(dirname "$(_frp_project_files_py)")"
  python3 - "$floor_lib" "$(frp_server_fs /)" "$staged" <<'PYFLOOR' || return 1
import sys
sys.path.insert(0,sys.argv[1])
from frp_server_config import assert_server_execution_payload_compatible,ConfigError
try:assert_server_execution_payload_compatible(sys.argv[2],sys.argv[3])
except (ConfigError,OSError,ValueError) as exc:
    raise SystemExit(str(exc))
PYFLOOR
}

frp_server_upgrade_validate_staged() {
  local staged="$1" file extra=()
  frp_server_upgrade_check_execution_floor "$staged" || return 1
  if frp_server_upgrade_is_single443; then
    extra+=(--single443)
  fi
  local shell_files python_files
  if ! shell_files="$(python3 "$(_frp_project_files_py)" validate-list --kind bash --staged "$staged" "${extra[@]}")" ||
      ! python_files="$(python3 "$(_frp_project_files_py)" validate-list --kind python --staged "$staged" "${extra[@]}")" ||
      [[ -z "$shell_files" || -z "$python_files" ]]; then
    echo "ERROR: the list of files to check is not available" >&2
    return 1
  fi
  while IFS= read -r file; do
    [[ -n "$file" ]] || continue
    bash -n "$file" || return 1
  done <<<"$shell_files"
  mapfile -t _frp_py_files <<<"$python_files"
  python3 -m py_compile "${_frp_py_files[@]}" || return 1
  find "$staged" -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
  if [[ "${FRP_SERVER_UPGRADE_HOOK_FAIL:-}" == "validate" ]]; then
    echo "ERROR: simulated staged update validation failure" >&2
    return 1
  fi
}

# True when any listed runtime helper under usr/local/lib/drlink changed.
frp_server_upgrade_any_helper_changed() {
  local staged="$1" rel
  shift
  for rel in "$@"; do
    frp_server_upgrade_changed "$staged" "usr/local/lib/drlink/${rel}" && return 0
  done
  return 1
}

frp_server_upgrade_changed() {
  local staged="$1" rel="$2"
  [[ "$(frp_file_sha256 "${staged}/${rel}")" != \
     "$(frp_file_sha256 "$(frp_server_fs "/${rel}")")" ]]
}

# True when the unit has not loaded the current file bytes.
# A missing stamp means a process started before generation tracking, which
# is the stale public runtime this update must replace. Matching bytes are
# current even when the install rewrote the file and refreshed its mtime.
frp_server_unit_runtime_stale() {
  local unit="$1" file="$2" stamp got want
  [[ -f "$file" ]] || return 1
  if ! frp_server_skip_systemd && ! frp_server_test_mode; then
    if ! frp_server_systemctl is-active --quiet "$unit"; then
      return 0
    fi
  fi
  stamp="$(frp_server_fs "/var/lib/drlink/runtime-active/${unit}.sha")"
  [[ -f "$stamp" ]] || return 0
  got="$(tr -d '[:space:]' <"$stamp")"
  want="$(frp_file_sha256 "$file")"
  [[ -n "$got" && "$got" == "$want" ]] && return 1
  return 0
}

# Regenerate the project-owned single-443 frontend from the current generator.
# Activate only after validation. Identical output does not reload nginx unless
# the running frontend is older than the config it should be serving.
frp_server_upgrade_converge_frontend() {
  local live candidate
  frp_server_upgrade_is_single443 || return 0
  if ! declare -F write_frontend_config >/dev/null 2>&1; then
    echo "ERROR: frontend generator is not available" >&2
    return 1
  fi
  live="$(frp_server_fs /etc/drlink/frontend.conf)"
  candidate="$(mktemp)"
  if ! write_frontend_config "$candidate"; then
    rm -f "$candidate"
    echo "ERROR: frontend configuration could not be generated" >&2
    return 1
  fi
  if [[ -f "$live" ]] && cmp -s "$candidate" "$live"; then
    rm -f "$candidate"
    if frp_server_unit_runtime_stale drlink-frontend "$live"; then
      restart_frontend=1
    fi
    return 0
  fi
  if ! frp_frontend_validate_config "$candidate"; then
    rm -f "$candidate"
    echo "ERROR: generated frontend configuration is invalid; it was not activated" >&2
    return 1
  fi
  frp_atomic_install "$candidate" "$live" 0600 || {
    rm -f "$candidate"
    return 1
  }
  rm -f "$candidate"
  restart_frontend=1
  return 0
}

frp_server_upgrade_post_mutation_guard() {
  [[ "${FRP_SERVER_UPGRADE_HOOK_FAIL:-}" == "unbound-after-install" ]] || return 0
  echo "ERROR: simulated unexpected post-mutation abort" >&2
  return 1
}

frp_server_upgrade_install_staged() {
  local staged="$1" rel mode src rows count=0
  rows="$(frp_server_upgrade_destinations)" && [[ -n "$rows" ]] || return 1
  while IFS=: read -r rel mode src; do
    frp_atomic_install "${staged}/${rel}" "$(frp_server_fs "/${rel}")" "$mode" || return 1
    count=$((count + 1))
    if [[ "$count" -eq 1 && "${FRP_SERVER_UPGRADE_HOOK_FAIL:-}" == "install" ]]; then
      echo "ERROR: simulated project file install failure" >&2
      return 1
    fi
  done <<<"$rows"
}

frp_server_upgrade_verify_restored() {
  local snapshot="$1"
  if [[ "${FRP_SERVER_UPGRADE_HOOK_ROLLBACK_FILES:-}" == "1" ]]; then
    echo "ERROR: simulated snapshot file restore verification failure" >&2
    return 1
  fi
  python3 - "$snapshot" "$(frp_server_snapshot_root)" <<'PY'
import json, re, sys
from pathlib import Path
snap, root = Path(sys.argv[1]), Path(sys.argv[2])
meta = json.loads((snap / "metadata.json").read_text(encoding="utf-8"))
for item in meta.get("present") or []:
    rel = item.get("path") or ""
    if not rel:
        continue
    live = root / rel
    src = snap / "files" / rel
    if rel == "etc/drlink/frontend.conf" and live.is_file() and any(
            not Path(name).is_file() and not (root / name.lstrip("/")).is_file() for name in
            re.findall(r"^\s*ssl_certificate(?:_key)?\s+([^;\s]+);", src.read_text(encoding="utf-8"), re.M)):
        continue  # a certificate was renewed meanwhile: the restored release wrote this file anew
    if not src.is_file() or not live.is_file() or live.read_bytes() != src.read_bytes():
        sys.stderr.write("ERROR: restored project file does not match snapshot: %s\n" % rel)
        raise SystemExit(1)
for rel in meta.get("absent") or []:
    live = root / rel
    if live.is_file() or live.is_symlink():
        sys.stderr.write("ERROR: snapshot-absent project file is still present: %s\n" % rel)
        raise SystemExit(1)
PY
}

frp_server_upgrade_has_legacy_server_units() {
  [[ -f "$(frp_server_fs /etc/systemd/system/frps.service)" ]] ||
  [[ -f "$(frp_server_fs /etc/systemd/system/frp-port-allocator.service)" ]] ||
  [[ -f "$(frp_server_fs /etc/systemd/system/frp-access-plugin.service)" ]] ||
  [[ -f "$(frp_server_fs /etc/systemd/system/frp-egress-gateway.service)" ]] ||
  [[ -f "$(frp_server_fs /etc/systemd/system/frp-frontend.service)" ]]
}

frp_server_upgrade_legacy_path_pairs() {
  cat <<'EOF'
/etc/frp-auto-deploy:/etc/drlink
/var/lib/frp-auto-deploy:/var/lib/drlink
/var/log/frp-auto-deploy:/var/log/drlink
/usr/local/lib/frp-auto-deploy:/usr/local/lib/drlink
EOF
}

frp_server_upgrade_ensure_legacy_path_compat() {
  local pair legacy_rel canonical_rel legacy canonical legacy_real canonical_real
  while IFS=: read -r legacy_rel canonical_rel; do
    [[ -n "$legacy_rel" && -n "$canonical_rel" ]] || continue
    legacy="$(frp_server_fs "$legacy_rel")"
    canonical="$(frp_server_fs "$canonical_rel")"
    canonical_real="$(readlink -f "$canonical" 2>/dev/null || true)"
    if [[ -z "$canonical_real" || ! -e "$canonical" ]]; then
      echo "ERROR: canonical path is missing while restoring legacy compatibility: ${canonical_rel}" >&2
      return 1
    fi
    if [[ -L "$legacy" ]]; then
      legacy_real="$(readlink -f "$legacy" 2>/dev/null || true)"
      if [[ "$legacy_real" != "$canonical_real" ]]; then
        echo "ERROR: refusing to replace unrelated legacy compatibility symlink: ${legacy_rel}" >&2
        return 1
      fi
      continue
    fi
    if [[ -e "$legacy" ]]; then
      echo "ERROR: legacy path unexpectedly exists beside canonical state: ${legacy_rel}" >&2
      return 1
    fi
    mkdir -p "$(dirname "$legacy")"
    ln -s "$canonical" "$legacy" || return 1
  done < <(frp_server_upgrade_legacy_path_pairs)
  return 0
}

frp_server_upgrade_remove_legacy_path_compat() {
  local pair legacy_rel canonical_rel legacy canonical legacy_real canonical_real
  while IFS=: read -r legacy_rel canonical_rel; do
    [[ -n "$legacy_rel" && -n "$canonical_rel" ]] || continue
    legacy="$(frp_server_fs "$legacy_rel")"
    canonical="$(frp_server_fs "$canonical_rel")"
    [[ -L "$legacy" ]] || continue
    legacy_real="$(readlink -f "$legacy" 2>/dev/null || true)"
    canonical_real="$(readlink -f "$canonical" 2>/dev/null || true)"
    if [[ -z "$canonical_real" || "$legacy_real" != "$canonical_real" ]]; then
      echo "ERROR: refusing to remove unrelated legacy compatibility symlink: ${legacy_rel}" >&2
      return 1
    fi
    rm -f "$legacy" || return 1
  done < <(frp_server_upgrade_legacy_path_pairs)
  return 0
}

frp_server_upgrade_retire_legacy_server_units() {
  local pair old new old_unit new_unit changed=0
  for pair in \
    "frp-access-plugin:drlink-access" \
    "frp-port-allocator:drlink-allocator" \
    "frp-egress-gateway:drlink-egress" \
    "frp-frontend:drlink-frontend" \
    "frps:drlink-server"; do
    old="${pair%%:*}"
    new="${pair##*:}"
    old_unit="$(frp_server_fs "/etc/systemd/system/${old}.service")"
    new_unit="$(frp_server_fs "/etc/systemd/system/${new}.service")"
    [[ -f "$old_unit" && -f "$new_unit" ]] || continue

    if [[ "$old" == "frps" ]] && ! frp_legacy_server_unit_is_product_owned "$old_unit"; then
      echo "ERROR: refusing to retire non-product frps.service during upgrade" >&2
      return 1
    fi

    if ! frp_server_skip_systemd && ! frp_server_test_mode; then
      frp_server_systemctl disable --now "$old" >/dev/null 2>&1 || {
        echo "ERROR: failed to stop/disable legacy ${old}.service during upgrade" >&2
        return 1
      }
      if [[ "$old" == "frp-frontend" ]] && ! frp_server_upgrade_is_single443; then
        frp_server_systemctl disable --now "$new" >/dev/null 2>&1 || {
          echo "ERROR: failed to keep canonical ${new}.service disabled in Direct mode" >&2
          return 1
        }
      else
        frp_server_systemctl enable "$new" >/dev/null 2>&1 || {
          echo "ERROR: failed to enable canonical ${new}.service during upgrade" >&2
          return 1
        }
      fi
    else
      frp_server_record_action "disable --now ${old}"
      if [[ "$old" == "frp-frontend" ]] && ! frp_server_upgrade_is_single443; then
        frp_server_record_action "disable --now ${new}"
      else
        frp_server_record_action "enable ${new}"
      fi
    fi
    rm -f "$old_unit" || return 1
    changed=1
  done

  if [[ "$changed" == "1" ]]; then
    if ! frp_server_skip_systemd && ! frp_server_test_mode; then
      frp_server_systemctl daemon-reload || return 1
    else
      frp_server_record_action "daemon-reload"
    fi
  fi
  return 0
}

frp_server_upgrade_legacy_single443() {
  local cfg
  cfg="$(frp_server_fs /etc/frp-auto-deploy/config.json)"
  python3 - "$cfg" <<'PY'
import json, sys
from pathlib import Path
try:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception:
    raise SystemExit(1)
mode = str(data.get("deployment_mode") or "").strip().lower()
raise SystemExit(0 if mode in {"single443", "single-443", "single_443"} else 1)
PY
}

frp_server_upgrade_health_legacy_allocator() {
  local port ca url attempt
  port="$(frp_server_upgrade_allocator_port)"
  ca="$(frp_server_fs /etc/frp-auto-deploy/pki/ca.crt)"
  frp_wait_unit_active frp-port-allocator || return 1
  url="https://127.0.0.1:${port}/healthz"
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if frp_server_curl -fsS --cacert "$ca" --connect-timeout 2 --max-time 5 "$url" >/dev/null 2>&1; then
      return 0
    fi
    frp_server_sleep 0.5
  done
  echo "ERROR: legacy enrollment and management /healthz did not become ready on port ${port}" >&2
  return 1
}

frp_server_upgrade_health_legacy_access() {
  local cfg addr url code body attempt
  cfg="$(frp_server_fs /etc/frp-auto-deploy/config.json)"
  addr="${FRP_ACCESS_PLUGIN_ADDR:-127.0.0.1:6101}"
  frp_wait_unit_active frp-access-plugin || return 1
  if [[ -r "$cfg" ]]; then
    addr="$(python3 - "$cfg" <<'PY' 2>/dev/null || true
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
  url="http://${addr}/healthz"
  code="000"
  body=""
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    body="$(frp_server_curl -sS -w '\n%{http_code}' --connect-timeout 2 --max-time 5 "$url" 2>/dev/null || true)"
    code="${body##*$'\n'}"
    body="${body%$'\n'*}"
    if [[ "$code" == "200" ]]; then
      return 0
    fi
    frp_server_sleep 0.5
  done
  echo "ERROR: legacy access plugin /healthz returned ${code} (expected 200)" >&2
  [[ -z "$body" ]] || echo "ERROR: legacy access plugin /healthz body: ${body}" >&2
  return 1
}

frp_server_upgrade_verify_rollback_health() {
  if [[ "${FRP_SERVER_UPGRADE_HOOK_ROLLBACK_HEALTH:-}" == "1" ]]; then
    echo "ERROR: simulated rollback health verification failure" >&2
    return 1
  fi
  if frp_server_skip_systemd || frp_server_test_mode; then
    return 0
  fi

  # A prior-stable rollback restores the legacy supervisor generation. Verify
  # that generation directly instead of calling canonical drlink-* helpers.
  if [[ -f "$(frp_server_fs /etc/systemd/system/frp-access-plugin.service)" && \
        ! -f "$(frp_server_fs /etc/systemd/system/drlink-access.service)" ]]; then
    frp_wait_unit_steady frps || return 1
    frp_server_upgrade_health_legacy_allocator || return 1
    frp_server_upgrade_health_legacy_access || return 1
    if frp_server_upgrade_legacy_single443; then
      frp_wait_unit_active frp-frontend || return 1
    fi
    return 0
  fi

  frp_server_health_frps || return 1
  frp_server_health_allocator "$(frp_server_upgrade_allocator_port)" || return 1
  frp_server_health_access || return 1
  if [[ -f "$(frp_server_fs /etc/systemd/system/drlink-mcp-bridge.service)" ]]; then
    frp_server_health_mcp_bridge || return 1
  fi
  if declare -F frp_server_health_egress >/dev/null 2>&1; then
    frp_server_health_egress || return 1
  fi
  if declare -F frp_server_health_tcp_egress >/dev/null 2>&1; then
    if [[ -f "$(frp_server_fs /etc/systemd/system/drlink-tcp-egress.service)" ]]; then
      frp_server_health_tcp_egress || return 1
    fi
  elif [[ -f "$(frp_server_fs /etc/systemd/system/drlink-tcp-egress.service)" ]]; then
    frp_wait_unit_steady drlink-tcp-egress || return 1
  fi
  if frp_server_upgrade_is_single443; then
    frp_server_health_frontend || return 1
  fi
}

_frp_server_upgrade_err() {
  local ec=$?
  if [[ "${_FRP_UPGRADE_MUTATION_STARTED:-0}" == "1" && \
        "${_FRP_UPGRADE_IN_ROLLBACK:-0}" != "1" && \
        "${_FRP_UPGRADE_ROLLBACK_DONE:-0}" != "1" ]]; then
    frp_server_upgrade_rollback "${FRP_INSTALL_SNAPSHOT:-}" || true
  fi
  return "$ec"
}

frp_server_upgrade_snapshot_has_legacy_units() {
  local snapshot="$1"
  python3 - "$snapshot/metadata.json" <<'PY'
import json, sys
from pathlib import Path

path = Path(sys.argv[1])
if not path.is_file():
    raise SystemExit(1)
data = json.loads(path.read_text(encoding="utf-8"))
legacy = {
    "frps.service",
    "frp-port-allocator.service",
    "frp-access-plugin.service",
    "frp-egress-gateway.service",
    "frp-frontend.service",
}
for item in ((data.get("services") or {}).get("units") or []):
    if item.get("unit") in legacy and item.get("existed") is True:
        raise SystemExit(0)
present = {
    str(item.get("path") or "")
    for item in (data.get("present") or [])
    if isinstance(item, dict)
}
if any("etc/systemd/system/%s" % unit in present for unit in legacy):
    raise SystemExit(0)
raise SystemExit(1)
PY
}

# Seal the pre-update snapshot as the single software rollback point.  A failure
# here never fails the update: it only means `system update rollback` will find
# no rollback point on this host.
# The state of 2.4 that an update from 2.3 makes: 2.3 knows neither file and goes on with registry.json.
# A rollback removes them, so that the next update starts from what 2.3 did in the meantime.
frp_server_upgrade_note_new_state() {
  local snapshot="$1" rel
  [[ -f "$(frp_server_fs /var/lib/drlink/registry.json)" ]] || return 0
  [[ ! -e "$(frp_server_fs /var/lib/drlink/drlink.db)" ]] || return 0
  for rel in var/lib/drlink/drlink.db var/lib/drlink/runtime/client-inventory.json; do
    [[ -e "$(frp_server_fs "/$rel")" ]] || printf '%s\n' "$rel"
  done >"$snapshot/state-made-by-update"
}

frp_server_upgrade_remove_new_state() {
  local list="$1/state-made-by-update" rel path
  [[ -f "$list" ]] || return 0
  while IFS= read -r rel; do
    case "$rel" in
      var/lib/drlink/drlink.db | var/lib/drlink/runtime/client-inventory.json) ;;
      *) continue ;;
    esac
    path="$(frp_server_fs "/$rel")"
    rm -f -- "$path" "$path-wal" "$path-shm" || return 1
  done <"$list"
}

frp_server_upgrade_record_rollback_point() {
  local snapshot="$1" py root
  if [[ -n "${BASE_DIR:-}" && -f "$BASE_DIR/lib/frp_software_rollback.py" ]]; then
    py="$BASE_DIR/lib/frp_software_rollback.py"
  else
    py="$(frp_server_fs /usr/local/lib/drlink/frp_software_rollback.py)"
  fi
  root="${FRP_SERVER_TEST_ROOT:-/}"
  if [[ ! -f "$py" ]] || ! python3 "$py" record-point --root "$root" --snapshot "$snapshot" >/dev/null 2>&1; then
    echo "WARNING: no software rollback point was recorded for this update; system update rollback will not be available for it. The update itself completed." >&2
  fi
  return 0
}

frp_server_upgrade_restore_snapshot_files() {
  # Prior-stable v2.3 snapshots contain legacy supervisor names. For those
  # snapshots restore the captured service generation atomically; the txn helper
  # stops snapshot-absent drlink-* units before restarting the legacy units.
  # Current-generation snapshots retain the established file-only rollback plus
  # explicit runtime restart path to avoid widening project-update semantics.
  local dest="${1:-${FRP_INSTALL_SNAPSHOT:-}}" py
  [[ -n "$dest" && -d "$dest" ]] || return 0
  if [[ "${FRP_SERVER_UPGRADE_HOOK_ROLLBACK_SYSTEMD:-}" == "1" ]]; then
    echo "ERROR: simulated systemd service-state restoration failure" >&2
    return 1
  fi
  py=""
  if [[ -n "${BASE_DIR:-}" && -f "$BASE_DIR/lib/frp_install_txn.py" ]]; then
    py="$BASE_DIR/lib/frp_install_txn.py"
  else
    py="$(frp_server_fs /usr/local/lib/drlink/frp_install_txn.py)"
  fi

  if frp_server_upgrade_snapshot_has_legacy_units "$dest"; then
    # Path migration happens before the transaction snapshot, so protected
    # v2.3 state now lives at canonical paths while restored v2.3 units still
    # reference /etc|/var|/usr/local/.../frp-auto-deploy. Recreate only the
    # exact product compatibility links before the txn helper restarts them.
    frp_server_upgrade_ensure_legacy_path_compat || return 1
    if { ! frp_server_skip_systemd && ! frp_server_test_mode; } || [[ -n "${FRP_INSTALL_TXN_HOOK_SYSTEMCTL:-}" ]]; then
      python3 "$py" restore --root "$(frp_server_snapshot_root)" --dest "$dest" --apply-services || return 1
    else
      python3 "$py" restore --root "$(frp_server_snapshot_root)" --dest "$dest" || return 1
    fi
    return 0
  fi

  python3 "$py" restore --root "$(frp_server_snapshot_root)" --dest "$dest" || return 1
  # A-020: file-level snapshot restore replaces the Egress configuration
  # inode and may erase its dedicated-reader ACL or restore root:root 0640.
  # Reapply the existing least-privilege sandbox account/ACL preparation
  # *after* restore and *before* any Egress runtime restart. Never open the
  # config world-readable or skip health verification on failure.
  if [[ -f "$(frp_server_fs /etc/systemd/system/drlink-egress.service)" ]]; then
    frp_server_upgrade_ensure_egress_account || return 1
  fi
  if ! frp_server_skip_systemd && ! frp_server_test_mode; then
    frp_server_systemctl daemon-reload || true
  fi
  frp_server_restart_unit drlink-access || return 1
  frp_server_restart_unit drlink-egress || return 1
  if [[ -f "$(frp_server_fs /etc/systemd/system/drlink-tcp-egress.service)" ]]; then
    frp_server_restart_unit drlink-tcp-egress || return 1
  fi
  frp_server_restart_unit drlink-server || return 1
  frp_server_restart_unit drlink-allocator || return 1
  if [[ -f "$(frp_server_fs /etc/systemd/system/drlink-mcp-bridge.service)" ]]; then
    frp_server_restart_unit drlink-mcp-bridge || return 1
  fi
  if frp_server_upgrade_is_single443; then
    frp_server_restart_unit drlink-frontend || return 1
  fi
  if [[ -f "$(frp_server_fs /usr/local/lib/drlink/drlink_web_manager.py)" ]]; then
    frp_server_converge_web --restart-relay || return 1
  fi
  return 0
}

frp_server_upgrade_migrate_execution_approval() {
  # Carry over only a verified, unexpired operator approval; never create one.
  local snapshot="$1" py out rc=0
  py="$(frp_server_fs /usr/local/lib/drlink/frp_server_config.py)"
  [[ -f "$py" ]] || return 0
  if [[ "${FRP_SERVER_UPGRADE_HOOK_FAIL:-}" == "execution-migration" ]]; then
    echo "ERROR: simulated execution approval migration failure" >&2
    return 1
  fi
  out="$(python3 "$py" migrate-execution-approval --root "$(frp_server_fs /)" --snapshot "$snapshot")" || rc=$?
  [[ -z "$out" ]] || printf '%s\n' "$out"
  if [[ "$rc" -eq 0 && "${FRP_SERVER_UPGRADE_HOOK_FAIL:-}" == "execution-migration-committed" ]]; then
    echo "ERROR: simulated failure after the execution approval was committed" >&2
    return 1
  fi
  return "$rc"
}

frp_server_upgrade_rollback() {
  local snapshot="$1"
  # Runtime restoration may need SQLite writes; never keep our copy guard.
  frp_server_upgrade_release_db_guard || true
  if [[ "${_FRP_UPGRADE_ROLLBACK_DONE:-0}" == "1" ]]; then
    return "${_FRP_UPGRADE_ROLLBACK_RC:-1}"
  fi
  if [[ "${_FRP_UPGRADE_IN_ROLLBACK:-0}" == "1" ]]; then
    return 1
  fi
  _FRP_UPGRADE_IN_ROLLBACK=1
  FRP_INSTALL_SNAPSHOT="$snapshot"
  if ! frp_server_upgrade_restore_snapshot_files "$snapshot"; then
    echo "UPGRADE_ROLLBACK=FAIL"
    echo "RECOVERY_REQUIRED=YES"
    frp_emit_update_rollback_recovery_guidance
    echo "LIVE_PROJECT_FILES_RESTORED=NO"
    echo "PENDING_MARKER_CLEARED=NO"
    _FRP_UPGRADE_ROLLBACK_RC=1
    _FRP_UPGRADE_ROLLBACK_DONE=1
    _FRP_UPGRADE_IN_ROLLBACK=0
    return 1
  fi
  if ! frp_server_upgrade_verify_restored "$snapshot"; then
    echo "UPGRADE_ROLLBACK=FAIL"
    echo "RECOVERY_REQUIRED=YES"
    frp_emit_update_rollback_recovery_guidance
    echo "LIVE_PROJECT_FILES_RESTORED=NO"
    echo "PENDING_MARKER_CLEARED=NO"
    _FRP_UPGRADE_ROLLBACK_RC=1
    _FRP_UPGRADE_ROLLBACK_DONE=1
    _FRP_UPGRADE_IN_ROLLBACK=0
    return 1
  fi
  if ! frp_server_upgrade_verify_rollback_health ||
      { [[ -n "${external_baseline:-}" && -s "$external_baseline" ]] &&
        ! python3 "$staged/usr/local/lib/drlink/frp_frontend.py" \
          --external-root "$(frp_server_fs /)" --external-health-verify "$external_baseline" --external-health-rollback; }; then
    echo "UPGRADE_ROLLBACK=FAIL"
    echo "RECOVERY_REQUIRED=YES"
    frp_emit_update_rollback_recovery_guidance
    echo "LIVE_PROJECT_FILES_RESTORED=YES"
    echo "PENDING_MARKER_CLEARED=NO"
    _FRP_UPGRADE_ROLLBACK_RC=1
    _FRP_UPGRADE_ROLLBACK_DONE=1
    _FRP_UPGRADE_IN_ROLLBACK=0
    return 1
  fi
  frp_restore_previous_artifacts "$snapshot"
  if ! frp_server_upgrade_remove_new_state "$snapshot"; then
    echo "WARNING: state of the failed update is still in /var/lib/drlink (drlink.db, runtime/client-inventory.json); remove both before the next update." >&2
  fi
  frp_txn_clear server
  echo "LIVE_PROJECT_FILES_RESTORED=YES"
  echo "PENDING_MARKER_CLEARED=YES"
  echo "UPGRADE_ROLLBACK=PASS"
  _FRP_UPGRADE_ROLLBACK_RC=0
  _FRP_UPGRADE_ROLLBACK_DONE=1
  _FRP_UPGRADE_IN_ROLLBACK=0
  return 0
}

frp_server_upgrade_registry_path() {
  local current
  current="$(frp_server_fs /var/lib/drlink/runtime/client-inventory.json)"
  if [[ -f "$current" ]]; then
    printf '%s' "$current"
  else
    frp_server_fs /var/lib/drlink/registry.json
  fi
}

frp_server_upgrade_precheck_egress_port() {
  # Fail closed before mutation if Egress listen is owned by a published service.
  local cfg_file registry_file
  cfg_file="$(frp_server_fs /etc/drlink/config.json)"
  registry_file="$(frp_server_upgrade_registry_path)"
  [[ -f "$cfg_file" && -f "$registry_file" ]] || return 0
  local infra_mod=""
  if [[ -n "${BASE_DIR:-}" && -f "$BASE_DIR/lib/frp_infrastructure_ports.py" ]]; then
    infra_mod="$BASE_DIR/lib/frp_infrastructure_ports.py"
  else
    infra_mod="$(frp_server_fs /usr/local/lib/drlink/frp_infrastructure_ports.py)"
  fi
  [[ -f "$infra_mod" ]] || return 0
  python3 - "$cfg_file" "$registry_file" "$infra_mod" <<'PY'
import importlib.util, json, sys
from pathlib import Path
cfg = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
registry = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
spec = importlib.util.spec_from_file_location("frp_infrastructure_ports", sys.argv[3])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
try:
    mod.assert_egress_not_owned_by_service(cfg, registry)
except Exception as exc:
    print("ERROR: %s" % exc, file=sys.stderr)
    raise SystemExit(1)
PY
}

frp_server_upgrade_ensure_egress_account() {
  # The immutable v2.3.0 baseline predates the non-root Egress service user.
  # A project update installs units that require User=drlink-egress; a current
  # account must exist before systemd loads them, not just after first install.
  # Fixture/test roots MUST NOT add accounts to the real machine.
  if frp_server_test_mode; then
    return 0
  fi
  if ! declare -F frp_server_ensure_sandbox_dirs >/dev/null 2>&1; then
    echo "ERROR: required egress runtime-account preparation is unavailable" >&2
    return 1
  fi
  frp_server_ensure_sandbox_dirs || return 1
  if ! getent passwd drlink-egress >/dev/null 2>&1 ||
      ! getent group drlink-egress >/dev/null 2>&1; then
    echo "ERROR: drlink-egress system user/group missing after preparation" >&2
    return 1
  fi
  return 0
}

frp_server_upgrade_ensure_egress() {
  # Bring settings and units of Internet Access to this release.
  local egress_file cfg_file unit_file
  egress_file="$(frp_server_fs /var/lib/drlink/egress-control.json)"
  cfg_file="$(frp_server_fs /etc/drlink/config.json)"
  unit_file="$(frp_server_fs /etc/systemd/system/drlink-egress.service)"
  # The policy of a 2.4 Server is in SQLite. Only the file of an older release is brought to the current
  # schema, for the migration that reads it.
  if [[ -f "$egress_file" && ! -f "$(frp_server_fs /var/lib/drlink/drlink.db)" ]]; then
    local mod=""
    if [[ -n "${BASE_DIR:-}" && -f "$BASE_DIR/lib/frp_egress_control.py" ]]; then
      mod="$BASE_DIR/lib/frp_egress_control.py"
    else
      mod="$(frp_server_fs /usr/local/lib/drlink/frp_egress_control.py)"
    fi
    if [[ -f "$mod" ]]; then
      python3 - "$egress_file" "$mod" <<'PY' || return 1
import importlib.util, sys
from pathlib import Path
path = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("frp_egress_control", sys.argv[2])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
# load_egress_state migrates and persists under lock when schema < current.
state = mod.load_egress_state(path=path, persist_migration=True)
print("EGRESS_SCHEMA=%s" % state.get("schema_version"))
PY
    fi
  fi
  if [[ -f "$cfg_file" ]]; then
    python3 - "$cfg_file" <<'PY' || true
import json, sys, tempfile, os
from pathlib import Path
path = Path(sys.argv[1])
cfg = json.loads(path.read_text(encoding="utf-8"))
changed = False
defaults = {
    "egress_conn_log_file": "/var/log/drlink/egress/connections.jsonl",
    "egress_listen_addr": "0.0.0.0",
    "egress_listen_port": 6102,
}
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
  fi
  # Re-apply egress readability after any 0600 rewrite of config/policy.
  local eg_mod=""
  if [[ -n "${BASE_DIR:-}" && -f "$BASE_DIR/lib/frp_egress_control.py" ]]; then
    eg_mod="$BASE_DIR/lib/frp_egress_control.py"
  else
    eg_mod="$(frp_server_fs /usr/local/lib/drlink/frp_egress_control.py)"
  fi
  if [[ -f "$eg_mod" ]]; then
    python3 - "$eg_mod" "$cfg_file" "$egress_file" <<'PY' || true
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("frp_egress_control", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
cfg = Path(sys.argv[2])
control = Path(sys.argv[3])
mod.reapply_egress_runtime_permissions(
    config_path=cfg if cfg.is_file() else None,
    control_path=control if control.is_file() else None,
    parents=True,
)
PY
  fi
  if [[ -f "$unit_file" ]] && ! frp_server_skip_systemd && ! frp_server_test_mode; then
    frp_server_systemctl enable drlink-egress >/dev/null || return 1
  elif [[ -f "$unit_file" ]]; then
    frp_server_record_action "enable drlink-egress"
  fi
  local tcp_unit
  tcp_unit="$(frp_server_fs /etc/systemd/system/drlink-tcp-egress.service)"
  if [[ -f "$tcp_unit" ]] && ! frp_server_skip_systemd && ! frp_server_test_mode; then
    frp_server_systemctl enable drlink-tcp-egress >/dev/null || return 1
  elif [[ -f "$tcp_unit" ]]; then
    frp_server_record_action "enable drlink-tcp-egress"
  fi
  return 0
}

frp_server_upgrade_ensure_server_cert() {
  # Certificates of earlier versions do not name their CA, and new clients refuse them.
  # Broken material is the business of system diagnostics, not a reason to refuse the update.
  local modules="${BASE_DIR:-}/lib"
  [[ -f "$modules/frp_pki.py" ]] || modules="$(frp_server_fs /usr/local/lib/drlink)"
  python3 "$modules/frp_pki.py" renew-incomplete --pki-dir "$(frp_server_fs /etc/drlink/pki)" ||
    echo "SERVER_CERTIFICATE=unchanged (see system diagnostics)"
}

frp_server_upgrade_ensure_fixed_pool() {
  # Legacy frps configs allow only the published-service pool. Migrate the
  # declared Fixed TCP pool inside the normal snapshot/rollback transaction.
  local modules="${BASE_DIR:-}/lib"
  [[ -f "$modules/frp_server_config.py" ]] || modules="$(frp_server_fs /usr/local/lib/drlink)"
  python3 - "$modules" "$(frp_server_config_path)" \
    "$(frp_server_fs /etc/frp/frps.toml)" "$(frp_server_fs /usr/local/bin/frps)" <<'PY'
import json, os, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from frp_server_config import ensure_frps_allowed_pool, durable_replace
from frp_infrastructure_ports import tcp_relay_port_range, assert_service_range_not_overlapping_tcp_relay_pool
cfg = json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))
assert_service_range_not_overlapping_tcp_relay_pool(cfg)
path = Path(sys.argv[3])
before = path.read_text(encoding='utf-8')
after = ensure_frps_allowed_pool(before, *tcp_relay_port_range(cfg))
if after == before:
    print('FIXED_POOL_MIGRATION=unchanged')
    raise SystemExit(0)
st = path.stat()
fd, tmp = tempfile.mkstemp(prefix='frps-pool-', suffix='.toml', dir=str(path.parent))
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        stream.write(after)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(tmp, st.st_mode & 0o7777)
    if os.geteuid() == 0:
        os.chown(tmp, st.st_uid, st.st_gid)
    subprocess.run([sys.argv[4], 'verify', '-c', tmp], check=True)
    durable_replace(tmp, path)
    print('FIXED_POOL_MIGRATION=changed')
finally:
    if os.path.exists(tmp):
        os.unlink(tmp)
PY
}

frp_server_upgrade_ensure_control_plane() {
  # Bootstrap SQLite control-plane authority on upgrades from pre-SQLite installs.
  # Fresh installs initialize drlink.db in install-server.sh; project-update must
  # do the same before access/egress health checks expect authority=sqlite.
  local cfg_file db_file db_mod plane_mod created=0
  cfg_file="$(frp_server_fs /etc/drlink/config.json)"
  db_file="$(frp_server_fs /var/lib/drlink/drlink.db)"
  if [[ -n "${BASE_DIR:-}" && -f "$BASE_DIR/lib/drlink_control_db.py" ]]; then
    db_mod="$BASE_DIR/lib/drlink_control_db.py"
    plane_mod="$BASE_DIR/lib/drlink_control_plane.py"
  else
    db_mod="$(frp_server_fs /usr/local/lib/drlink/drlink_control_db.py)"
    plane_mod="$(frp_server_fs /usr/local/lib/drlink/drlink_control_plane.py)"
  fi
  [[ -f "$db_mod" && -f "$plane_mod" ]] || {
    echo "ERROR: control-plane modules missing from update source" >&2
    return 1
  }
  if [[ ! -f "$db_file" ]]; then
    created=1
  fi
  python3 - "$db_file" "$db_mod" "$plane_mod" <<'PY' || return 1
import importlib.util
import sys
from pathlib import Path

db_path = Path(sys.argv[1])
db_mod = Path(sys.argv[2])
plane_mod = Path(sys.argv[3])
lib_dir = str(db_mod.parent)
if lib_dir not in sys.path:
    sys.path.insert(0, lib_dir)
spec = importlib.util.spec_from_file_location("drlink_control_db", str(db_mod))
db = importlib.util.module_from_spec(spec)
sys.modules["drlink_control_db"] = db
spec.loader.exec_module(db)
# <ROOT>/var/lib/drlink/drlink.db → <ROOT>  (real FS: / ; staging: test root)
deploy = db.deploy_root_from_db_path(db_path)
spec = importlib.util.spec_from_file_location("drlink_control_plane", str(plane_mod))
plane_mod_obj = importlib.util.module_from_spec(spec)
sys.modules["drlink_control_plane"] = plane_mod_obj
spec.loader.exec_module(plane_mod_obj)
plane = plane_mod_obj.ControlPlane(str(deploy))
try:
    st = plane.status()
    if not st.get("db_healthy"):
        raise SystemExit("control DB unhealthy after init")
    # Reconcile existing FRP registry clients into canonical SQLite (idempotent).
    registry_live = Path(str(deploy)) / "var/lib/drlink/runtime/client-inventory.json"
    registry_legacy = Path(str(deploy)) / "var/lib/drlink/registry.json"
    recon_mod = Path(sys.argv[3]).parent / "drlink_upgrade_reconcile.py"
    if recon_mod.is_file() and (registry_live.is_file() or registry_legacy.is_file()):
        spec = importlib.util.spec_from_file_location("drlink_upgrade_reconcile", str(recon_mod))
        ur = importlib.util.module_from_spec(spec)
        sys.modules["drlink_upgrade_reconcile"] = ur
        spec.loader.exec_module(ur)
        if ur.take_over_legacy_inventory(deploy):
            print("CLIENT_INVENTORY_MIGRATED source=registry.json")
        rec = ur.reconcile_control_plane(plane, root=str(deploy), connected=False)
        if rec.get("ok") and rec.get("applied"):
            print("CONTROL_DB_RECONCILED clients=%s hosts=%s" % (
                (rec.get("after") or {}).get("sqlite_clients"),
                (rec.get("after") or {}).get("managed_hosts"),
            ))
        elif rec.get("ok") and rec.get("skipped"):
            print("CONTROL_DB_RECONCILE_SKIPPED")
        elif not rec.get("ok"):
            # Propagate migration failure to the existing upgrade rollback.
            # An empty initialized DB cannot replace restrictive legacy state.
            raise SystemExit("ERROR: CONTROL_DB_RECONCILE_FAILED %s" % rec.get("error"))
    # Legacy reconciliation can advance the authoritative DB revision after
    # the initial control-plane bootstrap. Compile runtime *after* reconciliation
    # so access/egress health checks never restart against the previous revision.
    st = plane.status()
    if st.get("mismatch"):
        plane.compile_runtime()
        st = plane.status()
    if st.get("mismatch"):
        raise SystemExit("runtime generation mismatch after upgrade reconciliation")
    print("CONTROL_PLANE_ROOT=%s" % deploy)
    print("CONTROL_DB_OK revision=%s mismatch=%s clients=%s" % (
        st.get("revision"), st.get("mismatch"), st.get("clients")))
finally:
    plane.close()
PY
  # An existing DB keeps the group that the access decisions read it through.
  [[ "$created" != "1" ]] || chmod 600 "$db_file" 2>/dev/null || true
  if [[ -f "$cfg_file" ]]; then
    python3 - "$cfg_file" <<'PY' || true
import json, os, sys, tempfile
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
print("CONTROL_CONFIG_OK")
PY
  fi
  # Grant drlink-egress read access to config + SQLite SSOT after inode replace.
  local eg_mod=""
  if [[ -n "${BASE_DIR:-}" && -f "$BASE_DIR/lib/frp_egress_control.py" ]]; then
    eg_mod="$BASE_DIR/lib/frp_egress_control.py"
  else
    eg_mod="$(frp_server_fs /usr/local/lib/drlink/frp_egress_control.py)"
  fi
  if [[ -f "$eg_mod" ]]; then
    python3 - "$eg_mod" "$cfg_file" "$db_file" <<'PY' || true
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("frp_egress_control", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
cfg = Path(sys.argv[2])
db = Path(sys.argv[3])
mod.reapply_egress_runtime_permissions(
    config_path=cfg if cfg.is_file() else None,
    control_db_path=db if db.is_file() else None,
    parents=True,
)
print("CONTROL_PERMS_OK")
PY
  fi
  if [[ "$created" == "1" ]]; then
    echo "CONTROL_PLANE_BOOTSTRAP=created"
  else
    echo "CONTROL_PLANE_BOOTSTRAP=existing"
  fi
  return 0
}

# Pre-rename v2.3 state lives under the legacy prefix. A --check is read-only
# even for those hosts: validate a private temporary projection, never mutate
# the installed paths or create compatibility symlinks just to inspect them.
frp_server_upgrade_review_execution_approvals() {
  # Read-only: the candidate shows which hosts may run AI operations afterwards.
  local staged="$1" args=()
  [[ "$2" == "1" ]] && args=(--check)
  python3 -B "$staged/usr/local/lib/drlink/drlink_execution_exceptions.py" \
    --before-upgrade "$(frp_server_fs /var/lib/drlink/drlink.db)" "${args[@]+"${args[@]}"}"
}

frp_server_upgrade_check_legacy_readonly() (
  local source="$1" original_root scratch rel actual target
  original_root="${FRP_SERVER_TEST_ROOT:-}"
  scratch="$(frp_secure_mktemp_dir)" || return 1
  chmod 0700 "$scratch" || return 1
  trap 'rm -rf -- "$scratch"' EXIT

  for rel in \
    etc/frp-auto-deploy/config.json \
    etc/frp-auto-deploy/version \
    etc/frp-auto-deploy/pki/ca.crt \
    etc/frp/server_token \
    var/lib/frp-auto-deploy/registry.json; do
    actual="${original_root%/}/$rel"
    if [[ ! -f "$actual" ]]; then
      echo "ERROR: prior-stable update check is missing $rel" >&2
      return 1
    fi
    case "$rel" in
      etc/frp-auto-deploy/*)
        target="$scratch/etc/drlink/${rel#etc/frp-auto-deploy/}" ;;
      var/lib/frp-auto-deploy/*)
        target="$scratch/var/lib/drlink/${rel#var/lib/frp-auto-deploy/}" ;;
      *) target="$scratch/$rel" ;;
    esac
    mkdir -p "$(dirname "$target")" || return 1
    cp -p -- "$actual" "$target" || return 1
  done
  # Rewrite only the scratch config's CA path to its private projected copy.
  python3 - "$scratch/etc/drlink/config.json" "$scratch" <<'PYCODE' || return 1
import json, sys
from pathlib import Path
path, root = Path(sys.argv[1]), Path(sys.argv[2])
cfg = json.loads(path.read_text())
ca = str(cfg.get('tls_ca_cert') or '')
if ca.startswith('/etc/frp-auto-deploy/'):
    cfg['tls_ca_cert'] = str(root / 'etc/drlink' / ca.split('/etc/frp-auto-deploy/', 1)[1])
path.write_text(json.dumps(cfg, sort_keys=True) + '\n')
PYCODE
  FRP_SERVER_TEST_ROOT="$scratch" frp_server_apply_project_upgrade "$source" 1
)

frp_server_upgrade_schedule_renewal() {
  # An enabled timer that was stopped, or has no next run, ends certificate
  # renewal without any error. The update itself does not depend on it.
  local timer=drlink-mcp-tls-renew.timer
  frp_server_skip_systemd && return 0
  frp_server_systemctl is-enabled --quiet "$timer" 2>/dev/null || return 0
  if ! { frp_server_systemctl daemon-reload && frp_server_systemctl restart "$timer"; }; then
    echo "WARNING: MCP certificate renewal is not scheduled. Fix: sudo systemctl restart $timer" >&2
  fi
}

frp_server_apply_project_upgrade() {
  local source="$1" check_only="${2:-0}"
  local version_file previous target staged snapshot backups preserved_before
  local restart_frps=0 restart_alloc=0 restart_access=0 restart_egress=0 restart_tcp_egress=0 restart_frontend=0 restart_mcp=0 rel
  local frontend_unit_changed=0 converge_web=()
  local resolved_channel resolved_ref
  local candidate_meta target_channel target_ref
  local installed_channel installed_ref installed_bundle target_bundle
  local update_needed=1 vcmp

  _FRP_UPGRADE_MUTATION_STARTED=0
  _FRP_UPGRADE_ROLLBACK_DONE=0
  _FRP_UPGRADE_ROLLBACK_RC=0
  _FRP_UPGRADE_IN_ROLLBACK=0

  # Server project-update owns the server transaction marker only.
  FRP_TXN_ROLE=server
  export FRP_TXN_ROLE
  frp_txn_validate_role server || return 1
  frp_txn_require_no_engine_recovery server || return 1

  [[ -d "$source" ]] || { echo "ERROR: update source directory is required" >&2; return 1; }
  # Local git checkouts persist exact HEAD as SOURCE_REF (pretags-safe Zero-Touch).
  frp_infer_expected_source_ref_from_git_source "$source"
  frp_infer_expected_source_from_release_manifest "$source"
  if [[ ${EUID} -ne 0 && -z "${FRP_SERVER_TEST_ROOT:-}" ]]; then
    echo "ERROR: run with sudo" >&2
    return 1
  fi
  if ! frp_require_single_host_role server; then
    frp_emit_failure_class INSTALL_PRECHECK_FAILED
    return 1
  fi
  if [[ -f "$source/tools/frp_hostname_preflight.py" ]]; then
    if ! python3 "$source/tools/frp_hostname_preflight.py" \
      --db "$(frp_server_fs /var/lib/drlink/drlink.db)"; then
      echo "HOSTNAME_POLICY_PREFLIGHT=WARNING preflight failed; existing rows preserved" >&2
    fi
  fi
  # Read-only update checks must not migrate live paths or make symlinks.
  if [[ "$check_only" == "1" ]] &&
      [[ ! -f "$(frp_server_fs /etc/drlink/config.json)" ]] &&
      [[ -f "$(frp_server_fs /etc/frp-auto-deploy/config.json)" ]]; then
    frp_server_upgrade_check_legacy_readonly "$source"
    return $?
  fi
  if [[ "$check_only" != "1" ]]; then
    frp_migrate_legacy_product_paths || return 1
    # Historical supervisors keep their paths until new units are staged.
    if frp_server_upgrade_has_legacy_server_units; then
      frp_server_upgrade_ensure_legacy_path_compat || return 1
    fi
  fi
  [[ -f "$(frp_server_fs /etc/drlink/config.json)" ]] &&
  [[ -s "$(frp_server_fs /etc/frp/server_token)" ]] &&
  [[ -f "$(frp_server_upgrade_registry_path)" ]] &&
  [[ -f "$(frp_server_fs /etc/drlink/pki/ca.crt)" ]] || {
    echo "ERROR: no complete existing Data Relay Link server installation was found" >&2
    return 1
  }

  frp_load_installed_server_runtime || return 1
  if declare -F frp_server_check_endpoint_tls_roles >/dev/null 2>&1 &&
      ! frp_server_check_endpoint_tls_roles; then
    echo "State mutation             : NO"
    frp_emit_failure_class ENDPOINT_TLS_ROLE_CONFLICT
    return 1
  fi
  if ! frp_resolve_project_update_identity; then
    return 1
  fi
  resolved_channel="$FRP_RESOLVED_RELEASE_CHANNEL"
  resolved_ref="$FRP_RESOLVED_SOURCE_REF"

  candidate_meta="$(frp_server_upgrade_validate_source_metadata \
    "$source" "${FRP_EXPECTED_SOURCE_REF:-}" "$resolved_channel")" || return 1
  target="$(printf '%s' "$candidate_meta" | awk -F'\t' '{print $1}')"
  target_channel="$(printf '%s' "$candidate_meta" | awk -F'\t' '{print $2}')"
  target_ref="$(printf '%s' "$candidate_meta" | awk -F'\t' '{print $3}')"
  version_file="$(frp_server_fs /etc/drlink/version)"
  previous="$(frp_read_kv_file "$version_file" PROJECT_VERSION)"
  previous="${previous:-legacy / unknown}"
  installed_channel="$(frp_server_display_or_unknown "${FRP_INSTALLED_RELEASE_CHANNEL:-}")"
  installed_ref="$(frp_server_display_or_unknown "${FRP_INSTALLED_SOURCE_REF:-}")"
  installed_bundle="$(frp_server_display_or_unknown "${FRP_INSTALLED_BUNDLE_SHA256:-}")"
  if [[ "$previous" != "legacy / unknown" ]]; then
    vcmp="$(frp_version_compare "$previous" "$target")"
    if [[ "$vcmp" == "gt" ]]; then
      target_bundle="$(frp_server_verified_bundle_sha256 || true)"
      frp_server_report_identity "$previous" "$target" \
        "$installed_channel" "$target_channel" \
        "$installed_ref" "$target_ref" \
        "$installed_bundle" "$(frp_server_display_or_unknown "$target_bundle")"
      echo "Relay Engine update       : NO"
      echo "ERROR: installed project version ${previous} is newer than candidate ${target}" >&2
      frp_emit_failure_class DOWNGRADE_REFUSED
      return 1
    fi
  fi

  staged="$(frp_secure_mktemp_dir)" || return 1
  trap 'rm -rf "'"$staged"'"' RETURN
  frp_server_upgrade_stage "$source" "$staged" || return 1
  if ! frp_server_upgrade_validate_staged "$staged"; then
    echo "ERROR: staged update failed validation; installed files were not changed." >&2
    echo "UPGRADE_ROLLBACK=NOT_REQUIRED"
    return 1
  fi
  target_bundle="$(frp_server_target_build_identity "$staged")"
  frp_server_report_identity "$previous" "$target" \
    "$installed_channel" "$target_channel" \
    "$installed_ref" "$target_ref" \
    "$installed_bundle" "$target_bundle"
  echo "Relay Engine update       : NO"

  if [[ "$previous" != "legacy / unknown" ]]; then
    vcmp="$(frp_version_compare "$previous" "$target")"
    if [[ "$vcmp" == "eq" ]]; then
      if [[ "$installed_bundle" =~ ^[0-9a-fA-F]{64}$ ]] && \
         [[ "$(printf '%s' "$installed_bundle" | tr '[:upper:]' '[:lower:]')" == "$target_bundle" ]]; then
        update_needed=0
      else
        update_needed=1
      fi
    fi
  fi

  # Same bundle bytes are not sufficient for an exact-source request. Repair
  # stale/missing SOURCE_REF or SOURCE_HEAD before reporting "not needed".
  if [[ "$update_needed" == "0" ]] && ! frp_server_provenance_identity_matches \
      "$installed_ref" "$target_ref" "${FRP_EXPECTED_SOURCE_HEAD:-}"; then
    update_needed=1
  fi

  # Operator intent is not part of the product bundle hash. Validate it
  # read-only even for a same-source update; changed or removed intent
  # requires frontend convergence through the normal snapshot transaction.
  if frp_server_upgrade_is_single443; then
    local external_path external_live external_digest rendered_digest
    external_path="$(frp_server_fs /etc/drlink/frontend-external-vhosts.json)"
    external_live="$(frp_server_fs /etc/drlink/frontend.conf)"
    if [[ -e "$external_path" || -L "$external_path" ]] ||
        { [[ -f "$external_live" ]] && grep -Eq 'DRLINK_EXTERNAL_VHOST_SHA256=|(^|[[:space:]])include[[:space:]]' "$external_live"; }; then
      if ! external_digest="$(python3 "$staged/usr/local/lib/drlink/frp_frontend.py" \
          --external-root "$(frp_server_fs /)" --external-intent-digest)"; then
        echo "ERROR: external frontend intent is invalid; previous frontend preserved." >&2
        echo "State mutation             : NO"
        frp_emit_failure_class STAGING_FAILED
        return 1
      fi
      rendered_digest="$(sed -n 's/^[[:space:]]*# DRLINK_EXTERNAL_VHOST_SHA256=//p' "$external_live" 2>/dev/null || true)"
      rendered_digest="${rendered_digest:-ABSENT}"
      if [[ "$external_digest" != "$rendered_digest" ]]; then
        update_needed=1
      fi
    fi
  fi

  if [[ "$check_only" == "1" || "$update_needed" == "1" ]]; then
    if ! frp_server_upgrade_review_execution_approvals "$staged" "$check_only"; then
      echo "State mutation             : NO"
      frp_emit_failure_class EXECUTION_APPROVAL_REVIEW_REQUIRED
      return 1
    fi
  fi

  if [[ "$check_only" == "1" ]]; then
    if [[ "$update_needed" == "0" ]]; then
      echo "Update                    : not needed"
    else
      echo "Update                    : available"
    fi
    echo "State mutation             : NO"
    return 0
  fi

  if [[ "$update_needed" == "0" ]]; then
    echo "Update                    : not needed"
    echo "State mutation             : NO"
    return 0
  fi

  # Before mutation: refuse if Egress listen is owned by a published service.
  if ! frp_server_upgrade_precheck_egress_port; then
    echo "State mutation             : NO"
    frp_emit_failure_class EGRESS_PORT_COLLISION
    return 1
  fi

  # Before mutation: adopt legacy shared marker into the server path when
  # unambiguous. Never inspect or clear the client marker.
  frp_txn_adopt_legacy_marker server || return 1

  frp_acquire_server_lock || return 1
  trap 'frp_server_upgrade_release_locks; rm -rf "'"$staged"'"' RETURN
  frp_acquire_tls_maintenance_lock "$(frp_server_fs /var/lib/drlink/mcp-tls-issuance.lock)" || return 1
  # Recheck under the existing lifecycle lock before snapshot/mutation.
  frp_server_upgrade_check_execution_floor "$staged" || return 1
  backups="$(frp_server_fs /var/lib/drlink/backups)"
  snapshot="${backups}/project-update-$(date -u +%Y%m%dT%H%M%SZ)"
  FRP_INSTALL_SNAPSHOT="$snapshot"
  local external_baseline="$snapshot/external-ingress-before.json"
  frp_server_create_snapshot "$snapshot" || return 1
  frp_server_upgrade_note_new_state "$snapshot" || return 1
  if frp_server_upgrade_is_single443 && ! frp_server_skip_systemd; then
    if ! (umask 077; python3 "$staged/usr/local/lib/drlink/frp_frontend.py" \
        --external-root "$(frp_server_fs /)" --external-health-snapshot >"$external_baseline" && sync -f "$external_baseline"); then
      echo "ERROR: external ingress baseline unavailable; no product files changed." >&2
      return 1
    fi
  fi
  frp_prune_backup_dirs "$backups" "$FRP_SERVER_UPGRADE_BACKUP_KEEP" "$snapshot"

  frp_server_upgrade_changed "$staged" etc/systemd/system/drlink-server.service && restart_frps=1
  frp_server_upgrade_changed "$staged" etc/systemd/system/drlink-allocator.service && restart_alloc=1
  frp_server_upgrade_changed "$staged" usr/local/lib/drlink/frp-port-allocator.py && restart_alloc=1
  # Any Python module imported by the allocator must be listed in FRP_ALLOCATOR_RUNTIME_HELPERS.
  for rel in "${FRP_ALLOCATOR_RUNTIME_HELPERS[@]}"; do
    frp_server_upgrade_changed "$staged" "usr/local/lib/drlink/${rel}" && restart_alloc=1
  done
  frp_server_upgrade_changed "$staged" etc/systemd/system/drlink-access.service && restart_access=1
  frp_server_upgrade_changed "$staged" usr/local/lib/drlink/frp-access-plugin.py && restart_access=1
  frp_server_upgrade_changed "$staged" usr/local/lib/drlink/frp_access_control.py && restart_access=1
  # Any Python module imported by the Access plugin must be listed in FRP_ACCESS_RUNTIME_HELPERS.
  frp_server_upgrade_any_helper_changed "$staged" "${FRP_ACCESS_RUNTIME_HELPERS[@]}" && restart_access=1
  frp_server_upgrade_changed "$staged" etc/systemd/system/drlink-egress.service && restart_egress=1
  frp_server_upgrade_changed "$staged" usr/local/lib/drlink/frp-egress-gateway.py && restart_egress=1
  # Egress and TCP egress share one import closure (FRP_EGRESS_RUNTIME_HELPERS).
  frp_server_upgrade_any_helper_changed "$staged" "${FRP_EGRESS_RUNTIME_HELPERS[@]}" && restart_egress=1
  frp_server_upgrade_changed "$staged" etc/systemd/system/drlink-tcp-egress.service && restart_tcp_egress=1
  frp_server_upgrade_changed "$staged" usr/local/lib/drlink/drlink-tcp-egress.py && restart_tcp_egress=1
  frp_server_upgrade_changed "$staged" usr/local/lib/drlink/frp_egress_runtime.py && restart_egress=1
  frp_server_upgrade_changed "$staged" usr/local/lib/drlink/frp_egress_runtime.py && restart_tcp_egress=1
  for rel in "${FRP_POLICY_RUNTIME_MODULES[@]}"; do
    if frp_server_upgrade_changed "$staged" "usr/local/lib/drlink/${rel}"; then
      restart_access=1
      restart_egress=1
      restart_tcp_egress=1
    fi
  done
  frp_server_upgrade_any_helper_changed "$staged" "${FRP_EGRESS_RUNTIME_HELPERS[@]}" && restart_tcp_egress=1
  if frp_server_upgrade_is_single443; then
    if frp_server_upgrade_changed "$staged" etc/systemd/system/drlink-frontend.service; then
      restart_frontend=1
      frontend_unit_changed=1
    fi
  fi
  # The relay carries published connections: restart it only for a new program.
  for rel in "${FRP_RELAY_RUNTIME_FILES[@]}"; do
    frp_server_upgrade_changed "$staged" "$rel" && converge_web=(--restart-relay)
  done
  frp_server_upgrade_changed "$staged" etc/systemd/system/drlink-mcp-bridge.service && restart_mcp=1
  for rel in "${FRP_MCP_BRIDGE_RUNTIME_HELPERS[@]}"; do
    frp_server_upgrade_changed "$staged" "usr/local/lib/drlink/${rel}" && restart_mcp=1
  done

  if [[ "$-" == *E* ]]; then
    _FRP_UPGRADE_ERRTRACE_WAS=1
  else
    _FRP_UPGRADE_ERRTRACE_WAS=0
    set -E
  fi
  trap '_frp_server_upgrade_err; frp_server_upgrade_release_locks; rm -rf "'"$staged"'"; if [[ "${_FRP_UPGRADE_ERRTRACE_WAS}" != "1" ]]; then set +E; fi; exit 1' ERR
  trap 'if [[ "${_FRP_UPGRADE_ERRTRACE_WAS}" != "1" ]]; then set +E; fi; trap - ERR; frp_server_upgrade_release_locks; rm -rf "'"$staged"'"' RETURN

  frp_server_upgrade_acquire_db_guard || return 1
  preserved_before="$(frp_server_upgrade_preserved_digest)" && [[ -n "$preserved_before" ]] || {
    echo "ERROR: the protected server state could not be read; nothing was changed." >&2
    return 1
  }

  FRP_TXN_RELEASE_CHANNEL="$target_channel" \
  FRP_TXN_SOURCE_REF="$target_ref" \
  FRP_TXN_BUNDLE_SHA256="${target_bundle:-}" \
  FRP_TXN_SNAPSHOT_PATH="$snapshot" \
  FRP_TXN_MUTATION_STARTED=true \
    frp_txn_write project-update commit "$previous" "$target" || return 1
  _FRP_UPGRADE_MUTATION_STARTED=1

  if ! frp_server_upgrade_install_staged "$staged"; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class FILE_COMMIT_FAILED
    return 1
  fi
  if ! frp_install_qualified_artifacts_from "$source"; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class FILE_COMMIT_FAILED
    return 1
  fi
  # Project file install must not mutate protected runtime state.
  if [[ "$(frp_server_upgrade_preserved_digest)" != "$preserved_before" ]]; then
    echo "ERROR: protected server state changed during project file install" >&2
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class STATE_PRESERVATION_FAILED
    return 1
  fi
  if ! frp_server_upgrade_release_db_guard; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class STATE_PRESERVATION_FAILED
    return 1
  fi
  if ! frp_server_upgrade_ensure_egress; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class FILE_COMMIT_FAILED
    return 1
  fi
  # Complete the same least-privilege account + runtime directory prep that
  # clean installs perform. Without it, prior-stable upgrades fail 217/USER.
  if ! frp_server_upgrade_ensure_egress_account; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class EGRESS_ACCOUNT_PREPARATION_FAILED
    return 1
  fi
  restart_egress=1
  if declare -F frp_server_prepare_mcp_executor >/dev/null 2>&1; then
    frp_server_prepare_mcp_executor
  fi
  # SQLite control-plane bootstrap for upgrades from pre-SQLite installs.
  # Must run before access/egress restarts so /healthz authority=sqlite succeeds.
  local control_bootstrap_out=""
  if ! control_bootstrap_out="$(frp_server_upgrade_ensure_control_plane)"; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class FILE_COMMIT_FAILED
    return 1
  fi
  printf '%s\n' "$control_bootstrap_out"
  if printf '%s\n' "$control_bootstrap_out" | grep -q 'CONTROL_PLANE_BOOTSTRAP=created'; then
    restart_access=1
    restart_egress=1
    restart_tcp_egress=1
  fi
  local fixed_pool_out=""
  if ! fixed_pool_out="$(frp_server_upgrade_ensure_fixed_pool)"; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class FILE_COMMIT_FAILED
    return 1
  fi
  printf '%s\n' "$fixed_pool_out"
  if printf '%s\n' "$fixed_pool_out" | grep -q 'FIXED_POOL_MIGRATION=changed'; then
    restart_frps=1
  fi
  local server_cert_out=""
  server_cert_out="$(frp_server_upgrade_ensure_server_cert)"
  printf '%s\n' "$server_cert_out"
  if [[ "$server_cert_out" == *SERVER_CERTIFICATE=renewed* ]]; then
    restart_alloc=1
    if frp_server_upgrade_is_single443; then restart_frontend=1; fi
  fi
  # Controlled Egress / control-plane bootstrap may intentionally add keys to
  # config.json and create protected state (egress-control.json / drlink.db).
  # The Fixed TCP migration extends only frps's declared allowed pool, and the
  # Server certificate may have been issued again under the same CA.
  # Re-baseline after those deliberate migration steps.
  if ! frp_server_upgrade_acquire_db_guard; then
    frp_server_upgrade_rollback "$snapshot"
    return 1
  fi
  preserved_before="$(frp_server_upgrade_preserved_digest)" && [[ -n "$preserved_before" ]] || {
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class STATE_PRESERVATION_FAILED
    return 1
  }
  if ! frp_server_upgrade_post_mutation_guard; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class FILE_COMMIT_FAILED
    return 1
  fi
  if [[ "${FRP_SERVER_UPGRADE_HOOK_FAIL:-}" == "verify" ]]; then
    echo "ERROR: simulated post-install verification failure" >&2
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class HEALTH_CHECK_FAILED
    return 1
  fi
  if [[ "$(frp_server_upgrade_preserved_digest)" != "$preserved_before" ]]; then
    echo "ERROR: protected server state changed during project update" >&2
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class STATE_PRESERVATION_FAILED
    return 1
  fi
  if ! frp_server_upgrade_release_db_guard; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class STATE_PRESERVATION_FAILED
    return 1
  fi
  # Generated frontend is not a staged project file. Rebuild it from the
  # installed generator and runtime inputs, then activate only if it validates.
  if ! frp_server_upgrade_converge_frontend; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class FILE_COMMIT_FAILED
    return 1
  fi
  if frp_server_unit_runtime_stale drlink-mcp-bridge \
      "$(frp_server_fs /usr/local/lib/drlink/drlink_mcp_bridge.py)"; then
    restart_mcp=1
  fi

  if [[ "$restart_frps" == "1" || "$restart_alloc" == "1" || "$restart_access" == "1" || "$restart_egress" == "1" || "$restart_tcp_egress" == "1" || "$restart_frontend" == "1" || "$restart_mcp" == "1" ]]; then
    if ! frp_server_skip_systemd; then
      frp_server_systemctl daemon-reload || {
        frp_server_upgrade_rollback "$snapshot"; return 1;
      }
    else
      frp_server_record_action "daemon-reload"
    fi
  fi

  # Prior-stable v2.3 supervisors keep allocator/access ports open until
  # cutover. Retire legacy Server units only after the replacement units are
  # healthy; Agent lifecycle is managed by the separate Agent installer.
  if frp_server_upgrade_has_legacy_server_units; then
    if ! frp_server_upgrade_retire_legacy_server_units; then
      frp_server_upgrade_rollback "$snapshot"
      return 1
    fi
  fi

  if [[ "$restart_access" == "1" ]]; then
    frp_server_restart_unit drlink-access || { frp_server_upgrade_rollback "$snapshot"; return 1; }
    frp_server_health_access || { frp_server_upgrade_rollback "$snapshot"; return 1; }
  fi
  if [[ "$restart_egress" == "1" ]]; then
    frp_server_restart_unit drlink-egress || { frp_server_upgrade_rollback "$snapshot"; return 1; }
    frp_server_health_egress || { frp_server_upgrade_rollback "$snapshot"; return 1; }
  fi
  if [[ "$restart_tcp_egress" == "1" ]]; then
    frp_server_restart_unit drlink-tcp-egress || { frp_server_upgrade_rollback "$snapshot"; return 1; }
    # Prefer install-server health helper when available (same tree / sourced upgrade).
    if declare -F frp_server_health_tcp_egress >/dev/null 2>&1; then
      frp_server_health_tcp_egress || { frp_server_upgrade_rollback "$snapshot"; return 1; }
    elif ! frp_server_skip_systemd; then
      frp_wait_unit_steady drlink-tcp-egress || { frp_server_upgrade_rollback "$snapshot"; return 1; }
    fi
  fi
  if [[ "$restart_alloc" == "1" ]]; then
    frp_server_restart_unit drlink-allocator || { frp_server_upgrade_rollback "$snapshot"; return 1; }
    frp_server_health_allocator "$(frp_server_upgrade_allocator_port)" ||
      { frp_server_upgrade_rollback "$snapshot"; return 1; }
  fi
  if [[ "$restart_mcp" == "1" ]]; then
    frp_server_restart_unit drlink-mcp-bridge || { frp_server_upgrade_rollback "$snapshot"; return 1; }
    frp_server_health_mcp_bridge || { frp_server_upgrade_rollback "$snapshot"; return 1; }
  fi
  # Agent connections pass the frontend and end in FRPS. Restarting both back to
  # back, last, makes the Agents reconnect once instead of twice.
  if [[ "$restart_frontend" == "1" ]]; then
    if [[ "$frontend_unit_changed" == "1" ]]; then
      frp_server_restart_unit drlink-frontend || { frp_server_upgrade_rollback "$snapshot"; return 1; }
    else
      frp_server_reload_frontend || { frp_server_upgrade_rollback "$snapshot"; return 1; }
    fi
  fi
  if [[ "$restart_frps" == "1" ]]; then
    frp_server_restart_unit drlink-server || { frp_server_upgrade_rollback "$snapshot"; return 1; }
    frp_server_health_frps || { frp_server_upgrade_rollback "$snapshot"; return 1; }
  fi
  if [[ "$restart_frontend" == "1" ]]; then
    frp_server_health_frontend || { frp_server_upgrade_rollback "$snapshot"; return 1; }
  fi
  if ! frp_server_converge_web ${converge_web[@]+"${converge_web[@]}"}; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class SERVICE_START_FAILED
    return 1
  fi
  frp_server_upgrade_schedule_renewal
  if [[ -s "$external_baseline" ]]; then
    if ! python3 "$staged/usr/local/lib/drlink/frp_frontend.py" \
        --external-root "$(frp_server_fs /)" --external-health-verify "$external_baseline"; then
      frp_server_upgrade_rollback "$snapshot"
      frp_emit_failure_class HEALTH_CHECK_FAILED
      return 1
    fi
  fi
  if [[ "$restart_frps" != "1" ]]; then
    frp_server_health_frps || { frp_server_upgrade_rollback "$snapshot"; return 1; }
  fi
  if [[ "$restart_alloc" != "1" ]]; then
    frp_server_health_allocator "$(frp_server_upgrade_allocator_port)" ||
      { frp_server_upgrade_rollback "$snapshot"; return 1; }
  fi
  if [[ "$restart_access" != "1" ]]; then
    frp_server_health_access || { frp_server_upgrade_rollback "$snapshot"; return 1; }
  fi
  if [[ "$restart_egress" != "1" ]]; then
    frp_server_health_egress || { frp_server_upgrade_rollback "$snapshot"; return 1; }
  fi
  if frp_server_upgrade_is_single443 && [[ "$restart_frontend" != "1" ]]; then
    frp_server_health_frontend || { frp_server_upgrade_rollback "$snapshot"; return 1; }
  fi
  if [[ -f "$(frp_server_fs /etc/systemd/system/drlink-mcp-bridge.service)" && "$restart_mcp" != "1" ]]; then
    frp_server_health_mcp_bridge || { frp_server_upgrade_rollback "$snapshot"; return 1; }
  fi
  if [[ "${FRP_SERVER_UPGRADE_HOOK_FAIL:-}" == "runtime-converged" ]]; then
    echo "ERROR: simulated runtime convergence failure" >&2
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class HEALTH_CHECK_FAILED
    return 1
  fi

  # Last mutation before the version write: the approval record is the commit
  # point and a later failure rolls back through the snapshot-owned receipt.
  if ! frp_server_upgrade_migrate_execution_approval "$snapshot"; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class EXECUTION_APPROVAL_MIGRATION_FAILED
    return 1
  fi

  # Canonical runtime is healthy; legacy path aliases are no longer needed.
  # A later version-write failure can still recreate them from the legacy
  # snapshot before service-state rollback.
  if ! frp_server_upgrade_remove_legacy_path_compat ||
    ! python3 "$(frp_server_fs /usr/local/lib/drlink/frp_install_txn.py)" remove-retired \
      --root "$(frp_server_snapshot_root)" --dest "$snapshot"; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class FILE_COMMIT_FAILED
    return 1
  fi

  if ! FRP_RELEASE_CHANNEL="$target_channel" \
      FRP_EXPECTED_SOURCE_REF="$target_ref" \
      FRP_EXPECTED_SOURCE_HEAD="${FRP_EXPECTED_SOURCE_HEAD:-}" \
      FRP_BUNDLE_SHA256="$target_bundle" \
      FRP_VERSION_REQUIRE_VERIFIED_BUNDLE=1 \
      PROJECT_VERSION="$target" \
      frp_write_version_file "$version_file" server; then
    frp_server_upgrade_rollback "$snapshot"
    frp_emit_failure_class FILE_COMMIT_FAILED
    return 1
  fi
  frp_server_upgrade_record_rollback_point "$snapshot"
  _FRP_UPGRADE_MUTATION_STARTED=0
  frp_txn_clear server
  FRP_INSTALL_SNAPSHOT=""
  frp_migrate_legacy_systemd_units || true
  frp_audit_emit project_update.completed
  echo "Server project update completed successfully."
  echo "Project version : ${previous} -> ${target}"
  echo "Release channel : ${target_channel}"
  echo "Source ref      : ${target_ref}"
  echo "Bundle SHA256   : ${target_bundle}"
  if [[ "$previous" == "$target" ]]; then
    echo "Same-version update : refreshed management files"
  fi
  echo "Relay Engine    : unchanged"
  frp_note_engine_of_release "$(frp_parse_binary_version "$(frp_server_fs /usr/local/bin/frps)")"
  echo "Server state    : preserved"
  echo "Agent Host re-enrollment: NOT REQUIRED"
}

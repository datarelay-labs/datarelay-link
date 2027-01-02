#!/usr/bin/env python3
import base64
import hashlib
import io
import tarfile
import json
import os
import re
import sys
from pathlib import Path

root=Path(__file__).resolve().parents[1]
dist=root/'dist'
dist.mkdir(exist_ok=True)
sys.path.insert(0, str(root / 'lib'))
from drlink_agent_payload import agent_source_rels
from frp_zero_touch import windows_current_path_refresh

def put(name, data, mode=None):
    """Replace one artifact as a whole: whoever reads the old one, as git does, never sees it cut short."""
    path, new = dist / name, dist / ('.%s.new' % name)
    new.write_bytes(data if isinstance(data, bytes) else data.encode('utf-8'))
    new.chmod(mode if mode is not None else path.stat().st_mode & 0o777 if path.exists() else 0o644)
    os.replace(new, path)

def bundle_payload(rel):
    data = (root / rel).read_bytes()
    if rel != 'release-manifest.json':
        return data
    # Artifact hashes describe the outer bundles. Strip them from the
    # embedded manifest so a bundle never contains a hash of itself.
    import_data = json.loads(data.decode('utf-8'))
    for meta in (import_data.get('artifacts') or {}).values():
        if isinstance(meta, dict):
            meta.pop('sha256', None)
    return (json.dumps(import_data, indent=2, sort_keys=False) + '\n').encode('utf-8')

files=[
 'VERSION',
 'release-manifest.json',
 'install-server.sh',
 'uninstall-server.sh',
 'lib/frp-common.sh',
 'lib/release-keys.pem',
 'lib/frp_mgmt_auth.py',
 'lib/frp_pki.py',
 'lib/frp_frontend.py',
 'lib/frp_install_txn.py',
 'lib/frp_software_rollback.py',
 'lib/frp_service_accounts.py',
 'lib/drlink_web_publication.py',
 'lib/drlink_web_authority.py',
 'lib/drlink_web_manager.py',
 'lib/drlink_web_agent.py',
 'lib/drlink_web_files.py',
 'lib/drlink_dns.py',
 'lib/drlink_dns01.py',
 'lib/drlink_web_check.py',
 'lib/drlink_web_names.py',
 'lib/frp-server-upgrade.sh',
 'lib/frp_client_registry.py',
 'lib/frp_enrollment_lifecycle.py',
 'lib/frp_audit.py',
 'lib/frp_project_files.py',
 'lib/frp_control_locks.py',
 'lib/frp_server_config.py',
 'lib/frp_zero_touch.py',
 'lib/drlink_qualified_artifacts.py',
 'lib/server-project-files.manifest',
 'lib/frp-doctor-common.sh',
 'lib/frp_doctor.py',
 'lib/frp_support_bundle.py',
 'lib/frp_ctl_grammar.py',
 'lib/frp_cli_catalog.py',
 'lib/frp_version_identity.py',
 'lib/frp_cli_final_commands.json',
 'lib/drlink_control_db.py',
 'lib/drlink_control_plane.py',
 'lib/drlink_transitions.py',
 'lib/drlink_references.py',
 'lib/drlink_control_cli.py',
 'lib/drlink_mgmt_sync.py',
 'lib/drlink_agent_proxy.py',
 'lib/drlink_install_transport.py',
 'lib/drlink_v24.py',
 'lib/drlink_rule_expiry.py',
 'lib/drlink_expiry_relay.py',
 'lib/drlink_backup_seal.py',
 'lib/drlink_execution_exceptions.py',
 'lib/drlink_execution_accounts.py',
 'lib/drlink_ai_access_setup.py',
 'lib/drlink_ai_readiness.py',
 'lib/drlink_server_setup.py',
 'lib/drlink_web_enrollment.py',
 'lib/drlink_service_diagnosis.py',
 'lib/drlink_v24_bundle.py',
 'lib/drlink_v24_cli.py',
 'lib/drlink_v24_wizard.py',
 'lib/drlink_v24_ai_identity.py',
 'lib/drlink_v24_runtime.py',
 'lib/drlink_configuration_bundle.py',
 'lib/drlink_runtime_policy.py',
 'lib/drlink_upgrade_reconcile.py',
 'lib/drlink_ai_agent.py',
 'lib/drlink_agent_jobs.py',
 'lib/drlink_agent_lifecycle.py',
 'lib/drlink_frpc_supervisor.py',
 'lib/drlink_mcp_runtime.py',
 'lib/native/aarch64-unknown-linux-gnu/libdrlink_egress.so',
 'lib/native/aarch64-unknown-linux-gnu/libdrlink_mcp_runtime.so',
 'lib/native/aarch64-unknown-linux-gnu/runtime-build.json',
 'lib/native/aarch64-unknown-linux-gnu/drlink-egress-worker',
 'lib/native/aarch64-unknown-linux-gnu/drlink-relay',
 'lib/native/x86_64-unknown-linux-gnu/libdrlink_egress.so',
 'lib/native/x86_64-unknown-linux-gnu/libdrlink_mcp_runtime.so',
 'lib/native/x86_64-unknown-linux-gnu/runtime-build.json',
 'lib/native/x86_64-unknown-linux-gnu/drlink-egress-worker',
 'lib/native/x86_64-unknown-linux-gnu/drlink-relay',
 'lib/drlink_mcp_bridge.py',
 'lib/drlink_mcp_control.py',
 'lib/drlink_mcp_server_executor.py',
 'lib/drlink_mcp_full_control.py',
 'tools/operator-native-mcp-full-control.py',
 'lib/drlink_mcp_tls.py',
 'lib/drlink_mcp_tls_renew.py',
 'lib/drlink_cli.py',
 'lib/drlink_cli_json.py',
 'lib/frp_ctl_repl.py',
 'lib/frp_access_control.py',
 'lib/frp_egress_control.py',
 'lib/drlink_install_grant.py',
 'lib/frp_egress_runtime.py',
 'lib/drlink_egress_handoff.py',
 'lib/drlink_egress_broker.py',
 'lib/drlink_egress_worker.py',
 'lib/frp_state_paths.py',
 'lib/frp_infrastructure_ports.py',
 'lib/frp_health_check.py',
 'lib/frp_service_profiles.py',
 'lib/frp_machine_id.py',
 'lib/frp_bounded_server.py',
 'lib/drlink_db_watch.py',
 'lib/frp_public_suffix.py',
 'lib/frp_hostname.py',
 'lib/frp_policy_fingerprint.py',
 'lib/data/public_suffix_list.dat',
 'server/frp-port-allocator.py',
 'server/frp-access-plugin.py',
 'server/frp-egress-gateway.py',
 'server/drlink-tcp-egress.py',
 'server/migrate_token.py',
 'server/drlink-server.service',
 'server/drlink-allocator.service',
 'server/drlink-relay.socket',
 'server/drlink-relay.service',
 'server/drlink-relay-launch',
 'server/drlink-frontend.cil',
 'server/drlink-web-authority.socket',
 'server/drlink-web-authority.service',
 'server/drlink-web-manager.socket',
 'server/drlink-web-manager.service',
 'server/drlink-web-lane@.service',
 'server/drlink-access.service',
 'server/drlink-egress.service',
 'server/drlink-tcp-egress.service',
 'server/drlink-frontend.service',
 'server/drlink-mcp-bridge.service',
 'server/drlink-mcp-server',
 'lib/native/aarch64-unknown-linux-gnu/drlink-mcp-server',
 'lib/native/aarch64-unknown-linux-gnu/mcp-server-build.json',
 'lib/native/x86_64-unknown-linux-gnu/drlink-mcp-server',
 'lib/native/x86_64-unknown-linux-gnu/mcp-server-build.json',
 'server/drlink-mcp-tls-renew.service',
 'server/drlink-mcp-tls-renew.timer',
 'tools/frp-create-client',
 'tools/frp-enrollments',
 'tools/frp-enrollment-revoke',
 'tools/frp-enrollment-purge',
 'tools/frp-enroll-bulk',
 'tools/frp-groups',
 'tools/frp-group-set',
 'tools/frp-server-set',
 'tools/frp-project-update',
 'tools/frp-backup',
 'tools/frp-restore',
 'tools/frp-support-bundle',
 'tools/frp-update',
 'tools/frp-upstream',
 'tools/drlink',
 'tools/frpctl',
]

CLIENT_TEMPLATE = None
CLIENT_REASSEMBLE_LINES = []

# Long lines: at 76 characters the line ends alone take 1.3 MB of this file, and GitHub refuses a file over 100 MiB.
SERVER_B64_WIDTH = 4096
REPOSITORY_FILE_LIMIT = 100 * 1024 * 1024

def write_server_bundle(rels):
    out=[
        '#!/usr/bin/env bash',
        'set -euo pipefail',
        'echo "Downloading qualified Data Relay Link installer..."',
        'TMP="$(mktemp -d)"',
        '_drlink_original_umask=$(umask)',
        'umask 077',
        '_drlink_started=0',
        '_drlink_progress_pid=""',
        '_drlink_stop_progress() {',
        '  if [[ -n "$_drlink_progress_pid" ]]; then',
        '    kill "$_drlink_progress_pid" 2>/dev/null || true',
        '    wait "$_drlink_progress_pid" 2>/dev/null || true',
        '    _drlink_progress_pid=""',
        '  fi',
        '}',
        '_drlink_cleanup() {',
        '  local rc=$?',
        '  trap - EXIT',
        '  _drlink_stop_progress',
        '  rm -rf -- "$TMP"',
        '  if [[ "$_drlink_started" != 1 ]]; then',
        '    echo "ERROR: Installer payload reception or preparation did not finish. Installation has not started. Retry the same command." >&2',
        '    if [[ "$rc" == 0 ]]; then rc=1; fi',
        '  fi',
        '  exit "$rc"',
        '}',
        "trap _drlink_cleanup EXIT",
        "trap 'exit 130' INT",
        "trap 'exit 143' TERM",
        'echo "Receiving and restoring installer files (download may still be running)..."',
        '_drlink_parent="$BASHPID"',
        '(',
        '  while sleep 5; do',
        '    kill -0 "$_drlink_parent" 2>/dev/null || exit 0',
        '    echo "  Still receiving/restoring installer files; please keep this session open." >&2',
        '  done',
        ') </dev/null &',
        '_drlink_progress_pid=$!',
    ]
    for rel in rels:
        payload = bundle_payload(rel)
        target = rel
        if rel == 'dist/bootstrap-client.sh' and CLIENT_TEMPLATE is not None:
            payload, target = CLIENT_TEMPLATE, rel + '.tmpl'
        data=base64.b64encode(payload).decode()
        if '/binaries/' in rel or rel.startswith('dist/bootstrap-client.'):
            out.append(f'echo "Restoring installer payload: {Path(target).name}" >&2')
        parent=str(Path(target).parent)
        if parent!='.': out.append(f'mkdir -p "$TMP/{parent}"')
        out.append(f"base64 -d >\"$TMP/{target}\" <<'B64'")
        for i in range(0,len(data),SERVER_B64_WIDTH): out.append(data[i:i+SERVER_B64_WIDTH])
        out.append('B64')
    if CLIENT_TEMPLATE is not None:
        out.extend(CLIENT_REASSEMBLE_LINES)
    for rel in rels:
        if rel.endswith('.sh') or rel.startswith('tools/') or rel.endswith('.py') or rel.endswith(('/drlink-egress-worker', '/drlink-relay', '/drlink-relay-launch')):
            out.append(f'chmod +x "$TMP/{rel}"')
    out.append('_drlink_stop_progress')
    out.append('echo "Installer files received and restored."')
    out.append('echo "Preparing installation..."')
    out.append('echo "Installing Data Relay Link Server..."')
    return out

# Client bundles are generated first so the server payload can include them.
SERVER_BOOTSTRAP_REF_SNIPPET = r'''if [[ -z "${FRP_EXPECTED_SOURCE_REF:-}" ]]; then
  _frp_bootstrap_ref=""
  if [[ -n "${FRP_BOOTSTRAP_URL:-}" ]]; then
    _frp_bootstrap_ref="$(python3 -c '
import sys
from urllib.parse import unquote, urlsplit
url = sys.argv[1]
host, owner = sys.argv[2:4]
allowed = set(sys.argv[4:])
try:
    p = urlsplit(url)
except ValueError:
    raise SystemExit(0)
if p.scheme != "https" or p.hostname != host:
    raise SystemExit(0)
parts = [unquote(x) for x in p.path.split("/") if x]
if len(parts) >= 3 and parts[0] == owner and parts[1] in allowed:
    print(parts[2])
' "$FRP_BOOTSTRAP_URL" raw.githubusercontent.com datarelay-labs datarelay-link data-relay-link 2>/dev/null || true)"
  fi
  if [[ -z "$_frp_bootstrap_ref" && -d /proc ]]; then
    _frp_bootstrap_ref="$(python3 - <<'PY' 2>/dev/null || true
import os, re
from urllib.parse import unquote, urlsplit
pat = re.compile(
    r"https://raw\.githubusercontent\.com/datarelay-labs/"
    r"(?:datarelay-link|data-relay-link)/"
    r"([^/\s\"']+)/dist/bootstrap-server\.sh"
)
pgid = os.getpgid(0)
for name in os.listdir("/proc"):
    if not name.isdigit():
        continue
    try:
        if os.getpgid(int(name)) != pgid:
            continue
        raw = open(f"/proc/{name}/cmdline", "rb").read()
    except (OSError, ProcessLookupError, PermissionError):
        continue
    text = raw.replace(b"\0", b" ").decode("utf-8", "replace")
    m = pat.search(text)
    if not m:
        continue
    ref = unquote(m.group(1))
    if ref and ref not in (".", ".."):
        print(ref)
        break
PY
)"
  fi
  if [[ -n "$_frp_bootstrap_ref" ]]; then
    export FRP_EXPECTED_SOURCE_REF="$_frp_bootstrap_ref"
  fi
  unset _frp_bootstrap_ref
fi'''

client_files=[
 'VERSION',
 'release-manifest.json',
 'install-client.sh',
 'uninstall-client.sh',
] + agent_source_rels() + [
 'tools/frp-client',
 'tools/drlink',
 'tools/frpctl',
 'tools/frp-support-bundle',
 'tools/frp-update',
 'client/com.datarelay.drlink.frpc.plist',
 'client/com.datarelay.drlink.lifecycle.plist',
 'client/drlink-frpc-launch',
 'client/drlink-client.service',
 'client/drlink-ai-agent.service',
 'client/drlink-web-client.service',
 'client/drlink-lifecycle.service',
]
client_lines=[
 '#!/usr/bin/env bash',
 'set -euo pipefail',
 'echo "Downloading qualified Data Relay Link installer..."',
 '_frp_b64d() { base64 --decode 2>/dev/null || base64 -D; }',
 'TMP="$(mktemp -d)"',
 'trap \'rm -rf "$TMP"\' EXIT',
 'echo "Validating installer..."',
]
for rel in client_files:
    data=base64.b64encode(bundle_payload(rel)).decode()
    parent=str(Path(rel).parent)
    if parent!='.': client_lines.append(f'mkdir -p "$TMP/{parent}"')
    client_lines.append(f"_frp_b64d >\"$TMP/{rel}\" <<'B64'")
    for i in range(0,len(data),76): client_lines.append(data[i:i+76])
    client_lines.append('B64')
for rel in client_files:
    if rel.endswith('.sh') or rel.startswith('tools/'):
        client_lines.append(f'chmod +x "$TMP/{rel}"')
client_lines.append('echo "Preparing installation..."')
client_lines.append('echo "Installing Data Relay Link Agent Host..."')
client_lines.append('"$TMP/install-client.sh" "$@"')  # not exec: the trap removes $TMP
put('bootstrap-client.sh', '\n'.join(client_lines)+'\n')
(dist/'bootstrap-client.sh').chmod(0o755)

# Windows PowerShell bootstrap: embed the complete windows/ client tree.
# dist/bootstrap-client.ps1 is generated; do not hand-edit it.
win_files = [
    path.relative_to(root).as_posix()
    for path in sorted((root / 'windows').rglob('*'))
    if path.is_file()
] + ['VERSION', 'release-manifest.json']
ps_lines = [
    '#Requires -Version 5.1',
    "$ErrorActionPreference = 'Stop'",
    "$ProgressPreference = 'SilentlyContinue'",
    "$tmp = Join-Path $env:TEMP ('frp-win-bundle-' + [guid]::NewGuid().ToString('N'))",
    'New-Item -ItemType Directory -Force -Path $tmp | Out-Null',
    'try {',
    '  $env:FRP_WINDOWS_BOOTSTRAP_PATH = $PSCommandPath',
]
for rel in win_files:
    data = base64.b64encode(bundle_payload(rel)).decode('ascii')
    parent = str(Path(rel).parent).replace('\\', '/')
    ps_lines.append(f"  $dir = Join-Path $tmp '{parent}'")
    ps_lines.append('  New-Item -ItemType Directory -Force -Path $dir | Out-Null')
    ps_lines.append(f"  $out = Join-Path $tmp '{rel}'")
    ps_lines.append("  $b64 = @'")
    ps_lines.extend(data[i:i+120] for i in range(0, len(data), 120))
    ps_lines.append("'@")
    ps_lines.append(
        "  [IO.File]::WriteAllBytes($out, "
        "[Convert]::FromBase64String(($b64 -replace '\\s','')))"
    )
ps_lines.extend([
    "  $installer = Join-Path $tmp 'windows/install-client.ps1'",
    '  & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer @args',
    '  $rc = $LASTEXITCODE',
    '  if ($rc -eq 0) {',
    "  if ($env:FRP_ZERO_TOUCH -ne '1') {",
    windows_current_path_refresh(),
    '  }',
    '  }',
    '  exit $rc',
    '} finally {',
    '  Remove-Item Env:FRP_WINDOWS_BOOTSTRAP_PATH -ErrorAction SilentlyContinue',
    '  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue',
    '}',
])
put('bootstrap-client.ps1', '\n'.join(ps_lines)+'\n')

server_rels = list(files)
for path in sorted((root / 'third_party' / 'frp').rglob('*')):
    if path.is_file():
        server_rels.append(path.relative_to(root).as_posix())
server_rels.extend(['dist/bootstrap-client.sh', 'dist/bootstrap-client.ps1'])
SHARED_MARK = '@@FRP_SHARED_PAYLOAD@@ '
_server_hash = {rel: hashlib.sha256(bundle_payload(rel)).hexdigest()
                for rel in server_rels if not rel.startswith('dist/')}
_client_bytes = (dist / 'bootstrap-client.sh').read_bytes()
_cl = _client_bytes.decode('ascii').split('\n')
assert _cl[-1] == ''
_cl = _cl[:-1]
_tmpl, _i, _shared = [], 0, 0
while _i < len(_cl):
    _line = _cl[_i]
    _m = re.match(r"^_frp_b64d >\"\$TMP/([^\"]+)\" <<'B64'$", _line)
    if _m:
        _j = _cl.index('B64', _i + 1)
        _rel = _m.group(1)
        _body = ''.join(_cl[_i + 1:_j])
        if _server_hash.get(_rel) == hashlib.sha256(base64.b64decode(_body)).hexdigest():
            _tmpl.extend([_line, SHARED_MARK + _rel, 'B64'])
            _shared += 1
        else:
            _tmpl.extend(_cl[_i:_j + 1])
        _i = _j + 1
    else:
        _tmpl.append(_line)
        _i += 1
CLIENT_TEMPLATE = ('\n'.join(_tmpl) + '\n').encode('ascii')
CLIENT_REASSEMBLE_LINES = [
    'echo "Restoring shared client payload..." >&2',
    '_drlink_b64_fold() { base64 -w 76 "$1" 2>/dev/null || { base64 <"$1" | tr -d \'\\n\' | fold -w 76; printf \'\\n\'; }; }',
    '{',
    '  while IFS= read -r _drlink_l || [[ -n "$_drlink_l" ]]; do',
    f'    if [[ "$_drlink_l" == \'{SHARED_MARK}\'* ]]; then',
    f'      _drlink_b64_fold "$TMP/${{_drlink_l#{SHARED_MARK}}}"',
    '    else',
    '      printf \'%s\\n\' "$_drlink_l"',
    '    fi',
    '  done <"$TMP/dist/bootstrap-client.sh.tmpl"',
    '} >"$TMP/dist/bootstrap-client.sh"',
    'rm -f "$TMP/dist/bootstrap-client.sh.tmpl"',
    'if command -v sha256sum >/dev/null 2>&1; then _drlink_got="$(sha256sum "$TMP/dist/bootstrap-client.sh" | cut -d\' \' -f1)"',
    'else _drlink_got="$(shasum -a 256 "$TMP/dist/bootstrap-client.sh" | cut -d\' \' -f1)"; fi',
    f'if [[ "$_drlink_got" != "{hashlib.sha256(_client_bytes).hexdigest()}" ]]; then',
    '  echo "ERROR: Incomplete or corrupt installer payload (client bundle reassembly). Installation has not started." >&2',
    '  exit 1',
    'fi',
    'unset _drlink_l _drlink_got',
]
print(f'client template: {len(_client_bytes)} -> {len(CLIENT_TEMPLATE)} bytes, shared blocks {_shared}', file=sys.stderr)
lines = write_server_bundle(server_rels)
lines.append(SERVER_BOOTSTRAP_REF_SNIPPET)
lines.append('umask "$_drlink_original_umask"; _drlink_started=1; "$TMP/install-server.sh" "$@"')
# Bash reads non-seekable script input byte by byte. Consume the remaining
# self-contained body with a buffered copy before Bash parses it. The prefix
# is deliberately small and the body digest is independent of that prefix.
lines.insert(0, '# END STREAM PREFIX; the remaining bytes are the SHA256-bound installer body.')
body = ('\n'.join(lines) + '\n').encode()
stage_template = (root / 'scripts/bootstrap-server-stream.sh').read_text()
stage = (stage_template.replace('@BODY_SHA256@', hashlib.sha256(body).hexdigest())
         .replace('@BODY_SIZE@', str(len(body)))
         .replace('@SOURCE_REF_SNIPPET@', SERVER_BOOTSTRAP_REF_SNIPPET))
lines = stage.rstrip('\n').split('\n') + lines
put('bootstrap-server.sh', '\n'.join(lines)+'\n')
(dist/'bootstrap-server.sh').chmod(0o755)

# Online transport uses ONE core shared by every CPU. It is the exact offline
# installer minus all separately downloaded binaries: the FRP archives and the
# MCP server binary/provenance of both targets. The host downloads its own
# artifacts first and the other target's MCP pair afterwards, then rebuilds the
# byte-identical offline bundle whose SHA256 is verified before execution. One
# shared core avoids shipping two ~99% identical copies of the installer body.
def file_sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

for stale in dist.glob('bootstrap-server-core-*.tar'):
    stale.unlink()
template = (root / 'scripts/bootstrap-server-online.sh').read_text()
online = (template.replace('@BUNDLE_SHA256@', file_sha(dist / 'bootstrap-server.sh'))
          .replace('@B64_WIDTH@', str(SERVER_B64_WIDTH)))
mcp_rels = [f'lib/native/{target}/{name}'
            for target in ('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu')
            for name in ('drlink-mcp-server', 'mcp-server-build.json', 'drlink-egress-worker', 'drlink-relay')]
download_rels = [rel for rel in server_rels
                 if '/binaries/' in rel or rel in mcp_rels]
segments = []
offset = 0
for rel in download_rels:
    start = lines.index(f"base64 -d >\"$TMP/{rel}\" <<'B64'", offset)
    end = lines.index('B64', start + 1)
    segments.append(('\n'.join(lines[offset:start + 1]) + '\n').encode())
    offset = end
segments.append(('\n'.join(lines[offset:]) + '\n').encode())
core = dist / 'bootstrap-server-core.tar'
# USTAR metadata and uncompressed bytes are platform independent. gzip
# output varies between Linux and macOS zlib implementations.
packed = io.BytesIO()
with tarfile.open(fileobj=packed, mode='w', format=tarfile.USTAR_FORMAT) as archive:
    for index, data in enumerate(segments):
        item = tarfile.TarInfo(f'part-{index}')
        item.size, item.mode, item.mtime = len(data), 0o600, 0
        archive.addfile(item, io.BytesIO(data))
put(core.name, packed.getvalue())
rows = '\n'.join(
    f'    "{rel}|{file_sha(root / rel)}|{(root / rel).stat().st_size}"'
    for rel in download_rels
)
online = (online.replace('@CORE_SHA256@', file_sha(core))
          .replace('@CORE_SIZE@', str(core.stat().st_size))
          .replace('@BINARY_ROWS@', rows))
put('bootstrap-server-online.sh', online, 0o755)

for src,dst in [('uninstall-client.sh','uninstall-client.sh'),('uninstall-server.sh','uninstall-server.sh')]:
    put(dst, (root/src).read_bytes(), 0o755)
for path in sorted(dist.iterdir()):
    if path.stat().st_size > REPOSITORY_FILE_LIMIT:
        sys.exit(f'ERROR: {path.name} has {path.stat().st_size} bytes; the repository accepts at most {REPOSITORY_FILE_LIMIT}')
print('Built dist/bootstrap-server.sh, bootstrap-client.sh, and bootstrap-client.ps1')

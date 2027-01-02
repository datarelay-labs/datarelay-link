#!/usr/bin/env bash
# What an installation leaves on the Agent, the management lock, and no second enrollment.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
ALLOC_PID=""
# shellcheck source=lib/frp-test-procs.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/frp-test-procs.sh"
frp_test_arm_cleanup

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

chmod +x "$ROOT/tools/frp-client"

# shellcheck disable=SC1091
. "$ROOT/VERSION"

make_frpc() {
  local dest="$1"
  mkdir -p "$(dirname "$dest")"
  cat >"$dest" <<'EOF'
#!/bin/sh
if [ "$1" = verify ]; then
  exit 0
fi
exit 0
EOF
  chmod +x "$dest"
}

start_allocator() {
  local cfg="$1"
  python3 "$ROOT/server/frp-port-allocator.py" --config "$cfg" >"$WORKDIR/alloc.log" 2>&1 &
  ALLOC_PID=$!
  local i
  for i in $(seq 1 50); do
    if curl -fsS --cacert "$ALLOC_ROOT/pki/ca.crt" "https://127.0.0.1:${ALLOC_PORT}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  cat "$WORKDIR/alloc.log" >&2 || true
  fail "allocator did not start"
}

write_enrollment() {
  local dir="$1" eid="$2" secret="$3"
  python3 - "$dir" "$eid" "$secret" <<'PY'
import json, sys, time
from pathlib import Path
d, eid, secret = sys.argv[1], sys.argv[2], sys.argv[3]
now = int(time.time())
Path(d).mkdir(parents=True, exist_ok=True)
Path(d, f'{eid}.json').write_text(json.dumps({
    'id': eid,
    'secret': secret,
    'expires_at': now + 600,
    'bound_machine_id': None,
    'used_at': None,
}, indent=2) + '\n')
PY
}

ALLOC_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
ALLOC_ROOT="$WORKDIR/allocator"
mkdir -p "$ALLOC_ROOT/enrollments"
python3 "$ROOT/lib/frp_pki.py" ensure --pki-dir "$ALLOC_ROOT/pki" --public-host 127.0.0.1 >/dev/null
CA_FP="$(python3 "$ROOT/lib/frp_pki.py" fingerprint --cert "$ALLOC_ROOT/pki/ca.crt")"
python3 - "$ALLOC_ROOT" "$ALLOC_PORT" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
port = int(sys.argv[2])
pki = root / 'pki'
(root / 'server_token').write_text('test-enroll-token-do-not-use\n')
(root / 'server_token').chmod(0o600)
(root / 'registry.json').write_text(json.dumps({
    'schema_version': 2, 'reserved': [], 'clients': {},
}, indent=2) + '\n')
(root / 'config.json').write_text(json.dumps({
    'public_host': '203.0.113.10',
    'public_ip': '203.0.113.10',
    'frp_control_public_port': 8443,
    'frp_control_listen_port': 443,
    'port_start': 18200,
    'port_end': 18230,
    'listen_host': '127.0.0.1',
    'listen_port': port,
    'allocator_listen_port': port,
    'allocator_public_port': port,
    'tls_ca_cert': str(pki / 'ca.crt'),
    'tls_server_cert': str(pki / 'server.crt'),
    'tls_server_key': str(pki / 'server.key'),
    'registry_file': str(root / 'registry.json'),
    'enrollments_dir': str(root / 'enrollments'),
    'token_file': str(root / 'server_token'),
    'control_plane_root': str(root),
}, indent=2) + '\n')
PY
start_allocator "$ALLOC_ROOT/config.json"

EID='abcdef0123456789'
SECRET='enroll-secret-abcdef0123456789abcdef0123456789ab'
write_enrollment "$ALLOC_ROOT/enrollments" "$EID" "$SECRET"

TREE="$WORKDIR/client"
mkdir -p "$TREE/etc/frp" "$TREE/usr/local/bin" "$TREE/usr/local/lib/drlink"
make_frpc "$TREE/usr/local/bin/frpc"

export FRP_CLIENT_TEST_ROOT="$TREE"
export FRP_CLIENT_LIB="$ROOT/lib/frp-client-common.sh"
export FRP_SKIP_DOWNLOAD=1
export FRP_SKIP_SYSTEMD=1
export FRP_SKIP_CONNECTIVITY_CHECK=1
export FRP_TEST_HOSTNAME='dp-example'
export FRP_TEST_MACHINE_ID='aabbccddeeff00112233445566778899'
export FRP_ALLOCATOR_URL="https://127.0.0.1:${ALLOC_PORT}/enroll"
export FRP_ALLOCATOR_CA_SHA256="$CA_FP"
export FRP_ENROLLMENT_CODE="${EID}.${SECRET}"
export FRP_SERVICES_JSON='[{"id":"ssh","name":"SSH","protocol":"tcp","local_ip":"127.0.0.1","local_port":22,"preset":"ssh"}]'
export FRP_CLIENT_SOURCED=1
# shellcheck source=../install-client.sh
. "$ROOT/install-client.sh"
frp_client_main >"$WORKDIR/install.out"

STATE="$TREE/etc/frp/client-state.json"
[[ -f "$STATE" ]] || fail "client-state.json missing after install"
mode="$(python3 - "$STATE" <<'PY'
import os,stat,sys
print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))
PY
)"
[[ "$mode" == "0o600" ]] || fail "client-state mode $mode"
python3 - "$STATE" <<'PY' || fail "client-state schema"
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
assert d['schema_version']==1
assert d['allocator_url'].startswith('https://127.0.0.1:')
assert d['frp_server']=='203.0.113.10'
assert int(d['frp_server_port'])==8443
assert d['hostname']=='dp-example'
assert 'ssh' in d['services']
assert d['services']['ssh']['remote_port']==18200
assert d['services']['ssh']['enabled'] is True
assert 'token' not in json.dumps(d).lower()
for bad in ('token_ciphertext','enrollment_code','enrollment_secret','server_token','auth.token'):
    assert bad not in json.dumps(d)
PY
frp_state_has_secrets "$STATE" || fail "secrets in client-state"
[[ -f "$TREE/etc/frp/client-identity.key" ]] || fail "identity key missing"
[[ -f "$TREE/etc/frp/client-identity.pub" ]] || fail "identity pub missing"
[[ -f "$TREE/etc/frp/client-identity.mac" ]] || fail "identity mac missing"
ident_mode="$(python3 - "$TREE/etc/frp/client-identity.key" <<'PY'
import os,stat,sys
print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))
PY
)"
[[ "$ident_mode" == "0o600" ]] || fail "identity key mode $ident_mode"
if grep -q 'BEGIN .*PRIVATE KEY' "$STATE" "$TREE/etc/frp/access-info.txt" "$ALLOC_ROOT/registry.json"; then
  fail "private key leaked"
fi
python3 - "$ALLOC_ROOT/registry.json" "$TREE/etc/frp/client-identity.key" "$TREE/etc/frp/client-identity.mac" <<'PY' || fail "registry stores pubkey only"
import json,sys
from pathlib import Path
reg=json.loads(Path(sys.argv[1]).read_text())
priv=Path(sys.argv[2]).read_text()
text=json.dumps(reg)
assert 'PRIVATE KEY' not in text
client=next(iter(reg['clients'].values()))
assert client.get('mgmt_status')=='enrolled'
assert 'BEGIN PUBLIC KEY' in (client.get('mgmt_pubkey') or '')
assert client.get('mgmt_mac_key')
assert client['mgmt_mac_key'] not in priv
file_mac=Path(sys.argv[3]).read_text().strip()
assert file_mac==client.get('mgmt_mac_key')
PY
[[ -x "$TREE/usr/local/bin/frp-client" ]] || fail "frp-client not installed"
[[ -x "$TREE/usr/local/bin/drlink" ]] || fail "drlink not installed"
[[ -x "$TREE/usr/local/lib/drlink/frpctl" ]] || fail "internal frpctl not installed"
[[ -f "$TREE/usr/local/lib/drlink/frp-client-common.sh" ]] || fail "client lib not installed"
[[ -f "$TREE/usr/local/lib/drlink/frp_mgmt_auth.py" ]] || fail "mgmt auth helper not installed"
[[ -f "$TREE/etc/drlink/version" ]] || fail "client version file missing"
grep -q "PROJECT_VERSION=${PROJECT_VERSION}" "$TREE/etc/drlink/version" || fail "client project version"
grep -q 'FRP_VERSION=0.72.1' "$TREE/etc/drlink/version" || fail "client Relay Engine (FRP) version"
[[ -f "$TREE/etc/drlink/allocator-ca.crt" ]] || fail "trusted CA missing"
grep -q 'serverPort = 8443' "$TREE/etc/frp/frpc.toml" || fail "frpc must use public control port"
if grep -q 'serverPort = 443' "$TREE/etc/frp/frpc.toml"; then
  fail "frpc used internal listen port"
fi
ca_mode="$(python3 - "$TREE/etc/drlink/allocator-ca.crt" <<'PY'
import os,stat,sys
print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))
PY
)"
[[ "$ca_mode" == "0o644" ]] || fail "trusted CA mode $ca_mode"
pass "fresh install writes client-state"

HOOK="$WORKDIR/hook.log"
: >"$HOOK"
export FRP_CLIENT_HOOK_LOG="$HOOK"
before_map="$WORKDIR/before-map.json"
before="$(python3 - "$TREE" "$before_map" <<'PY'
import hashlib, json, sys
from pathlib import Path
root=Path(sys.argv[1])
h=hashlib.sha256()
files={}
for p in sorted(root.rglob('*')):
    if p.is_file():
        data=p.read_bytes()
        h.update(data)
        files[str(p.relative_to(root))]=hashlib.sha256(data).hexdigest()
Path(sys.argv[2]).write_text(json.dumps(files, sort_keys=True), encoding='utf-8')
print(h.hexdigest())
PY
)"
"$ROOT/tools/frp-client" info >"$WORKDIR/info.out"
"$ROOT/tools/frp-client" >"$WORKDIR/none.out"
after="$(python3 - "$TREE" <<'PY'
import hashlib, sys
from pathlib import Path
root=Path(sys.argv[1])
h=hashlib.sha256()
for p in sorted(root.rglob('*')):
    if p.is_file():
        h.update(p.read_bytes())
print(h.hexdigest())
PY
)"
if [[ "$before" != "$after" ]]; then
  python3 - "$TREE" "$before_map" <<'PY'
import hashlib, json, sys
from pathlib import Path
root=Path(sys.argv[1])
before=json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))
after={}
for p in sorted(root.rglob('*')):
    if p.is_file():
        after[str(p.relative_to(root))]=hashlib.sha256(p.read_bytes()).hexdigest()
changed=sorted(k for k in set(before)|set(after) if before.get(k)!=after.get(k))
print("DEBUG_CHANGED_FILES=" + json.dumps(changed, ensure_ascii=True))
PY
  fail "read-only CLI modified files"
fi
if grep -qx enroll "$HOOK"; then fail "read-only contacted allocator"; fi
if grep -qx restart "$HOOK"; then fail "read-only restarted frpc"; fi
grep -q 'sudo drlink' "$WORKDIR/none.out" || fail "frp-client alone does not name the CLI"
for retired in add-service set-service enable-service disable-service apply sync reconcile; do
  if "$ROOT/tools/frp-client" "$retired" >"$WORKDIR/retired.out" 2>"$WORKDIR/retired.err"; then
    fail "legacy $retired command still succeeds"
  fi
  grep -q "frp-client has no command '$retired'" "$WORKDIR/retired.err" || fail "legacy $retired guidance"
done
grep -q 'Data Relay Link Server: 203.0.113.10' "$WORKDIR/info.out" || fail "info server"
# Assert the exact user-owned SSH login placeholder and the live, issued
# public endpoint. On mismatch retain only fixture-local, non-secret render
# evidence, so an intermittent installer/CLI disagreement is diagnosable.
if ! grep -Fq -- 'ssh -p 18200 <username>@203.0.113.10' "$WORKDIR/info.out"; then
  echo "EXPECTED_SSH_CONNECT=ssh -p 18200 <username>@203.0.113.10" >&2
  echo "ACTUAL_INFO_SSH_COMMANDS:" >&2
  grep -F 'ssh -p ' "$WORKDIR/info.out" >&2 || true
  echo "ACTUAL_INFO_PUBLIC_ENDPOINTS:" >&2
  grep -E '^(Data Relay Link Server:|  Public :|  Fallback public :)' "$WORKDIR/info.out" >&2 || true
  python3 - "$STATE" <<'PYSTATE' >&2
import json,sys
d=json.load(open(sys.argv[1],encoding='utf-8'))
for sid,svc in (d.get('services') or {}).items():
    print('STATE_SERVICE=',sid,'port=',svc.get('remote_port'),
          'preset=',svc.get('preset'),'enabled=',svc.get('enabled'))
PYSTATE
  fail "info ssh connect"
fi
pass "read-only info does not mutate"

# One management operation at a time; the lock of a dead owner does not count.
LOCKFILE="$TREE/etc/frp/client-manage.lock"
exec {LOCKFD}>>"$LOCKFILE"
flock -n "$LOCKFD"
if "$ROOT/tools/frp-client" apply-pending >"$WORKDIR/lock.out" 2>"$WORKDIR/lock.err"; then
  fail "a second management operation ran beside the first"
fi
grep -q 'another Data Relay Link Agent management operation is already running' "$WORKDIR/lock.err" || fail "lock error"
flock -u "$LOCKFD"
exec {LOCKFD}>&-
rm -f "$LOCKFILE" "${LOCKFILE}.pid"
mkdir -p "$LOCKFILE"
printf '999999\n' >"$LOCKFILE/pid"
"$ROOT/tools/frp-client" apply-pending >"$WORKDIR/stale-lock.out" 2>&1 || fail "stale directory lock blocked the next operation"
pass "local management lock"

# flock-based release keeps the lock inode (peers may already hold it open) but
# leaves no owner marker and no held lock; doctor judges the lock by flock.
rm -f "$TREE/etc/frp/client-manage.lock" "$TREE/etc/frp/client-manage.lock.pid"
rm -rf "$TREE/etc/frp/client-manage.lock"
unset FRP_CLIENT_LOCK_FD || true
frp_acquire_client_lock
lock_path="$(frp_client_lock_dir)"
[[ -e "$lock_path" && -f "${lock_path}.pid" ]] || fail "acquire did not create a lock"
lock_inode="$(python3 -c 'import os,sys; print(os.stat(sys.argv[1]).st_ino)' "$lock_path")"
frp_release_client_lock
[[ ! -e "${lock_path}.pid" ]] || fail "lock release left the owner marker"
[[ -f "$lock_path" ]] || fail "lock release removed the stable lock inode"
python3 - "$lock_path" <<'PY' || fail "released lock is still held"
import fcntl, sys
with open(sys.argv[1], 'a') as fh:
    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
PY
pass "lock release keeps the inode without holding it"
frp_acquire_client_lock
[[ "$(python3 -c 'import os,sys; print(os.stat(sys.argv[1]).st_ino)' "$lock_path")" == "$lock_inode" ]] || fail "management lock inode changed"
frp_release_client_lock
pass "lock release retains stable inode without stale PID"
# Existing install refuses re-enrollment via the installer
fp_before="$(python3 "$ROOT/lib/frp_mgmt_auth.py" fingerprint "$TREE/etc/frp/client-identity.pub")"
cp "$TREE/etc/frp/client-identity.key" "$WORKDIR/key.before"
export FRP_ENROLLMENT_CODE="${EID}.${SECRET}"
export FRP_SERVICES_JSON='[{"id":"ssh","name":"SSH","protocol":"tcp","local_ip":"127.0.0.1","local_port":22,"preset":"ssh"}]'
if frp_client_main >"$WORKDIR/reinstall.out" 2>"$WORKDIR/reinstall.err"; then
  fail "installer should refuse an existing client"
fi
grep -q 'already has a Data Relay Link Agent installed' "$WORKDIR/reinstall.err" || fail "existing-install refusal message"
grep -qE 'drlink (system )?update( product)?' "$WORKDIR/reinstall.err" \
  || fail "existing-install should point at upgrade"
grep -q 'configured DRLink Server' "$WORKDIR/reinstall.err" \
  || fail "existing-install should require the configured Server"
if grep -qE 'curl .*bootstrap-client\.sh|https?://[^[:space:]]+/bootstrap-client\.sh' "$WORKDIR/reinstall.err"; then
  fail "existing-install guidance exposed an external installer download"
fi
fp_after="$(python3 "$ROOT/lib/frp_mgmt_auth.py" fingerprint "$TREE/etc/frp/client-identity.pub")"
[[ "$fp_before" == "$fp_after" ]] || fail "refused reinstall rotated identity"
cmp -s "$TREE/etc/frp/client-identity.key" "$WORKDIR/key.before" || fail "refused reinstall replaced key"
pass "installer refuses to re-enroll an existing Agent"

echo
echo "FRP_CLIENT_MANAGEMENT_TEST=PASS"

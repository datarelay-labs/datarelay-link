#!/usr/bin/env bash
# Software upgrade must re-apply a saved customer proxy that frpc.toml lacks
# (the runtime renderer used to drop it, leaving frpc on a Direct control dial).
set -euo pipefail

# Ignore leaked roots / installer-source flags from prior debug sessions.
unset FRP_UPDATE_ROOT FRP_DEPLOY_TEST_ROOT FRP_SERVER_TEST_ROOT \
  FRP_CLIENT_TEST_ROOT FRP_UNINSTALL_TEST_ROOT FRP_ROLE_TEST_ROOT \
  FRP_CLIENT_SOURCED FRP_CLIENT_UPGRADE FRP_CLIENT_UPDATE_SOURCE \
  FRP_CLIENT_UPDATE_CHECK || true

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
ALLOC_PID=""
# shellcheck source=lib/frp-test-procs.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/frp-test-procs.sh"
frp_test_arm_cleanup

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

chmod +x "$ROOT/tools/frp-client" "$ROOT/tools/frpctl"
# shellcheck disable=SC1091
. "$ROOT/VERSION"

file_sha() {
  python3 - "$1" <<'PY'
import hashlib, sys
from pathlib import Path
p = Path(sys.argv[1])
print(hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "")
PY
}

assert_mode() {
  local path="$1" expected="$2" mode
  mode="$(python3 - "$path" <<'PY'
import os, stat, sys
print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))
PY
)"
  [[ "$mode" == "$expected" ]] || fail "mode $path wanted $expected got $mode"
}

assert_no_leak() {
  local log="$1"
  if grep -E 'BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY|test-frp-token-do-not-use|enroll-secret-' "$log" >/dev/null 2>&1; then
    fail "secret fixture leaked to command output"
  fi
}

write_dummy_frpc() {
  local dest="$1"
  mkdir -p "$(dirname "$dest")"
  cat >"$dest" <<'EOF'
#!/bin/sh
if [ "$1" = verify ]; then
  exit 0
fi
if [ "$1" = --version ]; then
  echo "frpc version 0.72.1"
  exit 0
fi
exit 0
EOF
  chmod 0755 "$dest"
}

write_old_tool() {
  local dest="$1" label="$2"
  mkdir -p "$(dirname "$dest")"
  cat >"$dest" <<EOF
#!/bin/sh
echo "old-${label}"
exit 0
EOF
  chmod 0755 "$dest"
}

write_client_fixture() {
  local tree="$1"
  local with_identity="${2:-1}"
  local with_version="${3:-0}"
  mkdir -p "$tree/etc/frp" "$tree/usr/local/bin" "$tree/usr/local/lib/drlink" \
    "$tree/etc/drlink"
  write_dummy_frpc "$tree/usr/local/bin/frpc"
  write_old_tool "$tree/usr/local/bin/frp-client" "client"
  write_old_tool "$tree/usr/local/lib/drlink/frp-client-common.sh" "common"
  cat >"$tree/usr/local/lib/drlink/frp_mgmt_auth.py" <<'EOF'
print("old-auth")
EOF
  python3 - "$tree/etc/frp/client-state.json" <<'PY'
import json, sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps({
    "schema_version": 1,
    "allocator_url": "http://127.0.0.1:9/enroll",
    "frp_server": "203.0.113.10",
    "frp_server_port": 443,
    "hostname": "upgrade-client",
    "machine_id": "aabbccddeeff00112233445566778899",
    "host_id": "upgrade-client-aabbccdd",
    "services": {
        "ssh": {
            "id": "ssh", "name": "SSH", "preset": "ssh", "protocol": "tcp",
            "local_ip": "127.0.0.1", "local_port": 22, "remote_port": 6003,
            "enabled": True, "ssh_user": "aella",
        },
        "web": {
            "id": "web", "name": "Web", "preset": "http", "protocol": "tcp",
            "local_ip": "127.0.0.1", "local_port": 80, "remote_port": 6004,
            "enabled": False,
        },
    },
}, indent=2, sort_keys=True) + "\n")
PY
  chmod 600 "$tree/etc/frp/client-state.json"
  cat >"$tree/etc/frp/frpc.toml" <<'EOF'
serverAddr = "203.0.113.10"
serverPort = 443
auth.method = "token"
auth.token = "test-frp-token-do-not-use"

[[proxies]]
name = "upgrade-client-aabbccdd-ssh"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6003
EOF
  chmod 600 "$tree/etc/frp/frpc.toml"
  cat >"$tree/etc/frp/access-info.txt" <<'EOF'
Data Relay Link Server: 203.0.113.10

ssh
  Public : 203.0.113.10:6003
EOF
  chmod 644 "$tree/etc/frp/access-info.txt"
  mkdir -p "$tree/etc/drlink"
  cat >"$tree/etc/drlink/allocator-ca.crt" <<'EOF'
-----BEGIN CERTIFICATE-----
MIIBkTCB+wIJAKFAKESECRET_o2p3q4r5s6t7u8v9w0x1
-----END CERTIFICATE-----
EOF
  chmod 644 "$tree/etc/drlink/allocator-ca.crt"
  if [[ "$with_identity" == "1" ]]; then
    python3 "$ROOT/lib/frp_mgmt_auth.py" gen-key \
      "$tree/etc/frp/client-identity.key" "$tree/etc/frp/client-identity.pub"
    chmod 600 "$tree/etc/frp/client-identity.key"
    chmod 644 "$tree/etc/frp/client-identity.pub"
    python3 - "$tree/etc/frp/client-identity.mac" <<'PY'
from pathlib import Path
Path(__import__('sys').argv[1]).write_text('a' * 64 + '\n')
PY
    chmod 600 "$tree/etc/frp/client-identity.mac"
  fi
  if [[ "$with_version" == "1" ]]; then
    cat >"$tree/etc/drlink/version" <<'EOF'
PROJECT_VERSION=1.1.0
FRP_VERSION=0.72.1
EOF
    chmod 644 "$tree/etc/drlink/version"
  fi
}


export FRP_MGMT_AUTH_PY="$ROOT/lib/frp_mgmt_auth.py"
PROXY_URL="http://alice:s3cretpw@10.10.10.100:8080"

save_proxy() {
  python3 - "$1/etc/frp/agent-proxy.json" "$PROXY_URL" <<'PY'
import json, os, sys
from pathlib import Path
p = Path(sys.argv[1])
p.write_text(json.dumps({"version": 1, "url": sys.argv[2]}))
os.chmod(p, 0o600)
PY
}
assert_no_proxy_leak() {
  if grep -E 's3cretpw|alice' "$1" >/dev/null 2>&1; then
    fail "proxy credentials leaked to command output"
  fi
}
count_proxy_lines() { grep -c '^transport\.proxyURL = ' "$1/etc/frp/frpc.toml" || true; }

# --- A. saved proxy + proxy-less frpc.toml: the upgrade repairs it.
A="$WORKDIR/a"
write_client_fixture "$A" 1 1
save_proxy "$A"
[[ "$(count_proxy_lines "$A")" == 0 ]] || fail "fixture must start without proxyURL"
export FRP_CLIENT_TEST_ROOT="$A"
HOOK="$WORKDIR/a.hook"; : >"$HOOK"; export FRP_CLIENT_HOOK_LOG="$HOOK"
if ! "$ROOT/tools/frp-client" update --source "$ROOT" >"$WORKDIR/a.out" 2>"$WORKDIR/a.err"; then
  cat "$WORKDIR/a.out" "$WORKDIR/a.err" >&2
  fail "upgrade with a saved proxy must succeed"
fi
[[ "$(count_proxy_lines "$A")" == 1 ]] || fail "frpc.toml must carry exactly one proxyURL after upgrade"
grep -qx "transport.proxyURL = \"$PROXY_URL\"" "$A/etc/frp/frpc.toml" || fail "frpc.toml proxyURL value"
assert_mode "$A/etc/frp/frpc.toml" "0o600"
grep -q 'Relay service restarted : YES' "$WORKDIR/a.out" || fail "repair must be reported as an frpc restart"
grep -qx proxies "$HOOK" || fail "repair must wait for every proxy to register"
assert_no_proxy_leak "$WORKDIR/a.out"
assert_no_proxy_leak "$WORKDIR/a.err"
assert_no_leak "$WORKDIR/a.out"
grep -q 'Upgrade complete' "$WORKDIR/a.out" || fail "upgrade must complete"
pass "UPGRADE_REAPPLIES_SAVED_CUSTOMER_PROXY"

# --- A2. second upgrade is idempotent: nothing restarts.
HOOK="$WORKDIR/a2.hook"; : >"$HOOK"; export FRP_CLIENT_HOOK_LOG="$HOOK"
SHA_BEFORE="$(file_sha "$A/etc/frp/frpc.toml")"
"$ROOT/tools/frp-client" update --source "$ROOT" >"$WORKDIR/a2.out" 2>"$WORKDIR/a2.err" \
  || fail "second upgrade"
[[ "$(file_sha "$A/etc/frp/frpc.toml")" == "$SHA_BEFORE" ]] || fail "converged frpc.toml must not change"
grep -qx proxies "$HOOK" && fail "converged Agent must not re-apply"
pass "UPGRADE_CUSTOMER_PROXY_IDEMPOTENT"

# --- B. --check never touches frpc.toml.
B="$WORKDIR/b"
write_client_fixture "$B" 1 1
save_proxy "$B"
SHA_BEFORE="$(file_sha "$B/etc/frp/frpc.toml")"
export FRP_CLIENT_TEST_ROOT="$B"
HOOK="$WORKDIR/b.hook"; : >"$HOOK"; export FRP_CLIENT_HOOK_LOG="$HOOK"
"$ROOT/tools/frp-client" update --source "$ROOT" --check >"$WORKDIR/b.out" 2>"$WORKDIR/b.err" \
  || fail "update --check"
[[ "$(file_sha "$B/etc/frp/frpc.toml")" == "$SHA_BEFORE" ]] || fail "--check must not rewrite frpc.toml"
pass "UPGRADE_CHECK_LEAVES_FRPC_TOML"

# --- C. Direct Agent (no saved proxy) is left alone.
C="$WORKDIR/c"
write_client_fixture "$C" 1 1
SHA_BEFORE="$(file_sha "$C/etc/frp/frpc.toml")"
export FRP_CLIENT_TEST_ROOT="$C"
HOOK="$WORKDIR/c.hook"; : >"$HOOK"; export FRP_CLIENT_HOOK_LOG="$HOOK"
"$ROOT/tools/frp-client" update --source "$ROOT" >"$WORKDIR/c.out" 2>"$WORKDIR/c.err" \
  || fail "Direct Agent upgrade"
[[ "$(file_sha "$C/etc/frp/frpc.toml")" == "$SHA_BEFORE" ]] || fail "Direct frpc.toml must be byte-identical"
grep -q 'Relay service restarted : NO' "$WORKDIR/c.out" || fail "Direct Agent must not restart frpc"
grep -qx proxies "$HOOK" && fail "Direct Agent must not wait for proxies"
pass "UPGRADE_DIRECT_AGENT_UNTOUCHED"

# --- D. Registration failure after re-apply fails the upgrade and never goes Direct.
D="$WORKDIR/d"
write_client_fixture "$D" 1 1
save_proxy "$D"
export FRP_CLIENT_TEST_ROOT="$D"
HOOK="$WORKDIR/d.hook"; : >"$HOOK"; export FRP_CLIENT_HOOK_LOG="$HOOK"
export FRP_CLIENT_HOOK_PROXY_FAIL=1
if "$ROOT/tools/frp-client" update --source "$ROOT" >"$WORKDIR/d.out" 2>"$WORKDIR/d.err"; then
  fail "proxy re-apply failure must fail the upgrade"
fi
unset FRP_CLIENT_HOOK_PROXY_FAIL
grep -q 'saved customer proxy could not be applied' "$WORKDIR/d.err" || fail "failure must name the customer proxy"
grep -q 'keeps the saved customer proxy' "$WORKDIR/d.err" || fail "failure must say the Agent never falls back to Direct"
[[ "$(count_proxy_lines "$D")" == 1 ]] || fail "failed re-apply must keep the customer proxy (no Direct fallback)"
assert_no_proxy_leak "$WORKDIR/d.out"
assert_no_proxy_leak "$WORKDIR/d.err"
pass "UPGRADE_PROXY_REAPPLY_FAILURE_NEVER_DIRECT"

# --- E. Damaged proxy store fails closed before frpc.toml is touched.
E="$WORKDIR/e"
write_client_fixture "$E" 1 1
echo '{broken' >"$E/etc/frp/agent-proxy.json"
SHA_BEFORE="$(file_sha "$E/etc/frp/frpc.toml")"
export FRP_CLIENT_TEST_ROOT="$E"
HOOK="$WORKDIR/e.hook"; : >"$HOOK"; export FRP_CLIENT_HOOK_LOG="$HOOK"
if "$ROOT/tools/frp-client" update --source "$ROOT" >"$WORKDIR/e.out" 2>"$WORKDIR/e.err"; then
  fail "damaged proxy store must fail the upgrade"
fi
[[ "$(file_sha "$E/etc/frp/frpc.toml")" == "$SHA_BEFORE" ]] || fail "damaged store must leave frpc.toml untouched"
pass "UPGRADE_DAMAGED_PROXY_STORE_FAILS_CLOSED"

echo "ALL PASS"

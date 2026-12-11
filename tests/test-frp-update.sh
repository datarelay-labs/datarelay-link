#!/usr/bin/env bash
# Regression tests for safe FRP server update. Dummy token/registry values
# are never printed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/frp-common.sh
. "$ROOT/lib/frp-common.sh"

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

UPDATE="$ROOT/tools/frp-update"
MARKER="$WORKDIR/harness.marker"
printf '%s' "$FRP_TEST_HARNESS_MAGIC" >"$MARKER"

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

assert_no_leak() {
  local log="$1"
  shift
  local needle
  for needle in "$@"; do
    if grep -F -- "$needle" "$log" >/dev/null 2>&1; then
      fail "secret fixture leaked to command output"
    fi
  done
}

bytes_equal() {
  python3 - "$1" "$2" <<'PY'
import sys
from pathlib import Path
sys.exit(0 if Path(sys.argv[1]).read_bytes() == Path(sys.argv[2]).read_bytes() else 1)
PY
}

file_sha() {
  python3 - "$1" <<'PY'
import hashlib,sys
from pathlib import Path
print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest())
PY
}

assert_mode() {
  local path="$1" expected="$2" mode
  mode="$(python3 - "$path" <<'PY'
import os,stat,sys
print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))
PY
)"
  [[ "$mode" == "$expected" ]] || fail "mode $path wanted $expected got $mode"
}

write_dummy_frps() {
  local dest="$1" version="$2" verify_rc="${3:-0}"
  mkdir -p "$(dirname "$dest")"
  cat >"$dest" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "--version" ]]; then
  echo "frps version ${version}"
  exit 0
fi
if [[ "\${1:-}" == "verify" ]]; then
  exit ${verify_rc}
fi
exit 0
EOF
  chmod 0755 "$dest"
}

write_dummy_frpc() {
  local dest="$1" version="$2" verify_rc="${3:-0}"
  mkdir -p "$(dirname "$dest")"
  cat >"$dest" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "--version" ]]; then
  echo "frpc version ${version}"
  exit 0
fi
if [[ "\${1:-}" == "verify" ]]; then
  exit ${verify_rc}
fi
exit 0
EOF
  chmod 0755 "$dest"
}

write_registry() {
  local dest="$1"
  mkdir -p "$(dirname "$dest")"
  python3 - "$dest" <<'PY'
import json,sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps({
  "schema_version": 2,
  "reserved": [6000, 6001],
  "clients": {
    "machine-online": {
      "hostname": "online-host",
      "created_at": "2026-01-01T00:00:00Z",
      "last_enrolled_at": "2026-01-02T00:00:00Z",
      "services": {
        "ssh": {
          "name": "SSH",
          "protocol": "tcp",
          "local_ip": "127.0.0.1",
          "local_port": 22,
          "remote_port": 6002,
          "preset": "ssh",
          "ssh_user": "aella",
          "enabled": True,
        },
        "https": {
          "name": "HTTPS",
          "protocol": "tcp",
          "local_ip": "192.0.2.10",
          "local_port": 443,
          "remote_port": 6003,
          "preset": "https",
          "enabled": True,
        },
      },
    },
    "machine-offline": {
      "hostname": "offline-host",
      "created_at": "2026-01-01T00:00:00Z",
      "last_enrolled_at": "2026-01-01T00:00:00Z",
      "services": {
        "ssh": {
          "name": "SSH",
          "protocol": "tcp",
          "local_ip": "127.0.0.1",
          "local_port": 22,
          "remote_port": 6004,
          "preset": "ssh",
          "enabled": True,
        },
      },
    },
    "machine-ssh-only": {
      "hostname": "ssh-only-host",
      "created_at": "2026-01-01T00:00:00Z",
      "last_enrolled_at": "2026-01-03T00:00:00Z",
      "services": {
        "ssh": {
          "name": "SSH",
          "protocol": "tcp",
          "local_ip": "127.0.0.1",
          "local_port": 22,
          "remote_port": 6005,
          "preset": "ssh",
          "enabled": True,
        },
      },
    },
    "machine-ssh-https": {
      "hostname": "ssh-https-host",
      "created_at": "2026-01-01T00:00:00Z",
      "last_enrolled_at": "2026-01-04T00:00:00Z",
      "services": {
        "ssh": {
          "name": "SSH",
          "protocol": "tcp",
          "local_ip": "127.0.0.1",
          "local_port": 22,
          "remote_port": 6006,
          "preset": "ssh",
          "enabled": True,
        },
        "https": {
          "name": "HTTPS",
          "protocol": "tcp",
          "local_ip": "192.0.2.20",
          "local_port": 443,
          "remote_port": 6007,
          "preset": "https",
          "enabled": True,
        },
      },
    },
  },
}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
  chmod 600 "$dest"
}

setup_tree() {
  local tree="$1" installed_ver="${2:-0.70.0}"
  rm -rf "$tree"
  mkdir -p \
    "$tree/usr/local/bin" \
    "$tree/etc/frp" \
    "$tree/etc/drlink" \
    "$tree/var/lib/drlink"
  write_dummy_frps "$tree/usr/local/bin/frps" "$installed_ver"
  cat >"$tree/etc/frp/frps.toml" <<'EOF'
bindPort = 443

auth.method = "token"
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "/etc/frp/server_token"

transport.tls.force = true

allowPorts = [
  { start = 6000, end = 6098 }
]
EOF
  chmod 600 "$tree/etc/frp/frps.toml"
  printf '%s' "test-update-token-do-not-use" >"$tree/etc/frp/server_token"
  chmod 600 "$tree/etc/frp/server_token"
  cat >"$tree/etc/drlink/version" <<'EOF'
PROJECT_VERSION=1.0.0
FRP_VERSION=0.71.0
EOF
  write_registry "$tree/var/lib/drlink/registry.json"
  python3 - "$tree/etc/drlink/config.json" <<'PY'
import json,sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps({
  "public_ip": "203.0.113.10",
  "control_port": 443,
  "port_start": 6000,
  "port_end": 6098,
  "listen_host": "0.0.0.0",
  "listen_port": 6099,
  "allocator_public_url": "https://203.0.113.10:6099/enroll",
  "registry_file": "/var/lib/drlink/registry.json",
  "enrollments_dir": "/var/lib/drlink/enrollments",
  "token_file": "/etc/frp/server_token",
  "client_installer_url": "",
}, indent=2, sort_keys=True) + "\n")
PY
  chmod 600 "$tree/etc/drlink/config.json"
}

run_update() {
  local tree="$1"
  shift
  env \
    FRP_UPDATE_TEST_HARNESS=1 \
    FRP_UPDATE_TEST_MARKER="$MARKER" \
    FRP_DEPLOY_TEST_ROOT="$tree" \
    FRP_CLIENT_TEST_ROOT="$tree" \
    FRP_UPDATE_ROOT="$tree" \
    FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
    PATH="$PATH" \
    "$UPDATE" "$@"
}

# --- PKG-0e / PKG-4: Server FRP upgrades consume the qualified local package ---
LOCAL_PKG="$WORKDIR/local-frp-package"
setup_tree "$LOCAL_PKG" "0.70.0"
mkdir -p "$LOCAL_PKG/usr/local/share/drlink/artifacts/frp/0.71.0" \
  "$WORKDIR/local-frp-archive" "$WORKDIR/no-github-bin"
write_dummy_frps "$WORKDIR/local-frp-archive/frps" "0.71.0"
write_dummy_frpc "$WORKDIR/local-frp-archive/frpc" "0.71.0"
tar -czf "$LOCAL_PKG/usr/local/share/drlink/artifacts/frp/0.71.0/frp_0.71.0_linux_amd64.tar.gz" \
  -C "$WORKDIR/local-frp-archive" frps frpc
LOCAL_FRP_SHA="$(file_sha "$LOCAL_PKG/usr/local/share/drlink/artifacts/frp/0.71.0/frp_0.71.0_linux_amd64.tar.gz")"
cat >"$WORKDIR/no-github-bin/curl" <<'EOF'
#!/usr/bin/env bash
printf 'called\n' >>"$FRP_UPDATE_TEST_CURL_LOG"
exit 96
EOF
chmod 0755 "$WORKDIR/no-github-bin/curl"
LOCAL_PKG_OUT="$WORKDIR/local-frp-package.out"
if ! env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$LOCAL_PKG" \
  FRP_CLIENT_TEST_ROOT="$LOCAL_PKG" \
  FRP_UPDATE_ROOT="$LOCAL_PKG" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_SHA256_AMD64="$LOCAL_FRP_SHA" \
  FRP_UPDATE_TEST_CURL_LOG="$WORKDIR/local-frp-curl.log" \
  PATH="$WORKDIR/no-github-bin:$PATH" \
  "$UPDATE" >"$LOCAL_PKG_OUT"; then
  cat "$LOCAL_PKG_OUT" >&2
  fail "Server FRP update did not use the qualified local package"
fi
[[ ! -e "$WORKDIR/local-frp-curl.log" ]] || fail "Server FRP update contacted an upstream download"
[[ "$("$LOCAL_PKG/usr/local/bin/frps" --version)" == *"0.71.0"* ]] || fail "Server FRP package was not installed"
pass "SERVER_FRP_UPDATE_USES_QUALIFIED_LOCAL_PACKAGE"

# Without the qualified artifact, Server updates fail closed and never contact
# the public upstream unless an operator explicitly enables that fallback.
NO_PKG="$WORKDIR/no-qualified-package"
setup_tree "$NO_PKG" "0.70.0"
NO_PKG_OUT="$WORKDIR/no-qualified-package.out"
if env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$NO_PKG" \
  FRP_CLIENT_TEST_ROOT="$NO_PKG" \
  FRP_UPDATE_ROOT="$NO_PKG" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_TEST_CURL_LOG="$WORKDIR/no-qualified-curl.log" \
  PATH="$WORKDIR/no-github-bin:$PATH" \
  "$UPDATE" >"$NO_PKG_OUT" 2>&1; then
  cat "$NO_PKG_OUT" >&2
  fail "Server FRP update succeeded without a qualified artifact"
fi
grep -q 'refusing upstream download' "$NO_PKG_OUT" || fail "missing fail-closed diagnostic"
[[ ! -e "$WORKDIR/no-qualified-curl.log" ]] || fail "unqualified Server update contacted upstream"
[[ "$("$NO_PKG/usr/local/bin/frps" --version)" == *"0.70.0"* ]] || fail "fail-closed update changed installed FRP"
pass "SERVER_FRP_UPDATE_FAILS_CLOSED_WITHOUT_QUALIFIED_PACKAGE"

# --- PKG-4: Agent FRP upgrades use the enrolled paired Server's HTTPS artifact ---
PAIRED="$WORKDIR/paired-server-client"
setup_tree "$PAIRED" "0.70.0"
rm -f "$PAIRED/usr/local/bin/frps" "$PAIRED/etc/frp/server_token"   "$PAIRED/etc/frp/frps.toml" "$PAIRED/etc/drlink/config.json"   "$PAIRED/var/lib/drlink/registry.json"
mkdir -p "$PAIRED/usr/local/share/drlink/artifacts/frp/0.71.0" \
  "$PAIRED/usr/local/bin" "$PAIRED/etc/frp" "$WORKDIR/paired-archive" "$WORKDIR/paired-curl-bin"
write_dummy_frpc "$PAIRED/usr/local/bin/frpc" "0.70.0"
printf 'server-ca-fixture\n' >"$PAIRED/etc/drlink/allocator-ca.crt"
write_dummy_frpc "$WORKDIR/paired-archive/frpc" "0.71.0"
write_dummy_frps "$WORKDIR/paired-archive/frps" "0.71.0"
tar -czf "$WORKDIR/paired-server-frp.tar.gz" -C "$WORKDIR/paired-archive" frpc frps
PAIRED_SHA="$(file_sha "$WORKDIR/paired-server-frp.tar.gz")"
cat >"$PAIRED/etc/frp/client-state.json" <<'EOF'
{"allocator_url":"https://paired.example.test:6099/enroll","frp_transport":"wss","frp_server_port":6002}
EOF
cat >"$PAIRED/etc/frp/frpc.toml" <<'EOF'
serverAddr = "paired.example.test"
serverPort = 6002
auth.method = "token"
auth.token = "paired-client-token-fixture"
EOF
cat >"$WORKDIR/paired-curl-bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
saw_cacert=0
saw_https_protocol=0
while (($#)); do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    --cacert) [[ -s "$2" ]] || exit 98; saw_cacert=1; shift 2 ;;
    --proto) [[ "$2" == "=https" ]] || exit 99; saw_https_protocol=1; shift 2 ;;
    http*) url="$1"; shift ;;
    *) shift ;;
  esac
done
[[ "$saw_cacert" == "1" && "$saw_https_protocol" == "1" ]] || exit 100
printf '%s\n' "$url" >>"$FRP_UPDATE_TEST_CURL_LOG"
case "$url" in
  */artifacts/SHA256SUMS)
    printf '%s  %s\n' "$FRP_UPDATE_TEST_ARCHIVE_SHA" "$FRP_UPDATE_TEST_SUMS_PATH" >"$out"
    ;;
  */artifacts/frp/*)
    cp "$FRP_UPDATE_TEST_ARCHIVE" "$out"
    ;;
  *) exit 97 ;;
esac
EOF
chmod 0755 "$WORKDIR/paired-curl-bin/curl"
PAIRED_LOG="$WORKDIR/paired-curl.log"
if ! env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$PAIRED" \
  FRP_CLIENT_TEST_ROOT="$PAIRED" \
  FRP_UPDATE_ROOT="$PAIRED" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_TEST_CURL_LOG="$PAIRED_LOG" \
  FRP_UPDATE_TEST_ARCHIVE="$WORKDIR/paired-server-frp.tar.gz" \
  FRP_UPDATE_TEST_ARCHIVE_SHA="$PAIRED_SHA" \
  FRP_UPDATE_TEST_SUMS_PATH="frp/0.71.0/frp_0.71.0_linux_amd64.tar.gz" \
  PATH="$WORKDIR/paired-curl-bin:$PATH" \
  "$UPDATE" --role client >"$WORKDIR/paired-client-update.out" 2>&1; then
  cat "$WORKDIR/paired-client-update.out" >&2
  fail "Agent FRP update failed using paired Server artifact"
fi
[[ "$("$PAIRED/usr/local/bin/frpc" --version)" == *"0.71.0"* ]] || fail "paired Server FRP artifact was not installed on Agent"
grep -q '^https://paired.example.test:6002/artifacts/SHA256SUMS$' "$PAIRED_LOG" || fail "Agent did not resolve paired Server public port"
grep -q '^https://paired.example.test:6002/artifacts/frp/0.71.0/frp_0.71.0_linux_amd64.tar.gz$' "$PAIRED_LOG" || fail "Agent did not fetch paired Server FRP artifact"
pass "AGENT_FRP_UPDATE_USES_PAIRED_SERVER_QUALIFIED_PACKAGE"

# Direct/TCP enrollment retains the explicit allocator HTTPS port; unlike WSS,
# it must not rewrite the origin to the public FRP port.
PAIRED_TCP="$WORKDIR/paired-server-client-tcp"
setup_tree "$PAIRED_TCP" "0.70.0"
rm -f "$PAIRED_TCP/usr/local/bin/frps" "$PAIRED_TCP/etc/frp/server_token"   "$PAIRED_TCP/etc/frp/frps.toml" "$PAIRED_TCP/etc/drlink/config.json"   "$PAIRED_TCP/var/lib/drlink/registry.json"
mkdir -p "$PAIRED_TCP/usr/local/bin" "$PAIRED_TCP/etc/frp"
write_dummy_frpc "$PAIRED_TCP/usr/local/bin/frpc" "0.70.0"
printf 'server-ca-fixture\n' >"$PAIRED_TCP/etc/drlink/allocator-ca.crt"
cat >"$PAIRED_TCP/etc/frp/client-state.json" <<'EOF'
{"allocator_url":"https://paired.example.test:6099/enroll","frp_transport":"tcp","frp_server_port":6002}
EOF
cat >"$PAIRED_TCP/etc/frp/frpc.toml" <<'EOF'
serverAddr = "paired.example.test"
serverPort = 6002
auth.method = "token"
auth.token = "paired-client-token-fixture"
EOF
PAIRED_TCP_LOG="$WORKDIR/paired-tcp-curl.log"
if env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$PAIRED_TCP" \
  FRP_CLIENT_TEST_ROOT="$PAIRED_TCP" \
  FRP_UPDATE_ROOT="$PAIRED_TCP" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_TEST_CURL_LOG="$PAIRED_TCP_LOG" \
  FRP_UPDATE_TEST_ARCHIVE="$WORKDIR/paired-server-frp.tar.gz" \
  FRP_UPDATE_TEST_ARCHIVE_SHA="$PAIRED_SHA" \
  FRP_UPDATE_TEST_SUMS_PATH="frp/0.71.0/frp_0.71.0_linux_amd64.tar.gz" \
  PATH="$WORKDIR/paired-curl-bin:$PATH" \
  "$UPDATE" --role client >"$WORKDIR/paired-tcp-update.out" 2>&1; then
  :
else
  cat "$WORKDIR/paired-tcp-update.out" >&2
  fail "Direct/TCP Agent update failed using its explicit allocator HTTPS origin"
fi
[[ "$("$PAIRED_TCP/usr/local/bin/frpc" --version)" == *"0.71.0"* ]] || fail "Direct/TCP paired Server package was not installed"
grep -q '^https://paired.example.test:6099/artifacts/SHA256SUMS$' "$PAIRED_TCP_LOG" || fail "Direct/TCP update did not retain allocator HTTPS port"
grep -q '^https://paired.example.test:6099/artifacts/frp/0.71.0/frp_0.71.0_linux_amd64.tar.gz$' "$PAIRED_TCP_LOG" || fail "Direct/TCP update did not fetch paired Server FRP artifact"
pass "DIRECT_TCP_AGENT_UPDATE_RETAINS_ALLOCATOR_HTTPS_ORIGIN"

# --- CASE A: already current ---
A="$WORKDIR/case-a"
setup_tree "$A" "0.71.0"
cp "$A/usr/local/bin/frps" "$WORKDIR/case-a.frps.before"
cp "$A/etc/frp/server_token" "$WORKDIR/case-a.token.before"
cp "$A/var/lib/drlink/registry.json" "$WORKDIR/case-a.registry.before"
A_OUT="$WORKDIR/case-a.out"
run_update "$A" >"$A_OUT"
assert_no_leak "$A_OUT" "test-update-token-do-not-use"
grep -q "already installed" "$A_OUT" || fail "CASE A message"
grep -q "TOKEN_PRESERVED=PASS" "$A_OUT" || fail "CASE A token preserved output"
bytes_equal "$WORKDIR/case-a.frps.before" "$A/usr/local/bin/frps" || fail "CASE A binary changed"
bytes_equal "$WORKDIR/case-a.token.before" "$A/etc/frp/server_token" || fail "CASE A token changed"
bytes_equal "$WORKDIR/case-a.registry.before" "$A/var/lib/drlink/registry.json" || fail "CASE A registry changed"
[[ ! -d "$A/var/lib/drlink/backups" ]] || {
  if find "$A/var/lib/drlink/backups" -type f | grep -q .; then
    fail "CASE A created a backup"
  fi
}
pass "CASE A already current"

# --- CASE B / H / I: successful upgrade preserves token, registry, ports ---
B="$WORKDIR/case-b"
setup_tree "$B" "0.70.0"
write_dummy_frps "$WORKDIR/frps-0.71.0" "0.71.0"
cp "$B/etc/frp/server_token" "$WORKDIR/case-b.token.before"
cp "$B/var/lib/drlink/registry.json" "$WORKDIR/case-b.registry.before"
B_OUT="$WORKDIR/case-b.out"
if ! env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$B" \
  FRP_UPDATE_ROOT="$B" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.71.0" \
  "$UPDATE" >"$B_OUT"; then
  fail "CASE B update failed"
fi
assert_no_leak "$B_OUT" "test-update-token-do-not-use"
grep -q "FRP update completed successfully" "$B_OUT" || fail "CASE B success message"
grep -q "TOKEN_PRESERVED=PASS" "$B_OUT" || fail "CASE B TOKEN_PRESERVED"
grep -q "REGISTRY_PRESERVED=PASS" "$B_OUT" || fail "CASE B REGISTRY_PRESERVED"
[[ "$(frp_parse_binary_version "$B/usr/local/bin/frps")" == "0.71.0" ]] || fail "CASE B installed version"
bytes_equal "$WORKDIR/case-b.token.before" "$B/etc/frp/server_token" || fail "CASE B token changed"
bytes_equal "$WORKDIR/case-b.registry.before" "$B/var/lib/drlink/registry.json" || fail "CASE B registry changed"
python3 - "$B/var/lib/drlink/registry.json" <<'PY'
import json,sys
from pathlib import Path
state=json.loads(Path(sys.argv[1]).read_text())
clients=state["clients"]
assert state["schema_version"]==2
assert clients["machine-online"]["services"]["ssh"]["remote_port"]==6002
assert clients["machine-online"]["services"]["https"]["remote_port"]==6003
assert clients["machine-offline"]["services"]["ssh"]["remote_port"]==6004
assert clients["machine-ssh-only"]["services"]["ssh"]["remote_port"]==6005
assert clients["machine-ssh-https"]["services"]["ssh"]["remote_port"]==6006
assert clients["machine-ssh-https"]["services"]["https"]["remote_port"]==6007
assert state["reserved"]==[6000,6001]
assert "ssh_port" not in json.dumps(clients)
assert "https_port" not in json.dumps(clients)
PY
python3 - "$B/var/lib/drlink/backups" <<'PY' || fail "CASE B backup missing"
from pathlib import Path
import sys
root=Path(sys.argv[1])
if not root.is_dir() or not any(root.rglob("frps")):
    raise SystemExit(1)
PY
pass "CASE B successful upgrade"
pass "CASE H token preservation"
pass "CASE I registry and port preservation"

# --- CASE C: download failure ---
C="$WORKDIR/case-c"
setup_tree "$C" "0.70.0"
cp "$C/usr/local/bin/frps" "$WORKDIR/case-c.frps.before"
C_OUT="$WORKDIR/case-c.out"
if env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$C" \
  FRP_UPDATE_ROOT="$C" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_HOOK_DOWNLOAD_FAIL=1 \
  "$UPDATE" >"$C_OUT" 2>"$WORKDIR/case-c.err"; then
  fail "CASE C should fail"
fi
assert_no_leak "$C_OUT" "test-update-token-do-not-use"
assert_no_leak "$WORKDIR/case-c.err" "test-update-token-do-not-use"
bytes_equal "$WORKDIR/case-c.frps.before" "$C/usr/local/bin/frps" || fail "CASE C binary changed"
[[ "$(frp_parse_binary_version "$C/usr/local/bin/frps")" == "0.70.0" ]] || fail "CASE C version"
pass "CASE C download failure"

# --- CASE D: checksum failure ---
D="$WORKDIR/case-d"
setup_tree "$D" "0.70.0"
write_dummy_frps "$WORKDIR/frps-0.71.0-d" "0.71.0"
cp "$D/usr/local/bin/frps" "$WORKDIR/case-d.frps.before"
D_SHA_BEFORE="$(file_sha "$D/usr/local/bin/frps")"
if env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$D" \
  FRP_UPDATE_ROOT="$D" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.71.0-d" \
  FRP_UPDATE_HOOK_CHECKSUM_FAIL=1 \
  "$UPDATE" >"$WORKDIR/case-d.out" 2>"$WORKDIR/case-d.err"; then
  fail "CASE D should fail"
fi
assert_no_leak "$WORKDIR/case-d.out" "test-update-token-do-not-use"
bytes_equal "$WORKDIR/case-d.frps.before" "$D/usr/local/bin/frps" || fail "CASE D binary changed"
[[ "$(file_sha "$D/usr/local/bin/frps")" == "$D_SHA_BEFORE" ]] || fail "CASE D checksum of live binary"
grep -q "SHA256 checksum mismatch" "$WORKDIR/case-d.err" || fail "CASE D mismatch message"
pass "CASE D checksum failure"

# Direct checksum helper
echo dummy-archive >"$WORKDIR/archive.bin"
if frp_verify_sha256 "0000000000000000000000000000000000000000000000000000000000000000" "$WORKDIR/archive.bin" >/dev/null 2>&1; then
  fail "CASE D helper should reject a bad checksum"
fi
GOOD_SHA="$(file_sha "$WORKDIR/archive.bin")"
frp_verify_sha256 "$GOOD_SHA" "$WORKDIR/archive.bin" >/dev/null
pass "CASE D checksum helper"

# --- CASE E: config validation failure ---
E="$WORKDIR/case-e"
setup_tree "$E" "0.70.0"
write_dummy_frps "$WORKDIR/frps-0.71.0-e" "0.71.0" 1
cp "$E/usr/local/bin/frps" "$WORKDIR/case-e.frps.before"
if env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$E" \
  FRP_UPDATE_ROOT="$E" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.71.0-e" \
  FRP_UPDATE_HOOK_VERIFY_FAIL=1 \
  "$UPDATE" >"$WORKDIR/case-e.out" 2>"$WORKDIR/case-e.err"; then
  fail "CASE E should fail"
fi
bytes_equal "$WORKDIR/case-e.frps.before" "$E/usr/local/bin/frps" || fail "CASE E binary activated"
[[ "$(frp_parse_binary_version "$E/usr/local/bin/frps")" == "0.70.0" ]] || fail "CASE E old version"
pass "CASE E config validation failure"

# --- CASE F / G: health failure rolls back ---
F="$WORKDIR/case-f"
setup_tree "$F" "0.70.0"
write_dummy_frps "$WORKDIR/frps-0.71.0-f" "0.71.0"
cp "$F/usr/local/bin/frps" "$WORKDIR/case-f.frps.before"
cp "$F/etc/frp/server_token" "$WORKDIR/case-f.token.before"
cp "$F/var/lib/drlink/registry.json" "$WORKDIR/case-f.registry.before"
F_RC=0
env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$F" \
  FRP_UPDATE_ROOT="$F" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.71.0-f" \
  FRP_UPDATE_HOOK_HEALTH_FAIL_VERSION=0.71.0 \
  "$UPDATE" >"$WORKDIR/case-f.out" 2>"$WORKDIR/case-f.err" || F_RC=$?
[[ "$F_RC" -eq 1 ]] || fail "CASE F exit code wanted 1 got $F_RC"
grep -q "Rollback completed successfully" "$WORKDIR/case-f.out" || fail "CASE F rollback message"
grep -q "Restored FRP : 0.70.0" "$WORKDIR/case-f.out" || fail "CASE F restored version"
[[ "$(frp_parse_binary_version "$F/usr/local/bin/frps")" == "0.70.0" ]] || fail "CASE F binary not restored"
bytes_equal "$WORKDIR/case-f.token.before" "$F/etc/frp/server_token" || fail "CASE F token changed"
bytes_equal "$WORKDIR/case-f.registry.before" "$F/var/lib/drlink/registry.json" || fail "CASE F registry changed"
assert_mode "$F/usr/local/bin/frps" "0o755"
BACKUP_FRPS="$(python3 - "$F/var/lib/drlink/backups" <<'PY'
from pathlib import Path
import sys
matches=list(Path(sys.argv[1]).rglob("frps"))
print(str(matches[0]) if matches else "")
PY
)"
[[ -n "$BACKUP_FRPS" ]] || fail "CASE G backup binary missing"
assert_mode "$BACKUP_FRPS" "0o755"
BACKUP_CFG="$(python3 - "$F/var/lib/drlink/backups" <<'PY'
from pathlib import Path
import sys
matches=list(Path(sys.argv[1]).rglob("frps.toml"))
print(str(matches[0]) if matches else "")
PY
)"
[[ -n "$BACKUP_CFG" ]] || fail "CASE G backup config missing"
assert_mode "$BACKUP_CFG" "0o600"
grep -q "restart drlink-server" "$F/var/lib/drlink/update-actions.log" || fail "CASE G restart not recorded"
pass "CASE F restart/health failure rollback"
pass "CASE G rollback safety"

# --- CASE J: installer rerun / source regression ---
grep -q 'migrate_token.py" ensure' "$ROOT/install-server.sh" || fail "CASE J missing token ensure"
grep -q 'init-registry' "$ROOT/install-server.sh" || fail "CASE J missing registry init"
grep -q 'frp_write_version_file "$(frp_server_fs /etc/drlink/version)"' "$ROOT/install-server.sh" || fail "CASE J missing version metadata"
grep -q 'frp-update' "$ROOT/install-server.sh" || fail "CASE J missing frp-update install"
grep -q 'lib/frp-common.sh' "$ROOT/install-server.sh" || fail "CASE J missing common lib"
grep -q "/Library/Application Support/drlink/lib/frp-common.sh" "$UPDATE" \
  || fail "CASE J missing macOS Application Support frp-common path"
grep -q "/Library/Application Support/drlink/lib/frp-client-common.sh" "$UPDATE" \
  || fail "CASE J missing macOS Application Support frp-client-common path"
grep -q 'TOKEN_PRESERVED' "$ROOT/install-server.sh" || fail "CASE J missing token preservation reporting"
if grep -Eiq 'token rotation|rotate.*token|openssl rand.*server_token' "$ROOT/install-server.sh"; then
  fail "CASE J installer appears to rotate tokens"
fi
if grep -qE 'sudo frp-release-client|/usr/local/sbin/frp-release-client[[:space:]]' "$ROOT/install-server.sh"; then
  fail "CASE J installer must not release client reservations"
fi
grep -q 'sha256sum -c' "$ROOT/install-server.sh" || fail "CASE J installer checksum verify missing"
grep -q 'verify -c' "$ROOT/install-server.sh" || fail "CASE J installer config verify missing"
pass "CASE J installer rerun source regression"

# --check dry run does not replace
CHK="$WORKDIR/case-check"
setup_tree "$CHK" "0.70.0"
cp "$CHK/usr/local/bin/frps" "$WORKDIR/case-check.frps.before"
run_update "$CHK" --check >"$WORKDIR/case-check.out"
grep -q "Update      : available" "$WORKDIR/case-check.out" || fail "--check available"
bytes_equal "$WORKDIR/case-check.frps.before" "$CHK/usr/local/bin/frps" || fail "--check modified binary"
pass "dry-run --check"

# Test hooks ignored without marker
if env FRP_UPDATE_TEST_HARNESS=1 FRP_UPDATE_HOOK_DOWNLOAD_FAIL=1 "$UPDATE" --help >/dev/null; then
  true
else
  fail "help should work without harness marker"
fi
pass "test hooks require harness marker"

# --- CASE K: conflicting Server+Agent identity is rejected without mutation ---
setup_dual_tree() {
  local tree="$1" installed_ver="${2:-0.70.0}"
  setup_tree "$tree" "$installed_ver"
  write_dummy_frpc "$tree/usr/local/bin/frpc" "$installed_ver"
  cat >"$tree/etc/frp/frpc.toml" <<'EOF'
serverAddr = "203.0.113.10"
serverPort = 443
auth.method = "token"
auth.token = "test-update-token-do-not-use"
EOF
  chmod 600 "$tree/etc/frp/frpc.toml"
  cat >"$tree/etc/frp/client-state.json" <<'EOF'
{"machine_id":"machine-dual","hostname":"dual-host","services":{}}
EOF
  chmod 600 "$tree/etc/frp/client-state.json"
}

K="$WORKDIR/case-k"
setup_dual_tree "$K" "0.70.0"
cp -a "$K" "$WORKDIR/case-k.before"
for args in "--check" "--check --role both" "--check --role server"; do
  log="$WORKDIR/case-k-$(printf '%s' "$args" | tr ' ' '-').out"
  if run_update "$K" $args >"$log" 2>&1; then
    fail "dual-role updater accepted: $args"
  fi
  if [[ "$args" == *"--role both"* ]]; then
    grep -q 'invalid --role value' "$log" || fail "both role override was not explicitly refused"
  else
    grep -q 'identity state conflicts' "$log" || fail "dual identity was not explicitly refused"
  fi
done
if grep -Eiq 'both|dual' "$UPDATE"; then
  fail "FRP updater retains coexistence dispatch"
fi
python3 - "$K" "$WORKDIR/case-k.before" <<'PY'
import hashlib, sys
from pathlib import Path
def tree(root):
    root = Path(root)
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file()}
if tree(sys.argv[1]) != tree(sys.argv[2]):
    raise SystemExit(1)
PY
pass "CASE K conflicting role update rejected without mutation"

# --- CASE L: FRP update joins the shared Server/Agent host-role lock ---
L="$WORKDIR/case-l"
setup_tree "$L" "0.70.0"
L_AGENT="$WORKDIR/case-l-agent"
mkdir -p "$L_AGENT/usr/local/bin" "$L_AGENT/etc/frp"
write_dummy_frpc "$L_AGENT/usr/local/bin/frpc" "0.70.0"
cat >"$L_AGENT/etc/frp/frpc.toml" <<'EOF'
serverAddr = "203.0.113.10"
serverPort = 443
auth.method = "token"
auth.token = "fixture-only"
EOF
printf '{"machine_id":"agent-lock-fixture","hostname":"agent-lock-fixture","services":{}}\n' \
  >"$L_AGENT/etc/frp/client-state.json"
FRP_ROLE_TEST_ROOT="$L" frp_detect_host_role
[[ "$FRP_HOST_ROLE" == server ]] || fail "CASE L Server fixture role is invalid"
FRP_ROLE_TEST_ROOT="$L_AGENT" frp_detect_host_role
[[ "$FRP_HOST_ROLE" == client || "$FRP_HOST_ROLE" == partial_client ]] ||
  fail "CASE L Agent fixture role is invalid"
ROLE_LOCK="$WORKDIR/shared-host-role.lock"
ROLE_LOCK_READY="$WORKDIR/shared-host-role.ready"
(
  exec 9>>"$ROLE_LOCK"
  flock -n 9
  chmod 600 "$ROLE_LOCK"
  : >"$ROLE_LOCK_READY"
  sleep 2
) &
role_lock_holder=$!
for attempt in $(seq 1 100); do
  [[ -f "$ROLE_LOCK_READY" ]] && break
  sleep 0.02
done
[[ -f "$ROLE_LOCK_READY" ]] || fail "shared host-role lock holder did not start"
for update_tree in "$L" "$L_AGENT"; do
  L_OUT="$WORKDIR/case-l-$(basename "$update_tree").out"
  if env \
    FRP_UPDATE_TEST_HARNESS=1 \
    FRP_UPDATE_TEST_MARKER="$MARKER" \
    FRP_DEPLOY_TEST_ROOT="$update_tree" \
    FRP_CLIENT_TEST_ROOT="$update_tree" \
    FRP_UPDATE_ROOT="$update_tree" \
    FRP_UPDATE_HOOK_SKIP_SYSTEMD=0 \
    DRLINK_HOST_ROLE_LOCK_FILE="$ROLE_LOCK" \
    "$UPDATE" --check >"$L_OUT" 2>&1; then
    wait "$role_lock_holder"
    fail "FRP update bypassed a concurrent shared host-role operation for $update_tree"
  fi
  grep -Eq 'another Server or Agent .* already running' "$L_OUT" || {
    cat "$L_OUT" >&2
    fail "FRP update did not report the shared host-role lock conflict for $update_tree"
  }
done
wait "$role_lock_holder"
python3 - "$ROLE_LOCK" <<'PY'
import os, stat, sys
mode = stat.S_IMODE(os.stat(sys.argv[1]).st_mode)
assert mode == 0o600, oct(mode)
PY
# Exercise the shared installer lock's portable mkdir fallback even on Linux,
# where flock is available, using the updater's ordinary test-harness hook.
ROLE_DIR_LOCK="${ROLE_LOCK}.dir"
mkdir "$ROLE_DIR_LOCK"
printf '%s\n' "$$" >"$ROLE_DIR_LOCK/pid"
if env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$L" \
  FRP_CLIENT_TEST_ROOT="$L" \
  FRP_UPDATE_ROOT="$L" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_HOOK_FORCE_DIRECTORY_LOCK=1 \
  DRLINK_HOST_ROLE_LOCK_FILE="$ROLE_LOCK" \
  "$UPDATE" --check >"$WORKDIR/case-l-directory-lock.out" 2>&1; then
  fail "FRP update bypassed the portable shared host-role directory lock"
fi
grep -q 'shared host-role directory lock exists' "$WORKDIR/case-l-directory-lock.out" || {
  cat "$WORKDIR/case-l-directory-lock.out" >&2
  fail "FRP update did not report portable shared lock contention"
}
rm -rf "$ROLE_DIR_LOCK"
mkdir "$ROLE_DIR_LOCK"
printf '99999999\n' >"$ROLE_DIR_LOCK/pid"
if env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$L" \
  FRP_CLIENT_TEST_ROOT="$L" \
  FRP_UPDATE_ROOT="$L" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_HOOK_FORCE_DIRECTORY_LOCK=1 \
  DRLINK_HOST_ROLE_LOCK_FILE="$ROLE_LOCK" \
  "$UPDATE" --check >"$WORKDIR/case-l-stale-lock.out" 2>&1; then
  fail "FRP update removed a stale portable role lock without operator review"
fi
grep -q 'shared host-role directory lock exists' "$WORKDIR/case-l-stale-lock.out" || {
  cat "$WORKDIR/case-l-stale-lock.out" >&2
  fail "FRP update did not explain fail-closed stale lock handling"
}
[[ -d "$ROLE_DIR_LOCK" && "$(cat "$ROLE_DIR_LOCK/pid")" == 99999999 ]] ||
  fail "FRP update modified the stale directory lock"
rm -rf "$ROLE_DIR_LOCK"

# Run the Server's actual no-flock helper in another process while the updater
# attempts the same portable lock protocol.
SERVER_LOCK_READY="$WORKDIR/case-l-server-lock.ready"
(
  unset FRP_SERVER_TEST_ROOT
  export FRP_SERVER_SOURCED=1
  export DRLINK_HOST_ROLE_LOCK_FILE="$ROLE_LOCK"
  . "$ROOT/install-server.sh"
  frp_server_test_mode() { return 1; }
  command() {
    if [[ "${1:-}" == "-v" && "${2:-}" == "flock" ]]; then return 1; fi
    builtin command "$@"
  }
  frp_acquire_server_lock || exit 1
  : >"$SERVER_LOCK_READY"
  sleep 2
  frp_release_server_lock
) &
SERVER_LOCK_HOLDER=$!
for attempt in $(seq 1 100); do
  [[ -f "$SERVER_LOCK_READY" ]] && break
  sleep 0.05
done
[[ -f "$SERVER_LOCK_READY" ]] || {
  kill "$SERVER_LOCK_HOLDER" 2>/dev/null || true
  wait "$SERVER_LOCK_HOLDER" 2>/dev/null || true
  fail "Server portable shared-lock holder did not start"
}
if env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$L" \
  FRP_CLIENT_TEST_ROOT="$L" \
  FRP_UPDATE_ROOT="$L" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_HOOK_FORCE_DIRECTORY_LOCK=1 \
  DRLINK_HOST_ROLE_LOCK_FILE="$ROLE_LOCK" \
  "$UPDATE" --check >"$WORKDIR/case-l-server-lock.out" 2>&1; then
  kill "$SERVER_LOCK_HOLDER" 2>/dev/null || true
  wait "$SERVER_LOCK_HOLDER" 2>/dev/null || true
  fail "FRP updater bypassed the Server process portable shared lock"
fi
grep -qF 'shared host-role directory lock exists' "$WORKDIR/case-l-server-lock.out" || {
  cat "$WORKDIR/case-l-server-lock.out" >&2
  kill "$SERVER_LOCK_HOLDER" 2>/dev/null || true
  wait "$SERVER_LOCK_HOLDER" 2>/dev/null || true
  fail "FRP updater did not report Server portable lock contention"
}
wait "$SERVER_LOCK_HOLDER"
pass "CASE L FRP update joins shared host-role lock"

# --- CASE M: Agent updater never switches to the Server lifecycle lock based
# solely on stale opposite-role FRP binary/config artifacts.
M="$WORKDIR/case-m"
cp -a "$L_AGENT" "$M"
write_dummy_frps "$M/usr/local/bin/frps" "0.70.0"
printf 'bindPort = 7000\n' >"$M/etc/frp/frps.toml"
FRP_ROLE_TEST_ROOT="$M" frp_detect_host_role
[[ "$FRP_HOST_ROLE" == client || "$FRP_HOST_ROLE" == partial_client ]] ||
  fail "CASE M stale Server artifacts changed the detected Agent role: $FRP_HOST_ROLE"
CLIENT_LOCK="$M/etc/frp/client-manage.lock"
CLIENT_LOCK_READY="$WORKDIR/case-m-agent-lock.ready"
(
  exec 9>>"$CLIENT_LOCK"
  flock -n 9
  : >"$CLIENT_LOCK_READY"
  sleep 2
) &
client_lock_holder=$!
for attempt in $(seq 1 100); do
  [[ -f "$CLIENT_LOCK_READY" ]] && break
  sleep 0.02
done
[[ -f "$CLIENT_LOCK_READY" ]] || fail "Agent lifecycle lock holder did not start"
if run_update "$M" --check >"$WORKDIR/case-m.out" 2>&1; then
  wait "$client_lock_holder"
  fail "CASE M Agent updater bypassed the Agent lock due to stale Server artifacts"
fi
grep -q 'another Data Relay Link Agent management operation is already running' \
  "$WORKDIR/case-m.out" || {
  cat "$WORKDIR/case-m.out" >&2
  wait "$client_lock_holder"
  fail "CASE M Agent updater did not use its role-specific lifecycle lock"
}
wait "$client_lock_holder"
pass "CASE M Agent update stays on Agent lifecycle lock"

echo
echo "UPDATE_REGRESSION_TESTS=PASS"
echo "TOKEN_PRESERVED=PASS"
echo "REGISTRY_PRESERVED=PASS"

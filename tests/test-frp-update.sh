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
FRP_VERSION=0.72.1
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

# Even same-version/no-op and --check paths must reject an unknown journal.
J="$WORKDIR/journal-schema"
setup_tree "$J" "0.72.1"
journal="$J/var/lib/drlink/server-update-pending.json"
printf '{"schema_version":99,"operation":"frp-update","phase":"commit"}\n' >"$journal"
journal_before="$(file_sha "$journal")"
binary_before="$(file_sha "$J/usr/local/bin/frps")"
for args in check apply; do
  argv=()
  [[ "$args" != check ]] || argv+=(--check)
  if run_update "$J" "${argv[@]}" >"$WORKDIR/journal-$args.out" 2>&1; then
    fail "unknown journal accepted by engine updater"
  fi
  grep -q 'JOURNAL_SCHEMA_UNSUPPORTED' "$WORKDIR/journal-$args.out" || fail "unknown journal guidance"
  [[ "$(file_sha "$journal")" == "$journal_before" ]] || fail "unknown journal overwritten"
  [[ "$(file_sha "$J/usr/local/bin/frps")" == "$binary_before" ]] || fail "engine changed with unknown journal"
done
pass "ENGINE_UPDATE_JOURNAL_PREFLIGHT"

# --- PKG-0e / PKG-4: Server FRP upgrades consume the qualified local package ---
LOCAL_PKG="$WORKDIR/local-frp-package"
setup_tree "$LOCAL_PKG" "0.70.0"
mkdir -p "$LOCAL_PKG/usr/local/share/drlink/artifacts/frp/0.72.1" \
  "$WORKDIR/local-frp-archive" "$WORKDIR/no-github-bin"
write_dummy_frps "$WORKDIR/local-frp-archive/frps" "0.72.1"
write_dummy_frpc "$WORKDIR/local-frp-archive/frpc" "0.72.1"
tar -czf "$LOCAL_PKG/usr/local/share/drlink/artifacts/frp/0.72.1/frp_0.72.1_linux_amd64.tar.gz" \
  -C "$WORKDIR/local-frp-archive" frps frpc
LOCAL_FRP_SHA="$(file_sha "$LOCAL_PKG/usr/local/share/drlink/artifacts/frp/0.72.1/frp_0.72.1_linux_amd64.tar.gz")"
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
  fail "Server Relay Engine update did not use the qualified local package"
fi
[[ ! -e "$WORKDIR/local-frp-curl.log" ]] || fail "Server Relay Engine update contacted an upstream download"
[[ "$("$LOCAL_PKG/usr/local/bin/frps" --version)" == *"0.72.1"* ]] || fail "Server Relay Engine (FRP) package was not installed"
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
  fail "Server Relay Engine update succeeded without a qualified artifact"
fi
grep -q 'refusing upstream download' "$NO_PKG_OUT" || fail "missing fail-closed diagnostic"
[[ ! -e "$WORKDIR/no-qualified-curl.log" ]] || fail "unqualified Server update contacted upstream"
[[ "$("$NO_PKG/usr/local/bin/frps" --version)" == *"0.70.0"* ]] || fail "fail-closed update changed installed FRP"
pass "SERVER_FRP_UPDATE_FAILS_CLOSED_WITHOUT_QUALIFIED_PACKAGE"

# --- PKG-4: Agent FRP upgrades use the enrolled paired Server's HTTPS artifact ---
PAIRED="$WORKDIR/paired-server-client"
setup_tree "$PAIRED" "0.70.0"
rm -f "$PAIRED/usr/local/bin/frps" "$PAIRED/etc/frp/server_token"   "$PAIRED/etc/frp/frps.toml" "$PAIRED/etc/drlink/config.json"   "$PAIRED/var/lib/drlink/registry.json"
mkdir -p "$PAIRED/usr/local/share/drlink/artifacts/frp/0.72.1" \
  "$PAIRED/usr/local/bin" "$PAIRED/etc/frp" "$WORKDIR/paired-archive" "$WORKDIR/paired-curl-bin"
write_dummy_frpc "$PAIRED/usr/local/bin/frpc" "0.70.0"
printf 'server-ca-fixture\n' >"$PAIRED/etc/drlink/allocator-ca.crt"
write_dummy_frpc "$WORKDIR/paired-archive/frpc" "0.72.1"
write_dummy_frps "$WORKDIR/paired-archive/frps" "0.72.1"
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
  FRP_SHA256_AMD64="$PAIRED_SHA" \
  FRP_UPDATE_TEST_SUMS_PATH="frp/0.72.1/frp_0.72.1_linux_amd64.tar.gz" \
  PATH="$WORKDIR/paired-curl-bin:$PATH" \
  "$UPDATE" --role client >"$WORKDIR/paired-client-update.out" 2>&1; then
  cat "$WORKDIR/paired-client-update.out" >&2
  fail "Agent Relay Engine update failed using paired Server artifact"
fi
[[ "$("$PAIRED/usr/local/bin/frpc" --version)" == *"0.72.1"* ]] || fail "paired Server Relay Engine (FRP) artifact was not installed on Agent"
grep -q '^https://paired.example.test:6002/artifacts/SHA256SUMS$' "$PAIRED_LOG" || fail "Agent did not resolve paired Server public port"
grep -q '^https://paired.example.test:6002/artifacts/frp/0.72.1/frp_0.72.1_linux_amd64.tar.gz$' "$PAIRED_LOG" || fail "Agent did not fetch paired Server Relay Engine (FRP) artifact"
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
# A Server that publishes another package with a matching checksum list is refused.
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
  FRP_UPDATE_TEST_SUMS_PATH="frp/0.72.1/frp_0.72.1_linux_amd64.tar.gz" \
  PATH="$WORKDIR/paired-curl-bin:$PATH" \
  "$UPDATE" --role client >"$WORKDIR/paired-other-update.out" 2>&1; then
  fail "a package other than the tested one was installed from the paired Server"
fi
grep -q 'FAILURE_CLASS=INTEGRITY_FAILED' "$WORKDIR/paired-other-update.out" || fail "other package: failure class"
[[ "$("$PAIRED_TCP/usr/local/bin/frpc" --version)" == *"0.70.0"* ]] || fail "other package: the installed program changed"
pass "AGENT_FRP_UPDATE_REFUSES_A_PACKAGE_THAT_IS_NOT_THE_TESTED_ONE"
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
  FRP_SHA256_AMD64="$PAIRED_SHA" \
  FRP_UPDATE_TEST_SUMS_PATH="frp/0.72.1/frp_0.72.1_linux_amd64.tar.gz" \
  PATH="$WORKDIR/paired-curl-bin:$PATH" \
  "$UPDATE" --role client >"$WORKDIR/paired-tcp-update.out" 2>&1; then
  :
else
  cat "$WORKDIR/paired-tcp-update.out" >&2
  fail "Direct/TCP Agent update failed using its explicit allocator HTTPS origin"
fi
[[ "$("$PAIRED_TCP/usr/local/bin/frpc" --version)" == *"0.72.1"* ]] || fail "Direct/TCP paired Server package was not installed"
grep -q '^https://paired.example.test:6099/artifacts/SHA256SUMS$' "$PAIRED_TCP_LOG" || fail "Direct/TCP update did not retain allocator HTTPS port"
grep -q '^https://paired.example.test:6099/artifacts/frp/0.72.1/frp_0.72.1_linux_amd64.tar.gz$' "$PAIRED_TCP_LOG" || fail "Direct/TCP update did not fetch paired Server Relay Engine (FRP) artifact"
pass "DIRECT_TCP_AGENT_UPDATE_RETAINS_ALLOCATOR_HTTPS_ORIGIN"

# --- CASE A: already current ---
A="$WORKDIR/case-a"
setup_tree "$A" "0.72.1"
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
write_dummy_frps "$WORKDIR/frps-0.72.1" "0.72.1"
cp "$B/etc/frp/server_token" "$WORKDIR/case-b.token.before"
cp "$B/var/lib/drlink/registry.json" "$WORKDIR/case-b.registry.before"
B_OUT="$WORKDIR/case-b.out"
if ! env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$B" \
  FRP_UPDATE_ROOT="$B" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.72.1" \
  "$UPDATE" >"$B_OUT"; then
  fail "CASE B update failed"
fi
assert_no_leak "$B_OUT" "test-update-token-do-not-use"
grep -q "Relay Engine update completed successfully" "$B_OUT" || fail "CASE B success message"
grep -q "TOKEN_PRESERVED=PASS" "$B_OUT" || fail "CASE B TOKEN_PRESERVED"
# The engine update never touches the inventory, and registry.json is not the one in use: it claims nothing about it.
! grep -q "REGISTRY_PRESERVED" "$B_OUT" || fail "CASE B claims an unchecked REGISTRY_PRESERVED"
[[ "$(frp_parse_binary_version "$B/usr/local/bin/frps")" == "0.72.1" ]] || fail "CASE B installed version"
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
write_dummy_frps "$WORKDIR/frps-0.72.1-d" "0.72.1"
cp "$D/usr/local/bin/frps" "$WORKDIR/case-d.frps.before"
D_SHA_BEFORE="$(file_sha "$D/usr/local/bin/frps")"
if env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$D" \
  FRP_UPDATE_ROOT="$D" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.72.1-d" \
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
write_dummy_frps "$WORKDIR/frps-0.72.1-e" "0.72.1" 1
cp "$E/usr/local/bin/frps" "$WORKDIR/case-e.frps.before"
if env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$E" \
  FRP_UPDATE_ROOT="$E" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.72.1-e" \
  "$UPDATE" >"$WORKDIR/case-e.out" 2>"$WORKDIR/case-e.err"; then
  fail "CASE E should fail"
fi
grep -q 'configuration is not valid for the target Relay Engine (FRP) version' "$WORKDIR/case-e.err" || fail "CASE E reason"
grep -q 'FAILURE_CLASS=STAGING_FAILED' "$WORKDIR/case-e.out" "$WORKDIR/case-e.err" || fail "CASE E failure class"
bytes_equal "$WORKDIR/case-e.frps.before" "$E/usr/local/bin/frps" || fail "CASE E binary activated"
[[ "$(frp_parse_binary_version "$E/usr/local/bin/frps")" == "0.70.0" ]] || fail "CASE E old version"
pass "CASE E config validation failure"

# --- CASE F / G: health failure rolls back ---
F="$WORKDIR/case-f"
setup_tree "$F" "0.70.0"
write_dummy_frps "$WORKDIR/frps-0.72.1-f" "0.72.1"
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
  FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.72.1-f" \
  FRP_UPDATE_HOOK_HEALTH_FAIL_VERSION=0.72.1 \
  "$UPDATE" >"$WORKDIR/case-f.out" 2>"$WORKDIR/case-f.err" || F_RC=$?
[[ "$F_RC" -eq 1 ]] || fail "CASE F exit code wanted 1 got $F_RC"
grep -q "Rollback completed successfully" "$WORKDIR/case-f.out" || fail "CASE F rollback message"
grep -q "Restored Relay Engine : 0.70.0" "$WORKDIR/case-f.out" || fail "CASE F restored version"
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

# A failed rollback must retain the original commit receipt and snapshot.
RB="$WORKDIR/rollback-failure-marker"
setup_tree "$RB" "0.70.0"
RB_RC=0
FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.72.1-f" \
FRP_UPDATE_HOOK_HEALTH_FAIL_VERSION=0.72.1 \
FRP_UPDATE_HOOK_ROLLBACK_RESTART_FAIL=1 \
  run_update "$RB" >"$WORKDIR/rollback-failure.out" 2>&1 || RB_RC=$?
[[ "$RB_RC" -eq 2 ]] || fail "failed rollback exit"
python3 - "$RB/var/lib/drlink/server-update-pending.json" <<'PYTEST'
import json, sys
from pathlib import Path
record = json.loads(Path(sys.argv[1]).read_text())
assert record["operation"] == "frp-update"
assert record["phase"] == "commit"
assert record["mutation_started"] is True
assert (Path(record["snapshot_path"]) / "frps").is_file()
PYTEST
pass "ENGINE_FAILED_ROLLBACK_RETAINS_JOURNAL"

# Recovery must be explicit and cannot overwrite an unrelated transaction.
JOURNAL="$RB/var/lib/drlink/server-update-pending.json"
cp "$JOURNAL" "$WORKDIR/recovery-journal.before"
if run_update "$RB" --check >"$WORKDIR/recovery-check.out" 2>&1; then
  fail "pending engine check incorrectly reports normal availability"
fi
cmp "$JOURNAL" "$WORKDIR/recovery-journal.before"
# Pretend the candidate binary survived but restart/health was never confirmed.
cp "$WORKDIR/frps-0.72.1-f" "$RB/usr/local/bin/frps"
BACKUP="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["snapshot_path"])' "$JOURNAL")"
cp "$BACKUP/frps" "$WORKDIR/recovery-engine.before"
printf '\n# tampered\n' >>"$BACKUP/frps"
if run_update "$RB" >"$WORKDIR/recovery-tamper.out" 2>&1; then
  fail "tampered backup or same-version pending journal accepted"
fi
cmp "$JOURNAL" "$WORKDIR/recovery-journal.before"
[[ "$(frp_parse_binary_version "$RB/usr/local/bin/frps")" == 0.72.1 ]]
cp "$WORKDIR/recovery-engine.before" "$BACKUP/frps"
run_update "$RB" >"$WORKDIR/recovery-retry.out" 2>&1 || fail "verified explicit engine recovery"
grep -q 'ENGINE_RECOVERY=PASS' "$WORKDIR/recovery-retry.out" || fail "missing recovery result"
[[ "$(frp_parse_binary_version "$RB/usr/local/bin/frps")" == 0.70.0 ]]
[[ ! -e "$JOURNAL" ]]
pass "ENGINE_EXPLICIT_RECOVERY_VERIFIES_BACKUP"

# Cross-operation and legacy receipts stay byte-identical; an uncommitted
# stage can be cleared without downloading or replacing any engine.
ST="$WORKDIR/engine-stage"
setup_tree "$ST" "0.70.0"
ST_MARKER="$ST/var/lib/drlink/server-update-pending.json"
for record in '{"schema_version":2,"operation":"project-update","phase":"commit"}' '{"operation":"frp-update","phase":"commit"}'; do
  printf '%s\n' "$record" >"$ST_MARKER"
  cp "$ST_MARKER" "$WORKDIR/stage-before"
  if run_update "$ST" >"$WORKDIR/cross-operation.out" 2>&1; then fail "unresolved transaction accepted"; fi
  cmp "$ST_MARKER" "$WORKDIR/stage-before"
done
printf '%s\n' '{"schema_version":2,"operation":"frp-update","phase":"stage","mutation_started":false,"engine_role":"server","previous_version":"0.70.0","candidate_version":"0.72.1"}' >"$ST_MARKER"
chmod 0600 "$ST_MARKER"
FRP_UPDATE_HOOK_DOWNLOAD_FAIL=1 run_update "$ST" >"$WORKDIR/stage-recovery.out" 2>&1 || { cat "$WORKDIR/stage-recovery.out" >&2; fail "uncommitted stage recovery"; }
grep -q 'ENGINE_RECOVERY=PASS' "$WORKDIR/stage-recovery.out"
[[ ! -e "$ST_MARKER" ]]
[[ "$(frp_parse_binary_version "$ST/usr/local/bin/frps")" == 0.70.0 ]]
pass "ENGINE_STAGE_AND_CROSS_OPERATION_RECOVERY"

# Server and Agent share this backup root; retention must preserve any
# pending receipt even if its snapshot is the oldest directory.
RET="$WORKDIR/retention"
setup_tree "$RET" "0.70.0"
RET_BASE="$RET/var/lib/drlink/backups"
mkdir -p "$RET_BASE/000-pending" "$RET_BASE/001-current" "$RET_BASE/002-new" "$RET_BASE/003-new"
RET_MARKER="$RET/var/lib/drlink/client-update-pending.json"
printf '{"schema_version":2,"operation":"client-frp-update","phase":"commit","snapshot_path":"%s"}\n' "$RET_BASE/000-pending" >"$RET_MARKER"
FRP_UPDATE_ROOT="$RET" frp_prune_backup_dirs "$RET_BASE" 2 "$RET_BASE/001-current"
[[ -d "$RET_BASE/000-pending" && -d "$RET_BASE/001-current" ]] || fail "retention removed referenced/current snapshot"
[[ ! -d "$RET_BASE/002-new" && ! -d "$RET_BASE/003-new" ]] || fail "retention count"
mkdir "$RET_BASE/003-new"
printf '%s\n' '{"schema_version":99,"operation":"client-frp-update","phase":"commit"}' >"$RET_MARKER"
FRP_UPDATE_ROOT="$RET" frp_prune_backup_dirs "$RET_BASE" 1
[[ -d "$RET_BASE/000-pending" && -d "$RET_BASE/001-current" && -d "$RET_BASE/003-new" ]] || fail "unknown receipt allowed retention deletion"
pass "BACKUP_RETENTION_PRESERVES_PENDING_RECEIPTS"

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

# Test hooks are ignored without the marker file that this test writes.
printf 'something else' >"$WORKDIR/other.marker"
for other in "" "$WORKDIR/missing.marker" "$WORKDIR/other.marker"; do
  if FRP_UPDATE_TEST_HARNESS=1 FRP_UPDATE_TEST_MARKER="$other" frp_test_harness_enabled; then
    fail "test harness enabled by marker '$other'"
  fi
done
FRP_UPDATE_TEST_HARNESS=1 FRP_UPDATE_TEST_MARKER="$MARKER" frp_test_harness_enabled || fail "test harness marker refused"
# Root would update this very machine here: without the harness the test root is ignored as well.
if [[ ${EUID} -ne 0 ]]; then
  HOOKED="$WORKDIR/hooks-without-marker"
  setup_tree "$HOOKED" "0.70.0"
  if env FRP_UPDATE_TEST_HARNESS=1 FRP_DEPLOY_TEST_ROOT="$HOOKED" FRP_UPDATE_ROOT="$HOOKED" \
    FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.72.1-d" \
    "$UPDATE" >"$WORKDIR/hooks.out" 2>&1; then
    fail "an update without marker used the test hooks"
  fi
  grep -q 'run with sudo' "$WORKDIR/hooks.out" || { cat "$WORKDIR/hooks.out" >&2; fail "an update without marker used the test root"; }
  [[ "$(frp_parse_binary_version "$HOOKED/usr/local/bin/frps")" == 0.70.0 ]] || fail "an update without marker replaced the engine"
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

# Single-role engine updates serialize with their own role authority: the
# Agent management lock and engine-worker barrier on an Agent, and the Server
# lifecycle lock on a Server.
setup_agent_engine_tree() {
  local tree="$1" installed_ver="${2:-0.70.0}"
  setup_dual_tree "$tree" "$installed_ver"
  rm -f "$tree/usr/local/bin/frps" "$tree/etc/frp/server_token" "$tree/etc/frp/frps.toml" \
    "$tree/etc/drlink/config.json" "$tree/var/lib/drlink/registry.json"
}
write_dummy_frps "$WORKDIR/frps-0.72.1-single" "0.72.1"
write_dummy_frpc "$WORKDIR/frpc-0.72.1-single" "0.72.1"
LOCKTREE="$WORKDIR/agent-role-locks"
setup_agent_engine_tree "$LOCKTREE" "0.70.0"
SERVER_LOCKTREE="$WORKDIR/server-role-locks"
setup_tree "$SERVER_LOCKTREE" "0.70.0"
if command -v flock >/dev/null 2>&1; then
  exec {HOLD_FD}>>"$LOCKTREE/etc/frp/client-manage.lock"
  flock -n "$HOLD_FD"
  if run_update "$LOCKTREE" --role client --check >"$WORKDIR/engine-lock.out" 2>&1; then
    fail "Agent engine update bypassed client lock"
  fi
  grep -q 'another Data Relay Link Agent management operation' "$WORKDIR/engine-lock.out" || fail "client lock guidance"
  flock -u "$HOLD_FD"
  exec {HOLD_FD}>&-
  exec {HOLD_FD}>>"$SERVER_LOCKTREE/var/lib/drlink/server-lifecycle.lock"
  flock -n "$HOLD_FD"
  if run_update "$SERVER_LOCKTREE" --role server --check >"$WORKDIR/engine-lock.out" 2>&1; then
    fail "Server engine update bypassed server lock"
  fi
  grep -q 'another server lifecycle operation' "$WORKDIR/engine-lock.out" || fail "server lock guidance"
  flock -u "$HOLD_FD"
  exec {HOLD_FD}>&-
  pass "ROLE_ENGINE_LOCK_SERIALIZATION"
  # The background worker uses a separate stable software-upgrade barrier.
  # A binary update/recovery must also exclude that worker before snapshots.
  exec {HOLD_FD}>>"$LOCKTREE/etc/frp/client-software-upgrade.lock"
  flock -n "$HOLD_FD"
  if run_update "$LOCKTREE" --role client --check >"$WORKDIR/engine-worker-lock.out" 2>&1; then
    fail "Agent engine update bypassed lifecycle worker barrier"
  fi
  grep -q 'Agent lifecycle reconciliation is running' "$WORKDIR/engine-worker-lock.out" || fail "worker lock guidance"
  flock -u "$HOLD_FD"
  exec {HOLD_FD}>&-
  pass "ENGINE_LIFECYCLE_WORKER_BARRIER"
fi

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
  fail "Relay Engine updater retains coexistence dispatch"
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
  # Held until both updates have been refused, however long they take to start.
  for _ in $(seq 1 6000); do
    [[ ! -f "$ROLE_LOCK_READY" ]] && break
    sleep 0.05
  done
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
    rm -f "$ROLE_LOCK_READY"; wait "$role_lock_holder"
    fail "Relay Engine update bypassed a concurrent shared host-role operation for $update_tree"
  fi
  grep -Eq 'another Server or Agent .* already running' "$L_OUT" || {
    cat "$L_OUT" >&2
    fail "Relay Engine update did not report the shared host-role lock conflict for $update_tree"
  }
done
rm -f "$ROLE_LOCK_READY"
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
  fail "Relay Engine update bypassed the portable shared host-role directory lock"
fi
grep -q 'another Server or Agent installation/update holds' "$WORKDIR/case-l-directory-lock.out" || {
  cat "$WORKDIR/case-l-directory-lock.out" >&2
  fail "Relay Engine update did not report portable shared lock contention"
}
rm -rf "$ROLE_DIR_LOCK"
# One of several installers gets the lock, a free one and that of a killed owner. Also with a mkdir that looks
# first and then takes a directory that appeared meanwhile for its own, as the one of Ubuntu 26.04 does.
mkdir "$WORKDIR/late-mkdir"
cat >"$WORKDIR/late-mkdir/mkdir" <<LATE
#!/usr/bin/env bash
for dir; do :; done
[[ ! -e "\$dir" ]] || exit 1
sleep 0.3
"$(command -v mkdir)" "\$@" 2>/dev/null || [[ -d "\$dir" ]]
LATE
chmod 755 "$WORKDIR/late-mkdir/mkdir"
winners="$WORKDIR/case-l-winners"
for state in free killed; do for mkdir_path in "" "$WORKDIR/late-mkdir:"; do
  if [[ "$state" == killed ]]; then
    mkdir "$ROLE_DIR_LOCK"
    printf '99999999\n' >"$ROLE_DIR_LOCK/pid"
  fi
  : >"$winners"
  waiting=()
  for n in 1 2 3 4 5 6; do
    PATH="$mkdir_path$PATH" ROLE_LOCK="$ROLE_LOCK" bash -c '
      . "$1/lib/frp-common.sh"
      frp_acquire_host_role_directory_lock "$ROLE_LOCK" 2>/dev/null || exit 0
      echo "$$" >>"$2"
      while [[ -f "$2" ]]; do sleep 0.05; done
      frp_release_host_role_directory_lock "$ROLE_LOCK"
    ' bash "$ROOT" "$winners" &
    waiting+=("$!")
  done
  # Until all but the winner have given up: how long that takes depends on the machine.
  for _ in $(seq 300); do
    [[ -s "$winners" && "$(jobs -rp | wc -l)" -le 1 ]] && break
    sleep 0.1
  done
  [[ "$(wc -l <"$winners")" -eq 1 && "$(cat "$winners")" == "$(cat "$ROLE_DIR_LOCK/pid")" ]] ||
    fail "the lock ($state, ${mkdir_path:-usual mkdir}) went to $(wc -l <"$winners") installers"
  rm -f "$winners"
  wait "${waiting[@]}"
  [[ ! -e "$ROLE_DIR_LOCK" && ! -e "$ROLE_DIR_LOCK.takeover" ]] || fail "the taken lock was not released"
done; done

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
  while [[ -f "$SERVER_LOCK_READY" ]]; do sleep 0.05; done  # held until the check is over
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
  fail "Relay Engine updater bypassed the Server process portable shared lock"
fi
grep -qF 'another Server or Agent installation/update holds' "$WORKDIR/case-l-server-lock.out" || {
  cat "$WORKDIR/case-l-server-lock.out" >&2
  kill "$SERVER_LOCK_HOLDER" 2>/dev/null || true
  wait "$SERVER_LOCK_HOLDER" 2>/dev/null || true
  fail "Relay Engine updater did not report Server portable lock contention"
}
rm -f "$SERVER_LOCK_READY"
wait "$SERVER_LOCK_HOLDER"
pass "CASE L Relay Engine update joins shared host-role lock"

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
  while [[ -f "$CLIENT_LOCK_READY" ]]; do sleep 0.05; done  # held until the check is over
) &
client_lock_holder=$!
for attempt in $(seq 1 100); do
  [[ -f "$CLIENT_LOCK_READY" ]] && break
  sleep 0.02
done
[[ -f "$CLIENT_LOCK_READY" ]] || fail "Agent lifecycle lock holder did not start"
if run_update "$M" --check >"$WORKDIR/case-m.out" 2>&1; then
  rm -f "$CLIENT_LOCK_READY"
  wait "$client_lock_holder"
  fail "CASE M Agent updater bypassed the Agent lock due to stale Server artifacts"
fi
grep -q 'another Data Relay Link Agent management operation is already running' \
  "$WORKDIR/case-m.out" || {
  cat "$WORKDIR/case-m.out" >&2
  rm -f "$CLIENT_LOCK_READY"
  wait "$client_lock_holder"
  fail "CASE M Agent updater did not use its role-specific lifecycle lock"
}
rm -f "$CLIENT_LOCK_READY"
wait "$client_lock_holder"
pass "CASE M Agent update stays on Agent lifecycle lock"

# Enrolled Agent repair uses only qualified Server-local FRP artifacts.
setup_client_tree() {
  local tree="$1"
  rm -rf "$tree"
  mkdir -p "$tree/usr/local/bin" "$tree/etc/frp" "$tree/etc/drlink" "$tree/var/lib/drlink"
  cat >"$tree/etc/frp/client-state.json" <<'EOF'
{"allocator_url":"https://allocator.example.test/enroll","frp_server":"203.0.113.10","frp_server_port":443,"machine_id":"machine-repair","hostname":"repair-host","schema_version":1,"services":{},"transport":"wss"}
EOF
  cat >"$tree/etc/frp/frpc.toml" <<'EOF'
serverAddr = "203.0.113.10"
serverPort = 443
auth.method = "token"
auth.token = "test-update-token-do-not-use"
transport.protocol = "websocket"
EOF
  printf 'test CA\n' >"$tree/etc/drlink/allocator-ca.crt"
  chmod 600 "$tree/etc/frp/client-state.json" "$tree/etc/frp/frpc.toml"
}

FRP_FIXTURE="$ROOT/third_party/frp/v0.72.1/binaries/frp_0.72.1_linux_amd64.tar.gz"
[[ -f "$FRP_FIXTURE" ]] || fail "Server-local Relay Engine (FRP) test artifact missing"
L="$WORKDIR/client-missing-engine"
setup_client_tree "$L"
mkdir -p "$L/etc/frp"
printf '%s\n' '{"version":1,"url":"http://proxy.example.test:3128"}' >"$L/etc/frp/agent-proxy.json"
chmod 600 "$L/etc/frp/agent-proxy.json"
mkdir -p "$L/usr/local/lib/drlink"
cp "$ROOT/lib/drlink_install_transport.py" "$L/usr/local/lib/drlink/drlink_install_transport.py"
cat >"$WORKDIR/assert-recovery-proxy.py" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "usr/local/lib/drlink"))
import drlink_install_transport as transport
proxy = transport.load_customer_proxy(sys.argv[2])
assert (proxy.host, proxy.port) == ("proxy.example.test", 3128)
PY
# The update engine uses the same Server-local artifact transport as product
# repair. Its proxy store reader must work when the optional CLI module is gone.
rm -f "$L/usr/local/lib/drlink/drlink_agent_proxy.py"
PYTHONDONTWRITEBYTECODE=1 python3 -B \
  "$WORKDIR/assert-recovery-proxy.py" "$L" "$L"
pass "engine repair can read saved proxy without Agent proxy CLI module"
L_URL_LOG="$WORKDIR/client-missing-url.log"
: >"$L_URL_LOG"
L_OUT="$WORKDIR/client-missing.out"
env FRP_UPDATE_TEST_HARNESS=1 FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$L" FRP_CLIENT_TEST_ROOT="$L" FRP_UPDATE_ROOT="$L" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 FRP_UPDATE_HOOK_SERVER_ARTIFACT="$FRP_FIXTURE" \
  FRP_UPDATE_HOOK_SERVER_ARTIFACT_LOG="$L_URL_LOG" "$UPDATE" --role client >"$L_OUT"
grep -q 'Relay Engine repaired from DRLink Server' "$L_OUT" || fail "missing-engine repair message"
[[ "$(frp_parse_binary_version "$L/usr/local/bin/frpc")" == "$FRP_VERSION" ]] || fail "missing frpc not repaired"
grep -qx 'https://allocator.example.test/artifacts/frp/0.72.1/frp_0.72.1_linux_amd64.tar.gz' "$L_URL_LOG" || fail "repair did not use Server-local URL"
if grep -Eq 'github.com|fatedier' "$L_URL_LOG"; then fail "repair attempted an external URL"; fi
python3 - "$L/var/lib/drlink/backups" <<'PY' || fail "missing frpc should not be backed up"
from pathlib import Path
import sys
if any(p.name == "frpc" for p in Path(sys.argv[1]).rglob("*")):
    raise SystemExit(1)
PY
pass "missing Relay Engine repaired from Server"

# A failed repair of a missing engine must restore the absent state (never leave
# an unverified candidate) and the verified snapshot must record the absence.
LF="$WORKDIR/client-missing-engine-fail"
setup_client_tree "$LF"
mkdir -p "$LF/usr/local/lib/drlink"
cp "$ROOT/lib/drlink_install_transport.py" "$LF/usr/local/lib/drlink/drlink_install_transport.py"
LF_RC=0
env FRP_UPDATE_TEST_HARNESS=1 FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$LF" FRP_CLIENT_TEST_ROOT="$LF" FRP_UPDATE_ROOT="$LF" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 FRP_UPDATE_HOOK_SERVER_ARTIFACT="$FRP_FIXTURE" \
  FRP_UPDATE_HOOK_SERVER_ARTIFACT_LOG="$WORKDIR/client-missing-fail-url.log" \
  FRP_UPDATE_HOOK_HEALTH_FAIL_VERSION="$FRP_VERSION" \
  "$UPDATE" --role client >"$WORKDIR/client-missing-fail.out" 2>&1 || LF_RC=$?
[[ "$LF_RC" -ne 0 ]] || fail "failed missing-engine repair reported success"
[[ ! -e "$LF/usr/local/bin/frpc" ]] || fail "failed missing-engine repair left a candidate engine"
grep -q 'engine remains missing' "$WORKDIR/client-missing-fail.out" || fail "absent-engine rollback not reported"
if grep -q 'previous Relay Engine (FRP) version is running' "$WORKDIR/client-missing-fail.out"; then
  fail "absent-engine rollback claimed a running engine"
fi
python3 - "$LF/var/lib/drlink/backups" <<'PY' || fail "absent engine not recorded in snapshot receipt"
import json, sys
from pathlib import Path
receipts = list(Path(sys.argv[1]).rglob("engine-recovery.json"))
assert receipts, "no snapshot receipt"
for receipt in receipts:
    assert json.loads(receipt.read_text(encoding="utf-8"))["files"] == {"frpc": None}
PY
pass "failed missing-engine repair restores absent engine"

# Exercise the actual Server-artifact helper used by engine repair without
# opening sockets. The adapter shim inspects the private config passed by the
# production helper, verifies the saved customer proxy is the first hop, and
# supplies the qualified fixture archive as if the authenticated tunnel had
# returned it.
for module in "$ROOT"/lib/*.py; do
  name="$(basename "$module")"
  [[ "$name" == "drlink_agent_proxy.py" ]] && continue
  [[ -e "$L/usr/local/lib/drlink/$name" ]] || ln -s "$module" "$L/usr/local/lib/drlink/$name"
done
cat >"$WORKDIR/install-transport-adapter-shim" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "$IEAP_TEST_TRANSPORT_MODULE" ]]; then
  shift
  [[ "${1:-}" == "--config" ]] || exit 91
  config="$2"
  shift 2
  [[ "${1:-}" == "--" ]] || exit 92
  shift
  [[ "${1:-}" == "curl" ]] || exit 93
  shift
  "$IEAP_TEST_REAL_PYTHON" - "$config" "$IEAP_TEST_PROXY_LOG" <<'PY'
import json, sys
config = json.load(open(sys.argv[1], encoding="utf-8"))
proxy = config.get("customer_proxy")
assert proxy and (proxy.get("host"), proxy.get("port")) == ("proxy.example.test", 3128)
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    stream.write("proxy.example.test:3128\n")
PY
  output=""
  for ((i=1; i<=$#; i++)); do
    if [[ "${!i}" == "-o" ]]; then
      j=$((i + 1))
      output="${!j}"
    fi
  done
  [[ -n "$output" ]] || exit 94
  url="${!#}"
  # The paired Server publishes SHA256SUMS beside the qualified archive and
  # the Agent fetches it through the same authenticated transport first.
  case "$url" in
    */artifacts/SHA256SUMS)
      sum="$(sha256sum "$IEAP_TEST_FRP_FIXTURE")"
      printf '%s  %s\n' "${sum%% *}" "$IEAP_TEST_FRP_SUMS_PATH" >"$output"
      ;;
    */artifacts/frp/*)
      cp "$IEAP_TEST_FRP_FIXTURE" "$output"
      ;;
    *) exit 95 ;;
  esac
  printf '%s\n' "$url" >>"$IEAP_TEST_URL_LOG"
  exit 0
fi
exec "$IEAP_TEST_REAL_PYTHON" "$@"
SH
chmod 0700 "$WORKDIR/install-transport-adapter-shim"
rm -f "$L/usr/local/bin/frpc"
L_PROXY_LOG="$WORKDIR/client-engine-proxy.log"
L_URL_LOG="$WORKDIR/client-engine-transport-url.log"
: >"$L_PROXY_LOG"
: >"$L_URL_LOG"
env FRP_UPDATE_TEST_HARNESS=1 FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$L" FRP_CLIENT_TEST_ROOT="$L" FRP_UPDATE_ROOT="$L" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 FRP_HEALTH_CHECK_PY="$L/usr/local/lib/drlink/frp_health_check.py" \
  FRP_CLIENT_LIB="$ROOT/lib/frp-client-common.sh" \
  _FRP_SERVER_ARTIFACT_ORIGIN="https://allocator.example.test:443" \
  _FRP_SERVER_ARTIFACT_CA="$L/etc/drlink/allocator-ca.crt" \
  IEAP_TEST_TRANSPORT_MODULE="$L/usr/local/lib/drlink/drlink_install_transport.py" \
  IEAP_TEST_REAL_PYTHON="$(command -v python3)" IEAP_TEST_PROXY_LOG="$L_PROXY_LOG" \
  IEAP_TEST_URL_LOG="$L_URL_LOG" IEAP_TEST_FRP_FIXTURE="$FRP_FIXTURE" \
  IEAP_TEST_FRP_SUMS_PATH="frp/0.72.1/frp_0.72.1_linux_amd64.tar.gz" \
  IEAP_TEST_ADAPTER="$WORKDIR/install-transport-adapter-shim" \
  FRP_SHA256_AMD64="$(sha256sum "$FRP_FIXTURE" | cut -d" " -f1)" \
  bash -c 'source "$1/lib/frp-client-common.sh"; \
    frp_client_install_grant_python() { printf "%s\n" "$IEAP_TEST_ADAPTER"; }; \
    source "$1/tools/frp-update" --role client' _ "$ROOT" \
    >"$WORKDIR/client-proxy-engine.out"
grep -qx 'proxy.example.test:3128' "$L_PROXY_LOG" || fail "engine repair did not pass the saved customer proxy to Server transport"
grep -qx 'https://allocator.example.test/artifacts/frp/0.72.1/frp_0.72.1_linux_amd64.tar.gz' "$L_URL_LOG" \
  || fail "proxy engine repair did not request the Server-local qualified artifact"
grep -qx 'https://allocator.example.test/artifacts/SHA256SUMS' "$L_URL_LOG" \
  || fail "proxy engine repair did not fetch Server-local integrity metadata through the transport"
[[ "$(frp_parse_binary_version "$L/usr/local/bin/frpc")" == "$FRP_VERSION" ]] \
  || fail "engine repair through the configured proxy adapter failed"
grep -q 'Relay Engine repaired from DRLink Server' "$WORKDIR/client-proxy-engine.out" \
  || fail "engine repair through the configured proxy adapter message missing"
pass "engine repair sends Server artifact request through saved customer proxy"

M="$WORKDIR/client-corrupt-engine"
setup_client_tree "$M"
printf '#!/bin/sh\nexit 9\n' >"$M/usr/local/bin/frpc"
chmod 0755 "$M/usr/local/bin/frpc"
M_URL_LOG="$WORKDIR/client-corrupt-url.log"
: >"$M_URL_LOG"
env FRP_UPDATE_TEST_HARNESS=1 FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$M" FRP_CLIENT_TEST_ROOT="$M" FRP_UPDATE_ROOT="$M" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 FRP_UPDATE_HOOK_SERVER_ARTIFACT="$FRP_FIXTURE" \
  FRP_UPDATE_HOOK_SERVER_ARTIFACT_LOG="$M_URL_LOG" "$UPDATE" --role client >"$WORKDIR/client-corrupt.out"
[[ "$(frp_parse_binary_version "$M/usr/local/bin/frpc")" == "$FRP_VERSION" ]] || fail "corrupt frpc not repaired"
python3 - "$M/var/lib/drlink/backups" <<'PY' || fail "corrupt frpc backup missing"
from pathlib import Path
import sys
if not any(p.name == "frpc" for p in Path(sys.argv[1]).rglob("*")):
    raise SystemExit(1)
PY
grep -qx 'https://allocator.example.test/artifacts/frp/0.72.1/frp_0.72.1_linux_amd64.tar.gz' "$M_URL_LOG" || fail "corrupt repair URL was not Server-local"
pass "corrupt Relay Engine repaired with rollback copy"

# Product update fails closed before state/config mutation if frpc is missing.
N="$WORKDIR/client-product-update-engine-missing"
setup_client_tree "$N"
printf '#!/bin/sh\nif [ "${1:-}" = --version ]; then echo frpc version 0.72.1; exit 0; fi\nif [ "${1:-}" = verify ]; then exit 0; fi\n' >"$N/usr/local/bin/frpc"
chmod 0755 "$N/usr/local/bin/frpc"
cp "$N/etc/frp/client-state.json" "$WORKDIR/product-state.before"
cp "$N/etc/frp/frpc.toml" "$WORKDIR/product-config.before"
rm "$N/usr/local/bin/frpc"
if FRP_CLIENT_TEST_ROOT="$N" bash -c 'source "$1/lib/frp-client-common.sh"; frp_client_upgrade_validate_existing' _ "$ROOT" >"$WORKDIR/product-missing.out" 2>&1; then
  fail "product update accepted missing engine"
fi
grep -q '^FAILURE_CLASS=ENGINE_MISSING$' "$WORKDIR/product-missing.out" || fail "product update failure class"
grep -q '^The Relay Engine binary is missing. Run: sudo drlink system update engine$' "$WORKDIR/product-missing.out" || fail "product update guidance"
bytes_equal "$WORKDIR/product-state.before" "$N/etc/frp/client-state.json" || fail "product update mutated state"
bytes_equal "$WORKDIR/product-config.before" "$N/etc/frp/frpc.toml" || fail "product update mutated Agent config"
[[ ! -e "$N/usr/local/bin/frpc" ]] || fail "product update unexpectedly changed engine"
pass "product update fails closed before mutation"

# A failure after the engine binary was committed must restore the snapshot,
# for both the Server and the Agent engine.
PARTIAL="$WORKDIR/server-partial-commit"
setup_tree "$PARTIAL" "0.70.0"
PARTIAL_RC=0
FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.72.1-single" \
FRP_UPDATE_HOOK_FAIL_AFTER_FIRST_BINARY=1 \
  run_update "$PARTIAL" --role server >"$WORKDIR/server-partial.out" 2>&1 || PARTIAL_RC=$?
[[ "$PARTIAL_RC" -eq 1 ]] || fail "Server partial commit must return failure"
[[ "$(frp_parse_binary_version "$PARTIAL/usr/local/bin/frps")" == 0.70.0 ]] || fail "partial commit left frps updated"
[[ ! -f "$PARTIAL/var/lib/drlink/server-update-pending.json" ]] || fail "verified Server rollback left marker"
grep -q 'Rollback completed successfully' "$WORKDIR/server-partial.out" || fail "Server partial commit rollback not verified"
AGENT_PARTIAL="$WORKDIR/agent-partial-commit"
setup_agent_engine_tree "$AGENT_PARTIAL" "0.70.0"
AGENT_PARTIAL_RC=0
FRP_UPDATE_TEST_CLIENT_RUNTIME=inactive \
FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frpc-0.72.1-single" \
FRP_UPDATE_HOOK_FAIL_AFTER_FIRST_BINARY=1 \
  run_update "$AGENT_PARTIAL" --role client >"$WORKDIR/agent-partial.out" 2>&1 || AGENT_PARTIAL_RC=$?
[[ "$AGENT_PARTIAL_RC" -eq 1 ]] || fail "Agent partial commit must return failure"
[[ "$(frp_parse_binary_version "$AGENT_PARTIAL/usr/local/bin/frpc")" == 0.70.0 ]] || fail "partial commit left frpc updated"
[[ ! -f "$AGENT_PARTIAL/var/lib/drlink/client-update-pending.json" ]] || fail "verified Agent rollback left marker"
grep -q 'Rollback completed successfully' "$WORKDIR/agent-partial.out" || fail "Agent partial commit rollback not verified"
pass "ENGINE_PARTIAL_COMMIT_ROLLBACK"

PAUSED="$WORKDIR/paused-engine-update"
setup_agent_engine_tree "$PAUSED" "0.70.0"
printf '%s\n' '{"schema":1,"intent":"paused"}' >"$PAUSED/var/lib/drlink/agent-lifecycle.json"
cp "$PAUSED/var/lib/drlink/agent-lifecycle.json" "$WORKDIR/paused-intent.before"
FRP_UPDATE_TEST_CLIENT_RUNTIME=inactive \
FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frpc-0.72.1-single" \
  run_update "$PAUSED" --role client >"$WORKDIR/paused-update.out" 2>&1 || fail "paused engine file update"
[[ "$(frp_parse_binary_version "$PAUSED/usr/local/bin/frpc")" == 0.72.1 ]]
[[ ! -f "$PAUSED/var/lib/drlink/update-actions.log" ]] || fail "paused engine update started runtime"
cmp "$PAUSED/var/lib/drlink/agent-lifecycle.json" "$WORKDIR/paused-intent.before"
grep -q 'runtime remains inactive' "$WORKDIR/paused-update.out"
pass "PAUSED_AGENT_ENGINE_UPDATE_PRESERVES_INTENT"

echo
echo "UPDATE_REGRESSION_TESTS=PASS"
echo "TOKEN_PRESERVED=PASS"


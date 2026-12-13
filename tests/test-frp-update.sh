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

# Even same-version/no-op and --check paths must reject an unknown journal.
J="$WORKDIR/journal-schema"
setup_tree "$J" "0.71.0"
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

# A failed rollback must retain the original commit receipt and snapshot.
RB="$WORKDIR/rollback-failure-marker"
setup_tree "$RB" "0.70.0"
RB_RC=0
FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.71.0-f" \
FRP_UPDATE_HOOK_HEALTH_FAIL_VERSION=0.71.0 \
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
cp "$WORKDIR/frps-0.71.0-f" "$RB/usr/local/bin/frps"
BACKUP="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["snapshot_path"])' "$JOURNAL")"
cp "$BACKUP/frps" "$WORKDIR/recovery-engine.before"
printf '\n# tampered\n' >>"$BACKUP/frps"
if run_update "$RB" >"$WORKDIR/recovery-tamper.out" 2>&1; then
  fail "tampered backup or same-version pending journal accepted"
fi
cmp "$JOURNAL" "$WORKDIR/recovery-journal.before"
[[ "$(frp_parse_binary_version "$RB/usr/local/bin/frps")" == 0.71.0 ]]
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
printf '%s\n' '{"schema_version":2,"operation":"frp-update","phase":"stage","mutation_started":false,"engine_role":"server","previous_version":"0.70.0","candidate_version":"0.71.0"}' >"$ST_MARKER"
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

# Test hooks ignored without marker
if env FRP_UPDATE_TEST_HARNESS=1 FRP_UPDATE_HOOK_DOWNLOAD_FAIL=1 "$UPDATE" --help >/dev/null; then
  true
else
  fail "help should work without harness marker"
fi
pass "test hooks require harness marker"

# --- CASE K: dual-role host updates both binaries ---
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

# A dual-role engine update must serialize with both role authorities.
LOCKTREE="$WORKDIR/dual-role-locks"
setup_dual_tree "$LOCKTREE" "0.70.0"
if command -v flock >/dev/null 2>&1; then
  exec {HOLD_FD}>>"$LOCKTREE/etc/frp/client-manage.lock"
  flock -n "$HOLD_FD"
  for role in client both; do
    if run_update "$LOCKTREE" --role "$role" --check >"$WORKDIR/engine-lock.out" 2>&1; then
      fail "dual role engine $role bypassed client lock"
    fi
    grep -q 'another Data Relay Link Agent management operation' "$WORKDIR/engine-lock.out" || fail "client lock guidance"
  done
  flock -u "$HOLD_FD"
  exec {HOLD_FD}>&-
  exec {HOLD_FD}>>"$LOCKTREE/var/lib/drlink/server-lifecycle.lock"
  flock -n "$HOLD_FD"
  for role in server client both; do
    if run_update "$LOCKTREE" --role "$role" --check >"$WORKDIR/engine-lock.out" 2>&1; then
      fail "dual role engine $role bypassed server lock"
    fi
    grep -q 'another server lifecycle operation' "$WORKDIR/engine-lock.out" || fail "server lock guidance"
  done
  flock -u "$HOLD_FD"
  exec {HOLD_FD}>&-
  pass "DUAL_ROLE_ENGINE_LOCK_SERIALIZATION"
  # The background worker uses a separate stable software-upgrade barrier.
  # A binary update/recovery must also exclude that worker before snapshots.
  exec {HOLD_FD}>>"$LOCKTREE/etc/frp/client-software-upgrade.lock"
  flock -n "$HOLD_FD"
  for role in client both; do
    if run_update "$LOCKTREE" --role "$role" --check >"$WORKDIR/engine-worker-lock.out" 2>&1; then
      fail "engine $role bypassed lifecycle worker barrier"
    fi
    grep -q 'Agent lifecycle reconciliation is running' "$WORKDIR/engine-worker-lock.out" || fail "worker lock guidance"
  done
  flock -u "$HOLD_FD"
  exec {HOLD_FD}>&-
  pass "ENGINE_LIFECYCLE_WORKER_BARRIER"
fi

K="$WORKDIR/case-k"
CLIENT_NOOP="$WORKDIR/client-noop"
setup_dual_tree "$CLIENT_NOOP" "0.71.0"
rm "$CLIENT_NOOP/usr/local/bin/frps" "$CLIENT_NOOP/etc/frp/server_token" "$CLIENT_NOOP/etc/drlink/config.json"
cp "$CLIENT_NOOP/etc/frp/frpc.toml" "$WORKDIR/client-noop.toml.before"
run_update "$CLIENT_NOOP" --role client >"$WORKDIR/client-noop.out"
grep -q 'TOKEN_PRESERVED=PASS' "$WORKDIR/client-noop.out" || fail "Agent no-op token falsely reports failure"
! grep -q 'TOKEN_PRESERVED=FAIL' "$WORKDIR/client-noop.out" || fail "Agent no-op contradictory preservation output"
bytes_equal "$WORKDIR/client-noop.toml.before" "$CLIENT_NOOP/etc/frp/frpc.toml" || fail "Agent no-op changed token/config"
assert_no_leak "$WORKDIR/client-noop.out" "test-update-token-do-not-use"
pass "AGENT_NOOP_TOKEN_PRESERVATION"

setup_dual_tree "$K" "0.70.0"
write_dummy_frps "$WORKDIR/frps-0.71.0-dual" "0.71.0"
write_dummy_frpc "$WORKDIR/frpc-0.71.0-dual" "0.71.0"
K_OUT="$WORKDIR/case-k.out"
if ! env \
  FRP_UPDATE_TEST_HARNESS=1 \
  FRP_UPDATE_TEST_MARKER="$MARKER" \
  FRP_DEPLOY_TEST_ROOT="$K" \
  FRP_UPDATE_ROOT="$K" \
  FRP_UPDATE_HOOK_SKIP_SYSTEMD=1 \
  FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.71.0-dual" \
  FRP_UPDATE_HOOK_NEW_BINARY_FRPC="$WORKDIR/frpc-0.71.0-dual" \
  "$UPDATE" >"$K_OUT"; then
  fail "CASE K dual-role update failed"
fi
grep -q "Update role : both" "$K_OUT" || fail "CASE K missing both role"
grep -q "FRP update completed successfully" "$K_OUT" || fail "CASE K success message"
[[ "$(frp_parse_binary_version "$K/usr/local/bin/frps")" == "0.71.0" ]] || fail "CASE K frps version"
[[ "$(frp_parse_binary_version "$K/usr/local/bin/frpc")" == "0.71.0" ]] || fail "CASE K frpc version"
python3 - "$K/var/lib/drlink/backups" <<'PY' || fail "CASE K backup missing both binaries"
from pathlib import Path
import sys
root = Path(sys.argv[1])
found = {p.name for p in root.rglob("*") if p.is_file()}
if "frps" not in found or "frpc" not in found:
    raise SystemExit(1)
PY
pass "CASE K dual-role update"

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

FRP_FIXTURE="$ROOT/third_party/frp/v0.71.0/binaries/frp_0.71.0_linux_amd64.tar.gz"
[[ -f "$FRP_FIXTURE" ]] || fail "Server-local FRP test artifact missing"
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
grep -qx 'https://allocator.example.test/artifacts/frp/0.71.0/frp_0.71.0_linux_amd64.tar.gz' "$L_URL_LOG" || fail "repair did not use Server-local URL"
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
if grep -q 'previous FRP version is running' "$WORKDIR/client-missing-fail.out"; then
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
  cp "$IEAP_TEST_FRP_FIXTURE" "$output"
  printf '%s\n' "${!#}" >>"$IEAP_TEST_URL_LOG"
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
  IEAP_TEST_ADAPTER="$WORKDIR/install-transport-adapter-shim" \
  bash -c 'source "$1/lib/frp-client-common.sh"; \
    frp_client_install_grant_python() { printf "%s\n" "$IEAP_TEST_ADAPTER"; }; \
    source "$1/tools/frp-update" --role client' _ "$ROOT" \
    >"$WORKDIR/client-proxy-engine.out"
grep -qx 'proxy.example.test:3128' "$L_PROXY_LOG" || fail "engine repair did not pass the saved customer proxy to Server transport"
grep -qx 'https://allocator.example.test/artifacts/frp/0.71.0/frp_0.71.0_linux_amd64.tar.gz' "$L_URL_LOG" \
  || fail "proxy engine repair did not request the Server-local qualified artifact"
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
grep -qx 'https://allocator.example.test/artifacts/frp/0.71.0/frp_0.71.0_linux_amd64.tar.gz' "$M_URL_LOG" || fail "corrupt repair URL was not Server-local"
pass "corrupt Relay Engine repaired with rollback copy"

# Product update fails closed before state/config mutation if frpc is missing.
N="$WORKDIR/client-product-update-engine-missing"
setup_client_tree "$N"
printf '#!/bin/sh\nif [ "${1:-}" = --version ]; then echo frpc version 0.71.0; exit 0; fi\nif [ "${1:-}" = verify ]; then exit 0; fi\n' >"$N/usr/local/bin/frpc"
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

PARTIAL="$WORKDIR/dual-partial-commit"
setup_dual_tree "$PARTIAL" "0.70.0"
PARTIAL_RC=0
FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frps-0.71.0-dual" \
FRP_UPDATE_HOOK_NEW_BINARY_FRPC="$WORKDIR/frpc-0.71.0-dual" \
FRP_UPDATE_HOOK_FAIL_AFTER_FIRST_BINARY=1 \
  run_update "$PARTIAL" >"$WORKDIR/dual-partial.out" 2>&1 || PARTIAL_RC=$?
[[ "$PARTIAL_RC" -eq 1 ]] || fail "partial commit must return failure"
[[ "$(frp_parse_binary_version "$PARTIAL/usr/local/bin/frps")" == 0.70.0 ]] || fail "partial commit left frps updated"
[[ "$(frp_parse_binary_version "$PARTIAL/usr/local/bin/frpc")" == 0.70.0 ]] || fail "partial commit changed frpc"
[[ ! -f "$PARTIAL/var/lib/drlink/server-update-pending.json" ]] || fail "verified rollback left marker"
grep -q 'Rollback completed successfully' "$WORKDIR/dual-partial.out" || fail "partial commit rollback not verified"
pass "DUAL_ROLE_PARTIAL_COMMIT_ROLLBACK"

PAUSED="$WORKDIR/paused-engine-update"
setup_dual_tree "$PAUSED" "0.70.0"
rm "$PAUSED/usr/local/bin/frps" "$PAUSED/etc/frp/server_token" "$PAUSED/etc/drlink/config.json"
printf '%s\n' '{"schema":1,"intent":"paused"}' >"$PAUSED/var/lib/drlink/agent-lifecycle.json"
cp "$PAUSED/var/lib/drlink/agent-lifecycle.json" "$WORKDIR/paused-intent.before"
FRP_UPDATE_TEST_CLIENT_RUNTIME=inactive \
FRP_UPDATE_HOOK_NEW_BINARY="$WORKDIR/frpc-0.71.0-dual" \
  run_update "$PAUSED" --role client >"$WORKDIR/paused-update.out" 2>&1 || fail "paused engine file update"
[[ "$(frp_parse_binary_version "$PAUSED/usr/local/bin/frpc")" == 0.71.0 ]]
[[ ! -f "$PAUSED/var/lib/drlink/update-actions.log" ]] || fail "paused engine update started runtime"
cmp "$PAUSED/var/lib/drlink/agent-lifecycle.json" "$WORKDIR/paused-intent.before"
grep -q 'runtime remains inactive' "$WORKDIR/paused-update.out"
pass "PAUSED_AGENT_ENGINE_UPDATE_PRESERVES_INTENT"

echo
echo "UPDATE_REGRESSION_TESTS=PASS"
echo "TOKEN_PRESERVED=PASS"
echo "REGISTRY_PRESERVED=PASS"

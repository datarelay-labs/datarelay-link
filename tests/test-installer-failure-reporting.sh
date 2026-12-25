#!/usr/bin/env bash
# The installers stop when a file cannot be written, a service ends right after its start or an option is wrong,
# and a reinstall uses the ports and addresses it is given.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
export FRP_SERVER_TEST_ROOT="$WORKDIR/root"
mkdir -p "$FRP_SERVER_TEST_ROOT/etc/drlink"

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

for option in --check --dry-run --nonsense; do
  rc=0; out="$(bash "$ROOT/install-server.sh" "$option" 2>&1)" || rc=$?
  [[ "$rc" == 2 && "$out" == *"unknown option"* ]] || fail "install-server.sh $option gives $rc"
done
for option in --check --dry-run "--source $WORKDIR"; do
  # shellcheck disable=SC2086
  rc=0; out="$(bash "$ROOT/install-client.sh" $option 2>&1)" || rc=$?
  [[ "$rc" == 2 && "$out" == *"belong to --upgrade"* ]] || fail "install-client.sh $option gives $rc"
done
pass "OPTIONS_WITHOUT_UPGRADE_ARE_REFUSED"

export FRP_SERVER_SOURCED=1
# shellcheck source=../install-server.sh
. "$ROOT/install-server.sh"

# A write that fails leaves the old file and says so, also where `set -e` is off.
printf 'old\n' >"$WORKDIR/dest"
if frp_atomic_install "$WORKDIR/absent" "$WORKDIR/dest" 0644 2>/dev/null; then fail "a missing source installs"; fi
[[ "$(cat "$WORKDIR/dest")" == old ]] || fail "the previous file was replaced"
if (cp() { printf 'part' >"${!#}"; }; frp_atomic_install "$ROOT/VERSION" "$WORKDIR/dest" 0644 2>/dev/null); then fail "a cut file installs"; fi
[[ "$(cat "$WORKDIR/dest")" == old ]] || fail "a cut file replaced the previous one"
if (cat() { return 1; }; printf 'new\n' | frp_atomic_write "$WORKDIR/dest" 0644 2>/dev/null); then fail "a failed write reports success"; fi
[[ "$(cat "$WORKDIR/dest")" == old ]] || fail "a failed write replaced the previous file"
if (install() { return 1; }; frp_write_compatible_systemd_unit "$ROOT/server/drlink-server.service" "$WORKDIR/unit"); then
  fail "a unit that was not written reports success"
fi
if (install() { return 1; }; frp_server_install_manifest_files "$WORKDIR/lib" "$WORKDIR/sbin" "$WORKDIR/bin" 2>/dev/null); then
  fail "product files that were not written report success"
fi
[[ -z "$(find "$WORKDIR" -maxdepth 1 -name '.frp-*')" ]] || fail "temporary files stay"
pass "FAILED_WRITES_ARE_REPORTED"

# A service that ends and is started again is not healthy.
frp_print_unit_diagnostics() { :; }
frp_server_sleep() { :; }
PIDS="$WORKDIR/pids"
frp_server_systemctl() {
  [[ "$1" == show ]] || return 0
  head -n1 "$PIDS"; sed -i 1d "$PIDS"
}
printf '10\n10\n' >"$PIDS"; frp_wait_unit_steady x || fail "a steady service is refused"
printf '10\n11\n' >"$PIDS"; if frp_wait_unit_steady x 2>/dev/null; then fail "a restarted service passes"; fi
pass "SERVICE_MUST_STAY"

# Directory lock: a dead owner does not hold it, a live one does.
lock="$WORKDIR/role.lock"
mkdir "$lock.dir"; (exit 0) & gone=$!; wait "$gone"; echo "$gone" >"$lock.dir/pid"
frp_acquire_host_role_directory_lock "$lock" || fail "the lock of a dead process stays"
rc=0; out="$(frp_acquire_host_role_directory_lock "$lock" 2>&1)" || rc=$?
[[ "$rc" != 0 && "$out" == *"$lock.dir"* ]] || fail "a held lock is taken or its path is not named"
frp_release_host_role_directory_lock "$lock"
[[ ! -e "$lock.dir" ]] || fail "the lock is not released"
pass "DIRECTORY_LOCK_OF_A_DEAD_PROCESS"

# Reinstall.
cat >"$WORKDIR/config.json" <<'JSON'
{"public_host": "203.0.113.10", "public_url_host": "203.0.113.10", "allocator_public_port": 6099,
 "allocator_public_url": "https://203.0.113.10:6099/enroll", "port_start": 6000, "port_end": 6098,
 "tcp_relay_port_start": 7000, "tcp_relay_port_end": 7099}
JSON
resolve() {
  # NAME=VALUE...: the settings of a reinstall with these variables.
  (
    export FRP_SERVER_CONFIG="$WORKDIR/config.json" "$@"
    load_existing_server_config
    resolve_server_settings >"$WORKDIR/said" 2>&1 || exit 1
    echo "$FRP_ALLOCATOR_PUBLIC_URL"
    frps_toml_content >"$WORKDIR/frps.toml"
  )
}
[[ "$(resolve A=1)" == https://203.0.113.10:6099/enroll ]] || fail "an unchanged reinstall changes the URL: $(cat "$WORKDIR/said")"
grep -q 'start = 7000, end = 7099' "$WORKDIR/frps.toml" || fail "the configured Fixed TCP range is not in frps.toml"
[[ "$(resolve FRP_PUBLIC_IP=203.0.113.11)" == https://203.0.113.11:6099/enroll ]] || fail "the URL keeps the old address"
grep -q 'Enrollment URL changes from' "$WORKDIR/said" || fail "the new URL is not announced"
[[ "$(resolve FRP_ALLOCATOR_PUBLIC_PORT=7443)" == https://203.0.113.10:7443/enroll ]] || fail "the URL keeps the old port"
for port in 7050 6101 6103; do
  if resolve FRP_EGRESS_LISTEN_PORT=$port >/dev/null; then fail "Internet Access may use $port"; fi
done
resolve FRP_EGRESS_LISTEN_PORT=6250 >/dev/null || fail "a free port is refused: $(cat "$WORKDIR/said")"
pass "REINSTALL_USES_WHAT_IT_IS_GIVEN"

python3 - "$ROOT/server" <<'PY'
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import migrate_token as m
assert m.parse_toml_value(r'"a\\nb\tc\u0041"') == 'a\\nb\tcA'
for bad in (r'"a\q"', r'"\uD800"', '"\\'):
    try:
        m.unescape_basic(bad[1:].rstrip('"') if bad.endswith('"') else bad[1:])
    except m.MigrationError:
        continue
    raise SystemExit('accepted: %r' % bad)
PY
pass "FRP_TOKEN_IS_READ_AS_TOML"

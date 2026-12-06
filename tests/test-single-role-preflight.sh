#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
. "$ROOT/lib/frp-common.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

expect_role() {
  local root="$1" expected="$2"
  FRP_ROLE_TEST_ROOT="$root"
  frp_detect_host_role
  [[ "$FRP_HOST_ROLE" == "$expected" ]] || {
    echo "FAIL expected role=$expected got=$FRP_HOST_ROLE root=$root" >&2
    return 1
  }
}

empty="$WORK/empty"
mkdir -p "$empty"
expect_role "$empty" uninstalled
FRP_ROLE_TEST_ROOT="$empty" frp_require_single_host_role server
FRP_ROLE_TEST_ROOT="$empty" frp_require_single_host_role client

server="$WORK/server"
mkdir -p "$server/etc/drlink" "$server/usr/local/bin"
printf '{}\n' >"$server/etc/drlink/config.json"
: >"$server/usr/local/bin/frpc" # stale opposite-role binary is not an Agent identity
expect_role "$server" partial_server
FRP_ROLE_TEST_ROOT="$server" frp_require_single_host_role server
if FRP_ROLE_TEST_ROOT="$server" frp_require_single_host_role client >/dev/null 2>&1; then
  echo "FAIL Agent installer accepted Server identity" >&2
  exit 1
fi

agent="$WORK/agent"
mkdir -p "$agent/etc/frp" "$agent/usr/local/bin"
printf '{}\n' >"$agent/etc/frp/client-state.json"
: >"$agent/usr/local/bin/frps" # stale opposite-role binary is not a Server identity
expect_role "$agent" partial_client
FRP_ROLE_TEST_ROOT="$agent" frp_require_single_host_role client
if FRP_ROLE_TEST_ROOT="$agent" frp_require_single_host_role server >/dev/null 2>&1; then
  echo "FAIL Server installer accepted Agent identity" >&2
  exit 1
fi

conflict="$WORK/conflict"
mkdir -p "$conflict/etc/drlink" "$conflict/etc/frp" "$conflict/var/lib/drlink"
printf '{}\n' >"$conflict/etc/drlink/config.json"
printf '{}\n' >"$conflict/etc/frp/client-state.json"
printf '{}\n' >"$conflict/var/lib/drlink/registry.json"
expect_role "$conflict" conflict
for role in server client; do
  if FRP_ROLE_TEST_ROOT="$conflict" frp_require_single_host_role "$role" >/dev/null 2>&1; then
    echo "FAIL $role installer accepted conflicting role identities" >&2
    exit 1
  fi
done
[[ -f "$conflict/etc/drlink/config.json" && -f "$conflict/etc/frp/client-state.json" ]]

# Simulate an Agent installation completing after the Server's first read but
# before it owns the shared role lock. The under-lock recheck must refuse before
# Server preparation/migration writes anything else.
race="$WORK/server-agent-race"
mkdir -p "$race/etc/drlink"
printf '{}\n' >"$race/etc/drlink/config.json"
if FRP_SERVER_TEST_ROOT="$race" FRP_SERVER_SOURCED=1 bash -c '
  . "$1/install-server.sh"
  frp_acquire_server_lock() {
    mkdir -p "$(frp_server_fs /etc/frp)"
    printf "{}\n" >"$(frp_server_fs /etc/frp/client-state.json)"
  }
  frp_server_main
' bash "$ROOT" >"$WORK/race.out" 2>"$WORK/race.err"; then
  echo "FAIL Server accepted role change during lock acquisition" >&2
  exit 1
fi
grep -Eq 'identities conflict|installation state conflicts' "$WORK/race.err" || {
  cat "$WORK/race.out" "$WORK/race.err" >&2
  echo "FAIL Server race was not rejected by under-lock role check" >&2
  exit 1
}
[[ ! -e "$race/etc/frp/frps.toml" && ! -e "$race/var/lib/drlink/server-update-pending.json" ]]
echo "SERVER_ROLE_RECHECK_AFTER_LOCK=PASS"

corrupt="$WORK/corrupt"
mkdir -p "$corrupt/etc/drlink"
printf '{malformed\n' >"$corrupt/etc/drlink/config.json"
expect_role "$corrupt" unknown
if FRP_ROLE_TEST_ROOT="$corrupt" frp_require_single_host_role server >/dev/null 2>&1; then
  echo "FAIL Server installer accepted corrupt role state" >&2
  exit 1
fi

python3 - "$ROOT" "$ROOT/install-server.sh" "$ROOT/install-client.sh" "$ROOT/lib/frp-server-upgrade.sh" "$server" "$agent" "$conflict" "$corrupt" <<'PY'
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
root = Path(sys.argv[1])
server = open(sys.argv[2], encoding="utf-8").read()
client = open(sys.argv[3], encoding="utf-8").read()
upgrade = open(sys.argv[4], encoding="utf-8").read()
server_main = server.split("frp_server_main() {", 1)[1].split("\n}\n", 1)[0]
client_main = client.split("frp_client_main() {", 1)[1].split("\n}\n", 1)[0]
client_upgrade = client.split("frp_client_upgrade_from_this_tree() {", 1)[1].split("\n}\n", 1)[0]
server_upgrade = upgrade.split("frp_server_apply_project_upgrade() {", 1)[1]
assert server_main.index("frp_require_single_host_role server") < server_main.index("frp_migrate_legacy_product_paths")
assert server_main.index("frp_acquire_server_lock") < server_main.rindex("frp_require_single_host_role server") < server_main.index("frp_migrate_legacy_product_paths")
assert client_main.index("frp_require_single_host_role client") < client_main.index("MACHINE_ID=")
assert client_upgrade.index("frp_require_single_host_role client") < client_upgrade.index("frp_client_apply_upgrade")
assert server_upgrade.index("frp_require_single_host_role server") < server_upgrade.index("frp_hostname_preflight.py")
server_lock = server.split("frp_server_lock_path() {", 1)[1].split("\n}", 1)[0]
assert "frp_host_role_lock_path" in server_lock
assert "frp_host_role_lock_path" in client
assert "flock -n \"$lock_fd\"" in client_upgrade
sys.path.insert(0, str(root / "lib"))
from frp_doctor import Paths, detect_role
from frp_support_bundle import BundleBuilder
from frp_cli_catalog import role_parts
expected = ("partial_server", "partial_client", "conflict", "unknown")
assert role_parts("partial_server") == (False, True)
assert role_parts("partial_client") == (True, False)
assert role_parts("conflict") == (False, False)
for fixture, want in zip(sys.argv[5:9], expected):
    got = detect_role(Paths(fixture))["role"]
    assert got == want, (fixture, got, want)
expected_cli = ("partial_server", "partial_client", "conflict", "unknown")
for fixture, want in zip(sys.argv[5:9], expected_cli):
    env = dict(os.environ, FRP_CTL_SOURCED="1", FRP_CTL_TEST_ROOT=fixture)
    got = subprocess.check_output(
        ["bash", "-c", 'source "$1"; frpctl_role_token', "bash", str(root / "tools/frpctl")],
        env=env, text=True,
    ).strip()
    assert got == want, (fixture, got, want)
    role_checks = subprocess.check_output(
        ["bash", "-c", 'source "$1"; frpctl_is_server && echo server || echo not-server; frpctl_is_client && echo client || echo not-client', "bash", str(root / "tools/frpctl")],
        env=env, text=True,
    ).splitlines()
    if want == "conflict":
        assert role_checks == ["not-server", "not-client"], (fixture, role_checks)
        builder = BundleBuilder(Path(fixture))
        role_info = builder._doctor.detect_role(builder._doctor.Paths(str(fixture)))
        builder.role = role_info["role"]
        with tempfile.TemporaryDirectory(prefix="role-conflict-bundle-") as stage:
            builder.stage = Path(stage)
            builder._write_registry_summary()
            builder._write_client_summary()
            assert {"registry-summary", "client-summary"}.issubset(set(builder.sections))
PY

echo "SINGLE_ROLE_PREFLIGHT=PASS"

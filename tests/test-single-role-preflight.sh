#!/usr/bin/env bash
set -euo pipefail

# Sorted recursive listing without findutils (minimal images such as Rocky Linux 8 and Amazon
# Linux 2023 do not ship find). "files" lists regular files only, "all" lists every entry.
tree_listing() {
  python3 -c '
import os, sys
root, mode = sys.argv[1], sys.argv[2]
out = []
for base, dirs, files in os.walk(root):
    if mode == "all":
        out.extend(os.path.join(base, name) for name in dirs)
        out.extend(os.path.join(base, name) for name in files)
    else:
        out.extend(
            os.path.join(base, name)
            for name in files
            if os.path.isfile(os.path.join(base, name)) and not os.path.islink(os.path.join(base, name))
        )
print("\n".join(sorted(out)))
' "$1" "$2"
}
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
. "$ROOT/lib/frp-common.sh"
WORK="$(mktemp -d)"
cleanup() {
  if [[ -n "${server_race_pid:-}" ]]; then
    kill -KILL "$server_race_pid" 2>/dev/null || true
    wait "$server_race_pid" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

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

# On supported minimal images a compatible Python may not exist until the
# installer adds dependencies. A truly empty host is still safe to classify as
# uninstalled; any marker (including a dangling symlink) remains unknown.
no_python_bin="$WORK/no-python-bin"
mkdir -p "$no_python_bin"
ln -s "$(command -v dirname)" "$no_python_bin/dirname"
ln -s "$(command -v rm)" "$no_python_bin/rm"
saved_path="$PATH"
no_python_state="$WORK/no-python-state"
mkdir -p "$no_python_state/etc/drlink"
printf '{}\n' >"$no_python_state/etc/drlink/config.json"
no_python_symlink="$WORK/no-python-symlink"
mkdir -p "$no_python_symlink/usr/local/bin"
ln -s missing-frps "$no_python_symlink/usr/local/bin/frps"
PATH="$no_python_bin"
export PATH
FRP_ROLE_TEST_ROOT="$empty" frp_detect_host_role
[[ "$FRP_HOST_ROLE" == uninstalled ]] || {
  echo "FAIL empty host without Python should be uninstalled, got $FRP_HOST_ROLE" >&2
  exit 1
}
FRP_ROLE_TEST_ROOT="$empty" frp_require_single_host_role server
FRP_ROLE_TEST_ROOT="$empty" frp_require_single_host_role client
for root in "$no_python_state" "$no_python_symlink"; do
  FRP_ROLE_TEST_ROOT="$root" frp_detect_host_role
  [[ "$FRP_HOST_ROLE" == unknown ]] || {
    echo "FAIL host markers without Python should remain unknown, got $FRP_HOST_ROLE ($root)" >&2
    exit 1
  }
  if FRP_ROLE_TEST_ROOT="$root" frp_require_single_host_role server >/dev/null 2>&1; then
    echo "FAIL server installer accepted unknown marker state without Python ($root)" >&2
    exit 1
  fi
done
PATH="$saved_path"
export PATH
echo "PYTHONLESS_EMPTY_HOST_ROLE_PREFLIGHT=PASS"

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

# Exercise both real installer entry paths against a held temporary shared
# role lock. Explicit test lock paths enable the native flock boundary while
# all installer filesystem effects remain confined to disposable roots.
entry_lock="$WORK/entry-role.lock"
entry_ready="$WORK/entry-role-lock.ready"
flock -n "$entry_lock" bash -c 'touch "$1"; sleep 5' bash "$entry_ready" &
entry_lock_holder=$!
for attempt in $(seq 1 100); do
  [[ -f "$entry_ready" ]] && break
  sleep 0.02
done
[[ -f "$entry_ready" ]] || {
  echo "FAIL temporary shared role lock was not acquired" >&2
  exit 1
}
for role in server client; do
  entry_root="$WORK/entry-$role"
  mkdir -p "$entry_root"
  before="$(tree_listing "$entry_root" files)"
  if [[ "$role" == server ]]; then
    if FRP_SERVER_TEST_ROOT="$entry_root" FRP_SERVER_SOURCED=1 \
      DRLINK_HOST_ROLE_LOCK_FILE="$entry_lock" bash -c \
      '. "$1/install-server.sh"; frp_server_main' bash "$ROOT" \
      >"$WORK/entry-$role.out" 2>"$WORK/entry-$role.err"; then
      echo "FAIL Server installer ignored the held shared role lock" >&2
      exit 1
    fi
  else
    if FRP_CLIENT_TEST_ROOT="$entry_root" FRP_CLIENT_SOURCED=1 \
      DRLINK_HOST_ROLE_LOCK_FILE="$entry_lock" bash "$ROOT/install-client.sh" \
      >"$WORK/entry-$role.out" 2>"$WORK/entry-$role.err"; then
      echo "FAIL Agent installer ignored the held shared role lock" >&2
      exit 1
    fi
  fi
  grep -Eiq 'another .*install|lock.*(running|already)|flock' "$WORK/entry-$role.err" || {
    cat "$WORK/entry-$role.out" "$WORK/entry-$role.err" >&2
    echo "FAIL $role installer did not report shared lock contention" >&2
    exit 1
  }
  [[ "$(tree_listing "$entry_root" files)" == "$before" ]] || {
    echo "FAIL $role installer mutated its fixture while lock was held" >&2
    exit 1
  }
done
wait "$entry_lock_holder"
echo "SERVER_AGENT_ENTRY_SHARED_LOCK_NO_MUTATION=PASS"

# The Darwin Agent path uses an atomic directory lock because macOS does not
# ship the Linux flock utility. Existing or malformed locks fail closed, and
# release removes only a lock owned by this process.
portable_lock="$WORK/darwin-host-role.lock"
frp_acquire_host_role_directory_lock "$portable_lock"
python3 - "$portable_lock.dir" "$portable_lock.dir/pid" <<'PY'
import os, stat, sys
assert stat.S_IMODE(os.stat(sys.argv[1]).st_mode) == 0o700
assert stat.S_IMODE(os.stat(sys.argv[2]).st_mode) == 0o600
PY
if frp_acquire_host_role_directory_lock "$portable_lock" >/dev/null 2>&1; then
  echo "FAIL portable host-role lock allowed a concurrent owner" >&2
  exit 1
fi
printf '%s\n' 999999 >"$portable_lock.dir/pid"
frp_release_host_role_directory_lock "$portable_lock"
[[ -d "$portable_lock.dir" ]] || {
  echo "FAIL portable host-role lock removed a non-owned lock" >&2
  exit 1
}
rm -rf "$portable_lock.dir"
frp_acquire_host_role_directory_lock "$portable_lock"
frp_release_host_role_directory_lock "$portable_lock"
[[ ! -e "$portable_lock.dir" ]]
darwin_lock_path="$(DRLINK_HOST_ROLE_LOCK_FILE= bash -c '. "$1/lib/frp-common.sh"; frp_is_darwin(){ return 0; }; frp_host_role_lock_path' bash "$ROOT")"
[[ "$darwin_lock_path" == /var/run/drlink-host-role-install.lock ]]
darwin_fixture="$WORK/darwin-installer"
mkdir -p "$darwin_fixture/root"
darwin_entry_lock="$darwin_fixture/role.lock"
if FRP_TEST_UNAME_S=Darwin FRP_CLIENT_TEST_ROOT="$darwin_fixture/root" \
  FRP_TEST_MACHINE_ID=darwin-fixture-id DRLINK_HOST_ROLE_LOCK_FILE="$darwin_entry_lock" \
  bash "$ROOT/install-client.sh" >"$darwin_fixture/out" 2>"$darwin_fixture/err"; then
  echo "FAIL Darwin Agent fixture unexpectedly passed without allocator configuration" >&2
  exit 1
fi
[[ ! -e "$darwin_entry_lock.dir" ]] || {
  echo "FAIL Darwin Agent entry did not release its portable role lock" >&2
  exit 1
}
grep -q 'FRP allocator URL is not configured' "$darwin_fixture/err" || {
  cat "$darwin_fixture/out" "$darwin_fixture/err" >&2
  echo "FAIL Darwin Agent fixture did not reach the expected input precondition" >&2
  exit 1
}
darwin_upgrade_lock="$darwin_fixture/upgrade-role.lock"
if FRP_TEST_UNAME_S=Darwin DRLINK_HOST_ROLE_LOCK_FILE="$darwin_upgrade_lock" \
  FRP_ROLE_TEST_ROOT="$darwin_fixture/root" bash -c '
    . "$1/install-client.sh"
    frp_client_apply_upgrade() { return 42; }
    frp_client_upgrade_from_this_tree
  ' bash "$ROOT"; then
  echo "FAIL Darwin Agent upgrade fixture lost its controlled return code" >&2
  exit 1
else
  upgrade_rc=$?
fi
[[ "$upgrade_rc" == 42 && ! -e "$darwin_upgrade_lock.dir" ]] || {
  echo "FAIL Darwin Agent upgrade did not release its portable role lock (rc=$upgrade_rc)" >&2
  exit 1
}
signal_lock="$darwin_fixture/signal-role.lock"
FRP_TEST_UNAME_S=Darwin bash -c '
  . "$1/lib/frp-common.sh"
  frp_run_with_host_role_directory_lock "$2" bash -c '\''echo "$$" >"$1/child.pid"; exec sleep 300'\'' bash "$3"
' bash "$ROOT" "$signal_lock" "$darwin_fixture" >"$darwin_fixture/signal.out" 2>&1 &
signal_owner=$!
for attempt in $(seq 1 100); do
  [[ -s "$darwin_fixture/child.pid" ]] && break
  sleep 0.02
done
[[ -s "$darwin_fixture/child.pid" && -d "$signal_lock.dir" ]] || {
  cat "$darwin_fixture/signal.out" >&2
  echo "FAIL Darwin lock interruption fixture did not reach its held-child state" >&2
  exit 1
}
signal_child="$(cat "$darwin_fixture/child.pid")"
kill -TERM "$signal_owner"
wait "$signal_owner" 2>/dev/null || true
if kill -0 "$signal_child" 2>/dev/null; then
  echo "FAIL Darwin lock wrapper left its child alive after termination" >&2
  kill -KILL "$signal_child" 2>/dev/null || true
  exit 1
fi
[[ ! -e "$signal_lock.dir" ]] || {
  echo "FAIL Darwin lock wrapper did not release after child termination" >&2
  exit 1
}
echo "DARWIN_AGENT_PORTABLE_SHARED_ROLE_LOCK=PASS"

# Race the real Agent installer entry point against a Server that has already
# passed its initial role check and owns the same shared host-role lock. The
# Server hook pauses at the first post-lock preparation boundary so the Agent
# reaches the actual nonblocking lock acquisition while both roots are still
# uninstalled. The hook is test-only and its marker lives outside the fixture.
race_root="$WORK/concurrent-server-agent"
race_lock="$WORK/concurrent-server-agent.lock"
race_entered="$WORK/concurrent-server-agent.entered"
mkdir -p "$race_root"
before_race="$(tree_listing "$race_root" all)"
FRP_SERVER_TEST_ROOT="$race_root" FRP_SERVER_SOURCED=1 \
  DRLINK_HOST_ROLE_LOCK_FILE="$race_lock" \
  RACE_ENTERED="$race_entered" bash -c '
    . "$1/install-server.sh"
    frp_migrate_legacy_product_paths() {
      : >"$RACE_ENTERED"
      exec sleep 30
    }
    frp_server_main
  ' bash "$ROOT" >"$WORK/concurrent-server.out" 2>"$WORK/concurrent-server.err" &
server_race_pid=$!
for attempt in $(seq 1 100); do
  [[ -f "$race_entered" ]] && break
  sleep 0.02
done
[[ -f "$race_entered" ]] || {
  cat "$WORK/concurrent-server.out" "$WORK/concurrent-server.err" >&2
  echo "FAIL Server did not reach the post-lock race barrier" >&2
  kill "$server_race_pid" 2>/dev/null || true
  wait "$server_race_pid" 2>/dev/null || true
  exit 1
}
if FRP_CLIENT_TEST_ROOT="$race_root" DRLINK_HOST_ROLE_LOCK_FILE="$race_lock" \
  bash "$ROOT/install-client.sh" >"$WORK/concurrent-agent.out" 2>"$WORK/concurrent-agent.err"; then
  echo "FAIL concurrent Agent installer passed the Server-owned role lock" >&2
  wait "$server_race_pid" 2>/dev/null || true
  exit 1
fi
grep -Eiq 'another .*install|lock.*(running|already)|flock' "$WORK/concurrent-agent.err" || {
  cat "$WORK/concurrent-agent.out" "$WORK/concurrent-agent.err" >&2
  echo "FAIL concurrent Agent installer did not report shared-lock contention" >&2
  exit 1
}
[[ "$(tree_listing "$race_root" all)" == "$before_race" ]] || {
  tree_listing "$race_root" all >&2
  echo "FAIL concurrent Agent installer mutated the role fixture" >&2
  exit 1
}
echo "CONCURRENT_SERVER_AGENT_INSTALL_NO_MUTATION=PASS"

# An abrupt exit must release the kernel-owned flock even though the Server's
# RETURN trap cannot run. The next real Agent entry should acquire the same
# lock, then stop at its ordinary missing-allocator precondition without
# creating fixture state.
kill -KILL "$server_race_pid" 2>/dev/null || true
wait "$server_race_pid" 2>/dev/null || true
if FRP_CLIENT_TEST_ROOT="$race_root" DRLINK_HOST_ROLE_LOCK_FILE="$race_lock" \
  bash "$ROOT/install-client.sh" >"$WORK/concurrent-agent-retry.out" 2>"$WORK/concurrent-agent-retry.err"; then
  echo "FAIL Agent retry passed without its required allocator URL" >&2
  exit 1
fi
if grep -Eiq 'another .*install|lock.*(running|already)|flock' "$WORK/concurrent-agent-retry.err"; then
  cat "$WORK/concurrent-agent-retry.out" "$WORK/concurrent-agent-retry.err" >&2
  echo "FAIL interrupted Server left the shared role lock unavailable" >&2
  exit 1
fi
grep -Eiq 'allocator.*url|required.*url' "$WORK/concurrent-agent-retry.err" || {
  cat "$WORK/concurrent-agent-retry.out" "$WORK/concurrent-agent-retry.err" >&2
  echo "FAIL Agent retry did not reach its expected allocator precondition" >&2
  exit 1
}
[[ "$(tree_listing "$race_root" all)" == "$before_race" ]] || {
  tree_listing "$race_root" all >&2
  echo "FAIL Agent retry mutated the role fixture after interrupted Server" >&2
  exit 1
}
echo "INTERRUPTED_SERVER_LOCK_RECOVERY_NO_MUTATION=PASS"

# Both uninstallers must join the install/update/restore host-role lock before
# service or filesystem mutation. Explicit test roots and lock paths keep this
# contention proof fully disposable.
uninstall_lock="$WORK/uninstall-host-role.lock"
uninstall_ready="$WORK/uninstall-host-role.ready"
flock -n "$uninstall_lock" bash -c 'touch "$1"; sleep 5' bash "$uninstall_ready" &
uninstall_lock_holder=$!
for attempt in $(seq 1 100); do
  [[ -f "$uninstall_ready" ]] && break
  sleep 0.02
done
[[ -f "$uninstall_ready" ]] || {
  echo "FAIL shared uninstall lock was not acquired" >&2
  exit 1
}
for role in server client; do
  uninstall_root="$WORK/uninstall-$role"
  if [[ "$role" == server ]]; then
    mkdir -p "$uninstall_root/etc/drlink" "$uninstall_root/var/lib/drlink"
    printf '{}\n' >"$uninstall_root/etc/drlink/config.json"
    printf '{}\n' >"$uninstall_root/var/lib/drlink/registry.json"
  else
    mkdir -p "$uninstall_root/etc/frp"
    printf '{}\n' >"$uninstall_root/etc/frp/client-state.json"
  fi
  before_uninstall="$(tree_listing "$uninstall_root" all)"
  if FRP_UNINSTALL_TEST_ROOT="$uninstall_root" \
    DRLINK_HOST_ROLE_LOCK_FILE="$uninstall_lock" \
    FRP_UNINSTALL_HOOK_SKIP_SYSTEMD=1 \
    "$ROOT/uninstall-$role.sh" >"$WORK/uninstall-$role.out" 2>"$WORK/uninstall-$role.err"; then
    echo "FAIL $role uninstaller ignored the held shared host-role lock" >&2
    exit 1
  fi
  grep -Eiq 'another Server or Agent lifecycle operation' "$WORK/uninstall-$role.err" || {
    cat "$WORK/uninstall-$role.out" "$WORK/uninstall-$role.err" >&2
    echo "FAIL $role uninstaller did not report shared lock contention" >&2
    exit 1
  }
  [[ "$(tree_listing "$uninstall_root" all)" == "$before_uninstall" ]] || {
    echo "FAIL $role uninstaller mutated its fixture while shared lock was held" >&2
    exit 1
  }
done
wait "$uninstall_lock_holder"
echo "SERVER_AGENT_UNINSTALL_SHARED_LOCK_NO_MUTATION=PASS"

# Exercise the actual Server lock helper against the Agent installer's
# nonblocking flock protocol in separate processes, using a disposable lock path.
shared_lock="$WORK/server-agent-shared.lock"
shared_ready="$WORK/server-agent-shared.ready"
(
  export DRLINK_HOST_ROLE_LOCK_FILE="$shared_lock"
  export FRP_SERVER_SOURCED=1
  . "$ROOT/install-server.sh"
  frp_acquire_server_lock || exit 1
  : >"$shared_ready"
  sleep 2
  frp_release_server_lock
) &
lock_holder=$!
for attempt in $(seq 1 100); do
  [[ -f "$shared_ready" ]] && break
  sleep 0.05
done
if [[ ! -f "$shared_ready" ]]; then
  kill "$lock_holder" 2>/dev/null || true
  wait "$lock_holder" 2>/dev/null || true
  echo "FAIL Server helper did not acquire its disposable lock" >&2
  exit 1
fi
set +e
flock -n -o -E 75 "$shared_lock" bash -c 'exit 0'
agent_lock_rc=$?
set -e
[[ "$agent_lock_rc" -eq 75 ]] || {
  echo "FAIL Agent lock protocol was not excluded by Server helper (rc=$agent_lock_rc)" >&2
  kill "$lock_holder" 2>/dev/null || true
  wait "$lock_holder" 2>/dev/null || true
  exit 1
}
set +e
DRLINK_HOST_ROLE_LOCK_FILE="$shared_lock" python3 - "$ROOT/tools/frp-restore" \
  >"$WORK/restore-lock.out" 2>&1 <<'PY'
import runpy
import sys

module = runpy.run_path(sys.argv[1], run_name="frp_restore_lock_test")
try:
    module["acquire_host_role_lock"]("")
except module["RestoreError"] as exc:
    print(str(exc))
    raise SystemExit(75)
raise SystemExit(0)
PY
restore_lock_rc=$?
set -e
[[ "$restore_lock_rc" -eq 75 ]] && grep -qF \
  'another Server or Agent install/update/restore is already running' \
  "$WORK/restore-lock.out" || {
  cat "$WORK/restore-lock.out" >&2
  echo "FAIL restore bypassed the shared Server/Agent lifecycle lock (rc=$restore_lock_rc)" >&2
  kill "$lock_holder" 2>/dev/null || true
  wait "$lock_holder" 2>/dev/null || true
  exit 1
}
echo "SERVER_RESTORE_SHARED_ROLE_LOCK=PASS"
wait "$lock_holder"
flock -n -E 75 "$shared_lock" bash -c 'exit 0'
echo "SERVER_AGENT_SHARED_LOCK=PASS"

# The portable mkdir lock takes over from a dead owner, and refuses a live one.
fallback_lock="$WORK/server-agent-fallback.lock"
take_portable_lock() {
  DRLINK_HOST_ROLE_LOCK_FILE="$fallback_lock" bash -c '
    unset FRP_SERVER_TEST_ROOT
    FRP_SERVER_SOURCED=1
    . "$1/install-server.sh"
    frp_server_test_mode() { return 1; }
    command() {
      if [[ "${1:-}" == "-v" && "${2:-}" == "flock" ]]; then return 1; fi
      builtin command "$@"
    }
    frp_acquire_server_lock
  ' bash "$ROOT"
}
mkdir "${fallback_lock}.dir"
printf '%s\n' "$$" >"${fallback_lock}.dir/pid"
if take_portable_lock >"$WORK/fallback-live.out" 2>&1; then
  echo "FAIL Server portable lock bypassed a live owner" >&2
  exit 1
fi
grep -qF 'another Server or Agent installation/update holds' "$WORK/fallback-live.out" || {
  cat "$WORK/fallback-live.out" >&2
  echo "FAIL Server portable lock did not name its owner" >&2
  exit 1
}
[[ "$(cat "${fallback_lock}.dir/pid")" == "$$" ]] || {
  echo "FAIL Server portable lock modified the lock of a live owner" >&2
  exit 1
}
printf '99999999\n' >"${fallback_lock}.dir/pid"
take_portable_lock >"$WORK/fallback-stale.out" 2>&1 || {
  cat "$WORK/fallback-stale.out" >&2
  echo "FAIL Server portable lock stayed with a dead owner" >&2
  exit 1
}
rm -rf "${fallback_lock}.dir"
mkdir "${fallback_lock}.dir"
printf '%s\n' "$$" >"${fallback_lock}.dir/pid"
echo "SERVER_PORTABLE_LOCK_OWNER=PASS"

mkdir -p "$WORK/no-flock-bin"
python3_path="$(command -v python3)"
if PATH="$WORK/no-flock-bin" DRLINK_HOST_ROLE_LOCK_FILE="$fallback_lock" \
  "$python3_path" - "$ROOT/tools/frp-restore" >"$WORK/restore-fallback-lock.out" 2>&1 <<'PY'
import runpy
import sys
module = runpy.run_path(sys.argv[1], run_name="frp_restore_fallback_lock_test")
try:
    module["acquire_host_role_lock"]("")
except module["RestoreError"] as exc:
    print(str(exc))
    raise SystemExit(75)
raise SystemExit(0)
PY
then
  echo "FAIL restore bypassed the Server portable shared lock" >&2
  exit 1
fi
grep -qF 'shared host-role directory lock exists' "$WORK/restore-fallback-lock.out" || {
  cat "$WORK/restore-fallback-lock.out" >&2
  echo "FAIL restore did not join the Server portable lock protocol" >&2
  exit 1
}
echo "SERVER_RESTORE_PORTABLE_LOCK=PASS"

DRLINK_HOST_ROLE_LOCK_FILE="$fallback_lock" bash -c '
  unset FRP_SERVER_TEST_ROOT
  FRP_SERVER_SOURCED=1
  . "$1/install-server.sh"
  frp_server_test_mode() { return 1; }
  frp_release_server_lock
' bash "$ROOT"
[[ -d "${fallback_lock}.dir" && "$(cat "${fallback_lock}.dir/pid")" == "$$" ]] || {
  echo "FAIL Server lock release removed a directory it did not own" >&2
  exit 1
}
rm -rf "${fallback_lock}.dir"
DRLINK_HOST_ROLE_LOCK_FILE="$fallback_lock" bash -c '
  unset FRP_SERVER_TEST_ROOT
  FRP_SERVER_SOURCED=1
  . "$1/install-server.sh"
  frp_server_test_mode() { return 1; }
  command() {
    if [[ "${1:-}" == "-v" && "${2:-}" == "flock" ]]; then return 1; fi
    builtin command "$@"
  }
  frp_acquire_server_lock && frp_release_server_lock
' bash "$ROOT"
[[ ! -e "${fallback_lock}.dir" ]] || {
  echo "FAIL Server lock release left its owned portable directory behind" >&2
  exit 1
}
echo "SERVER_PORTABLE_LOCK_OWNERSHIP=PASS"

corrupt="$WORK/corrupt"
mkdir -p "$corrupt/etc/drlink"
printf '{malformed\n' >"$corrupt/etc/drlink/config.json"
expect_role "$corrupt" unknown
if FRP_ROLE_TEST_ROOT="$corrupt" frp_require_single_host_role server >/dev/null 2>&1; then
  echo "FAIL Server installer accepted corrupt role state" >&2
  exit 1
fi

ambiguous="$WORK/ambiguous"
mkdir -p "$ambiguous/usr/local/bin"
: >"$ambiguous/usr/local/bin/frps"
: >"$ambiguous/usr/local/bin/frpc"
expect_role "$ambiguous" unknown
for role in server client; do
  if FRP_ROLE_TEST_ROOT="$ambiguous" frp_require_single_host_role "$role" >/dev/null 2>&1; then
    echo "FAIL $role installer accepted inconsistent role markers" >&2
    exit 1
  fi
done

python3 - "$ROOT" "$ROOT/install-server.sh" "$ROOT/install-client.sh" "$ROOT/lib/frp-server-upgrade.sh" "$server" "$agent" "$conflict" "$corrupt" "$ambiguous" <<'PY'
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
assert 'flock -n "$FRP_LINUX_LOCK_FD"' in client_upgrade
windows_installer = (root / "windows/install-client.ps1").read_text(encoding="utf-8")
windows_lock = (root / "windows/lib/FrpLock.ps1").read_text(encoding="utf-8")
windows_lock_test = (root / "tests/windows/test-client-lock.ps1").read_text(encoding="utf-8")
assert windows_installer.index("Enter-FrpClientLock") < windows_installer.index("Initialize-FrpDirectories")
assert "[System.IO.FileShare]::None" in windows_lock
assert "exactly one concurrent process owns the lock" in windows_lock_test
sys.path.insert(0, str(root / "lib"))
from frp_doctor import Paths, detect_role
# The service-start guard refuses conflicting or corrupt role state.
for fixture in (sys.argv[7], sys.argv[8], sys.argv[9]):
    for expected_role in ("server", "client"):
        result = subprocess.run(
            [sys.executable, str(root / "lib/frp_doctor.py"), "--root", fixture,
             "--require-role", expected_role], capture_output=True, text=True,
        )
        assert result.returncode != 0 and "requires single" in result.stderr, (
            fixture, expected_role, result.returncode, result.stderr,
        )
from frp_support_bundle import BundleBuilder
from frp_cli_catalog import role_parts
expected = ("partial_server", "partial_client", "conflict", "unknown", "unknown")
with tempfile.TemporaryDirectory(prefix="service-role-preflight-") as temp:
    base = Path(temp)
    server_root = base / "server"
    for relative, content in (
        ("etc/drlink/config.json", "{}\n"),
        ("etc/frp/server_token", "token\n"),
        ("var/lib/drlink/registry.json", "{}\n"),
        ("etc/systemd/system/drlink-server.service", "[Service]\n"),
    ):
        target = server_root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    client_root = base / "client"
    for relative, content in (
        ("etc/frp/client-state.json", '{"schema_version":1}\n'),
        ("etc/frp/frpc.toml", "serverAddr = '127.0.0.1'\n"),
        ("etc/frp/client-identity.key", "fixture\n"),
        ("etc/systemd/system/drlink-client.service", "[Service]\n"),
        ("usr/local/bin/frpc", "fixture\n"),
    ):
        target = client_root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    for role, fixture in (("server", server_root), ("client", client_root)):
        result = subprocess.run(
            [sys.executable, str(root / "lib/frp_doctor.py"), "--root", str(fixture),
             "--require-role", role], capture_output=True, text=True,
        )
        assert result.returncode == 0, (role, result.returncode, result.stderr)

    def snapshot(fixture):
        result = {}
        for path in fixture.rglob("*"):
            relative = str(path.relative_to(fixture))
            if path.is_symlink():
                result[relative] = ("symlink", os.readlink(path), path.lstat().st_mode)
            elif path.is_dir():
                result[relative] = ("directory", path.stat().st_mode)
            elif path.is_file():
                result[relative] = ("file", path.read_bytes(), path.stat().st_mode)
            else:
                result[relative] = ("other", path.lstat().st_mode)
        return result

    # Run each real installer entry function against the opposite installed
    # role. Both installation orders must reject before changing any fixture.
    for role, fixture, script, main_fn in (
        ("server", client_root, "install-server.sh", "frp_server_main"),
        ("client", server_root, "install-client.sh", "frp_client_main"),
    ):
        before = snapshot(fixture)
        env = dict(os.environ, FRP_ROLE_TEST_ROOT=str(fixture))
        if role == "server":
            env.update(FRP_SERVER_SOURCED="1", FRP_SERVER_TEST_ROOT=str(fixture))
        else:
            env.update(FRP_CLIENT_SOURCED="1", FRP_CLIENT_TEST_ROOT=str(fixture))
        result = subprocess.run(
            ["bash", "-c", '. "$1/%s"; %s' % (script, main_fn),
             "bash", str(root)], env=env, capture_output=True, text=True,
        )
        assert result.returncode != 0, (role, "accepted opposite role", result.stdout, result.stderr)
        assert "refusing" in result.stderr.lower(), (role, result.stderr)
        assert snapshot(fixture) == before, (role, "opposite-role install changed fixture")
    print("OPPOSITE_ROLE_INSTALL_NO_MUTATION=PASS")

    # Both uninstallers must reject opposite-role and conflicting state before
    # changing any file. This is the public fail-closed contract for the
    # unsupported combined-role topology.
    for role, fixture, script in (
        ("server", client_root, "uninstall-server.sh"),
        ("client", server_root, "uninstall-client.sh"),
        ("server", Path(sys.argv[7]), "uninstall-server.sh"),
        ("client", Path(sys.argv[7]), "uninstall-client.sh"),
    ):
        before = snapshot(fixture)
        env = dict(os.environ, FRP_UNINSTALL_TEST_ROOT=str(fixture))
        result = subprocess.run(
            ["bash", str(root / script)], env=env, capture_output=True, text=True,
        )
        assert result.returncode != 0, (
            script, "accepted conflicting role", fixture, result.stdout, result.stderr,
        )
        assert "refusing mutation" in result.stderr.lower() or "refusing" in result.stderr.lower(), (
            script, result.stderr,
        )
        assert snapshot(fixture) == before, (script, "changed conflicting role fixture")
    print("OPPOSITE_ROLE_UNINSTALL_NO_MUTATION=PASS")

    server_help = subprocess.check_output(
        ["bash", str(root / "uninstall-server.sh"), "--help"], text=True,
    ).lower()
    assert "if a client role is also installed" not in server_help, server_help
    assert "refus" in server_help and "conflict" in server_help, server_help
    print("SINGLE_ROLE_UNINSTALL_HELP_CONTRACT=PASS")

    for role in ("server", "client"):
        units = sorted((root / role).glob("drlink-*.service"))
        assert units, role
        for unit in units:
            # These only carry connections that the guarded Server authority has approved.
            if unit.name in ("drlink-relay.service", "drlink-web-lane@.service", "drlink-web-client.service"):
                continue
            assert "--require-role %s" % role in unit.read_text(encoding="utf-8"), unit
    fallback = (root / "install-client.sh").read_text(encoding="utf-8")
    assert "ExecStartPre=/usr/bin/python3 /usr/local/lib/drlink/frp_doctor.py --require-role client" in fallback
assert role_parts("partial_server") == (False, True)
assert role_parts("partial_client") == (True, False)
assert role_parts("conflict") == (False, False)
for fixture, want in zip(sys.argv[5:10], expected):
    got = detect_role(Paths(fixture))["role"]
    assert got == want, (fixture, got, want)
ambiguous_info = detect_role(Paths(sys.argv[9]))
assert ambiguous_info["status"] == "FAIL", ambiguous_info
assert "inconsistent" in ambiguous_info["label"].lower(), ambiguous_info
expected_cli = ("partial_server", "partial_client", "conflict", "unknown", "unknown")
for fixture, want in zip(sys.argv[5:10], expected_cli):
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
        inventory = Path(fixture) / "var/lib/drlink/runtime/client-inventory.json"
        inventory.parent.mkdir(parents=True, exist_ok=True)
        inventory.write_text('{"schema_version":2,"clients":{}}\n', encoding="utf-8")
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

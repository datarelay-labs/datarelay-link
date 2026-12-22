#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
fail() { echo "FAIL $*" >&2; exit 1; }

for script in "$ROOT/install-client.sh" "$ROOT/uninstall-client.sh"; do
  if grep -Eq 'exec[[:space:]]+\{[[:alnum:]_]+\}|\{[[:alnum:]_]+\}[[:space:]]*>&-' "$script"; then
    fail "Bash 4 descriptor syntax remains in ${script##*/}"
  fi
  bash -n "$script" || fail "bash -n failed for ${script##*/}"
done

# The runtime lock checks below are Linux-only (flock + /proc); macOS runners
# only need the Bash 3.2 syntax guarantees asserted above.
if [[ "$(uname -s)" != Linux ]]; then
  echo "PASS Bash 3.2 syntax checks (Linux lock checks skipped on $(uname -s))"
  exit 0
fi

command -v flock >/dev/null 2>&1 || fail "flock required"
lock="$WORK/role.lock"
holder="$WORK/holder.sh"
cat >"$holder" <<'EOF'
. "$1/lib/frp-common.sh"
frp_open_linux_lock_fd "$2"
flock -n "$FRP_LINUX_LOCK_FD" || exit 9
trap 'flock -u "$FRP_LINUX_LOCK_FD" 2>/dev/null || true; frp_close_linux_lock_fd "$FRP_LINUX_LOCK_FD"' EXIT
echo ready >"$3"
if [[ "$4" == hold ]]; then
  while :; do sleep 1; done
fi
EOF

ready="$WORK/ready"
bash "$holder" "$ROOT" "$lock" "$ready" normal
[[ -e "$ready" ]] || fail "normal holder did not run"
bash -c '. "$1/lib/frp-common.sh"; frp_open_linux_lock_fd "$2"; flock -n "$FRP_LINUX_LOCK_FD"' _ "$ROOT" "$lock" \
  || fail "lock was not released after normal exit"

rm -f "$ready"
bash "$holder" "$ROOT" "$lock" "$ready" hold &
pid=$!
for _ in {1..50}; do [[ -e "$ready" ]] && break; sleep 0.1; done
[[ -e "$ready" ]] || fail "concurrent holder did not acquire lock"
if bash -c '. "$1/lib/frp-common.sh"; frp_open_linux_lock_fd "$2"; flock -n "$FRP_LINUX_LOCK_FD"' _ "$ROOT" "$lock"; then
  fail "second concurrent acquirer unexpectedly acquired lock"
fi
kill -TERM "$pid"
wait "$pid" || true
bash -c '. "$1/lib/frp-common.sh"; frp_open_linux_lock_fd "$2"; flock -n "$FRP_LINUX_LOCK_FD"' _ "$ROOT" "$lock" \
  || fail "lock was not released by EXIT trap after termination"

# The uninstaller must take the shared role lock without any product lib tree
# and when executed from stdin (curl | bash -s): hold the lock, expect refusal.
uroot="$WORK/uroot"
mkdir -p "$uroot"
mkdir -p "$uroot/etc/frp" "$uroot/etc/drlink" "$uroot/var/lib/drlink" "$uroot/usr/local/bin" \
  "$uroot/usr/local/lib/drlink" "$uroot/etc/systemd/system"
cp "$ROOT/lib/frp_doctor.py" "$uroot/usr/local/lib/drlink/frp_doctor.py"
printf '{}\n' >"$uroot/etc/frp/client-state.json"
: >"$uroot/usr/local/bin/frp-client"
: >"$uroot/usr/local/bin/drlink"
: >"$uroot/etc/systemd/system/drlink-client.service"
rm -f "$ready"
bash "$holder" "$ROOT" "$lock" "$ready" hold &
pid=$!
for _ in {1..50}; do [[ -e "$ready" ]] && break; sleep 0.1; done
[[ -e "$ready" ]] || fail "uninstall holder did not acquire lock"
set +e
uout="$(cd "$WORK" && FRP_UNINSTALL_TEST_ROOT="$uroot" DRLINK_HOST_ROLE_LOCK_FILE="$lock" bash -s <"$ROOT/uninstall-client.sh" 2>&1)"
urc=$?
set -e
kill -TERM "$pid"
wait "$pid" || true
[[ "$urc" == 1 ]] || fail "uninstall under held role lock rc=$urc (want 1): $uout"
grep -q 'another Server or Agent lifecycle operation is already running' <<<"$uout" \
  || fail "uninstall busy message missing: $uout"
grep -q 'FAILURE_CLASS=LOCK_CONTENTION' <<<"$uout" || fail "uninstall busy failure class missing"

echo "PASS macOS Bash 3.2 syntax and Linux host-role lock regressions"

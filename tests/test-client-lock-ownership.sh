#!/usr/bin/env bash
# Agent management lock ownership (IA-36 / AUD-20). Uses the real
# frp_acquire_client_lock / frp_release_client_lock with competing processes.
#  - flock branch: release must never remove the inode other processes may
#    already hold open, otherwise two owners can overlap on different inodes.
#  - no-flock (macOS) branch: a freshly created lock whose owner PID is not yet
#    published must not be stolen; a dead owner must still be reclaimed.
set -Eeuo pipefail
if [[ "${FRP_RETRO_TRACE_LOCK_TEST:-0}" == "1" ]]; then set -x; fi

on_unexpected_error() {
  local status=$?
  trap - ERR
  printf 'FAIL test-client-lock-ownership: line %s: %s (exit %s)\n' \
    "$LINENO" "$BASH_COMMAND" "$status" >&2
  exit "$status"
}
trap on_unexpected_error ERR
on_exit() {
  local status=$?
  if (( status != 0 )); then
    printf 'FAIL test-client-lock-ownership exited at line %s (exit %s)\n' \
      "$LINENO" "$status" >&2
  fi
}
trap on_exit EXIT

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'jobs -p | xargs -r kill 2>/dev/null || true; rm -rf "$WORKDIR"' EXIT

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

export FRP_CLIENT_TEST_ROOT="$WORKDIR/tree"
mkdir -p "$FRP_CLIENT_TEST_ROOT/etc/frp"
# shellcheck disable=SC1091
. "$ROOT/VERSION"
# shellcheck source=../lib/frp-client-common.sh
. "$ROOT/lib/frp-client-common.sh"
LOCK="$(frp_client_lock_dir)"

command -v flock >/dev/null 2>&1 || fail "flock is required for the flock-branch cases"

inode_of() { python3 -c 'import os,sys;print(os.stat(sys.argv[1]).st_ino)' "$1"; }

# --- flock branch -----------------------------------------------------------
unset FRP_CLIENT_LOCK_FD || true
frp_acquire_client_lock || fail "first acquire"
first_inode="$(inode_of "$LOCK")"
if ( frp_release_client_lock ); then
  :
else
  fail "release exited before completing"
fi
# The release ran in a child so a shell-fatal `exec` redirection error is
# observable without terminating this verifier. Close our inherited descriptor.
flock -u "$FRP_CLIENT_LOCK_FD"
exec {FRP_CLIENT_LOCK_FD}>&-
unset FRP_CLIENT_LOCK_FD
[[ -f "$LOCK" ]] || fail "release removed the lock inode (a concurrent holder keeps a dead inode)"
frp_acquire_client_lock || fail "re-acquire after release"
[[ "$(inode_of "$LOCK")" == "$first_inode" ]] || fail "lock inode changed across release"
frp_release_client_lock
pass "flock release keeps a stable lock inode"

# P2 opens the lock before P1 releases; P3 then acquires. P2 must not also win.
frp_acquire_client_lock || fail "P1 acquire"
exec 8>>"$LOCK"
frp_release_client_lock
(
  unset FRP_CLIENT_LOCK_FD || true
  frp_acquire_client_lock || exit 7
  : >"$WORKDIR/p3.held"
  sleep 4
) &
P3=$!
for _ in $(seq 1 50); do [[ -f "$WORKDIR/p3.held" ]] && break; sleep 0.1; done
[[ -f "$WORKDIR/p3.held" ]] || fail "P3 could not acquire"
if flock -n 8; then
  fail "overlapping acquisition: P2 and P3 both hold the management lock"
fi
exec 8>&-
kill "$P3" 2>/dev/null || true
wait "$P3" 2>/dev/null || true
pass "no overlapping owners across release (competing processes)"

# A holder that dies releases the lock without any cleanup (crash recovery).
rm -f "$LOCK" "$LOCK.pid" "$WORKDIR/p3.held"
{ ( unset FRP_CLIENT_LOCK_FD || true; frp_acquire_client_lock && kill -9 "$BASHPID" ); } 2>/dev/null || true
unset FRP_CLIENT_LOCK_FD || true
frp_acquire_client_lock || fail "lock held after owner crash"
frp_release_client_lock
pass "crashed owner does not block the next acquire"

# --- no-flock branch (macOS) ---------------------------------------------------
BIN="$WORKDIR/bin"
mkdir -p "$BIN"
for tool in tr mkdir chmod rm mv dirname python3 sleep touch cat date stat; do
  src="$(command -v "$tool")" && ln -sf "$src" "$BIN/$tool"
done
ORIG_PATH="$PATH"
rm -rf "$LOCK" "$LOCK.pid"
unset FRP_CLIENT_LOCK_FD || true

# Owner PID not yet published (mkdir done, pid write pending): must be held.
mkdir "$LOCK"
if PATH="$BIN" frp_acquire_client_lock 2>/dev/null; then
  PATH="$BIN" frp_release_client_lock
  fail "unpublished fresh lock was stolen"
fi
[[ -d "$LOCK" ]] || fail "fresh unpublished lock was removed"
pass "fresh lock without a published PID is treated as held"

# Dead owner is reclaimed.
printf '999999\n' >"$LOCK/pid"
PATH="$BIN" frp_acquire_client_lock || fail "dead owner was not reclaimed"
[[ "$(tr -d '\n' <"$LOCK/pid")" == "$$" ]] || fail "reclaimed lock not owned by this process"
PATH="$BIN" frp_release_client_lock
[[ ! -e "$LOCK" ]] || fail "mkdir-branch release left the lock"
pass "dead mkdir owner reclaimed; release removes the mkdir lock"

# Crash between mkdir and PID publication must not block forever.
mkdir "$LOCK"
python3 - "$LOCK" <<'PY'
import os, sys, time
old = time.time() - 600
os.utime(sys.argv[1], (old, old))
PY
PATH="$BIN" frp_acquire_client_lock || fail "old unpublished lock never expires"
PATH="$BIN" frp_release_client_lock
PATH="$ORIG_PATH"
pass "old unpublished mkdir lock expires"

# A mkdir that takes a directory made by another one meanwhile for its own (uutils, Ubuntu 26.04) gives the
# lock to one process only. Here another process publishes itself while this one is inside mkdir.
sleep 60 &
other=$!
rm -f "$BIN/mkdir"
cat >"$BIN/mkdir" <<LATE
#!$(command -v bash)
for dir; do :; done
if [[ "\$dir" == "$LOCK" ]]; then "$(command -v mkdir)" "\$dir"; echo $other >"\$dir/pid"; exit 0; fi
exec "$(command -v mkdir)" "\$@"
LATE
chmod 755 "$BIN/mkdir"
if PATH="$BIN" frp_acquire_client_lock 2>/dev/null; then
  fail "took the lock of a live owner after mkdir"
fi
[[ "$(cat "$LOCK/pid")" == "$other" ]] || fail "the owner of the lock was overwritten"
kill "$other"; wait "$other" 2>/dev/null || true
rm -rf "$LOCK"
pass "mkdir alone does not give the lock"

# "exec 9>&- 2>/dev/null" without a command also sends every later error message of the shell to /dev/null.
shown="$( { frp_acquire_client_lock && frp_release_client_lock && echo "a later error" >&2; } 2>&1)"
[[ "$shown" == "a later error" ]] || fail "no error message is shown after the lock was released: $shown"
if grep -nE '(^|[[:space:];])exec [^|;}]*[<>]&-[[:space:]]+2>' "$ROOT"/*.sh "$ROOT"/lib/*.sh "$ROOT"/tools/frp-update "$ROOT"/tools/frp-client; then
  fail "an exec that closes a file also silences the errors that follow"
fi
pass "errors stay visible after the lock is released"

echo "PASS test-client-lock-ownership"

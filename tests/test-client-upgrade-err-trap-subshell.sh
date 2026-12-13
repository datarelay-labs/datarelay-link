#!/usr/bin/env bash
# Regression: the Agent update ERR trap must act only in the shell that armed it.
# With `set -E`, bash (macOS bash 3.2 in particular) also fires ERR traps inside
# command substitutions. A normal non-zero return there (for example
# `$(frp_macos_managed_python)` reporting "no managed runtime") used to run the
# rollback inside the subshell: the rollback status lines were captured as the
# substituted value (a corrupt launchd plist ProgramArguments[0]) and the staged
# update tree was deleted. bash 5 fires the trap in a substitution only for a failing
# simple command, not for a function's non-zero return, so the test executes the
# armed trap action inside a command substitution explicitly.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export FRP_CLIENT_TEST_ROOT="$TMP/root"
. "$ROOT/lib/frp-client-common.sh"

staged="$TMP/staged"
mkdir -p "$staged"
touch "$staged/payload"
rollback_calls="$TMP/rollback-calls"

# Stand-in for the real rollback: records the call and prints what it prints.
frp_client_upgrade_rollback() {
  echo "x" >> "$rollback_calls"
  echo "UPGRADE_ROLLBACK=PASS"
  echo "FAILURE_CLASS=${2:-}"
  return 0
}

_FRP_CLIENT_UPGRADE_MUTATION_STARTED=1
_FRP_CLIENT_UPGRADE_BACKUP="$TMP/backup"
_FRP_CLIENT_UPGRADE_IN_ROLLBACK=0
_FRP_CLIENT_UPGRADE_ROLLBACK_DONE=0

arm() { frp_client_upgrade_arm_err_trap "$staged"; }
arm
action="$(trap -p ERR | sed -e "s/^trap -- '//" -e "s/' ERR$//")"
trap - ERR
[[ -n "$action" ]] || { echo "FAIL: ERR trap was not armed" >&2; exit 1; }
# `trap -p` re-quotes embedded single quotes as '\'' ; undo for eval.
action="${action//\'\\\'\'/\'}"

# Run the armed action the way bash does when the trap fires: inside a function,
# first inside a command substitution (subshell), then in the arming shell.
fire() { local rc=1; false || rc=$?; (exit 1); eval "$action"; }
set +e
out="$(fire 2>&1)"
set -e
if [[ -e "$rollback_calls" ]]; then
  echo "FAIL: rollback ran inside a command-substitution subshell" >&2
  exit 1
fi
if [[ -n "$out" ]]; then
  echo "FAIL: subshell trap output leaked into the captured value: $out" >&2
  exit 1
fi
[[ -e "$staged/payload" ]] || {
  echo "FAIL: staged update tree was removed by a subshell trap" >&2
  exit 1
}

# In the arming shell the trap must still roll back and clean up.
set +e
fire >"$TMP/main.out" 2>&1
rc=$?
set -e
[[ "$rc" == 1 ]] || { echo "FAIL: trap action did not return 1 in the arming shell (rc=$rc)" >&2; exit 1; }
[[ -e "$rollback_calls" ]] || { echo "FAIL: rollback did not run in the arming shell" >&2; exit 1; }
grep -qx 'UPGRADE_ROLLBACK=PASS' "$TMP/main.out" || { echo "FAIL: rollback output missing in the arming shell" >&2; exit 1; }
[[ ! -e "$staged" ]] || { echo "FAIL: staged tree was not removed in the arming shell" >&2; exit 1; }

echo "PASS: test-client-upgrade-err-trap-subshell"

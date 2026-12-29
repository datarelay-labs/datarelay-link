#!/usr/bin/env bash
# frp-project-update --rollback: argument handling and dispatch to the installed
# rollback module. The module's own behaviour is covered by
# tests/test-software-rollback.py; here a stub module records how it is called.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# A private copy of the installed layout (tools/ + lib/) so the wrapper resolves
# the stub module exactly the way it resolves the real one.
mkdir -p "$WORK/tools" "$WORK/lib" "$WORK/state/var/lib/drlink"
cp "$ROOT/tools/frp-project-update" "$WORK/tools/"
cp "$ROOT"/lib/frp-common.sh "$ROOT"/lib/frp_server_config.py "$WORK/lib/"
cat >"$WORK/lib/frp_software_rollback.py" <<'PYSTUB'
import os, sys
with open(os.environ["STUB_LOG"], "a") as log:
    log.write("ARGV=%s\n" % " ".join(sys.argv[1:]))
    log.write("STDIN=%s\n" % sys.stdin.read().strip())
raise SystemExit(int(os.environ.get("STUB_EXIT", "0")))
PYSTUB
UPDATE="$WORK/tools/frp-project-update"
export STUB_LOG="$WORK/stub.log"
export FRP_SERVER_TEST_ROOT="$WORK/state"

run() { : >"$STUB_LOG"; "$UPDATE" "$@" 2>"$WORK/err" </dev/null >"$WORK/out" || return $?; }

# 1. --check is forwarded as a read-only pre-check; nothing else is resolved.
run --rollback --check || fail "--rollback --check failed: $(cat "$WORK/err")"
grep -qx 'ARGV=--check' "$STUB_LOG" || fail "--check not forwarded: $(cat "$STUB_LOG")"
if grep -q 'Resolved release channel' "$WORK/out"; then
  fail "rollback resolved an upstream release identity"
fi
pass ROLLBACK_CHECK_FORWARDED

# 2. Plain --rollback leaves the approval question to the module and keeps stdin.
: >"$STUB_LOG"
echo y | "$UPDATE" --rollback >"$WORK/out" 2>"$WORK/err" || fail "--rollback failed"
grep -qx 'ARGV=' "$STUB_LOG" || fail "plain --rollback passed extra arguments: $(cat "$STUB_LOG")"
grep -qx 'STDIN=y' "$STUB_LOG" || fail "answer did not reach the module"
pass ROLLBACK_APPROVAL_STDIN_PASSTHROUGH

# 3. The module's exit status is the command's exit status.
for code in 1 3 4; do
  rc=0
  STUB_EXIT=$code run --rollback || rc=$?
  [[ "$rc" == "$code" ]] || fail "exit status $code was reported as $rc"
done
pass ROLLBACK_EXIT_STATUS_PRESERVED

# 4. Options that mean "install something else" are refused before any change.
for extra in "--source /tmp/x" "--channel dev"; do
  rc=0
  run --rollback $extra || rc=$?
  [[ "$rc" == "2" ]] || fail "rollback accepted: $extra (rc=$rc)"
  [[ ! -s "$STUB_LOG" ]] || fail "module ran for: $extra"
done
pass ROLLBACK_REJECTS_INSTALL_OPTIONS

# 5. A pending recovery journal blocks the rollback exactly as it blocks an update.
cp "$ROOT/tests/fixtures/server-update-pending.json" "$WORK/state/var/lib/drlink/server-update-pending.json" 2>/dev/null ||
  printf '%s\n' '{"schema_version":2,"operation":"project-update","phase":"commit","previous_version":"2.4.0","candidate_version":"2.4.1","started_at":"2026-12-21T00:00:00Z","mutation_started":true}' \
    >"$WORK/state/var/lib/drlink/server-update-pending.json"
rc=0
run --rollback || rc=$?
[[ "$rc" != "0" ]] || fail "rollback ran with a pending recovery journal"
[[ ! -s "$STUB_LOG" ]] || fail "module ran with a pending recovery journal"
rm -f "$WORK/state/var/lib/drlink/server-update-pending.json"
pass ROLLBACK_BLOCKED_BY_PENDING_JOURNAL

# 6. Help documents the command and changes nothing.
"$UPDATE" --help >"$WORK/out" 2>&1 || fail "--help failed"
grep -q -- '--rollback' "$WORK/out" || fail "--help does not describe --rollback"
[[ ! -s "$STUB_LOG" ]] || fail "--help invoked the rollback module"
pass ROLLBACK_HELP

echo "SOFTWARE_ROLLBACK_WRAPPER_TESTS=PASS"

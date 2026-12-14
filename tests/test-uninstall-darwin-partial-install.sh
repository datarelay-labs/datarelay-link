#!/usr/bin/env bash
# A rejected or interrupted macOS install leaves identity state without the doctor.
# The official uninstall must clean that Agent-only host; Linux and Server roles stay fail-closed.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS $*"; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fn="$(sed -n '/^frp_u_require_expected_role() {/,/^}/p' "$ROOT/uninstall-client.sh")"
[[ -n "$fn" ]] || fail "frp_u_require_expected_role not found"
{
  echo 'frp_u_path() { printf "%s" "/nonexistent-doctor$1"; }'
  echo 'frp_u_has_product_paths() { return 0; }'
  echo 'frp_u_host_is_darwin() { [[ "${T_DARWIN:-0}" == 1 ]]; }'
  printf '%s\n' "$fn"
  echo 'frp_u_require_expected_role "$1"'
} >"$tmp/harness.sh"

# Incomplete install: identity state only, no enrolled Agent state, no launchd job.
skel="$tmp/root/Library/Application Support/drlink"
mkdir -p "$skel/bin" "$skel/lib" "$skel/state"
printf 'k\n' >"$skel/client-identity.key"
FRP_UNINSTALL_TEST_ROOT="$tmp/root" T_DARWIN=1 bash "$tmp/harness.sh" client >"$tmp/darwin.out" 2>"$tmp/darwin.err" || \
  fail "macOS partial install must be removable: $(cat "$tmp/darwin.err")"
[[ ! -e "$skel" ]] || fail "incomplete macOS install state was not removed"
pass "DARWIN_PARTIAL_INSTALL_UNINSTALL_ALLOWED"

# Enrolled Agent state without the doctor stays fail-closed even on macOS.
mkdir -p "$skel"
printf '{}\n' >"$skel/client-state.json"
if FRP_UNINSTALL_TEST_ROOT="$tmp/root" T_DARWIN=1 bash "$tmp/harness.sh" client >/dev/null 2>"$tmp/enrolled.err"; then
  fail "enrolled macOS Agent without doctor must stay fail-closed"
fi
[[ -f "$skel/client-state.json" ]] || fail "enrolled state must not be deleted"
grep -q 'role diagnostics unavailable; refusing uninstall' "$tmp/enrolled.err" || fail "enrolled rejection reason"
pass "DARWIN_ENROLLED_WITHOUT_DOCTOR_FAILS_CLOSED"

if T_DARWIN=0 bash "$tmp/harness.sh" client >/dev/null 2>"$tmp/linux.err"; then
  fail "Linux client with missing doctor must stay fail-closed"
fi
grep -q 'role diagnostics unavailable; refusing uninstall' "$tmp/linux.err" || fail "Linux rejection reason"
pass "LINUX_MISSING_DOCTOR_FAILS_CLOSED"

if T_DARWIN=1 bash "$tmp/harness.sh" server >/dev/null 2>&1; then
  fail "non-client role must stay fail-closed on macOS"
fi
pass "DARWIN_NON_CLIENT_ROLE_FAILS_CLOSED"
echo "UNINSTALL_DARWIN_PARTIAL_INSTALL_TEST=PASS"

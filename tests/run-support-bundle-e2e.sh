#!/usr/bin/env bash
# Lightweight targeted Real E2E for Support Bundle (Linux server + client).
# Optional: set FRP_E2E_SERVER_ALIAS / FRP_E2E_CLIENT_ALIAS. When hosts are
# unreachable, exits 2 as ENVIRONMENT_BLOCKER (does not fail the product).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/tests/lib/support-bundle-e2e.sh"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=12 -o StrictHostKeyChecking=accept-new)
SERVER="${FRP_E2E_SERVER_ALIAS:-frp-e2e-server}"
CLIENT="${FRP_E2E_CLIENT_ALIAS:-frp-e2e-aws}"
OUT_DIR="${FRP_SUPPORT_E2E_OUT:-$ROOT/e2e-reports/support-bundle-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$OUT_DIR"
exec > >(tee -a "$OUT_DIR/run.log") 2>&1

pass(){ echo "PASS $1"; }
fail(){ echo "FAIL $1" >&2; echo "TARGETED_REAL_E2E=FAIL" >"$OUT_DIR/result.env"; exit 1; }
blocker(){ echo "ENVIRONMENT_BLOCKER $1" >&2; echo "TARGETED_REAL_E2E=ENVIRONMENT_BLOCKER" >"$OUT_DIR/result.env"; exit 2; }
sshx(){ local h="$1"; shift; ssh "${SSH_OPTS[@]}" "$h" "$@"; }

echo "=== Support Bundle targeted Real E2E ==="

# Local fixture path always runs (no remote required).
bash "$ROOT/tests/test-support-bundle.sh" | tee "$OUT_DIR/unit.log"
pass "LOCAL_FIXTURE_SUITE"

# Portability: command surface exists for Windows/macOS packaging.
grep -q 'support-bundle' "$ROOT/windows/tools/FrpClient.ps1" || fail "windows command missing"
grep -q 'frp_support_bundle.py' "$ROOT/lib/frp-client-common.sh" || fail "client install missing lib"
grep -q 'frp-support-bundle' "$ROOT/lib/server-project-files.manifest" || fail "server manifest missing tool"
pass "PORTABILITY_COMMAND_SURFACE"

if ! sshx "$SERVER" 'echo ok' >/dev/null 2>&1; then
  blocker "server unreachable ($SERVER); local suite already passed"
fi
if ! sshx "$CLIENT" 'echo ok' >/dev/null 2>&1; then
  blocker "client unreachable ($CLIENT); local suite already passed"
fi

REMOTE_BUNDLE_HOSTS=()
REMOTE_BUNDLE_PATHS=()
cleanup_remote_bundles() {
  local original_rc="${1:-0}" cleanup_rc=0 i
  set +e
  for i in "${!REMOTE_BUNDLE_HOSTS[@]}"; do
    sshx "${REMOTE_BUNDLE_HOSTS[$i]}" "sudo rm -f '${REMOTE_BUNDLE_PATHS[$i]}'" || cleanup_rc=1
  done
  if [[ "$original_rc" -eq 0 && "$cleanup_rc" -ne 0 ]]; then return 1; fi
  return "$original_rc"
}
trap 'cleanup_remote_bundles "$?"' EXIT

# The candidate must already expose the feature through its installed public
# CLI. This E2E does not copy or install ad hoc tools onto either host.
for host in "$SERVER" "$CLIENT"; do
  grep -qi 'support-bundle' <<<"$(sshx "$host" 'sudo drlink help system')" \
    || fail "installed support-bundle command missing on $host"
done
pass "INSTALLED_COMMAND_SURFACE"

run_remote_bundle() {
  local host="$1" label="$2"
  local remote_path="/tmp/frp-support-e2e-${label}-$$.tar.gz"
  REMOTE_BUNDLE_HOSTS+=("$host")
  REMOTE_BUNDLE_PATHS+=("$remote_path")
  support_bundle_remote_roundtrip "$host" "$label" "$remote_path" "$OUT_DIR" \
    || fail "remote bundle failed privacy/content checks on $host"
  pass "REMOTE_${label}_BUNDLE"
}

run_remote_bundle "$SERVER" "server"
run_remote_bundle "$CLIENT" "client"
cleanup_remote_bundles 0 || fail "remote bundle cleanup failed"
trap - EXIT

echo "TARGETED_REAL_E2E=PASS" >"$OUT_DIR/result.env"
echo "ALL SUPPORT BUNDLE E2E CHECKS PASSED"
echo "Report: $OUT_DIR"

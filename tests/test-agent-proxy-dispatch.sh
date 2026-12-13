#!/usr/bin/env bash
# AP-2: the public `drlink set|show|unset proxy` commands must reach
# `frp-client proxy` with exactly the argv that command accepts.
#
# Regression: tools/frpctl always appended the (empty) URL field, so
# `drlink unset proxy` dispatched `frp-client proxy unset ""` and was rejected
# with "Usage: unset proxy" on every Agent. The in-process helper tests called
# frp_client_proxy_cmd directly and never exercised this boundary.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

TREE="$WORKDIR/tree"
mkdir -p "$TREE/etc/frp"
echo '{}' >"$TREE/etc/frp/client-state.json"

argv_of() {
  # Dry run prints the exact argv boundary and executes nothing.
  FRP_CTL_TEST_ROOT="$TREE" FRP_CTL_DRY_RUN=1 FRP_CTL_BIN_DIR="$ROOT/tools" \
    PYTHONDONTWRITEBYTECODE=1 bash "$ROOT/tools/drlink" "$@" 2>&1 |
    sed -n 's/^DISPATCH_ARGV\t//p'
}

got="$(argv_of unset proxy)"
[[ "$got" == '["frp-client", "proxy", "unset"]' ]] || fail "unset proxy argv: $got"
pass "UNSET_PROXY_ARGV_HAS_NO_EXTRA_ARGUMENT"

got="$(argv_of show proxy)"
[[ "$got" == '["frp-client", "proxy", "show"]' ]] || fail "show proxy argv: $got"
pass "SHOW_PROXY_ARGV_HAS_NO_EXTRA_ARGUMENT"

got="$(argv_of set proxy http://127.0.0.1:3128)"
[[ "$got" == '["frp-client", "proxy", "set", "http://127.0.0.1:3128"]' ]] || fail "set proxy argv: $got"
pass "SET_PROXY_ARGV_CARRIES_THE_URL"

# The argv the dispatcher now produces must be accepted by the backend's own
# argument validation (usage errors return 2 before any host change).
export FRP_CLIENT_SOURCED=1
export FRP_HEALTH_CHECK_PY="$ROOT/lib/frp_health_check.py"
# shellcheck source=../install-client.sh
. "$ROOT/install-client.sh"
export FRP_CLIENT_TEST_ROOT="$TREE"
rc=0
out="$(frp_client_proxy_cmd unset extra 2>&1)" || rc=$?
[[ "$rc" == 2 && "$out" == *"Usage: unset proxy"* ]] || fail "unset still has to reject extra arguments (rc=$rc)"
pass "UNSET_PROXY_STILL_REJECTS_EXTRA_ARGUMENTS"

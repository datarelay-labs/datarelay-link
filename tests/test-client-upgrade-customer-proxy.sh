#!/usr/bin/env bash
# An Agent that recorded a customer proxy while the runtime renderer still
# dropped it keeps an frpc.toml without transport.proxyURL: frpc then dials the
# FRP server Direct, and nothing re-renders the file after a software upgrade
# (the lifecycle worker only re-applies on a Server request or local change).
# The upgrade itself must re-apply a saved proxy that is missing from frpc.toml,
# and must fail (so the upgrade rolls back) when it cannot.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

export FRP_CLIENT_SOURCED=1
export FRP_HEALTH_CHECK_PY="$ROOT/lib/frp_health_check.py"
# shellcheck source=../install-client.sh
. "$ROOT/install-client.sh"

ETC="$WORKDIR/etc/frp"
mkdir -p "$ETC"
frp_client_toml_path() { printf '%s\n' "$ETC/frpc.toml"; }
frp_client_state_path() { printf '%s\n' "$ETC/client-state.json"; }
frp_client_proxy_helper() { printf '%s\n' /bin/true; }
frp_load_client_state() { return 0; }
frp_read_existing_token() { printf '%s\n' dummy-token; }
ACTIVATE_CALLS=0
ACTIVATE_RC=0
frp_client_proxy_activate() { ACTIVATE_CALLS=$((ACTIVATE_CALLS + 1)); return "$ACTIVATE_RC"; }

reset() {
  rm -f "$ETC/frpc.toml" "$ETC/agent-proxy.json"
  ACTIVATE_CALLS=0
  ACTIVATE_RC=0
  _frp_client_relay_restarted=0
}
write_toml() { printf '%s\n' 'serverAddr = "203.0.113.10"' 'serverPort = 443' "$@" '[[proxies]]' >"$ETC/frpc.toml"; }
save_proxy() { printf '%s\n' '{"version": 1, "url": "http://10.10.10.100:8080"}' >"$ETC/agent-proxy.json"; }

# 1. Direct Agent (no saved proxy): nothing to reconcile, frpc is not touched.
reset
write_toml 'transport.tls.enable = true'
frp_client_upgrade_reconcile_customer_proxy || fail "direct Agent must pass"
[[ "$ACTIVATE_CALLS" == 0 ]] || fail "direct Agent must not re-apply"
[[ "$_frp_client_relay_restarted" == 0 ]] || fail "direct Agent must not report a restart"
pass "no saved proxy -> untouched"

# 2. Saved proxy already in frpc.toml: idempotent, no restart.
reset
save_proxy
write_toml 'transport.tls.enable = true' 'transport.proxyURL = "http://10.10.10.100:8080"'
frp_client_upgrade_reconcile_customer_proxy || fail "converged Agent must pass"
[[ "$ACTIVATE_CALLS" == 0 ]] || fail "converged Agent must not re-apply"
pass "saved proxy already in frpc.toml -> no restart"

# 3. Saved proxy missing from frpc.toml (the defect): re-applied exactly once.
reset
save_proxy
write_toml 'transport.tls.enable = true'
frp_client_upgrade_reconcile_customer_proxy || fail "stale Agent must be repaired"
[[ "$ACTIVATE_CALLS" == 1 ]] || fail "stale Agent must re-apply once (got $ACTIVATE_CALLS)"
[[ "$_frp_client_relay_restarted" == 1 ]] || fail "repair must be reported as an frpc restart"
pass "saved proxy missing from frpc.toml -> re-applied"

# 4. Re-apply failure must fail the upgrade (no silent Direct fallback).
reset
save_proxy
write_toml 'transport.tls.enable = true'
ACTIVATE_RC=1
if frp_client_upgrade_reconcile_customer_proxy; then
  fail "failed re-apply must fail the upgrade"
fi
[[ "$_frp_client_relay_restarted" == 0 ]] || fail "failed re-apply must not report a restart"
pass "re-apply failure -> upgrade fails"

# 5. A damaged store (a directory where the file belongs) still counts as
#    "saved": it must reach the fail-closed renderer, never be skipped as Direct.
reset
mkdir "$ETC/agent-proxy.json"
write_toml 'transport.tls.enable = true'
frp_client_upgrade_reconcile_customer_proxy || fail "stub activate succeeds"
[[ "$ACTIVATE_CALLS" == 1 ]] || fail "damaged store must not be skipped as Direct"
pass "damaged proxy store is not treated as Direct"

echo "ALL PASS"

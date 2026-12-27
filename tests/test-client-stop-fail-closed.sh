#!/usr/bin/env bash
# Fail-closed management-only stop + reconcile chooses stop when zero enabled.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

export FRP_CLIENT_TEST_ROOT="$WORK/client"
export FRP_CLIENT_LIB="$ROOT/lib/frp-client-common.sh"
mkdir -p "$FRP_CLIENT_TEST_ROOT/etc/frp" "$FRP_CLIENT_TEST_ROOT/var/lib/drlink"
# shellcheck source=../lib/frp-client-common.sh
. "$ROOT/lib/frp-client-common.sh"

# Harness path: stop must succeed and record action.
frp_client_stop
grep -q 'stop drlink-client' "$FRP_CLIENT_TEST_ROOT/var/lib/drlink/update-actions.log" \
  || { echo "FAIL: stop not recorded"; exit 1; }

# Simulated stop failure must surface.
export FRP_CLIENT_HOOK_STOP_FAIL=1
if frp_client_stop; then
  echo "FAIL: stop hook should fail"
  exit 1
fi
unset FRP_CLIENT_HOOK_STOP_FAIL

# The Server released services: the Agent stops when none is left, and restarts when one is.
export FRP_CLIENT_HOOK_LOG="$WORK/hooks.log"
write_state() {
  python3 - "$FRP_CLIENT_TEST_ROOT/etc/frp/client-state.json" <<'PY'
import json, sys
service = lambda sid, port, remote: {"id": sid, "name": sid, "protocol": "tcp", "local_ip": "127.0.0.1",
                                     "local_port": port, "remote_port": remote, "preset": "custom", "enabled": True}
with open(sys.argv[1], "w") as handle:
    json.dump({"schema_version": 1, "allocator_url": "https://example.test/enroll", "frp_server": "example.test",
               "frp_server_port": 7000, "hostname": "zero", "machine_id": "machine-zero", "host_id": "hostzero",
               "transport": "tcp", "services": {"ssh": service("ssh", 22, 6001), "web": service("web", 80, 6002)}},
              handle)
PY
  printf 'serverAddr = "example.test"\nauth.token = "fixture"\n' >"$FRP_CLIENT_TEST_ROOT/etc/frp/frpc.toml"
  : >"$FRP_CLIENT_HOOK_LOG"
}
reconcile() {
  FRP_CLIENT_RECONCILE_REGISTRY_IDS="$1" frp_client_reconcile_released_services
}
actions() { grep -E '^(stop|restart)' "$FRP_CLIENT_HOOK_LOG" | tr '\n' ' ' || true; }

write_state
reconcile '["ssh"]' || { echo "FAIL: reconcile with one service left"; exit 1; }
[[ "$(actions)" == "restart " ]] || { echo "FAIL: one service left must restart, got: $(actions)"; exit 1; }
write_state
reconcile '[]' || { echo "FAIL: reconcile with no service left"; exit 1; }
[[ "$(actions)" == "stop " ]] || { echo "FAIL: no service left must stop and not restart, got: $(actions)"; exit 1; }
! grep -q '^\[\[proxies\]\]' "$FRP_CLIENT_TEST_ROOT/etc/frp/frpc.toml" || { echo "FAIL: a released service is still published"; exit 1; }
write_state
if FRP_CLIENT_HOOK_STOP_FAIL=1 reconcile '[]' 2>"$WORK/stop-fail.err"; then
  echo "FAIL: a failed stop must not be reported as success"; exit 1
fi
grep -q 'RECOVERY_REQUIRED=YES' "$WORK/stop-fail.err" || { echo "FAIL: failed stop without recovery notice"; exit 1; }

echo "CLIENT_STOP_FAIL_CLOSED=PASS"

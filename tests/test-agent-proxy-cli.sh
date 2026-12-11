#!/usr/bin/env bash
# AP-2: `proxy` management command — validate, save, regenerate, restart, rollback.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  rm -rf "$WORKDIR"
}
trap cleanup EXIT
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

export FRP_CLIENT_SOURCED=1
export FRP_HEALTH_CHECK_PY="$ROOT/lib/frp_health_check.py"
# shellcheck source=../install-client.sh
. "$ROOT/install-client.sh"

free_port() { python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()'; }

# A stand-in FRP server (plain TCP listener) and two customer proxies.
FRPS_PORT="$(free_port)"
python3 -c '
import socket,sys,threading
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("127.0.0.1",int(sys.argv[1])));s.listen(8)
while True:
    c,_=s.accept(); c.close()' "$FRPS_PORT" &
PIDS+=("$!")
OK_PORT="$(free_port)"; AUTH_PORT="$(free_port)"
python3 "$ROOT/tests/connect_proxy_fixture.py" --listen "127.0.0.1:$OK_PORT" --log "$WORKDIR/ok.log" &
PIDS+=("$!")
python3 "$ROOT/tests/connect_proxy_fixture.py" --listen "127.0.0.1:$AUTH_PORT" --auth alice:s3cret --log "$WORKDIR/auth.log" &
PIDS+=("$!")
sleep 1

TREE="$WORKDIR/tree"; mkdir -p "$TREE/etc/frp" "$TREE/var/lib/drlink"
export FRP_CLIENT_TEST_ROOT="$TREE"
cat >"$TREE/etc/frp/client-state.json" <<EOF
{"schema_version":1,"host_id":"host-a","frp_server":"127.0.0.1","frp_server_port":$FRPS_PORT,
 "services":{"ssh":{"id":"ssh","name":"SSH","protocol":"tcp","local_ip":"127.0.0.1","local_port":22,"remote_port":6002,"preset":"ssh","enabled":true}}}
EOF
frp_regenerate_toml_from_state "tok-123" || fail "fixture toml"
STATE_SUM="$(sha256sum "$TREE/etc/frp/client-state.json" | cut -d' ' -f1)"
STORE="$TREE/etc/frp/agent-proxy.json"
TOML="$TREE/etc/frp/frpc.toml"

# 1. Direct by default.
out="$(frp_client_proxy_cmd show)"
grep -q 'not set (Direct)' <<<"$out" || fail "show direct: $out"
pass "show direct"

# 2. Credentials in the URL are refused and nothing changes.
if out="$(frp_client_proxy_cmd set "http://alice:s3cret@127.0.0.1:$OK_PORT" 2>&1)"; then fail "creds-in-url accepted"; fi
grep -q 's3cret' <<<"$out" && fail "secret echoed"
[[ ! -e "$STORE" ]] || fail "store written on refused URL"
pass "credentials in URL refused"

# 3. Successful set: route verified, store saved 0600, toml regenerated, restart ran.
export FRP_CLIENT_HOOK_LOG="$WORKDIR/hooks.log"; : >"$FRP_CLIENT_HOOK_LOG"
out="$(frp_client_proxy_cmd set "http://127.0.0.1:$OK_PORT" 2>&1)" || fail "set failed: $out"
grep -q "Route check OK: FRP connection" <<<"$out" || fail "no route check: $out"
[[ -f "$STORE" ]] || fail "store missing"
[[ "$(python3 -c 'import os,stat,sys;print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))' "$STORE")" == 0o600 ]] || fail "store mode"
grep -qx "transport.proxyURL = \"http://127.0.0.1:$OK_PORT\"" "$TOML" || fail "toml lacks proxyURL"
grep -q 'auth.token = "tok-123"' "$TOML" || fail "token lost"
[[ "$(sha256sum "$TREE/etc/frp/client-state.json" | cut -d' ' -f1)" == "$STATE_SUM" ]] || fail "identity/state changed"
grep -q 'CONNECT 127.0.0.1:'"$FRPS_PORT" "$WORKDIR/ok.log" || fail "probe did not use the proxy"
out="$(frp_client_proxy_cmd show)"
grep -q "127.0.0.1:$OK_PORT" <<<"$out" || fail "show lacks endpoint"
pass "set saves, regenerates, preserves identity"

# 4. Unreachable proxy: fail closed, previous setting and toml untouched.
cp "$TOML" "$WORKDIR/toml.before"; cp "$STORE" "$WORKDIR/store.before"
DEAD="$(free_port)"
if frp_client_proxy_cmd set "http://127.0.0.1:$DEAD" >"$WORKDIR/dead.out" 2>&1; then fail "dead proxy accepted"; fi
cmp -s "$TOML" "$WORKDIR/toml.before" || fail "toml changed on probe failure"
cmp -s "$STORE" "$WORKDIR/store.before" || fail "store changed on probe failure"
[[ ! -e "$TREE/etc/frp/agent-proxy.json.candidate" ]] || fail "candidate left behind"
pass "unreachable proxy rejected without change"

# 5. Authenticating proxy without credentials (non-interactive) is rejected (407).
if frp_client_proxy_cmd set "http://127.0.0.1:$AUTH_PORT" >"$WORKDIR/auth.out" 2>&1; then fail "407 proxy accepted"; fi
grep -qi 'authentication' "$WORKDIR/auth.out" || fail "407 not explained"
cmp -s "$STORE" "$WORKDIR/store.before" || fail "store changed on 407"
pass "authentication failure rejected"

# 6. Restart failure rolls back to the previous proxy and regenerates toml.
export FRP_CLIENT_HOOK_RESTART_FAIL=1
if frp_client_proxy_cmd unset >"$WORKDIR/rb.out" 2>&1; then fail "restart failure not reported"; fi
unset FRP_CLIENT_HOOK_RESTART_FAIL
cmp -s "$STORE" "$WORKDIR/store.before" || fail "store not restored after failed unset"
grep -qx "transport.proxyURL = \"http://127.0.0.1:$OK_PORT\"" "$TOML" || fail "toml not restored"
pass "restart failure rolls back"

# 7. Failed activation of a first-time proxy also returns to Direct.
frp_client_proxy_cmd unset >/dev/null 2>&1 || fail "unset"
[[ ! -e "$STORE" ]] || fail "unset left store"
grep -q proxyURL "$TOML" && fail "unset left proxyURL"
export FRP_CLIENT_HOOK_PROXY_FAIL=1
if frp_client_proxy_cmd set "http://127.0.0.1:$OK_PORT" >"$WORKDIR/rb2.out" 2>&1; then fail "proxy registration failure not reported"; fi
unset FRP_CLIENT_HOOK_PROXY_FAIL
[[ ! -e "$STORE" ]] || fail "first-time failed set left store"
grep -q proxyURL "$TOML" && fail "first-time failed set left proxyURL"
pass "failed first activation returns to Direct"

# 8. unset when already Direct is a no-op.
out="$(frp_client_proxy_cmd unset)"
grep -qi 'already' <<<"$out" || fail "unset noop message: $out"
[[ "$(sha256sum "$TREE/etc/frp/client-state.json" | cut -d' ' -f1)" == "$STATE_SUM" ]] || fail "state changed at end"
pass "unset when Direct is a no-op"

# 9. Installer-carried customer proxy is persisted for this Agent only.
D="$WORKDIR/install"; mkdir -p "$D"
SERVICES="$WORKDIR/services.json"
cat >"$SERVICES" <<'EOF'
[{"id":"ssh","name":"SSH","protocol":"tcp","local_ip":"127.0.0.1","local_port":22,"remote_port":6002,"preset":"ssh"}]
EOF
( DRLINK_CUSTOMER_PROXY="http://127.0.0.1:$OK_PORT" frp_client_persist_customer_proxy "$D" >/dev/null ) \
  || fail "installer proxy persist"
[[ -f "$D/agent-proxy.json" ]] || fail "installer proxy store missing"
[[ "$(python3 -c 'import os,stat,sys;print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))' "$D/agent-proxy.json")" == 0o600 ]] \
  || fail "installer proxy store mode"
render_frpc_toml "$D/frpc.toml" "203.0.113.10" "443" "tok" "host-b" "$SERVICES" || fail "render with installer proxy"
grep -qx "transport.proxyURL = \"http://127.0.0.1:$OK_PORT\"" "$D/frpc.toml" || fail "installer proxy not in frpc.toml"
[[ ! -e "$D/agent-proxy.json.candidate" ]] || fail "installer left a candidate"
pass "installer persists the carried proxy"

# 10. A credential-bearing or malformed carried proxy fails closed.
D2="$WORKDIR/install-bad"; mkdir -p "$D2"
for bad in "http://alice:s3cret@127.0.0.1:8080" "https://127.0.0.1:8080" "127.0.0.1:8080"; do
  if ( DRLINK_CUSTOMER_PROXY="$bad" frp_client_persist_customer_proxy "$D2" >/dev/null 2>&1 ); then
    fail "carried proxy accepted: $bad"
  fi
  [[ ! -e "$D2/agent-proxy.json" ]] || fail "store written for bad carried proxy"
done
pass "invalid carried proxy fails closed"

# 11. No carried proxy leaves the Agent direct.
D3="$WORKDIR/install-direct"; mkdir -p "$D3"
( unset DRLINK_CUSTOMER_PROXY; frp_client_persist_customer_proxy "$D3" ) || fail "direct install persist"
[[ ! -e "$D3/agent-proxy.json" ]] || fail "direct install wrote a store"
pass "no carried proxy stays Direct"

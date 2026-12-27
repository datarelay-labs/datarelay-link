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
( frp_client_toml_path() { printf '%s\n' "$D/frpc.toml"; }
  render_frpc_toml "$D/frpc.toml" "203.0.113.10" "443" "tok" "host-b" "$SERVICES" ) || fail "render with installer proxy"
grep -qx "transport.proxyURL = \"http://127.0.0.1:$OK_PORT\"" "$D/frpc.toml" || fail "installer proxy not in frpc.toml"
[[ ! -e "$D/agent-proxy.json.candidate" ]] || fail "installer left a candidate"
pass "installer persists the carried proxy"

# 10. A login that Bootstrap asked for on this host is kept, readable by the owner only;
#     a malformed proxy fails closed.
DL="$WORKDIR/install-login"; mkdir -p "$DL"
SEEN="$( ( DRLINK_CUSTOMER_PROXY="http://alice:s3%40cret@127.0.0.1:8080" frp_client_persist_customer_proxy "$DL" ) 2>&1 )" \
  || fail "login from Bootstrap refused"
[[ "$SEEN" != *cret* ]] || fail "login printed"
[[ "$(python3 -c 'import os,stat,sys;print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))' "$DL/agent-proxy.json")" == 0o600 ]] \
  || fail "login store mode"
grep -q 'alice:s3%40cret@127.0.0.1:8080' "$DL/agent-proxy.json" || fail "login not kept"
pass "installer keeps the login Bootstrap asked for"
D2="$WORKDIR/install-bad"; mkdir -p "$D2"
for bad in "https://127.0.0.1:8080" "http://127.0.0.1" "127.0.0.1:8080"; do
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

# 12. An interrupt between "setting stored" and "restart finished" restores the previous
#     setting, re-renders frpc.toml to match and releases the management lock.
OK2_PORT="$(free_port)"
python3 "$ROOT/tests/connect_proxy_fixture.py" --listen "127.0.0.1:$OK2_PORT" --log "$WORKDIR/ok2.log" &
PIDS+=("$!")
sleep 1
BLOCK_MARK="$WORKDIR/restart.blocking"
frp_client_restart_runtime_cmd() {
  # Block once (interruptibly) when asked; every later call (the abort path) returns at once.
  if [[ -n "${IE_BLOCK_RESTART:-}" && ! -e "$BLOCK_MARK" ]]; then
    : >"$BLOCK_MARK"
    sleep 30 &
    wait $!
  fi
  return 0
}
interrupt_set() {
  # $1 = proxy URL to set; $2 = signal (defaults to TERM). Wait until restart blocks.
  local signal="${2:-TERM}"
  rm -f "$BLOCK_MARK"
  ( IE_BLOCK_RESTART=1 frp_client_proxy_cmd set "$1" ) >"$WORKDIR/int.out" 2>&1 &
  local pid=$! i
  for i in $(seq 1 100); do [[ -e "$BLOCK_MARK" ]] && break; sleep 0.1; done
  [[ -e "$BLOCK_MARK" ]] || { kill "$pid" 2>/dev/null || true; fail "set never reached the restart step"; }
  kill -"$signal" "$pid"
  local rc=0
  wait "$pid" || rc=$?
  INT_RC="$rc"
}

# 12a. Interrupted first-time set returns to Direct.
interrupt_set "http://127.0.0.1:$OK_PORT"
[[ "$INT_RC" == 143 ]] || fail "interrupted set exit status $INT_RC (want 143)"
[[ ! -e "$STORE" ]] || fail "interrupted first set left a store"
grep -q proxyURL "$TOML" && fail "interrupted first set left proxyURL in frpc.toml"
[[ ! -e "$TREE/etc/frp/agent-proxy.json.candidate" && ! -e "$TREE/etc/frp/agent-proxy.json.previous" ]] \
  || fail "interrupt left candidate/previous files"
# The lock file is a stable inode that release keeps; only its owner marker goes.
[[ ! -e "$TREE/etc/frp/client-manage.lock.pid" ]] || fail "interrupt left the management lock owner"
frp_client_proxy_cmd show >/dev/null || fail "lock not reusable after interrupt"
pass "interrupted first set returns to Direct and frees the lock"

# INT retains the conventional 128+SIGINT status on an independent first set.
interrupt_set "http://127.0.0.1:$OK_PORT" INT
[[ "$INT_RC" == 130 ]] || fail "interrupted set exit status $INT_RC (want 130)"
[[ ! -e "$STORE" ]] || fail "interrupted INT set left a store"
pass "SIGINT interrupted first set returns to Direct"

# 12b. Interrupted change over an existing proxy restores that proxy in store and frpc.toml.
frp_client_proxy_cmd set "http://127.0.0.1:$OK_PORT" >/dev/null 2>&1 || fail "baseline set"
cp "$STORE" "$WORKDIR/store.keep"
interrupt_set "http://127.0.0.1:$OK2_PORT"
[[ "$INT_RC" == 143 ]] || fail "interrupted change exit status $INT_RC (want 143)"
cmp -s "$STORE" "$WORKDIR/store.keep" || fail "interrupted change did not restore the previous store"
grep -qx "transport.proxyURL = \"http://127.0.0.1:$OK_PORT\"" "$TOML" || fail "frpc.toml disagrees with the store after interrupt"
grep -q "$OK2_PORT" "$TOML" && fail "new proxy leaked into frpc.toml"
pass "interrupted change restores store and frpc.toml together"

# 12c. Interrupted unset restores the proxy as well.
rm -f "$BLOCK_MARK"
( IE_BLOCK_RESTART=1 frp_client_proxy_cmd unset ) >"$WORKDIR/int.out" 2>&1 &
UP=$!
for i in $(seq 1 100); do [[ -e "$BLOCK_MARK" ]] && break; sleep 0.1; done
[[ -e "$BLOCK_MARK" ]] || { kill "$UP" 2>/dev/null || true; fail "unset never reached the restart step"; }
kill -TERM "$UP"; wait "$UP" || true
cmp -s "$STORE" "$WORKDIR/store.keep" || fail "interrupted unset did not restore the store"
grep -qx "transport.proxyURL = \"http://127.0.0.1:$OK_PORT\"" "$TOML" || fail "frpc.toml not restored after interrupted unset"
pass "interrupted unset restores the proxy"

# 12d. The failed-activation rollback must not be interruptible between the
# rollback itself and the phase change that follows it: a "set" recovery run
# after the previous setting is back would delete it as an unconfirmed one.
python3 - "$ROOT/lib/frp-client-common.sh" <<'PY' || fail "rollback is not shielded from interruption"
import re, sys
src = open(sys.argv[1], encoding="utf-8").read()
body = src[src.index("frp_client_proxy_change() {"):]
body = body[:body.index("\nfrp_print_state_services()")]
def validate(text):
    executable = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
    roll = executable.index('python3 "$py" rollback --dir "$dir"')
    shield = executable.rindex("trap '' INT TERM HUP", 0, roll)
    phase = executable.index('_FRP_PROXY_PHASE="resync"')
    rearms = {
        signal: re.search(r"^\s*trap 'frp_client_proxy_signal_exit " + status +
                          r" \"\$py\" \"\$dir\" \"\$state\" \"\$token\"' " + signal +
                          r"\s*$", executable, re.M)
        for signal, status in (("INT", "130"), ("TERM", "143"), ("HUP", "129"))
    }
    assert shield < roll < phase, (shield, roll, phase)
    assert all(match and match.start() > phase for match in rearms.values()), rearms

validate(body)
for signal in ("INT", "TERM", "HUP"):
    mutated = re.sub(r"^\s*trap 'frp_client_proxy_signal_exit .*' " + signal + r"\s*$\n?",
                     "", body, count=1, flags=re.M)
    try:
        validate(mutated)
    except (AssertionError, ValueError):
        continue
    raise AssertionError("guard accepted missing %s re-arm" % signal)
PY
pass "rollback is shielded from interruption until the phase is resync"

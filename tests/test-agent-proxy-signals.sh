#!/usr/bin/env bash
# Proxy settings roll back and preserve the conventional status for each signal.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'if [[ -f "$WORK/block.pid" ]]; then kill "$(cat "$WORK/block.pid")" 2>/dev/null || true; fi; rm -rf "$WORK"' EXIT
export FRP_CLIENT_SOURCED=1 FRP_CLIENT_TEST_ROOT="$WORK/tree"
export PROXY_SIGNAL_LOG="$WORK/actions.log" PROXY_SIGNAL_BLOCK="$WORK/block"
mkdir -p "$FRP_CLIENT_TEST_ROOT/etc/frp"
touch "$WORK/proxy.py" "$WORK/state.json"
. "$ROOT/install-client.sh"

frp_client_proxy_helper() { printf '%s\n' "$WORK/proxy.py"; }
frp_client_toml_path() { printf '%s\n' "$WORK/frpc.toml"; }
frp_client_state_path() { printf '%s\n' "$WORK/state.json"; }
frp_load_client_state() { return 0; }
frp_read_existing_token() { printf token; }
frp_acquire_client_lock() { printf 'acquire\n' >>"$PROXY_SIGNAL_LOG"; }
frp_release_client_lock() { printf 'release\n' >>"$PROXY_SIGNAL_LOG"; }
frp_regenerate_toml_from_state() { printf 'render %s\n' "$1" >>"$PROXY_SIGNAL_LOG"; }
frp_client_restart_runtime_cmd() { printf 'restart\n' >>"$PROXY_SIGNAL_LOG"; }
python3() { printf 'python3 %s\n' "$*" >>"$PROXY_SIGNAL_LOG"; }
frp_client_proxy_change() {
  _FRP_PROXY_PHASE=set
  : >"$PROXY_SIGNAL_BLOCK"
  sleep 30 &
  printf '%s\n' "$!" >"$WORK/block.pid"
  wait "$!"
}

check_signal() {
  local signal="$1" expected="$2" double_signal="${3:-0}" pid rc=0 i
  rm -f "$PROXY_SIGNAL_BLOCK" "$WORK/block.pid" "$PROXY_SIGNAL_LOG"
  ( frp_client_proxy_cmd set http://proxy.example.test:3128 ) >"$WORK/$signal.out" 2>&1 &
  pid=$!
  for i in $(seq 1 100); do [[ -e "$PROXY_SIGNAL_BLOCK" ]] && break; sleep 0.05; done
  [[ -e "$PROXY_SIGNAL_BLOCK" ]] || { kill "$pid" 2>/dev/null || true; echo "FAIL $signal did not reach restart" >&2; exit 1; }
  kill -"$signal" "$pid"
  if [[ "$double_signal" == 1 ]]; then
    kill -"$signal" "$pid" 2>/dev/null || true
  fi
  wait "$pid" || rc=$?
  [[ "$rc" == "$expected" ]] || { echo "FAIL $signal exit=$rc expected=$expected" >&2; exit 1; }
  grep -q '^python3 .* recover .*--mode set$' "$PROXY_SIGNAL_LOG" || { echo "FAIL $signal did not restore stored state" >&2; exit 1; }
  grep -q '^render token$' "$PROXY_SIGNAL_LOG" || { echo "FAIL $signal did not regenerate configuration" >&2; exit 1; }
  grep -q '^restart$' "$PROXY_SIGNAL_LOG" || { echo "FAIL $signal did not restart runtime" >&2; exit 1; }
  grep -q '^python3 .* finish ' "$PROXY_SIGNAL_LOG" || { echo "FAIL $signal did not finish transaction" >&2; exit 1; }
  grep -q '^release$' "$PROXY_SIGNAL_LOG" || { echo "FAIL $signal did not release lock" >&2; exit 1; }
  if [[ "$double_signal" == 1 ]] && [[ "$(grep -c '^python3 .* recover .*--mode set$' "$PROXY_SIGNAL_LOG")" != 1 ]]; then
    echo "FAIL $signal double delivery started nested recovery" >&2
    exit 1
  fi
}

check_signal INT 130 1
check_signal TERM 143
check_signal HUP 129
echo PASS_AGENT_PROXY_SIGNAL_RESTORE

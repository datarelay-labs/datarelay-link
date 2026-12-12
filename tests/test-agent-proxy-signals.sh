#!/usr/bin/env bash
# Proxy settings roll back and preserve the conventional status for each signal.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'if [[ -f "$WORK/block.pid" ]]; then kill "$(cat "$WORK/block.pid")" 2>/dev/null || true; fi; rm -rf "$WORK"' EXIT
export FRP_CLIENT_SOURCED=1 FRP_CLIENT_TEST_ROOT="$WORK/tree"
export PROXY_SIGNAL_LOG="$WORK/actions.log" PROXY_SIGNAL_BLOCK="$WORK/block"
PROXY_SIGNAL_SOURCE="${PROXY_SIGNAL_SOURCE:-$ROOT/lib/frp-client-common.sh}"
CLIENT_TRAPS="$(sed 's/#.*//' "$ROOT/tools/frp-client")"
COMMENTED_SOURCE="$(cat "$ROOT/tools/frp-client"; printf '%s\n' "# trap 'exit 130' INT" "# trap 'exit 143' TERM")"
COMMENTED_TRAPS="$(sed 's/#.*//' <<<"$COMMENTED_SOURCE")"
[[ "$(grep -Fc "trap 'exit 130' INT" <<<"$COMMENTED_TRAPS")" == \
   "$(grep -Fc "trap 'exit 130' INT" <<<"$CLIENT_TRAPS")" ]] || {
  echo "FAIL signal trap guard counted a comment" >&2; exit 1;
}
if grep -Eq "trap 'exit 130' INT TERM" <<<"$CLIENT_TRAPS" || \
  [[ "$(grep -Fc "trap 'exit 130' INT" <<<"$CLIENT_TRAPS")" -lt 2 ]] || \
  [[ "$(grep -Fc "trap 'exit 143' TERM" <<<"$CLIENT_TRAPS")" -lt 2 ]]; then
  echo "FAIL frp-client signal traps do not preserve per-signal exit status" >&2
  exit 1
fi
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

# Deliver a second signal synchronously from the recovery callback. It lands
# in the old pre-trap window and must not start a nested rollback.
DOUBLE_LOG="$WORK/double-signal.log"
set +e
bash -c '
  source "$1"
  log="$2"
  trap '\''frp_client_proxy_signal_exit 130 py dir state token'\'' INT
  frp_client_proxy_abort() {
    printf "abort\\n" >>"$log"
    if [[ ! -e "$log.once" ]]; then
      : >"$log.once"
      kill -INT "$BASHPID"
      sleep 0.05
    fi
  }
  frp_client_proxy_signal_exit 130 py dir state token
' bash "$PROXY_SIGNAL_SOURCE" "$DOUBLE_LOG"
double_rc=$?
set -e
[[ "$double_rc" == 130 ]] || { echo "FAIL deterministic double signal exit=$double_rc" >&2; exit 1; }
[[ "$(wc -l <"$DOUBLE_LOG")" == 1 ]] || { echo "FAIL second signal entered rollback twice" >&2; exit 1; }

# Only the runtime restart child resets the parent's ignored signals.
bash -c 'source "$1"; trap "" INT TERM HUP; frp_client_proxy_recovery_child reset python3 -c '\''import signal; assert all(signal.getsignal(s) != signal.SIG_IGN for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP))'\''' bash "$PROXY_SIGNAL_SOURCE"

# If a second terminal signal arrives while recovery is running, it remains
# ignored and a failed recover must leave .previous untouched (no finish call).
RECOVERY_MARK="$WORK/agent-proxy.json.previous"
RECOVERY_LOG="$WORK/recovery.log"
bash -c '
  source "$1"
  mark="$2"; log="$3"
  _FRP_PROXY_PHASE=set
  python3() {
    if [[ "$*" == *" recover "* ]]; then
      : >"$mark"
      kill -INT "$BASHPID"
      sleep 0.05
      printf "recover-failed\\n" >>"$log"
      return 1
    fi
    if [[ "$*" == *" finish "* ]]; then rm -f "$mark"; printf "finish\\n" >>"$log"; fi
  }
  frp_regenerate_toml_from_state() { :; }
  frp_client_restart_runtime_cmd() { :; }
  frp_release_client_lock() { :; }
  : >"$mark"
  frp_client_proxy_abort py "$WORK" state token
  [[ -f "$mark" ]] || exit 31
  ! grep -q finish "$log"
' bash "$PROXY_SIGNAL_SOURCE" "$RECOVERY_MARK" "$RECOVERY_LOG"
[[ -f "$RECOVERY_MARK" ]] || { echo "FAIL interrupted recover removed .previous" >&2; exit 1; }
! grep -q finish "$RECOVERY_LOG" || { echo "FAIL finish ran after recover failure" >&2; exit 1; }
echo PASS_AGENT_PROXY_SIGNAL_RESTORE

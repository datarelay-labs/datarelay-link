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
  [[ "$(grep -Fc "trap 'exit 130' INT" <<<"$CLIENT_TRAPS")" -lt 1 ]] || \
  [[ "$(grep -Fc "trap 'exit 143' TERM" <<<"$CLIENT_TRAPS")" -lt 1 ]]; then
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

# A preserved transaction marker blocks subsequent set/unset and names the
# existing helper's exact recovery invocation before any candidate is made.
mkdir -p "$FRP_CLIENT_TEST_ROOT/etc/frp"
PREVIOUS="$WORK/agent-proxy.json.previous"
: >"$PREVIOUS"
rm -f "$PROXY_SIGNAL_LOG"
if frp_client_proxy_cmd set http://proxy.example.test:3128 >"$WORK/recovery-required.out" 2>&1; then
  echo "FAIL proxy change accepted with a pending recovery marker" >&2; exit 1
fi
grep -Fq "python3 \"$WORK/proxy.py\" recover --dir \"$WORK\" --mode set" \
  "$WORK/recovery-required.out" || { echo "FAIL recovery instruction missing exact helper command" >&2; exit 1; }
if grep -q '^python3 .* candidate ' "$PROXY_SIGNAL_LOG" 2>/dev/null; then
  echo "FAIL proxy candidate was created before recovery" >&2; exit 1
fi
grep -q '^release$' "$PROXY_SIGNAL_LOG" || { echo "FAIL recovery guard did not release client lock" >&2; exit 1; }
rm -f "$PREVIOUS"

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

# A second terminal signal while recover runs must be ignored. Successful
# recovery completes and finishes; failed recovery preserves .previous.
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
      printf "recover-done\\n" >>"$log"
      return 0
    fi
    if [[ "$*" == *" finish "* ]]; then rm -f "$mark"; printf "finish\\n" >>"$log"; fi
  }
  frp_regenerate_toml_from_state() { :; }
  frp_client_restart_runtime_cmd() { :; }
  frp_release_client_lock() { :; }
  : >"$mark"
  frp_client_proxy_abort py "$WORK" state token
  [[ -f "$log" ]] || exit 32
  grep -q '^recover-done$' "$log" || exit 33
  grep -q '^finish$' "$log" || exit 34
' bash "$PROXY_SIGNAL_SOURCE" "$RECOVERY_MARK" "$RECOVERY_LOG"
[[ ! -f "$RECOVERY_MARK" ]] || { echo "FAIL successful recover did not finish .previous" >&2; exit 1; }

RECOVERY_FAIL_MARK="$WORK/agent-proxy-fail.json.previous"
RECOVERY_FAIL_LOG="$WORK/recovery-fail.log"
bash -c '
  source "$1"
  mark="$2"; log="$3"
  _FRP_PROXY_PHASE=set
  python3() {
    if [[ "$*" == *" recover "* ]]; then printf "recover-failed\\n" >>"$log"; return 1; fi
    if [[ "$*" == *" finish "* ]]; then rm -f "$mark"; printf "finish\\n" >>"$log"; fi
  }
  frp_regenerate_toml_from_state() { :; }
  frp_client_restart_runtime_cmd() { :; }
  frp_release_client_lock() { :; }
  : >"$mark"
  frp_client_proxy_abort py "$WORK" state token
  [[ -f "$mark" ]] || exit 41
  [[ -f "$log" ]] || exit 42
  ! grep -q finish "$log" || exit 43
' bash "$PROXY_SIGNAL_SOURCE" "$RECOVERY_FAIL_MARK" "$RECOVERY_FAIL_LOG"
[[ -f "$RECOVERY_FAIL_MARK" ]] || { echo "FAIL failed recover removed .previous" >&2; exit 1; }
[[ -f "$RECOVERY_FAIL_LOG" ]] || { echo "FAIL failed recover log is missing" >&2; exit 1; }
! grep -q finish "$RECOVERY_FAIL_LOG" || { echo "FAIL finish ran after recover failure" >&2; exit 1; }

REAL_RECOVERY_DIR="$WORK/real-recovery"
mkdir -p "$REAL_RECOVERY_DIR"
printf 'candidate-state\n' >"$REAL_RECOVERY_DIR/agent-proxy.json"
printf 'previous-state\n' >"$REAL_RECOVERY_DIR/agent-proxy.json.previous"
PYTHONDONTWRITEBYTECODE=1 command python3 -B "$ROOT/lib/drlink_agent_proxy.py" recover \
  --dir "$REAL_RECOVERY_DIR" --mode set >/dev/null
[[ "$(cat "$REAL_RECOVERY_DIR/agent-proxy.json")" == previous-state ]] || {
  echo "FAIL real recover did not restore .previous contents" >&2; exit 1;
}
[[ ! -e "$REAL_RECOVERY_DIR/agent-proxy.json.previous" ]] || {
  echo "FAIL real recover did not consume .previous" >&2; exit 1;
}

# Negative control: resetting signals in the recovery child makes the signal
# terminate recovery before the completion marker is written.
if sed 's/frp_client_proxy_recovery_child ignore python3 "$py" recover/frp_client_proxy_recovery_child reset python3 "$py" recover/' \
    "$PROXY_SIGNAL_SOURCE" >"$WORK/reset-recover.sh"; then
  if cmp -s "$PROXY_SIGNAL_SOURCE" "$WORK/reset-recover.sh"; then
    echo "FAIL reset-signal negative control did not mutate recovery mode" >&2; exit 1
  fi
  reset_rc=0
  if bash -c '
      source "$1"
      mark="$2"; log="$3"
      _FRP_PROXY_PHASE=set
      python3() { if [[ "$*" == *" recover "* ]]; then kill -INT "$BASHPID"; printf "recover-done\\n" >>"$log"; fi; }
      frp_regenerate_toml_from_state() { :; }; frp_client_restart_runtime_cmd() { :; }
      frp_release_client_lock() { :; }; : >"$mark"
      frp_client_proxy_abort py "$WORK" state token
      [[ -f "$log" ]] && grep -q recover-done "$log"
    ' bash "$WORK/reset-recover.sh" "$WORK/reset.json.previous" "$WORK/reset.log" \
      2>"$WORK/reset.err"; then
    reset_rc=0
  else
    reset_rc=$?
  fi
  # With signals reset, INT kills only the recovery subshell. The abort path
  # then reports RECOVERY_REQUIRED, and the control exits 1 because the
  # completion line was never written. Any other status is a different failure.
  if [[ "$reset_rc" -ne 1 ]]; then
    echo "FAIL reset-signal negative control exited $reset_rc, expected 1" >&2
    exit 1
  fi
  grep -q '^RECOVERY_REQUIRED:' "$WORK/reset.err" || {
    echo "FAIL reset-signal negative control did not report RECOVERY_REQUIRED" >&2; exit 1;
  }
  [[ -f "$WORK/reset.json.previous" ]] || {
    echo "FAIL reset-signal control did not preserve the recovery marker" >&2; exit 1;
  }
  if [[ -f "$WORK/reset.log" ]] && grep -q '^recover-done$' "$WORK/reset.log"; then
    echo "FAIL reset-signal control unexpectedly wrote recover-done" >&2; exit 1
  fi
fi
echo PASS_AGENT_PROXY_SIGNAL_RESTORE

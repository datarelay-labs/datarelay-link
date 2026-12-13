#!/usr/bin/env bash
# Regression: wait_for_proxies must stay portable to the one-true-awk shipped
# with macOS, which rejects a newline inside an `awk -v name=value` assignment
# ("awk: newline in string"). With two or more expected proxies the readiness
# check failed on macOS even though frpc had started every proxy, leaving new
# Remote Services DEGRADED.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

fail() { echo "FAIL $*" >&2; exit 1; }
pass() { echo "PASS $*"; }

REAL_AWK="$(command -v awk)"
export REAL_AWK
mkdir -p "$WORK/bin"
cat > "$WORK/bin/awk" <<'EOSHIM'
#!/usr/bin/env bash
# Emulates macOS awk: a -v assignment value may not contain a newline.
prev=""
for arg in "$@"; do
  if [[ "$prev" == "-v" && "$arg" == *$'\n'* ]]; then
    echo "awk: newline in string ${arg%%$'\n'*}... at source line 1" >&2
    exit 2
  fi
  prev="$arg"
done
exec "$REAL_AWK" "$@"
EOSHIM
chmod +x "$WORK/bin/awk"
export PATH="$WORK/bin:$PATH"

# Prove the shim really rejects the old shape before relying on it.
if "$WORK/bin/awk" -v required=$'a\nb' 'BEGIN{exit 0}' 2>/dev/null; then
  fail "strict awk shim does not reject a newline in -v"
fi

export FRP_CLIENT_TEST_ROOT="$WORK/root"
mkdir -p "$WORK/root"
# shellcheck source=../lib/frp-common.sh
. "$ROOT/lib/frp-common.sh"
# shellcheck source=../lib/frp-client-common.sh
. "$ROOT/lib/frp-client-common.sh"

LOGS=""
frp_client_recent_runtime_logs() { printf '%s\n' "$LOGS"; }
export FRP_PROXY_WAIT_SLEEP_S=0 FRP_PROXY_WAIT_MAX_ATTEMPTS=2

LOGS=$'[I] [client/service.go:332] [r1] login to server success, get run id [r1]\n[I] [client/control.go:174] [r1] [h-rs-ssh] start proxy success\n[I] [client/control.go:174] [r1] [h-rs-web] start proxy success'
wait_for_proxies h-rs-ssh h-rs-web || fail "two ready proxies were not accepted"
pass "MULTI_PROXY_READY_WITH_STRICT_AWK"

wait_for_proxies h-rs-ssh || fail "single ready proxy was not accepted"
pass "SINGLE_PROXY_READY_WITH_STRICT_AWK"

wait_for_proxies --since-cursor=x H-RS-WEB h-rs-ssh || fail "names are not case-insensitive"
pass "PROXY_NAMES_CASE_INSENSITIVE"

LOGS=$'[I] [client/service.go:332] [r1] login to server success, get run id [r1]\n[I] [client/control.go:174] [r1] [h-rs-ssh] start proxy success'
if wait_for_proxies h-rs-ssh h-rs-web; then fail "a missing proxy was accepted"; fi
pass "MISSING_PROXY_REJECTED"

LOGS=$'[I] [client/service.go:332] [r1] login to server success, get run id [r1]\n[I] [client/control.go:174] [r1] [h-rs-ssh] start proxy success\n[I] [client/control.go:174] [r1] [h-rs-web] start proxy error\n'
if wait_for_proxies h-rs-ssh h-rs-web; then fail "a failed proxy was accepted"; fi
pass "FAILED_PROXY_REJECTED"

LOGS=$'[I] [client/control.go:174] [r1] [h-rs-ssh] start proxy success\n[I] [client/control.go:174] [r1] [h-rs-web] start proxy success'
if wait_for_proxies h-rs-ssh h-rs-web; then fail "proxies without a login were accepted"; fi
pass "NO_LOGIN_REJECTED"

echo "WAIT_FOR_PROXIES_PORTABLE_AWK=PASS"

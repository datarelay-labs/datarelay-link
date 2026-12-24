#!/usr/bin/env bash
# The Server's two HTTP services are ready when /healthz answers: one request a try, no fixed number of tries,
# and a unit that stops is reported at once. Real installer functions, mocked systemd and curl.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export FRP_SERVER_SOURCED=1
. "$ROOT/install-server.sh"
export FRP_SERVER_TEST_ROOT="$WORK/host"
mkdir -p "$FRP_SERVER_TEST_ROOT/etc/drlink"
frp_server_skip_systemd() { return 1; }
frp_allocator_ready_interval_sec() { printf '%s' 0.02; }
frp_allocator_ready_timeout_sec() { printf '%s' "$LIMIT"; }
frp_server_journalctl() { echo "JOURNAL $2"; }
frp_server_systemctl() {
  case "$1" in
    is-active) [[ ! -f "$WORK/stopped" ]] ;;
    status) echo "STATUS $2" ;;
  esac
}
frp_server_curl() {
  local n; n=$(( $(cat "$WORK/calls") + 1 )); echo "$n" >"$WORK/calls"
  printf '%s' "${*: -1}" >"$WORK/url"
  (( n < DIES_AT )) || touch "$WORK/stopped"
  if (( n <= REFUSED )); then printf '\n000'; return 7; fi
  printf 'detail\n%s' "$CODE"
}
fail() { echo "FAIL $1" >&2; cat "$WORK/err" >&2; exit 1; }
reset() { echo 0 >"$WORK/calls"; rm -f "$WORK/stopped"; LIMIT=5 REFUSED=0 CODE=200 DIES_AT=1000000; }
check() { "$1" >/dev/null 2>"$WORK/err"; }

while read -r run unit url; do
  reset; check "$run" || fail "$unit: ready"
  [[ "$(cat "$WORK/calls")" == 1 ]] || fail "$unit: more than one request"
  [[ "$(cat "$WORK/url")" == "$url" ]] || fail "$unit: address"
  reset; REFUSED=14; check "$run" || fail "$unit: a late listener"
  [[ "$(cat "$WORK/calls")" == 15 ]] || fail "$unit: requests of a late listener"
  reset; LIMIT=1 CODE=503; ! check "$run" || fail "$unit: HTTP 503"
  grep -q 'last HTTP 503' "$WORK/err" && grep -q 'body: detail' "$WORK/err" || fail "$unit: the answer is not shown"
  grep -q "STATUS $unit" "$WORK/err" && grep -q "JOURNAL $unit" "$WORK/err" || fail "$unit: diagnostics"
  reset; LIMIT=1 REFUSED=1000000; ! check "$run" || fail "$unit: refused"
  grep -q 'last HTTP 000,' "$WORK/err" || fail "$unit: code of a refused connection"
  reset; LIMIT=60 REFUSED=1000000 DIES_AT=3; ! check "$run" || fail "$unit: stopped"
  [[ "$(cat "$WORK/calls")" == 3 ]] || fail "$unit: waited for a stopped unit"
  echo "PASS $unit"
done <<'LIST'
frp_server_health_access drlink-access http://127.0.0.1:6101/healthz
frp_server_health_mcp_bridge drlink-mcp-bridge http://127.0.0.1:6103/healthz
LIST
reset; echo '{"access_plugin_addr":"127.0.0.1:6191"}' >"$FRP_SERVER_TEST_ROOT/etc/drlink/config.json"
check frp_server_health_access && [[ "$(cat "$WORK/url")" == http://127.0.0.1:6191/healthz ]] || fail "configured address"
echo "PASS configured address"

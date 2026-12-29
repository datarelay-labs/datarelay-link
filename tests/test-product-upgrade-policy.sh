#!/usr/bin/env bash
# Mixed-version policy of the Agent update: an Agent must not become newer than its Server.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

export FRP_CLIENT_TEST_ROOT="$WORKDIR/client"
export FRP_CLIENT_LIB="$ROOT/lib/frp-client-common.sh"
mkdir -p "$FRP_CLIENT_TEST_ROOT/etc/frp" "$FRP_CLIENT_TEST_ROOT/etc/drlink"
# shellcheck source=../lib/frp-client-common.sh
. "$ROOT/lib/frp-client-common.sh"
printf '%s\n' '{"schema_version":1,"allocator_url":"https://server.example.test/enroll","frp_server":"server.example.test","frp_server_port":443,"hostname":"a","machine_id":"m","host_id":"a-m","transport":"wss","services":{}}' \
  >"$FRP_CLIENT_TEST_ROOT/etc/frp/client-state.json"
CA="$FRP_CLIENT_TEST_ROOT/etc/drlink/allocator-ca.crt"
echo fixture >"$CA"

# The Server's answer; the request is recorded.
frp_client_server_artifact_curl() {
  printf '%s\n' "$*" >"$WORKDIR/request"
  [[ -n "$SERVER_ANSWER" ]] || { echo "curl: (7) connection refused" >&2; return 7; }
  printf '%s\n' "$SERVER_ANSWER"
}
check() { # SERVER CANDIDATE
  SERVER_ANSWER="{\"ok\":true,\"project_version\":\"$1\"}"
  frp_client_require_server_compatible_for_upgrade "$2" >"$WORKDIR/out" 2>&1
}

for pair in "2.4.0 2.4.0" "2.4.1 2.4.0" "2.10.0 2.9.9" "3.0.0 2.4.9"; do
  # shellcheck disable=SC2086
  check $pair || { cat "$WORKDIR/out" >&2; fail "Server and candidate $pair refused"; }
  [[ ! -s "$WORKDIR/out" ]] || fail "Server and candidate $pair: unexpected notice"
done
pass "AGENT_NOT_NEWER_THAN_SERVER_ACCEPTED"

for pair in "2.4.0 2.4.1" "2.9.9 2.10.0" "2.4 2.4.1"; do
  # shellcheck disable=SC2086
  if check $pair; then fail "Server and candidate $pair accepted"; fi
  grep -q 'SERVER_VERSION_TOO_OLD' "$WORKDIR/out" || fail "Server and candidate $pair: failure class"
  grep -q 'Upgrade the Server first' "$WORKDIR/out" || fail "Server and candidate $pair: no way out"
done
pass "AGENT_NEWER_THAN_SERVER_REFUSED"

grep -qF -- "--cacert $CA " "$WORKDIR/request" || fail "the Server was not verified with the enrolled CA: $(cat "$WORKDIR/request")"
grep -qF 'https://server.example.test/healthz' "$WORKDIR/request" || fail "another address was asked: $(cat "$WORKDIR/request")"
mv "$CA" "$FRP_CLIENT_TEST_ROOT/etc/frp/allocator-ca.crt"
if check 2.4.0 2.4.1; then fail "older Server accepted with the CA at its former place"; fi
grep -qF -- "--cacert $FRP_CLIENT_TEST_ROOT/etc/frp/allocator-ca.crt " "$WORKDIR/request" || fail "former CA place not used"
pass "VERSION_GATE_CA_PATH"

# A Server that does not say its version is reported; the update goes on.
for SERVER_ANSWER in "" '{"ok":true}' 'not json'; do
  frp_client_require_server_compatible_for_upgrade 2.4.1 >"$WORKDIR/out" 2>&1 || fail "unreadable Server version stopped the update: $SERVER_ANSWER"
  grep -q 'version of the Server could not be read' "$WORKDIR/out" || fail "unreadable Server version not reported: $SERVER_ANSWER"
done
pass "UNREADABLE_SERVER_VERSION_REPORTED"

echo "PRODUCT_UPGRADE_POLICY_TEST=PASS"

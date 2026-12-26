#!/usr/bin/env bash
# Agent maintenance reports what failed and leaves the previous state: keys, state file, pause, updates, macOS paths.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

export FRP_CLIENT_TEST_ROOT="$WORK/root" FRP_CLIENT_SOURCED=1
mkdir -p "$FRP_CLIENT_TEST_ROOT/etc/frp" "$FRP_CLIENT_TEST_ROOT/etc/drlink" "$FRP_CLIENT_TEST_ROOT/var/lib/drlink"
# shellcheck source=../lib/frp-common.sh
. "$ROOT/lib/frp-common.sh"
# shellcheck source=../lib/frp-client-common.sh
. "$ROOT/lib/frp-client-common.sh"

if (frp_mgmt_auth_py() { printf '%s' "$WORK/no-such-program.py"; }; frp_identity_status() { printf 'none'; }
    frp_identity_ensure 2>"$WORK/err"); then fail "an Agent without a key goes on"; fi
grep -q 'management key of this Agent could not be created' "$WORK/err" || fail "the missing key is not reported"
pass "KEY_CREATION_FAILURE_STOPS_ENROLLMENT"

# The token is read from the environment, never from the arguments.
printf '[]\n' >"$WORK/services.json"
mkdir -p "$WORK/bin"
cat >"$WORK/bin/python3" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$@" >>"$WORK/arguments"
exec $(command -v python3) "\$@"
EOF
chmod +x "$WORK/bin/python3"
PATH="$WORK/bin:$PATH" render_frpc_toml "$WORK/frpc.toml" relay.example 443 secret-token host "$WORK/services.json" tcp ||
  fail "frpc.toml is not rendered"
grep -q 'auth.token = "secret-token"' "$WORK/frpc.toml" || fail "the token is missing in frpc.toml"
if grep -q 'secret-token' "$WORK/arguments"; then fail "the token is an argument"; fi
pass "TOKEN_IS_NO_ARGUMENT"

# Requests to the Server end; a download names its own limits after the common ones.
touch "$WORK/ca.crt"
(
  frp_allocator_ca_path() { printf '%s' "$WORK/ca.crt"; }
  curl() { printf '%s ' "$@"; }
  said="$(frp_allocator_curl --max-time 5 https://relay.example/)"
  [[ "$said" == *'--connect-timeout 15 --max-time 90'*'--max-time 5 https://relay.example/'* ]]
) || fail "requests to the Server have no time limit"
pass "REQUESTS_HAVE_A_LIMIT"

# A pause that cannot end the connection for published hostnames stays a pause and says so.
rc=0
said="$(
  frp_client_stop() { :; }
  frp_client_web_connection() { return 1; }
  frp_client_pause_cmd 2>&1
)" || rc=$?
[[ "$rc" != 0 && "$said" == *'published hostnames still runs'* ]] || fail "the running connection is not reported"
grep -q '"intent": "paused"' "$FRP_CLIENT_TEST_ROOT/var/lib/drlink/agent-lifecycle.json" || fail "the Agent is recorded as running"
frp_client_is_paused || fail "a paused Agent counts as running"
printf '{"inte' >"$FRP_CLIENT_TEST_ROOT/var/lib/drlink/agent-lifecycle.json"
frp_client_is_paused || fail "a damaged record counts as running"
rm "$FRP_CLIENT_TEST_ROOT/var/lib/drlink/agent-lifecycle.json"
if frp_client_is_paused; then fail "an Agent without a record counts as paused"; fi
pass "PAUSE_IS_KEPT"

# Files that cannot be copied stop an update before and while it installs.
printf 'old\n' >"$WORK/live"
if (cp() { return 1; }; frp_client_atomic_install "$ROOT/VERSION" "$WORK/live" 0644 2>/dev/null); then fail "a failed copy installs"; fi
if (cp() { printf 'part' >"${!#}"; }; frp_client_atomic_install "$ROOT/VERSION" "$WORK/live" 0644 2>/dev/null); then
  fail "a cut copy installs"
fi
[[ "$(cat "$WORK/live")" == old ]] || fail "a failed copy replaced the file"
if (install() { return 1; }; frp_client_upgrade_stage "$ROOT" "$WORK/staged" 2>/dev/null); then fail "an incomplete package is prepared"; fi
if (frp_client_upgrade_destinations() { return 1; }; frp_client_upgrade_stage "$ROOT" "$WORK/staged"); then
  fail "an update without its file list goes on"
fi
pass "UPDATE_STOPS_AT_A_FAILED_COPY"

# The Server version is asked over the way of management; without an answer the reason is told.
# This Server has a certificate that only the CA of the enrollment confirms.
python3 - "$ROOT" "$WORK" "$FRP_CLIENT_TEST_ROOT/etc" <<'PY' &
import http.server, json, shutil, ssl, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1] + "/lib")
import frp_pki
class Health(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"project_version": "2.4.0"}'
        self.send_response(200 if self.path == "/healthz" else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_args): pass
pki = frp_pki.ensure_pki(sys.argv[2] + "/pki", "127.0.0.1")
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Health)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(pki["server_crt"], pki["server_key"])
server.socket = context.wrap_socket(server.socket, server_side=True)
shutil.copy(pki["ca_crt"], sys.argv[3] + "/drlink/allocator-ca.crt")
state = Path(sys.argv[3] + "/frp/client-state.json")
state.with_suffix(".new").write_text(json.dumps({"allocator_url": "https://127.0.0.1:%d/enroll" % server.server_port}))
state.with_suffix(".new").replace(state)
server.serve_forever()
PY
health=$!
trap 'kill "$health" 2>/dev/null || true; rm -rf "$WORK"' EXIT
rm -f "$FRP_CLIENT_TEST_ROOT/etc/frp/client-state.json"
for _ in {1..300}; do [[ -f "$FRP_CLIENT_TEST_ROOT/etc/frp/client-state.json" ]] && break; sleep .1; done
if said="$(frp_client_require_server_compatible_for_upgrade 2.5.0 2>&1)"; then fail "an Agent may be newer than its Server: $said"; fi
said="$(frp_client_require_server_compatible_for_upgrade 2.4.0 2>&1)" || fail "an equal version is refused"
[[ -z "$said" ]] || fail "the version of the Server was not read: $said"
kill "$health"
frp_client_server_artifact_curl() { printf 'curl: (28) Connection timed out\nMore details here\n' >&2; return 28; }
said="$(frp_client_require_server_compatible_for_upgrade 2.5.0 2>&1)" || fail "an unreachable Server stops a repair"
[[ "$said" == *'Connection timed out'* ]] || fail "the unread version is not reported"
# A remark of a program on the way is no part of the answer, and an answer without a version is told.
frp_client_server_artifact_curl() { echo 'a remark of Python' >&2; printf '{"project_version": "2.4.0"}'; }
if frp_client_require_server_compatible_for_upgrade 2.5.0 >/dev/null 2>&1; then fail "a remark hides the version of the Server"; fi
frp_client_server_artifact_curl() { printf 'busy'; }
said="$(frp_client_require_server_compatible_for_upgrade 2.5.0 2>&1)" || fail "an answer without a version stops a repair"
[[ "$said" == *'could not be read'* ]] || fail "an answer without a version is not reported"
pass "SERVER_VERSION_BEFORE_AGENT_UPDATE"

# macOS: later commands use the directory of the installation, whatever their PATH says.
export FRP_TEST_UNAME_S=Darwin FRP_MACOS_STATE_ROOT=/state
mkdir -p "$FRP_CLIENT_TEST_ROOT/state"
[[ "$(PATH=/usr/bin:/bin frp_macos_map_path /usr/local/bin/drlink)" == /usr/local/bin/drlink ]] || fail "default directory"
mkdir -p "$FRP_CLIENT_TEST_ROOT/opt/homebrew/bin"
touch "$FRP_CLIENT_TEST_ROOT/opt/homebrew/bin/frp-client"
[[ "$(frp_macos_map_path /usr/local/bin/drlink)" == /opt/homebrew/bin/drlink ]] || fail "an installed command is not found"
rm "$FRP_CLIENT_TEST_ROOT/opt/homebrew/bin/frp-client"
echo /opt/homebrew >"$FRP_CLIENT_TEST_ROOT/state/cli-prefix"
[[ "$(frp_macos_map_path /usr/local/bin/drlink)" == /opt/homebrew/bin/drlink ]] || fail "the recorded directory is not used"
cat >"$WORK/bin/launchctl" <<EOF
#!/usr/bin/env bash
printf '\t\t"%s" => %s\n' "$FRP_MACOS_LAUNCHD_LABEL" "\$STATE"
EOF
chmod +x "$WORK/bin/launchctl"
export FRP_TEST_CMD_PATH="$WORK/bin" STATE
for pair in true:1 disabled:1 false:0 enabled:0; do
  rc=0
  STATE="${pair%:*}"
  (unset FRP_CLIENT_TEST_ROOT; frp_client_autostart_enabled) || rc=1
  [[ "$rc" == "${pair#*:}" ]] || fail "launchctl says $STATE"
done
pass "MACOS_PATH_AND_AUTOSTART"

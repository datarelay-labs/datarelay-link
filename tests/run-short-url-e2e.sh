#!/usr/bin/env bash
# Real E2E for Zero-Touch short URL (Option B) with publicly trusted TLS.
# Uses cloudflared quick tunnel as the operator reverse proxy edge.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${FRP_E2E_PROFILE:-baseline-linux}"
SERVER_ALIAS="${FRP_E2E_SERVER_ALIAS:-}"
# shellcheck source=lib/require-release-target.sh
source "$ROOT/tests/lib/require-release-target.sh"
source "$ROOT/tests/lib/zero_touch_input.sh"
source "$ROOT/tests/lib/short-url-tunnel.sh"
source "$ROOT/tests/lib/short-url-reboot.sh"
frp_require_release_target || exit 1

SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=5)
RUN_ID="${FRP_E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
OUT_DIR="${FRP_E2E_OUT_DIR:-$ROOT/e2e-reports/short-url-e2e-$RUN_ID}"
HEAD_SHA="$(git -C "$ROOT" rev-parse HEAD)"
# Prefer a GitHub-raw SHA that is actually published (unpushed HEAD 404s).
INSTALLER_SHA="${FRP_E2E_INSTALLER_SHA:-$HEAD_SHA}"
if [[ -z "${FRP_E2E_INSTALLER_SHA:-}" ]]; then
  candidates=("$HEAD_SHA")
  branch="$(git -C "$ROOT" branch --show-current 2>/dev/null || true)"
  if [[ -n "$branch" ]]; then
    upstream="$(git -C "$ROOT" rev-parse --abbrev-ref "$branch@{upstream}" 2>/dev/null || true)"
    if [[ -n "$upstream" ]]; then
      candidates+=("$(git -C "$ROOT" rev-parse "$upstream" 2>/dev/null || true)")
      mb="$(git -C "$ROOT" merge-base HEAD "$upstream" 2>/dev/null || true)"
      [[ -n "$mb" ]] && candidates+=("$mb")
    fi
  fi
  for sha in "${candidates[@]}"; do
    [[ -n "$sha" ]] || continue
    url="https://raw.githubusercontent.com/datarelay-labs/datarelay-link/${sha}/dist/bootstrap-client.sh"
    code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 8 "$url" 2>/dev/null || echo 000)"
    if [[ "$code" == "200" ]]; then
      INSTALLER_SHA="$sha"
      break
    fi
  done
fi
INSTALLER_URL="https://raw.githubusercontent.com/datarelay-labs/datarelay-link/${INSTALLER_SHA}/dist/bootstrap-client.sh"
mkdir -p "$OUT_DIR"
SUMMARY="$OUT_DIR/summary.txt"
: >"$SUMMARY"

note() { printf '%s\n' "$*" | tee -a "$SUMMARY"; }
fail() { note "FAIL $*"; exit 1; }
pass() { note "PASS $*"; }
# Something that the test itself needs is missing. That says nothing about the product, and it is no PASS either.
blocked() { note "BLOCKED $*"; note "SHORT_URL_REAL_E2E=BLOCKED"; exit 3; }

case "$PROFILE" in
  baseline-linux|linux|ubuntu)
    CLIENT_ALIAS="${FRP_E2E_CLIENT_ALIAS:-frp-e2e-client}"
    TUNNEL_SSH_USER="${FRP_E2E_TUNNEL_SSH_USER:-aella}"
    CLIENT_LABEL="${FRP_E2E_CLIENT_LABEL:-short-url-linux}"
    ;;
  amazon-linux-2023|al2023|aws)
    CLIENT_ALIAS="${FRP_E2E_CLIENT_ALIAS:-frp-e2e-aws}"
    TUNNEL_SSH_USER="${FRP_E2E_TUNNEL_SSH_USER:-ec2-user}"
    CLIENT_LABEL="${FRP_E2E_CLIENT_LABEL:-short-url-al2023}"
    ;;
  rocky-linux-8.10|rocky8|rocky)
    CLIENT_ALIAS="${FRP_E2E_CLIENT_ALIAS:-frp-e2e-rocky8}"
    TUNNEL_SSH_USER="${FRP_E2E_TUNNEL_SSH_USER:-root}"
    CLIENT_LABEL="${FRP_E2E_CLIENT_LABEL:-short-url-rocky8}"
    ;;
  *) fail "unknown profile $PROFILE" ;;
esac

# Use the owner-assigned client for this profile; never fall back to a baked-in
# lab alias when the inventory is unavailable or the explicit alias conflicts.
INVENTORY_ROW="$(python3 "$ROOT/tools/e2e_host_inventory.py" profile "$PROFILE")" \
  || fail "profile is not assigned in the E2E host inventory"
IFS=$'\t' read -r ASSIGNED_PROFILE ASSIGNED_CLIENT _EXPECTED_HOST _TUNNEL_USER _PLATFORM_KIND <<<"$INVENTORY_ROW"
if [[ -n "${FRP_E2E_CLIENT_ALIAS:-}" && "$FRP_E2E_CLIENT_ALIAS" != "$ASSIGNED_CLIENT" ]]; then
  fail "client alias conflicts with assigned profile $ASSIGNED_PROFILE"
fi
CLIENT_ALIAS="$ASSIGNED_CLIENT"
TUNNEL_SSH_USER="${FRP_E2E_TUNNEL_SSH_USER:-$_TUNNEL_USER}"

note "PROFILE=$PROFILE"
note "HEAD_SHA=$HEAD_SHA"
note "INSTALLER_SHA=$INSTALLER_SHA"
note "INSTALLER_URL=$INSTALLER_URL"
note "CLIENT_ALIAS=$CLIENT_ALIAS"

ssh_server() { ssh "${SSH_OPTS[@]}" "$SERVER_ALIAS" "$@"; }
ssh_client() { ssh "${SSH_OPTS[@]}" "$CLIENT_ALIAS" "$@"; }
BOOTSTRAP_HOST=""
CLIENT_HOSTS_BACKUP="/etc/hosts.frp-shorturl-$RUN_ID"
SHORTURL_HOSTS_SEEDED=0
SERVER_SETTINGS_SNAPSHOTTED=0
ORIG_BOOTSTRAP_HOSTNAME=''
ORIG_INSTALLER_URL=''
short_url_begin "$RUN_ID" || exit 1

restore_client_hosts() {
  if [[ "${SHORTURL_HOSTS_SEEDED:-0}" == "1" ]]; then
    ssh_client "sudo bash -c 'if [[ -f $CLIENT_HOSTS_BACKUP ]]; then mv -f $CLIENT_HOSTS_BACKUP /etc/hosts; fi'" >/dev/null 2>&1 || return 1
    SHORTURL_HOSTS_SEEDED=0
  fi
}

snapshot_server_settings() {
  local snapshot
  snapshot="$(ssh_server 'sudo python3 - <<'"'"'PY'"'"'
import json
cfg = json.load(open("/etc/drlink/config.json", encoding="utf-8"))
print(json.dumps({
    "bootstrap_hostname": str(cfg.get("bootstrap_hostname") or ""),
    "client_installer_url": str(cfg.get("client_installer_url") or ""),
}))
PY
')"
  ORIG_BOOTSTRAP_HOSTNAME="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["bootstrap_hostname"])' <<<"$snapshot")"
  ORIG_INSTALLER_URL="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["client_installer_url"])' <<<"$snapshot")"
  SERVER_SETTINGS_SNAPSHOTTED=1
  note "SERVER_SETTINGS_SNAPSHOT=PASS"
}

restore_server_settings() {
  [[ "${SERVER_SETTINGS_SNAPSHOTTED:-0}" == "1" ]] || return 0
  local rc=0
  if [[ -n "$ORIG_BOOTSTRAP_HOSTNAME" ]]; then
    ssh_server "sudo /usr/local/bin/drlink set server bootstrap-hostname $(printf '%q' "$ORIG_BOOTSTRAP_HOSTNAME")" >/dev/null 2>&1 || rc=1
  else
    ssh_server "sudo /usr/local/bin/drlink unset server bootstrap-hostname" >/dev/null 2>&1 || rc=1
  fi
  if [[ "$rc" == "0" ]]; then
    SERVER_SETTINGS_SNAPSHOTTED=0
    note "SERVER_SETTINGS_RESTORE=PASS"
    return 0
  fi
  note "SERVER_SETTINGS_RESTORE=FAIL"
  return 1
}

cleanup_all() {
  local original_rc=$?
  local cleanup_rc=0
  trap '' HUP INT TERM
  trap - EXIT
  set +e
  # The public address first: nothing of the rest needs it.
  if short_url_cleanup; then
    note "SHORT_URL_CLEANUP=PASS"
  else
    note "SHORT_URL_CLEANUP=FAIL (look for $SHORT_URL_DIR on the Server; it ends by itself after ${SHORT_URL_MAX_SECONDS:-3600} s)"
    cleanup_rc=1
  fi
  restore_client_hosts || { note "CLIENT_HOSTS_RESTORE=FAIL"; cleanup_rc=1; }
  restore_server_settings || cleanup_rc=1
  if [[ "$original_rc" == "0" && "$cleanup_rc" != "0" ]]; then
    exit 1
  fi
  exit "$original_rc"
}
# From here on every way out closes what this run opened: the end, a failure, a timeout, an interrupt.
trap 'cleanup_all' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Verify installer URL is publicly fetchable (stock TLS).
curl -fsSL --proto '=https' --tlsv1.2 -o /dev/null -w '%{http_code}\n' "$INSTALLER_URL" \
  | grep -qx '200' || fail "installer URL not publicly fetchable with stock TLS"
pass "INSTALLER_PUBLIC_TLS"

# The operator supplies one remote binary and its expected digest. No download
# or mutable "latest" channel is allowed in the qualification script.
short_url_require_cloudflared || blocked "test fixture: no operator-provided cloudflared with a matching hash. The product itself needs none."
CLOUDFLARED_PATH="$FRP_E2E_CLOUDFLARED_PATH"

# Refresh server project tools from this branch via stdin bootstrap upgrade.
# Match FRP_RELEASE_CHANNEL to the tree's embedded release-manifest channel
# (stable/vPROJECT vs dev/main). Hardcoding "dev" against a stable-identity
# candidate produces a false "release metadata channel mismatch".
TREE_CHANNEL="$(python3 - "$ROOT/release-manifest.json" <<'PY'
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
channel = str(data.get("channel") or "").strip().lower()
if channel not in ("development", "dev", "preview", "stable"):
    raise SystemExit("unsupported release-manifest channel: %r" % channel)
if channel == "dev":
    channel = "development"
print(channel)
PY
)"
note "Updating server tools from local tree (FRP_RELEASE_CHANNEL=$TREE_CHANNEL)"
ssh_server "sudo env FRP_RELEASE_CHANNEL='$TREE_CHANNEL' FRP_CLIENT_INSTALLER_URL='$INSTALLER_URL' bash -s -- --upgrade" \
  <"$ROOT/dist/bootstrap-server.sh" >"$OUT_DIR/server-upgrade.log" 2>&1 \
  || { cat "$OUT_DIR/server-upgrade.log"; fail "server upgrade"; }
pass "SERVER_UPGRADE"

# Start a tiny allowlisted HTTP→HTTPS proxy on the server (operator reverse proxy),
# then expose it with cloudflared (publicly trusted TLS).
PROXY_PORT="${SHORT_URL_PROXY_PORT:-18080}"
short_url_start_proxy "$PROXY_PORT" <<'PY' || blocked "test fixture: the proxy did not start on the Server; is port $PROXY_PORT in use?"
#!/usr/bin/env python3
"""Minimal Option-B allowlist proxy for short-URL Real E2E."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import re
import ssl
import urllib.error
import urllib.request

UPSTREAM = "https://127.0.0.1:" + os.environ["UPSTREAM_PORT"]
ALLOW = re.compile(r'^/([A-Za-z0-9_-]{8}|ca\.crt|healthz|bootstrap/entry/(?:request|redeem)|enroll|artifacts/.*)$')
CTX = ssl._create_unverified_context()

class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        msg = fmt % args
        msg = re.sub(r' /[A-Za-z0-9_-]{8}(?=[ ?])', ' /<redacted>', msg)
        print(msg, flush=True)

    def _proxy(self, method):
        path = self.path.split('?', 1)[0]
        if not ALLOW.match(path):
            self.send_response(404)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(b'not found\n')
            return
        length = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(length) if length > 0 else None
        req = urllib.request.Request(UPSTREAM + (path if path == '/healthz' else self.path), data=body, method=method)
        for key in ('Content-Type', 'X-Enrollment-ID', 'X-Timestamp', 'X-Signature', 'X-Entry-Key-Proof', 'X-Mgmt-Auth'):
            if key in self.headers:
                req.add_header(key, self.headers[key])
        try:
            with urllib.request.urlopen(req, context=CTX, timeout=60) as resp:
                data = resp.read()
                self.send_response(resp.status)
                for hk, hv in resp.headers.items():
                    lk = hk.lower()
                    if lk in ('transfer-encoding', 'connection', 'content-length'):
                        continue
                    self.send_header(hk, hv)
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        except OSError as exc:
            if not isinstance(exc, urllib.error.HTTPError):
                self.send_error(502)      # the request arrived, and the Server did not answer it
                return
            data = exc.read()
            self.send_response(exc.code)
            self.send_header('Content-Type', exc.headers.get('Content-Type', 'text/plain'))
            self.send_header('Content-Length', str(len(data)))
            for hk in ('Cache-Control', 'Pragma', 'X-Content-Type-Options', 'Referrer-Policy'):
                if exc.headers.get(hk):
                    self.send_header(hk, exc.headers.get(hk))
            self.end_headers()
            self.wfile.write(data)

    def do_GET(self):
        self._proxy('GET')

    def do_POST(self):
        self._proxy('POST')

ThreadingHTTPServer(('127.0.0.1', int(os.environ['PORT'])), H).serve_forever()
PY
short_url_start_tunnel "$PROXY_PORT" || blocked "test fixture: cloudflared could not be started"
for _ in $(seq 1 "${SHORT_URL_HOSTNAME_ATTEMPTS:-30}"); do
  BOOTSTRAP_HOST="$(short_url_hostname)"
  [[ -z "$BOOTSTRAP_HOST" ]] || break
  sleep 2
done
[[ -n "$BOOTSTRAP_HOST" ]] || {
  ssh_server "tail -80 '$SHORT_URL_DIR/tunnel.log'" >"$OUT_DIR/tunnel-debug.log" || true
  blocked "test fixture: Cloudflare gave no temporary address; see $OUT_DIR/tunnel-debug.log"
}
note "BOOTSTRAP_HOST=$BOOTSTRAP_HOST"

# A hostname is not an address yet: Cloudflare has to publish it. The product is tested only by a request that
# went through the public address, with the trust store of the operating system, and arrived at the Server.
SHORT_URL_PROBE_LOG="$OUT_DIR/edge-probe.err"
edge_rc=0
short_url_wait_public_edge "$BOOTSTRAP_HOST" || edge_rc=$?
case "$edge_rc" in
  0) pass "PUBLIC_PROXY_TUNNEL"; pass "STOCK_OS_TRUST_HEALTHZ" ;;
  1) fail "a request arrived by way of the public address, and /healthz answered ${SHORT_URL_PROBE_CODE:-nothing}" ;;
  *) blocked "external service: no request reached the Server by way of $BOOTSTRAP_HOST ($(tail -1 "$SHORT_URL_PROBE_LOG" 2>/dev/null))" ;;
esac

# A later failure counts against the product only while the public address still works.
fail_if_edge_works() {
  short_url_probe_edge "$BOOTSTRAP_HOST" || [[ $? == 1 ]] || blocked "external service: the public address stopped working. Before that: $*"
  fail "$*"
}

# The enroll target must also reach the bootstrap edge. Some lab resolvers
# return AAAA-only for *.trycloudflare.com while the client has no IPv6 route;
# dig still sees A records via public resolvers. Seed temporary IPv4 /etc/hosts
# entries so the exact printed curl|bash command exercises product TLS, not lab
# dual-stack DNS breakage. Restore hosts on exit.
client_healthz_ok=0
if ssh_client "curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 5 --max-time 15 -o /dev/null https://${BOOTSTRAP_HOST}/healthz" >/dev/null 2>&1; then
  client_healthz_ok=1
fi
if [[ "$client_healthz_ok" != "1" ]]; then
  note "WARN: enroll client cannot reach https://${BOOTSTRAP_HOST}/healthz; seeding IPv4 /etc/hosts from public DNS"
  mapfile -t _shorturl_ips < <(dig +short A "$BOOTSTRAP_HOST" @1.1.1.1 | grep -E '^[0-9.]+$' | head -4)
  [[ "${#_shorturl_ips[@]}" -gt 0 ]] || blocked "external service: no public IPv4 for ${BOOTSTRAP_HOST}; the client cannot reach it"
  _hosts_lines=""
  for _ip in "${_shorturl_ips[@]}"; do
    _hosts_lines+="${_ip} ${BOOTSTRAP_HOST}"$'\n'
  done
  SHORTURL_HOSTS_SEEDED=1
  ssh_client "sudo bash -s" <<EOF || fail "seed client /etc/hosts for bootstrap IPv4"
set -euo pipefail
cp -a /etc/hosts $CLIENT_HOSTS_BACKUP
cat >> /etc/hosts <<'HOSTSEOF'
${_hosts_lines}
HOSTSEOF
EOF
  if ! ssh_client "curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 5 --max-time 15 -o /dev/null https://${BOOTSTRAP_HOST}/healthz" >/dev/null 2>&1; then
    blocked "test environment: the client cannot reach the public address"
  fi
  pass "CLIENT_BOOTSTRAP_IPV4_HOSTS_SEED"
fi
pass "CLIENT_STOCK_OS_TRUST_HEALTHZ"

# Snapshot the two non-secret Server settings this E2E mutates. Every exit
# path must restore them so short-URL/fallback coverage cannot contaminate
# later Zero-Touch UX or installer provenance.
snapshot_server_settings

# Configure bootstrap hostname + installer URL on server.
# Tools update config.json without restarting services; allocator reloads on
# mtime change, and we still bounce it so E2E never races a stale process.
# Canonical operator surface is drlink (legacy /usr/local/sbin helpers are retired).
ssh_server "sudo /usr/local/bin/drlink set server bootstrap-hostname '$BOOTSTRAP_HOST'" \
  >"$OUT_DIR/set-bootstrap.log" 2>&1 || fail "set bootstrap-hostname"
ssh_server 'sudo systemctl daemon-reload; sudo systemctl restart drlink-allocator' \
  >"$OUT_DIR/restart-allocator.log" 2>&1 || fail "restart allocator after config"
for _ in $(seq 1 30); do
  if ssh_server 'curl -fsSk https://127.0.0.1:6099/healthz >/dev/null 2>&1'; then
    break
  fi
  sleep 1
done
pass "BOOTSTRAP_HOSTNAME_CONFIGURED"

# Purge any previous short-url client on the target.
ssh_client 'sudo bash -s --' <"$ROOT/dist/uninstall-client.sh" >"$OUT_DIR/client-purge.log" 2>&1 || true

# Create short URL enrollment through the canonical guided Zero-Touch path and capture exact printed command.
CREATE_OUT="$OUT_DIR/create.out"
payload="$(zero_touch_wizard_payload 1 "$CLIENT_LABEL" short-url-e2e)"
ssh_server "sudo env FRP_CTL_TEST_INPUT=\"\$(printf '%s' '$payload' | base64 -d)\" /usr/local/bin/drlink set enrollment zero-touch" \
  >"$CREATE_OUT" 2>&1 || { cat "$CREATE_OUT"; fail "create enrollment"; }

CMD="$(python3 "$ROOT/tests/lib/entry_command.py" "$CREATE_OUT" --authority "$BOOTSTRAP_HOST" --platform linux --command)" \
  || fail "missing Zero-Touch entry command"
note "SHORT_URL_COMMAND_HOST=$BOOTSTRAP_HOST"
# Do not log the locator. Keep only the command shape.
note "SHORT_URL_COMMAND=curl -fsS https://${BOOTSTRAP_HOST}/<redacted>"
[[ "$CMD" == *"$BOOTSTRAP_HOST"* ]] || fail "command host mismatch"
if [[ "$CMD" == *zt1.* ]]; then
  fail "short URL path unexpectedly used zt1"
fi
# Only inspect curl argv before the URL. Substring "-k" inside a hostname
# (e.g. trycloudflare "...-keyboard...") must not trip this gate.
curl_argv="${CMD%%https://*}"
if [[ "$curl_argv" == *'--insecure'* || "$curl_argv" == *' -k '* || "$curl_argv" == *' -k'* || "$curl_argv" == curl\ -k* || "$curl_argv" == curl\ -*k* ]]; then
  fail "insecure TLS in printed command"
fi
pass "SHORT_URL_COMMAND_PRINTED"

# Run exact printed command on clean client (stock OS trust, no preinstalled CA).
# Use pipefail so a failed curl cannot look like success.
ssh_client "sudo bash -o pipefail -lc $(printf '%q' "$CMD")" >"$OUT_DIR/client-enroll.log" 2>&1 \
  || { cat "$OUT_DIR/client-enroll.log"; fail_if_edge_works "short URL client enroll"; }
if ! grep -qiE 'enrollment complete|Zero-touch setup complete|Link Agent ready|Data Relay Link client setup complete|setup complete' \
  "$OUT_DIR/client-enroll.log"; then
  # Accept active frpc + client-state as success when installer wording differs.
  if ! ssh_client 'sudo test -f /etc/frp/client-state.json && systemctl is-active drlink-client'; then
    cat "$OUT_DIR/client-enroll.log"
    fail "short URL enroll did not produce client state"
  fi
fi
pass "SHORT_URL_ENROLL"

# Verify server sees the Managed Host through the current public grammar.
SHOW="$OUT_DIR/show-managed-host.out"
ssh_server "sudo /usr/local/bin/drlink show managed-hosts" >"$SHOW" 2>&1 \
  || { cat "$SHOW"; fail "show managed-hosts"; }
ssh_server "sudo /usr/local/bin/drlink show managed-host '$CLIENT_LABEL'" >>"$SHOW" 2>&1 \
  || { cat "$SHOW"; fail "show managed-host"; }
ssh_server "sudo /usr/local/bin/drlink show managed-host '$CLIENT_LABEL' remote-services" >>"$SHOW" 2>&1 \
  || { cat "$SHOW"; fail "show managed-host remote-services"; }
grep -qi "$CLIENT_LABEL" "$SHOW" || fail "Managed Host label missing"
grep -qiE '6000|6001|6002|ssh' "$SHOW" || fail "Remote Service/port missing"
pass "CLIENT_SERVICES_PORTS"

# Immutable Managed Host identity is local enrollment state; do not scrape the
# retired server registry.json compatibility store to recover it.
CLIENT_MID="$(ssh_client "sudo python3 -c \"import json;d=json.load(open('/etc/frp/client-state.json'));print(d.get('machine_id') or '')\"")"
note "CLIENT_MID=$CLIENT_MID"
[[ "$CLIENT_MID" =~ ^[0-9a-f]{32}$ ]] || fail "CLIENT ID missing or invalid"
pass "CLIENT_ID"

# Management identity present on client.
ssh_client 'sudo test -f /etc/frp/client-identity.key && sudo test -f /etc/frp/client-state.json' \
  >"$OUT_DIR/mgmt-identity.log" 2>&1 || fail "management identity missing"
pass "MANAGEMENT_IDENTITY"

# Reboot/reconnect check: the boot ID must change and the Agent unit must
# become active after that new boot. A unit already active before reboot cannot
# substitute for either receipt.
short_url_reboot_and_wait >"$OUT_DIR/reboot-reconnect.log" 2>&1 \
  || { cat "$OUT_DIR/reboot-reconnect.log"; fail "client reboot did not change boot ID and recover drlink-client"; }
pass "REBOOT_RECONNECT"

# Removing an explicit bootstrap host must not silently revert to the
# historical long zt1 launcher. A verified public endpoint may emit an entry
# command; otherwise ticket issuance must fail with the TLS reason.
ssh_server "sudo /usr/local/bin/drlink unset server bootstrap-hostname" >/dev/null
DEFAULT_OUT="$OUT_DIR/default-after-unset.out"
default_payload="$(zero_touch_wizard_payload 1 "${CLIENT_LABEL}-default" compact-default-check)"
if ssh_server "sudo env FRP_CTL_TEST_INPUT=\"\$(printf '%s' '$default_payload' | base64 -d)\" /usr/local/bin/drlink set enrollment zero-touch" >"$DEFAULT_OUT" 2>&1; then
  python3 "$ROOT/tests/lib/entry_command.py" "$DEFAULT_OUT" --platform linux >/dev/null || fail "default lacks an entry command"
  grep -q 'zt1\.' "$DEFAULT_OUT" && fail "default silently printed a long zt1 package"
else
  grep -q 'No enrollment ticket was issued' "$DEFAULT_OUT" \
    || { cat "$DEFAULT_OUT"; fail "default failure did not explain bootstrap TLS"; }
fi
pass "DEFAULT_NO_SILENT_LONG_AFTER_UNSET"

# Run the actual product-generated enrollment command with only its authority
# changed to an untrusted hostname that resolves to the Server IP. This reaches
# the TLS handshake and must fail on certificate validation before the pipe can
# execute the Agent installer.
BAD_HOST="untrusted-${RUN_ID}.invalid"
if [[ "$SHORTURL_HOSTS_SEEDED" != "1" ]]; then
  SHORTURL_HOSTS_SEEDED=1
  ssh_client "sudo cp -a /etc/hosts $CLIENT_HOSTS_BACKUP" || fail "backup client hosts for TLS rejection test"
fi
ssh_client "sudo bash -c 'printf \"%s %s\\n\" \"$FRP_E2E_SERVER_IP\" \"$BAD_HOST\" >> /etc/hosts'" \
  || fail "map untrusted TLS hostname to the real Server endpoint"
UNTRUSTED_CMD="${CMD//$BOOTSTRAP_HOST/$BAD_HOST}"
[[ "$UNTRUSTED_CMD" != "$CMD" ]] || fail "could not substitute TLS mismatch hostname"
if ssh_client "sudo bash -o pipefail -lc $(printf '%q' "$UNTRUSTED_CMD")" >"$OUT_DIR/bad-cert-installer.log" 2>&1; then
  fail "Agent installer unexpectedly accepted the untrusted certificate"
fi
short_url_assert_tls_rejection "$OUT_DIR/bad-cert-installer.log" \
  || { cat "$OUT_DIR/bad-cert-installer.log"; fail "Agent installer did not report certificate rejection"; }
restore_client_hosts || fail "restore client hosts after TLS rejection test"
pass "CERT_FAILURE_FAILS_CLOSED"

# Cleanup tunnel/proxy, temporary client hosts seed, and every Server setting
# mutated by this run. Do not print PASS until state restoration succeeds.
restore_client_hosts
restore_server_settings || fail "restore server settings"
short_url_cleanup || fail "close the public address of this run"

note "SHORT_URL_REAL_E2E=PASS"
note "OUT_DIR=$OUT_DIR"

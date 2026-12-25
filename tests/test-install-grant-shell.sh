#!/usr/bin/env bash
# IE-1/IE-2: installer-owned downloads run under a scoped grant, never OS-wide.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

STUBLIB="$WORKDIR/lib"
mkdir -p "$STUBLIB"
: >"$STUBLIB/frp_health_check.py"
: >"$STUBLIB/ig_sibling_module.py"
printf 'test CA\n' >"$STUBLIB/server-ca.crt"
cat >"$STUBLIB/drlink_install_transport.py" <<'PY'
import argparse, json, os, subprocess, sys
from types import SimpleNamespace
from urllib.parse import urlsplit
p = argparse.ArgumentParser(); p.add_argument('--config', required=True); p.add_argument('command', nargs=argparse.REMAINDER)
a = p.parse_args(); cmd = a.command[1:] if a.command[:1] == ['--'] else a.command
cfg = json.load(open(a.config, encoding='utf-8'))
if cfg.get('management_only'):
    assert cfg['server_host'] == 'server.example.test' and cfg['server_port'] == 443
    assert cfg['server_ca'].endswith('/server-ca.crt')
    assert 'grant_id' not in cfg and 'session_secret' not in cfg
    assert cfg['customer_proxy']['host'] == 'zt-proxy.example.test'
else:
    assert cfg['grant_id'] == 'ig_stub' and cfg['session_secret'] == 'one-time-session-secret'
    if os.environ.get('DRLINK_CUSTOMER_PROXY'):
        assert cfg['customer_proxy']['host'] == 'zt-proxy.example.test'
    else:
        assert cfg.get('customer_proxy') is None
env = dict(os.environ)
for key in ('NO_PROXY', 'no_proxy', 'ALL_PROXY', 'all_proxy'): env.pop(key, None)
env.update({k: 'http://127.0.0.1:18080' for k in ('http_proxy','https_proxy','HTTP_PROXY','HTTPS_PROXY')})
raise SystemExit(subprocess.call(cmd, env=env))
PY
CALLS="$WORKDIR/calls.log"
cat >"$STUBLIB/drlink_mgmt_sync.py" <<'PY'
"""Stub of the Agent-side grant client: records calls, no network."""
import os
from types import SimpleNamespace
from urllib.parse import urlparse, urlsplit

import ig_sibling_module  # the real module imports its siblings from its own directory

LOG = os.environ["IG_CALLS"]


class MgmtSyncError(Exception):
    pass


def _log(line):
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def open_install_grant_on_server(*, root=None, repositories=None, lifetime_sec=None):
    repositories = ["the-server-decides"] if repositories is None else repositories
    _log("open " + ",".join(repositories))
    if os.environ.get("IG_OPEN_FAILS"):
        raise MgmtSyncError("Server refused the installation grant")
    return {"grant_id": "ig_stub", "session_secret": "one-time-session-secret",
            "management_url": "https://server.example.test:443",
            "expires_at": 1 << 31, "lifetime_sec": 900,
            "repositories": list(repositories),
            "proxy_url": "http://127.0.0.1:%s" % os.environ.get("IG_PORT", "18080")}

def open_bootstrap_install_grant_on_server(*, root=None, ticket, machine_id, os_family=None):
    _log("bootstrap " + machine_id + " " + str(os_family))
    if ticket != "fixture-ticket-secret":
        raise MgmtSyncError("invalid test bootstrap ticket")
    return {"grant_id": "ig_stub", "session_secret": "one-time-session-secret",
            "management_url": "https://server.example.test:443",
            "repositories": ["archive.ubuntu.com:80"]}


def close_install_grant_on_server(*, root=None, grant_id):
    _log("close " + str(grant_id))
    return {"grant_id": grant_id, "closed": True}


def installer_proxy_env(grant):
    url = str((grant or {}).get("proxy_url") or "")
    parsed = urlparse(url)
    if parsed.scheme != "http" or not parsed.hostname or not parsed.port:
        raise MgmtSyncError("bad endpoint")
    endpoint = "http://%s:%d" % (parsed.hostname, int(parsed.port))
    return {n: endpoint for n in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY")}

def allocator_ca_path(root=None):
    return os.path.join(os.path.dirname(__file__), "server-ca.crt")

class AGENT_PROXY:
    @staticmethod
    def load_proxy(root=None):
        return None

def _customer_proxy_for_management(root=None):
    raw = os.environ.get('DRLINK_CUSTOMER_PROXY', '')
    if not raw:
        return AGENT_PROXY.load_proxy(root)
    parsed = urlsplit(raw)
    return SimpleNamespace(host=parsed.hostname, port=parsed.port, authenticated=False,
                           username='', password='')

def _install_os_family(root=None):
    return "ubuntu"

DEFAULT_INSTALL_REPOSITORIES = {"ubuntu": ("archive.ubuntu.com:80", "security.ubuntu.com:443")}
PY

export IG_CALLS="$CALLS"
export FRP_CLIENT_SOURCED=1
export FRP_HEALTH_CHECK_PY="$STUBLIB/frp_health_check.py"
# shellcheck source=../install-client.sh
. "$ROOT/install-client.sh"

TREE="$WORKDIR/tree"; mkdir -p "$TREE/etc/frp"
export FRP_CLIENT_TEST_ROOT="$TREE"

# 1. The wrapped command sees exactly the grant endpoint.
: >"$CALLS"
OUT="$(frp_client_install_grant_run "archive.ubuntu.com:80" -- \
  bash -c 'echo "$http_proxy|$https_proxy|$HTTP_PROXY|$HTTPS_PROXY"')" \
  || fail "grant run failed"
[[ "$OUT" == *"http://127.0.0.1:18080|http://127.0.0.1:18080|http://127.0.0.1:18080|http://127.0.0.1:18080"* ]] \
  || fail "download process did not receive the grant endpoint: $OUT"
grep -qx 'open archive.ubuntu.com:80' "$CALLS" || fail "grant was not requested"
grep -qx 'close ig_stub' "$CALLS" || fail "grant was not closed"
pass "downloads run under the grant endpoint and the grant is closed"

# 2. Nothing leaks into the calling shell or the OS.
[[ -z "${http_proxy:-}${https_proxy:-}${HTTP_PROXY:-}${HTTPS_PROXY:-}" ]] \
  || fail "proxy settings leaked into the calling environment"
pass "no proxy setting leaks outside the download process"

# 3. A failing download still closes the grant and keeps its exit code.
: >"$CALLS"
set +e
frp_client_install_grant_run "archive.ubuntu.com:80" -- bash -c 'exit 7' >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -eq 7 ]] || fail "exit code not preserved: $rc"
grep -qx 'close ig_stub' "$CALLS" || fail "grant not closed after a failed download"
pass "failed download keeps its exit code and the grant is closed"

# 4. A refused grant runs nothing: no silent direct download.
: >"$CALLS"
MARK="$WORKDIR/ran"
set +e
IG_OPEN_FAILS=1 frp_client_install_grant_run "archive.ubuntu.com:80" -- \
  bash -c "touch '$MARK'" >"$WORKDIR/err.log" 2>&1
rc=$?
set -e
[[ "$rc" -ne 0 ]] || fail "refused grant did not fail"
[[ ! -e "$MARK" ]] || fail "download ran without a grant"
grep -qx 'close ig_stub' "$CALLS" && fail "closed a grant that was never opened"
pass "refused grant blocks the download with no direct fallback"

# 5. A missing command is refused before any grant is requested.
: >"$CALLS"
set +e
frp_client_install_grant_run "archive.ubuntu.com:80" >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -ne 0 ]] || fail "missing command accepted"
[[ ! -s "$CALLS" ]] || fail "grant requested for a missing command"
pass "missing command is refused before a grant is requested"

# 6. Native dependency package commands are also inside the scoped grant.
: >"$CALLS"
frp_install_package_manager_command /bin/true update || fail "granted package command failed"
grep -qx 'open the-server-decides' "$CALLS" \
  || fail "dependency package path did not request the Server OS scope"
grep -qx 'close ig_stub' "$CALLS" || fail "dependency package grant was not closed"
pass "dependency package command uses the server-selected OS repository scope"

# Optional EPEL setup is also a package download. Client setup must route it
# through the grant wrapper; Server installation retains its native behavior.
EPEL_DIRECT_LOG="$WORKDIR/epel-direct.log"
EPEL_GRANT_LOG="$WORKDIR/epel-grant.log"
ORIGINAL_INSTALL_GRANT_RUN="$(declare -f frp_client_install_grant_run)"
cat >"$WORKDIR/fake-dnf" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$EPEL_DIRECT_LOG"
SH
chmod 0755 "$WORKDIR/fake-dnf"
frp_package_manager_bin() { printf '%s\n' "$WORKDIR/fake-dnf"; }
frp_command_exists() { return 1; }
rpm() { return 1; }
frp_client_install_grant_run() {
  printf '%s\n' "$*" >>"$EPEL_GRANT_LOG"
}
: >"$EPEL_DIRECT_LOG"; : >"$EPEL_GRANT_LOG"
FRP_DEPENDENCY_ROLE=client DISTRO_ID=rocky PACKAGE_MANAGER=dnf \
  frp_ensure_rpm_acme_package_repos || fail "client EPEL setup wrapper failed"
grep -qx "__SERVER_DEFAULTS__ -- $WORKDIR/fake-dnf install -y epel-release" "$EPEL_GRANT_LOG" \
  || { cat "$EPEL_GRANT_LOG" >&2; fail "client EPEL package was not routed through the installation grant"; }
[[ ! -s "$EPEL_DIRECT_LOG" ]] || fail "client EPEL setup invoked package manager directly"
pass "client EPEL repository package uses the Server grant"
frp_command_exists() { [[ "$1" == amazon-linux-extras ]]; }
: >"$EPEL_GRANT_LOG"; : >"$EPEL_DIRECT_LOG"
FRP_DEPENDENCY_ROLE=client DISTRO_ID=amzn PACKAGE_MANAGER=dnf \
  frp_ensure_rpm_acme_package_repos || fail "Amazon Linux EPEL setup wrapper failed"
grep -qx '__SERVER_DEFAULTS__ -- amazon-linux-extras enable epel' "$EPEL_GRANT_LOG" \
  || fail "Amazon Linux extras enable bypassed the grant"
grep -qx '__SERVER_DEFAULTS__ -- amazon-linux-extras install -y epel' "$EPEL_GRANT_LOG" \
  || fail "Amazon Linux extras install bypassed the grant"
grep -qx "__SERVER_DEFAULTS__ -- $WORKDIR/fake-dnf install -y epel-release" "$EPEL_GRANT_LOG" \
  || fail "Amazon Linux EPEL package bypassed the grant"
[[ ! -s "$EPEL_DIRECT_LOG" ]] || fail "Amazon Linux EPEL setup invoked package manager directly"
pass "Amazon Linux extras and EPEL packages use the Server grant"
eval "$ORIGINAL_INSTALL_GRANT_RUN"

# 7. Zero-Touch bootstrap uses the one-time ticket authority before enrollment.
: >"$CALLS"
DRLINK_CUSTOMER_PROXY="http://zt-proxy.example.test:8080" \
MACHINE_ID="aabbccddeeff00112233445566778899" \
FRP_BOOTSTRAP_TICKET="fixture-ticket-secret" \
  frp_client_install_grant_run __SERVER_DEFAULTS__ -- /bin/true
grep -qx 'bootstrap aabbccddeeff00112233445566778899 ubuntu' "$CALLS" \
  || fail "pre-enrollment bootstrap grant path was not used"
grep -qx 'close ig_stub' "$CALLS" || fail "bootstrap grant was not closed"
pass "bootstrap install grant is bound to the existing one-time ticket"

# 8. Server-local artifact fetches use a management-only tunnel, with no grant
# credential and no redirect following; the only configured target is DRLink.
frp_client_server_local_update_origin() {
  printf 'https://server.example.test\t%s\n' "$STUBLIB/server-ca.crt"
}
MOCKBIN="$WORKDIR/mockbin"
mkdir -p "$MOCKBIN"
cat >"$MOCKBIN/curl" <<'SH'
#!/usr/bin/env bash
printf 'proxy=%s\n' "${https_proxy:-${HTTPS_PROXY:-}}" >>"$IG_ARTIFACT_CALLS"
printf 'arg=<%s>\n' "$@" >>"$IG_ARTIFACT_CALLS"
SH
chmod 0755 "$MOCKBIN/curl"
export IG_ARTIFACT_CALLS="$WORKDIR/artifact-calls.log"
export PATH="$MOCKBIN:$PATH"
export TMPDIR="$WORKDIR"
: >"$IG_ARTIFACT_CALLS"
DRLINK_CUSTOMER_PROXY="http://zt-proxy.example.test:8080" \
  frp_client_server_artifact_curl -fL --cacert "$STUBLIB/server-ca.crt" \
  https://server.example.test/artifacts/manifest.json -o "$WORKDIR/manifest.json" \
  || fail "Server-local artifact transport failed"
grep -qx 'proxy=http://127.0.0.1:18080' "$IG_ARTIFACT_CALLS" \
  || fail "Server-local artifact curl did not use the process-scoped adapter"
grep -q 'server.example.test/artifacts/manifest.json' "$IG_ARTIFACT_CALLS" \
  || fail "Server-local artifact target was not preserved"
[[ -z "$(find "$WORKDIR" -maxdepth 1 -name 'drlink-management-transport.*' -print -quit)" ]] \
  || fail "management transport credential file was not removed"
pass "Server-local artifacts use a pinned management-only process adapter"

# The initial Zero-Touch curl path must force the explicit proxy and clear
# NO_PROXY, including when the allocator hostname appears in that bypass list.
: >"$IG_ARTIFACT_CALLS"
frp_allocator_ca_path() { printf '%s\n' "$STUBLIB/server-ca.crt"; }
DRLINK_CUSTOMER_PROXY="http://zt-proxy.example.test:8080" \
NO_PROXY="server.example.test" no_proxy="server.example.test" \
  frp_allocator_curl https://server.example.test/enroll || fail "explicit Zero-Touch curl failed"
grep -qx 'proxy=http://zt-proxy.example.test:8080' "$IG_ARTIFACT_CALLS" \
  || fail "allocator curl selected the wrong customer proxy"
if grep -q 'arg=<.*zt-proxy' "$IG_ARTIFACT_CALLS"; then fail "the proxy address, which may hold a password, was an argument"; fi
grep -qx 'arg=<--noproxy>' "$IG_ARTIFACT_CALLS" || fail "allocator curl did not override no_proxy"
grep -qx 'arg=<>' "$IG_ARTIFACT_CALLS" || fail "allocator curl did not clear no_proxy"
pass "Zero-Touch management curl honors explicit proxy without no_proxy bypass"

echo "INSTALL_GRANT_SHELL_TEST=PASS"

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
CALLS="$WORKDIR/calls.log"
cat >"$STUBLIB/drlink_mgmt_sync.py" <<'PY'
"""Stub of the Agent-side grant client: records calls, no network."""
import os
from urllib.parse import urlparse

import ig_sibling_module  # the real module imports its siblings from its own directory

LOG = os.environ["IG_CALLS"]


class MgmtSyncError(Exception):
    pass


def _log(line):
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def open_install_grant_on_server(*, root=None, repositories, lifetime_sec=None):
    _log("open " + ",".join(repositories))
    if os.environ.get("IG_OPEN_FAILS"):
        raise MgmtSyncError("Server refused the installation grant")
    return {"grant_id": "ig_stub", "expires_at": 1 << 31, "lifetime_sec": 900,
            "repositories": list(repositories),
            "proxy_url": "http://127.0.0.1:%s" % os.environ.get("IG_PORT", "18080")}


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

echo "INSTALL_GRANT_SHELL_TEST=PASS"

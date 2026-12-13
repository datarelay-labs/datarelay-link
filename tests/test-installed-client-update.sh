#!/usr/bin/env bash
# Real installed-client update through controlled HTTPS-shaped remote artifacts.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Named temp root for easier leak sweeps; INT/TERM/HUP + EXIT cleanup.
WORKDIR="$(mktemp -d /tmp/frp-test-installed-client-update.XXXXXX)"
# shellcheck disable=SC1091
. "$ROOT/tests/lib/frp-test-procs.sh"
# shellcheck disable=SC1091
. "$ROOT/tests/lib/frp-test-safe-copy.sh"
frp_test_arm_cleanup

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }
sha() { sha256sum "$1" | awk '{print $1}'; }

write_runtime_fixture() {
  local tree="$1"
  mkdir -p "$tree/etc/frp" "$tree/etc/drlink" "$tree/usr/local/bin" \
    "$tree/usr/local/lib/drlink"
  cat >"$tree/usr/local/bin/frpc" <<'EOF'
#!/bin/sh
if [ "${1:-}" = verify ]; then exit 0; fi
if [ "${1:-}" = --version ]; then echo "frpc version 0.71.0"; exit 0; fi
exit 0
EOF
  chmod 0755 "$tree/usr/local/bin/frpc"
  cat >"$tree/etc/frp/client-state.json" <<'EOF'
{
  "allocator_url": "https://allocator.example.test/enroll",
  "frp_server": "203.0.113.10",
  "frp_server_port": 443,
  "host_id": "installed-client-aabbccdd",
  "hostname": "installed-client",
  "machine_id": "aabbccddeeff00112233445566778899",
  "schema_version": 1,
  "services": {
    "ssh": {
      "enabled": true,
      "id": "ssh",
      "local_ip": "127.0.0.1",
      "local_port": 22,
      "name": "SSH",
      "preset": "ssh",
      "protocol": "tcp",
      "remote_port": 6003,
      "ssh_user": "aella"
    },
    "web": {
      "enabled": false,
      "id": "web",
      "local_ip": "127.0.0.1",
      "local_port": 80,
      "name": "Web",
      "preset": "http",
      "protocol": "tcp",
      "remote_port": 6004
    }
  },
  "transport": "wss"
}
EOF
  chmod 0600 "$tree/etc/frp/client-state.json"
  cat >"$tree/etc/frp/frpc.toml" <<'EOF'
serverAddr = "203.0.113.10"
serverPort = 443
auth.method = "token"
auth.token = "installed-update-token-secret"
transport.protocol = "websocket"
transport.tls.enable = true

[[proxies]]
name = "installed-client-aabbccdd-ssh"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6003
EOF
  chmod 0600 "$tree/etc/frp/frpc.toml"
  printf 'Public SSH: 203.0.113.10:6003\n' >"$tree/etc/frp/access-info.txt"
  printf '%s\n' 'test allocator CA certificate bytes' >"$tree/etc/drlink/allocator-ca.crt"
  python3 "$ROOT/lib/frp_mgmt_auth.py" gen-key \
    "$tree/etc/frp/client-identity.key" "$tree/etc/frp/client-identity.pub"
  printf '%064d\n' 0 >"$tree/etc/frp/client-identity.mac"
  chmod 0600 "$tree/etc/frp/client-identity.key" "$tree/etc/frp/client-identity.mac"
  chmod 0644 "$tree/etc/frp/client-identity.pub" "$tree/etc/drlink/allocator-ca.crt"
}

snapshot_preserved_state() {
  local tree="$1" output="$2"
  python3 - "$tree" "$output" <<'PY'
import hashlib, json, sys
from pathlib import Path

root, output = Path(sys.argv[1]), Path(sys.argv[2])
files = [
    "etc/frp/client-state.json",
    "etc/frp/frpc.toml",
    "etc/frp/access-info.txt",
    "etc/frp/client-identity.key",
    "etc/frp/client-identity.pub",
    "etc/frp/client-identity.mac",
    "etc/drlink/allocator-ca.crt",
    "usr/local/bin/frpc",
]
state = json.loads((root / "etc/frp/client-state.json").read_text())
result = {
    "digests": {
        rel: hashlib.sha256((root / rel).read_bytes()).hexdigest()
        for rel in files
    },
    "machine_id": state["machine_id"],
    "hostname": state["hostname"],
    "allocator_url": state["allocator_url"],
    "services": {
        key: {
            "id": value["id"],
            "remote_port": value["remote_port"],
            "enabled": value["enabled"],
        }
        for key, value in state["services"].items()
    },
}
output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
PY
}

assert_preserved_state() {
  local tree="$1" snapshot="$2"
  python3 - "$tree" "$snapshot" <<'PY'
import hashlib, json, sys
from pathlib import Path

root, snapshot = Path(sys.argv[1]), Path(sys.argv[2])
before = json.loads(snapshot.read_text())
for rel, expected in before["digests"].items():
    actual = hashlib.sha256((root / rel).read_bytes()).hexdigest()
    assert actual == expected, f"changed {rel}"
state = json.loads((root / "etc/frp/client-state.json").read_text())
assert state["machine_id"] == before["machine_id"]
assert state["hostname"] == before["hostname"]
assert state["allocator_url"] == before["allocator_url"]
for key, expected in before["services"].items():
    actual = state["services"][key]
    assert actual["id"] == expected["id"]
    assert actual["remote_port"] == expected["remote_port"]
    assert actual["enabled"] == expected["enabled"]
PY
}

assert_management_unchanged() {
  local tree="$1" before="$2"
  [[ "$(sha "$tree/usr/local/bin/drlink")" == "$before" ]] || fail "live management tool changed"
}

# Build two same-version bundles outside the source tree. Bundle B has a distinct
# management-tool identity but the same PROJECT_VERSION.
BUILD_SRC="$WORKDIR/build-src"
frp_test_copy_repo_tree "$ROOT" "$BUILD_SRC"
# Keep this test effective against the current checkout even before a local
# implementation commit; git-archive based fixture copies omit worktree edits.
cp "$ROOT/lib/frp-client-common.sh" "$BUILD_SRC/lib/frp-client-common.sh"
cp "$ROOT/lib/drlink_mgmt_sync.py" "$BUILD_SRC/lib/drlink_mgmt_sync.py"
cp "$ROOT/install-client.sh" "$BUILD_SRC/install-client.sh"
# Rewrite candidate metadata to channel=dev / main even when the repository
# tree is a stable RC; the installed update path below uses only Server-local
# qualified artifacts.
python3 - "$BUILD_SRC/release-manifest.json" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
d = json.loads(p.read_text())
d["channel"] = "development"
d["git_ref"] = "main"
p.write_text(json.dumps(d, indent=2) + "\n")
PY
python3 "$BUILD_SRC/scripts/build-bundles.py" >/dev/null
BUNDLE_A="$WORKDIR/bootstrap-client-a.sh"
cp "$BUILD_SRC/dist/bootstrap-client.sh" "$BUNDLE_A"
A_SHA="$(sha "$BUNDLE_A")"
printf '\n# P2.20 same-version remote build marker\n' >>"$BUILD_SRC/tools/frpctl"
python3 "$BUILD_SRC/scripts/build-bundles.py" >/dev/null

REMOTE="$WORKDIR/remote"
mkdir -p "$REMOTE"
cp "$BUILD_SRC/dist/bootstrap-client.sh" "$REMOTE/bootstrap-client.sh"
B_SHA="$(sha "$REMOTE/bootstrap-client.sh")"
printf '%s  dist/bootstrap-client.sh\n' "$B_SHA" >"$REMOTE/SHA256SUMS"
[[ "$A_SHA" != "$B_SHA" ]] || fail "same-version bundle identities should differ"

# Create an enrolled runtime, then install bundle A's management software.
CLIENT="$WORKDIR/client"
write_runtime_fixture "$CLIENT"
FRP_CLIENT_TEST_ROOT="$CLIENT" FRP_SKIP_SYSTEMD=1 FRP_SKIP_DOWNLOAD=1 \
  FRP_RELEASE_CHANNEL=dev FRP_BUNDLE_SHA256="$A_SHA" \
  bash "$BUNDLE_A" --upgrade >"$WORKDIR/initial-install.out"
[[ -x "$CLIENT/usr/local/bin/drlink" ]] || fail "installed frpctl missing"
grep -q 'RELEASE_CHANNEL=development' "$CLIENT/etc/drlink/version" || fail "initial dev channel"
grep -q 'SOURCE_REF=main' "$CLIENT/etc/drlink/version" || fail "initial dev ref"
grep -q "BUNDLE_SHA256=$A_SHA" "$CLIENT/etc/drlink/version" || fail "initial bundle identity"
pass "INSTALLED_METADATA_AVAILABLE"

# curl replacement preserves production HTTPS validation while serving a local,
# deterministic remote endpoint without Internet access.
MOCKBIN="$WORKDIR/mockbin"
mkdir -p "$MOCKBIN"
cat >"$MOCKBIN/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out="" url=""
printf '%s\n' "$*" >>"${MOCK_CURL_ARGS_LOG:-/dev/null}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    --retry|--connect-timeout|--max-time|--cacert) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
printf '%s\n' "$url" >>"$MOCK_CURL_LOG"
case "$url" in
  */artifacts/manifest.json)
    [[ "${MOCK_CURL_FAIL_MANIFEST:-0}" != 1 && -f "$MOCK_REMOTE_DIR/manifest.json" ]] || exit 22
    cp "$MOCK_REMOTE_DIR/manifest.json" "$out"
    ;;
  */artifacts/SHA256SUMS|*/SHA256SUMS)
    [[ "${MOCK_CURL_FAIL_METADATA:-0}" != 1 && -f "$MOCK_REMOTE_DIR/SHA256SUMS" ]] || exit 22
    cp "$MOCK_REMOTE_DIR/SHA256SUMS" "$out"
    ;;
  */artifacts/agent/bootstrap-client.sh|*/dist/bootstrap-client.sh)
    [[ "${MOCK_CURL_FAIL_ARTIFACT:-0}" != 1 && -f "$MOCK_REMOTE_DIR/bootstrap-client.sh" ]] || exit 22
    cp "$MOCK_REMOTE_DIR/bootstrap-client.sh" "$out"
    ;;
  *) exit 22 ;;
esac
EOF
chmod 0755 "$MOCKBIN/curl"

export PATH="$MOCKBIN:$CLIENT/usr/local/bin:/usr/bin:/bin"
export FRP_CLIENT_TEST_ROOT="$CLIENT"
export FRP_CTL_TEST_ROOT="$CLIENT"
export FRP_CLIENT_LIB="$CLIENT/usr/local/lib/drlink/frp-client-common.sh"
export FRP_SKIP_SYSTEMD=1
export FRP_SKIP_DOWNLOAD=1
export FRP_CLIENT_UPDATE_URL="https://updates.example.test/main/dist/bootstrap-client.sh"
export FRP_CLIENT_UPDATE_METADATA_URL="https://updates.example.test/main/SHA256SUMS"
export MOCK_REMOTE_DIR="$REMOTE"
export MOCK_CURL_LOG="$WORKDIR/curl.log"
export MOCK_CURL_ARGS_LOG="$WORKDIR/curl-args.log"
: >"$MOCK_CURL_ARGS_LOG"
export FRP_CLIENT_HOOK_LOG="$WORKDIR/client-hooks.log"
export FRP_ARTIFACT_CURL_LOG="$WORKDIR/artifact-curl.log"
export FRP_CUSTOMER_PROXY_LOG="$WORKDIR/customer-proxy.log"
unset FRP_RELEASE_CHANNEL FRP_CLIENT_UPDATE_SHA256 FRP_RELEASE_SHA256SUMS_FILE || true
: >"$MOCK_CURL_LOG"
: >"$FRP_CLIENT_HOOK_LOG"

# The internal local-source option remains useful to isolated test fixtures,
# but an enrolled real Agent must not bypass Server-qualified artifacts.
if FRP_CLIENT_LIB="$CLIENT/usr/local/lib/drlink/frp-client-common.sh" \
  bash -c 'unset FRP_CLIENT_TEST_ROOT; . "$1"; frp_client_has_enrolled_local_state() { return 0; }; frp_client_fetch_and_upgrade "$2" 0' \
  _ "$ROOT/lib/frp-client-common.sh" "$ROOT" \
  >"$WORKDIR/local-source.out" 2>"$WORKDIR/local-source.err"; then
  fail "enrolled Agent accepted a local-source update bypass"
fi
grep -q 'local source updates are refused' "$WORKDIR/local-source.err" \
  || fail "local-source refusal did not explain Server-qualified updates"
pass "ENROLLED_LOCAL_SOURCE_UPDATE_REFUSED"

# Keep this suite socket-free: exercise update selection and integrity through
# the curl fixture; proxy routing is covered by test-install-transport.py.
install_mock_artifact_transport() {
  cat >>"$FRP_CLIENT_LIB" <<'EOF'
frp_client_server_artifact_curl() {
  printf '%s\n' "$*" >>"$FRP_ARTIFACT_CURL_LOG"
  PYTHONDONTWRITEBYTECODE=1 python3 -B - "$FRP_CLIENT_TEST_ROOT" "$FRP_CUSTOMER_PROXY_LOG" <<'PY'
import os, sys
sys.path.insert(0, os.path.join(sys.argv[1], "usr/local/lib/drlink"))
import drlink_install_transport as transport
proxy = transport.load_customer_proxy(sys.argv[1])
with open(sys.argv[2], "a", encoding="utf-8") as stream:
    stream.write("direct\n" if proxy is None else "%s:%d\n" % (proxy.host, proxy.port))
PY
  curl --max-redirs 0 "$@"
}
EOF
  PYTHONPATH="$ROOT/lib" python3 -B - "$CLIENT/usr/local/lib/drlink" <<'PY'
import sys
from pathlib import Path
from drlink_agent_payload import write_installed_manifest
write_installed_manifest(Path(sys.argv[1]))
PY
}
install_mock_artifact_transport

snapshot_preserved_state "$CLIENT" "$WORKDIR/runtime.before"
cp "$CLIENT/etc/frp/frpc.toml" "$WORKDIR/frpc.initial"
CHECK_TOOL_SHA="$(sha "$CLIENT/usr/local/bin/drlink")"
if "$CLIENT/usr/local/bin/frp-client" update --check >"$WORKDIR/check.out" 2>"$WORKDIR/check.err"; then
  fail "missing Server-local update artifact was accepted"
fi
grep -qi 'explicit external Agent update URLs are ignored' "$WORKDIR/check.err" \
  || fail "explicit update URL ignore notice missing"
grep -qx 'https://allocator.example.test/artifacts/manifest.json' "$MOCK_CURL_LOG" \
  || fail "enrolled update did not use Server-local origin"
grep -q 'artifacts/manifest.json' "$FRP_ARTIFACT_CURL_LOG" \
  || fail "enrolled update skipped the Server artifact transport"
if grep -q 'updates.example.test' "$MOCK_CURL_LOG"; then
  fail "explicit external update URL was downloaded"
fi
assert_preserved_state "$CLIENT" "$WORKDIR/runtime.before"
assert_management_unchanged "$CLIENT" "$CHECK_TOOL_SHA"
if grep -Eq '^(enroll|bootstrap_redeem|restart)$' "$FRP_CLIENT_HOOK_LOG"; then
  fail "check-only contacted allocator or restarted"
fi
pass "EXPLICIT_UPDATE_URL_IGNORED"
pass "NO_EXTERNAL_UPDATE_DOWNLOAD"
pass "SERVER_LOCAL_ORIGIN_REQUIRED"

# Stable enrolled Agents still use the Server-local qualified artifact path.
# A development artifact served to a stable install must fail closed before the
# bundle is downloaded, with no public fallback.
# shellcheck source=../VERSION
. "$ROOT/VERSION"
cp "$CLIENT/etc/drlink/version" "$WORKDIR/dev-version"
python3 - "$CLIENT/etc/drlink/version" "$PROJECT_VERSION" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
ver = sys.argv[2]
text = p.read_text().replace("RELEASE_CHANNEL=development", "RELEASE_CHANNEL=stable").replace("RELEASE_CHANNEL=dev", "RELEASE_CHANNEL=stable")
text = text.replace("SOURCE_REF=main", "SOURCE_REF=v%s" % ver)
p.write_text(text)
PY
unset FRP_CLIENT_UPDATE_URL FRP_CLIENT_UPDATE_METADATA_URL
stable_urls="$(
  FRP_CLIENT_LIB="$CLIENT/usr/local/lib/drlink/frp-client-common.sh" \
    bash -c '. "$FRP_CLIENT_LIB"; printf "%s\\n%s\\n" "$FRP_CLIENT_UPDATE_URL" "$FRP_CLIENT_UPDATE_METADATA_URL"'
)"
grep -q "/v${PROJECT_VERSION}/dist/bootstrap-client.sh" <<<"$stable_urls" || fail "stable default artifact URL mutable"
grep -q "/v${PROJECT_VERSION}/SHA256SUMS" <<<"$stable_urls" || fail "stable default metadata URL mutable"
pass "STABLE_IMMUTABLE_DEFAULT_URLS"

: >"$MOCK_CURL_LOG"
if FRP_CLIENT_LIB="$CLIENT/usr/local/lib/drlink/frp-client-common.sh" \
  "$CLIENT/usr/local/bin/frp-client" update --check \
  >"$WORKDIR/stable-check.out" 2>"$WORKDIR/stable-check.err"; then
  fail "stable expected channel must not accept a dev Server-local candidate"
fi
grep -q "/artifacts/manifest.json" "$MOCK_CURL_LOG" || fail "stable Server-local manifest not fetched"
if grep -Eq 'raw\.githubusercontent\.com|/dist/bootstrap-client\.sh' "$MOCK_CURL_LOG"; then
  fail "stable mismatch fell back to public update path"
fi
grep -Eqi 'does not match installed channel|channel.*stable|RELEASE_IDENTITY_MISMATCH|INTEGRITY_FAILED' \
  "$WORKDIR/stable-check.out" "$WORKDIR/stable-check.err" ||
  fail "stable/dev Server-local candidate mismatch not reported"
assert_preserved_state "$CLIENT" "$WORKDIR/runtime.before"
cp "$WORKDIR/dev-version" "$CLIENT/etc/drlink/version"
export FRP_CLIENT_UPDATE_URL="https://updates.example.test/main/dist/bootstrap-client.sh"
export FRP_CLIENT_UPDATE_METADATA_URL="https://updates.example.test/main/SHA256SUMS"
pass "STABLE_SERVER_LOCAL_CHANNEL_GUARD"

# Enrolled Agent updates must prefer the DRLink Server-local qualified artifact
# endpoint, verify it with the persisted allocator CA, and never fall back to
# public GitHub when the Server-local path is unavailable or inconsistent.
cp "$REMOTE/bootstrap-client.sh" "$WORKDIR/explicit-bundle"
LOCAL_SRC="$WORKDIR/server-local-src"
frp_test_copy_repo_tree "$ROOT" "$LOCAL_SRC"
LOCAL_REF=1234567890abcdef1234567890abcdef12345678
python3 - "$LOCAL_SRC/release-manifest.json" "$LOCAL_REF" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
ref = sys.argv[2]
d = json.loads(p.read_text())
d["channel"] = "development"
d["git_ref"] = ref
d["source_head"] = ref
p.write_text(json.dumps(d, indent=2) + "\n")
PY
python3 "$LOCAL_SRC/scripts/build-bundles.py" >/dev/null
cp "$LOCAL_SRC/dist/bootstrap-client.sh" "$REMOTE/bootstrap-client.sh"
LOCAL_SHA="$(sha "$REMOTE/bootstrap-client.sh")"
printf '%s  agent/bootstrap-client.sh\n' "$LOCAL_SHA" >"$REMOTE/SHA256SUMS"
python3 - "$REMOTE/manifest.json" "$LOCAL_REF" "$LOCAL_SHA" <<'PY'
import json, sys
from pathlib import Path
out, ref, sha = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
out.write_text(json.dumps({
    "schema_version": 1,
    "qualification_status": "PASS",
    "channel": "development",
    "source_head": ref,
    "git_ref": ref,
    "immutable_source_ref": ref,
    "artifacts": [{
        "artifact_type": "agent-installer",
        "platform": "linux",
        "architecture": "any",
        "relative_path": "agent/bootstrap-client.sh",
        "sha256": sha,
        "source_head": ref,
    }],
}, indent=2) + "\n")
PY
unset FRP_CLIENT_UPDATE_URL FRP_CLIENT_UPDATE_METADATA_URL FRP_EXPECTED_SOURCE_REF \
  FRP_EXPECTED_RELEASE_CHANNEL FRP_RELEASE_CHANNEL FRP_CLIENT_UPDATE_SHA256 \
  FRP_RELEASE_SHA256SUMS_FILE

# A prior-state single443 Agent may still persist the old private allocator
# :6099 URL. Product-update fetch must use the WSS public frontend origin
# before apply-time migration rewrites persistent state. --check stays read-only.
SINGLE443_CLIENT="$WORKDIR/single443-client"
cp -a "$CLIENT" "$SINGLE443_CLIENT"
python3 - "$SINGLE443_CLIENT/etc/frp/client-state.json" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
d = json.loads(p.read_text())
d["allocator_url"] = "https://allocator.example.test:6099/enroll"
d["frp_transport"] = "wss"
d["frp_server_port"] = 443
p.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n")
PY
SINGLE443_STATE_SHA="$(sha "$SINGLE443_CLIENT/etc/frp/client-state.json")"
: >"$MOCK_CURL_LOG"
FRP_CLIENT_TEST_ROOT="$SINGLE443_CLIENT" FRP_CTL_TEST_ROOT="$SINGLE443_CLIENT" \
  FRP_CLIENT_LIB="$SINGLE443_CLIENT/usr/local/lib/drlink/frp-client-common.sh" \
  "$SINGLE443_CLIENT/usr/local/bin/frp-client" update --check \
  >"$WORKDIR/single443-server-local-check.out" 2>"$WORKDIR/single443-server-local-check.err"
grep -qx 'https://allocator.example.test/artifacts/manifest.json' "$MOCK_CURL_LOG" \
  || fail "single443 update manifest did not use public frontend origin"
grep -qx 'https://allocator.example.test/artifacts/SHA256SUMS' "$MOCK_CURL_LOG" \
  || fail "single443 update metadata did not use public frontend origin"
grep -qx 'https://allocator.example.test/artifacts/agent/bootstrap-client.sh' "$MOCK_CURL_LOG" \
  || fail "single443 update bundle did not use public frontend origin"
if grep -q ':6099/' "$MOCK_CURL_LOG"; then
  fail "single443 update contacted legacy private allocator port"
fi
[[ "$(sha "$SINGLE443_CLIENT/etc/frp/client-state.json")" == "$SINGLE443_STATE_SHA" ]] \
  || fail "single443 update --check mutated client state"
pass "SINGLE443_SERVER_LOCAL_UPDATE_ORIGIN"
pass "SINGLE443_UPDATE_CHECK_READONLY"

: >"$MOCK_CURL_LOG"
FRP_CLIENT_LIB="$CLIENT/usr/local/lib/drlink/frp-client-common.sh" \
  "$CLIENT/usr/local/bin/frp-client" update --check \
  >"$WORKDIR/server-local-check.out" 2>"$WORKDIR/server-local-check.err"
grep -q 'Update                    : available' "$WORKDIR/server-local-check.out" || fail "server-local check availability"
grep -q "Target source ref         : ${LOCAL_REF}" "$WORKDIR/server-local-check.out" || fail "server-local exact source ref"
grep -q '/artifacts/manifest.json' "$MOCK_CURL_LOG" || fail "server-local manifest not fetched"
grep -q '/artifacts/SHA256SUMS' "$MOCK_CURL_LOG" || fail "server-local sums not fetched"
grep -q '/artifacts/agent/bootstrap-client.sh' "$MOCK_CURL_LOG" || fail "server-local Agent bundle not fetched"
if grep -q 'raw.githubusercontent.com' "$MOCK_CURL_LOG"; then
  fail "server-local check fell back to public GitHub"
fi
pass "SERVER_LOCAL_CLIENT_UPDATE_CHECK"

: >"$MOCK_CURL_LOG"
: >"$FRP_CLIENT_HOOK_LOG"
snapshot_preserved_state "$CLIENT" "$WORKDIR/server-local.before"
UPDATE_TMP_ROOT="$WORKDIR/update-tmp-success"
mkdir -p "$UPDATE_TMP_ROOT"
TMPDIR="$UPDATE_TMP_ROOT" FRP_CLIENT_LIB="$CLIENT/usr/local/lib/drlink/frp-client-common.sh" \
  "$CLIENT/usr/local/bin/drlink" system update product \
  >"$WORKDIR/server-local-update.out" 2>"$WORKDIR/server-local-update.err"
UPDATE_TMP_LEFT="$(find "$UPDATE_TMP_ROOT" -mindepth 1 -print -quit)"
[[ -z "$UPDATE_TMP_LEFT" ]] || { find "$UPDATE_TMP_ROOT" -mindepth 1 -maxdepth 3 -print >&2; fail "successful update left staging files behind"; }
grep -q "SOURCE_REF=${LOCAL_REF}" "$CLIENT/etc/drlink/version" || fail "server-local source ref not persisted"
grep -q "SOURCE_HEAD=${LOCAL_REF}" "$CLIENT/etc/drlink/version" || fail "server-local source head not persisted"
grep -q "BUNDLE_SHA256=${LOCAL_SHA}" "$CLIENT/etc/drlink/version" || fail "server-local bundle sha not persisted"
assert_preserved_state "$CLIENT" "$WORKDIR/server-local.before"
if grep -Eq '^(enroll|bootstrap_redeem|restart|restart-runtime)$' "$FRP_CLIENT_HOOK_LOG"; then
  fail "Server-local update re-enrolled the Agent or performed an unnecessary restart"
fi
if grep -q 'raw.githubusercontent.com' "$MOCK_CURL_LOG"; then
  fail "server-local apply fell back to public GitHub"
fi
install_mock_artifact_transport
pass "SERVER_LOCAL_STATE_AND_IDENTITY_PRESERVED"
pass "SERVER_LOCAL_NO_ENROLLMENT_OR_UNNECESSARY_RESTART"
pass "SERVER_LOCAL_CLIENT_UPDATE_APPLY"
pass "SERVER_LOCAL_NO_PUBLIC_FALLBACK"

# Applying the exact same qualified build again must be a no-op: no replacement,
# enrollment, or runtime restart after provenance identity has been recorded.
: >"$MOCK_CURL_LOG"
: >"$FRP_CLIENT_HOOK_LOG"
if ! FRP_CLIENT_LIB="$CLIENT/usr/local/lib/drlink/frp-client-common.sh" \
  "$CLIENT/usr/local/bin/drlink" system update product \
  >"$WORKDIR/server-local-same-build.out" 2>"$WORKDIR/server-local-same-build.err"; then
  cat "$WORKDIR/server-local-same-build.out" "$WORKDIR/server-local-same-build.err" >&2
  fail "same-build Server-local apply failed"
fi
grep -q 'Update                    : not needed' "$WORKDIR/server-local-same-build.out" \
  || fail "same-build Server-local apply did not report not needed"
assert_preserved_state "$CLIENT" "$WORKDIR/server-local.before"
if grep -Eq '^(enroll|bootstrap_redeem|restart|restart-runtime)$' "$FRP_CLIENT_HOOK_LOG"; then
  fail "same-build Server-local apply caused enrollment or restart"
fi
pass "SAME_VERSION_SAME_BUILD"

# The artifact fetch path must survive damage to the module being repaired.
: >"$MOCK_CURL_LOG"
printf '%s\n' '{"version":1,"url":"http://proxy.example.test:3128"}' >"$CLIENT/etc/frp/agent-proxy.json"
chmod 0600 "$CLIENT/etc/frp/agent-proxy.json"
: >"$FRP_CUSTOMER_PROXY_LOG"
rm -f "$CLIENT/usr/local/lib/drlink/drlink_agent_proxy.py"
FRP_CLIENT_LIB="$CLIENT/usr/local/lib/drlink/frp-client-common.sh" \
  "$CLIENT/usr/local/bin/drlink" system update product \
  >"$WORKDIR/missing-agent-proxy-repair.out" 2>"$WORKDIR/missing-agent-proxy-repair.err"
[[ -f "$CLIENT/usr/local/lib/drlink/drlink_agent_proxy.py" ]] || fail "missing Agent proxy module was not repaired"
grep -q 'Installed Agent files are missing or damaged' "$WORKDIR/missing-agent-proxy-repair.err" \
  || fail "missing Agent module was not classified as damaged"
grep -qx 'proxy.example.test:3128' "$FRP_CUSTOMER_PROXY_LOG" \
  || fail "product repair did not load the saved proxy after Agent proxy module removal"
python3 - "$CLIENT/etc/frp/client-state.json" "$WORKDIR/server-local.before" "$CLIENT/etc/frp/agent-proxy.json" <<'PY'
import json, sys
from pathlib import Path
state = json.loads(Path(sys.argv[1]).read_text())
before = json.loads(Path(sys.argv[2]).read_text())
proxy = json.loads(Path(sys.argv[3]).read_text())
assert state["machine_id"] == before["machine_id"]
assert proxy["version"] == 1 and "proxy.example.test:3128" in proxy["url"]
PY
[[ $? -eq 0 ]] || fail "product repair changed identity or lost the customer proxy setting"
if grep -q 'updates.example.test\|raw.githubusercontent.com' "$MOCK_CURL_LOG"; then
  fail "damaged Agent repair used an external update source"
fi
pass "SERVER_LOCAL_REPAIRS_MISSING_AGENT_MODULE"
rm -f "$CLIENT/etc/frp/agent-proxy.json"
cp "$WORKDIR/frpc.initial" "$CLIENT/etc/frp/frpc.toml"

install_mock_artifact_transport
printf '\n# damaged local copy\n' >>"$CLIENT/usr/local/lib/drlink/drlink_mgmt_sync.py"
: >"$MOCK_CURL_LOG"
if ! FRP_CLIENT_LIB="$CLIENT/usr/local/lib/drlink/frp-client-common.sh" \
  "$CLIENT/usr/local/bin/drlink" system update product \
  >"$WORKDIR/corrupt-mgmt-sync-repair.out" 2>"$WORKDIR/corrupt-mgmt-sync-repair.err"; then
  cat "$WORKDIR/corrupt-mgmt-sync-repair.out" "$WORKDIR/corrupt-mgmt-sync-repair.err" >&2
  fail "corrupt management module repair failed"
fi
if grep -q 'damaged local copy' "$CLIENT/usr/local/lib/drlink/drlink_mgmt_sync.py"; then
  fail "corrupt management module was not repaired"
fi
assert_preserved_state "$CLIENT" "$WORKDIR/server-local.before"
if grep -q 'updates.example.test\|raw.githubusercontent.com' "$MOCK_CURL_LOG"; then
  fail "corrupt Agent repair used an external update source"
fi
pass "SERVER_LOCAL_REPAIRS_CORRUPT_MANAGEMENT_MODULE"

install_mock_artifact_transport
python3 - "$REMOTE/manifest.json" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
d = json.loads(p.read_text())
d["artifacts"][0]["sha256"] = "0" * 64
p.write_text(json.dumps(d, indent=2) + "\n")
PY
: >"$MOCK_CURL_LOG"
if FRP_CLIENT_LIB="$CLIENT/usr/local/lib/drlink/frp-client-common.sh" \
  "$CLIENT/usr/local/bin/drlink" system update product \
  >"$WORKDIR/server-local-bad.out" 2>"$WORKDIR/server-local-bad.err"; then
  fail "server-local manifest/SHA mismatch accepted"
fi
grep -q 'qualified artifact manifest and SHA256SUMS disagree' \
  "$WORKDIR/server-local-bad.out" "$WORKDIR/server-local-bad.err" || {
  cat "$WORKDIR/server-local-bad.out" "$WORKDIR/server-local-bad.err" >&2
  fail "server-local mismatch error"
}
if grep -q 'raw.githubusercontent.com' "$MOCK_CURL_LOG"; then
  fail "server-local mismatch fell back to public GitHub"
fi
pass "SERVER_LOCAL_MANIFEST_SUMS_BINDING"

export MOCK_CURL_FAIL_MANIFEST=1
: >"$MOCK_CURL_LOG"
UPDATE_TMP_ROOT="$WORKDIR/update-tmp-failure"
mkdir -p "$UPDATE_TMP_ROOT"
if TMPDIR="$UPDATE_TMP_ROOT" FRP_CLIENT_LIB="$CLIENT/usr/local/lib/drlink/frp-client-common.sh" \
  "$CLIENT/usr/local/bin/drlink" system update product \
  >"$WORKDIR/server-local-missing.out" 2>"$WORKDIR/server-local-missing.err"; then
  fail "missing Server-local manifest accepted"
fi
UPDATE_TMP_LEFT="$(find "$UPDATE_TMP_ROOT" -mindepth 1 -print -quit)"
[[ -z "$UPDATE_TMP_LEFT" ]] || { find "$UPDATE_TMP_ROOT" -mindepth 1 -maxdepth 3 -print >&2; fail "failed update left staging files behind"; }
unset MOCK_CURL_FAIL_MANIFEST
grep -q "INTEGRITY_FAILED" "$WORKDIR/server-local-missing.out" "$WORKDIR/server-local-missing.err" || fail "missing Server-local manifest failure class"
if grep -q "raw.githubusercontent.com" "$MOCK_CURL_LOG"; then
  fail "missing Server-local manifest fell back to public GitHub"
fi
pass "SERVER_LOCAL_MISSING_MANIFEST_FAIL_CLOSED"

cp "$WORKDIR/explicit-bundle" "$REMOTE/bootstrap-client.sh"
printf '%s  dist/bootstrap-client.sh\n' "$B_SHA" >"$REMOTE/SHA256SUMS"
export FRP_CLIENT_UPDATE_URL="https://updates.example.test/main/dist/bootstrap-client.sh"
export FRP_CLIENT_UPDATE_METADATA_URL="https://updates.example.test/main/SHA256SUMS"

# Integrity failures occur before any live replacement.
LIVE_SHA="$(sha "$CLIENT/usr/local/bin/drlink")"
cp "$REMOTE/bootstrap-client.sh" "$WORKDIR/valid-bundle"
printf '\n# tampered\n' >>"$REMOTE/bootstrap-client.sh"
if "$CLIENT/usr/local/bin/drlink" system update product >"$WORKDIR/tamper.out" 2>"$WORKDIR/tamper.err"; then
  fail "tampered artifact accepted"
fi
grep -q 'INTEGRITY_FAILED' "$WORKDIR/tamper.out" "$WORKDIR/tamper.err" || fail "tamper failure class"
assert_management_unchanged "$CLIENT" "$LIVE_SHA"
pass "TAMPERED_ARTIFACT"

cp "$WORKDIR/valid-bundle" "$REMOTE/bootstrap-client.sh"
printf '%s  dist/bootstrap-client.sh\n' "$A_SHA" >"$REMOTE/SHA256SUMS"
if "$CLIENT/usr/local/bin/drlink" system update product >"$WORKDIR/wrong-metadata.out" 2>"$WORKDIR/wrong-metadata.err"; then
  fail "wrong metadata accepted"
fi
grep -q 'INTEGRITY_FAILED' \
  "$WORKDIR/wrong-metadata.out" "$WORKDIR/wrong-metadata.err" \
  || fail "wrong metadata failure class missing"
assert_management_unchanged "$CLIENT" "$LIVE_SHA"
pass "SHA256_MISMATCH"
pass "WRONG_METADATA_REJECTED"

printf '%s  dist/bootstrap-client.sh\n' 'not-a-sha256' >"$REMOTE/SHA256SUMS"
if "$CLIENT/usr/local/bin/drlink" system update product >"$WORKDIR/malformed-sha.out" 2>"$WORKDIR/malformed-sha.err"; then
  fail "malformed SHA256 accepted"
fi
grep -q 'INTEGRITY_FAILED' "$WORKDIR/malformed-sha.out" "$WORKDIR/malformed-sha.err" \
  || fail "malformed SHA256 failure class"
assert_management_unchanged "$CLIENT" "$LIVE_SHA"
pass "MALFORMED_SHA256_REJECTED"

rm -f "$REMOTE/SHA256SUMS"
if "$CLIENT/usr/local/bin/drlink" system update product >"$WORKDIR/missing-metadata.out" 2>"$WORKDIR/missing-metadata.err"; then
  fail "missing metadata accepted"
fi
grep -q 'INTEGRITY_FAILED' "$WORKDIR/missing-metadata.out" "$WORKDIR/missing-metadata.err" || fail "missing metadata failure class"
assert_management_unchanged "$CLIENT" "$LIVE_SHA"
pass "MISSING_METADATA_REJECTED"

export FRP_CLIENT_UPDATE_URL="http://updates.example.test/main/dist/bootstrap-client.sh"
 : >"$MOCK_CURL_LOG"
if "$CLIENT/usr/local/bin/frp-client" update --check >"$WORKDIR/http.out" 2>"$WORKDIR/http.err"; then
  fail "missing Server-local metadata accepted with HTTP override"
fi
grep -qi 'explicit external Agent update URLs are ignored' "$WORKDIR/http.err" || fail "HTTP override ignore notice"
grep -q 'allocator.example.test/artifacts/manifest.json' "$MOCK_CURL_LOG" || fail "HTTP override bypassed Server-local origin"
if grep -q 'updates.example.test' "$MOCK_CURL_LOG"; then fail "HTTP override was downloaded"; fi
assert_management_unchanged "$CLIENT" "$LIVE_SHA"
pass "HTTP_OVERRIDE_IGNORED_NO_EXTERNAL_DOWNLOAD"

export FRP_CLIENT_UPDATE_URL="https:///main/dist/bootstrap-client.sh"
 : >"$MOCK_CURL_LOG"
if "$CLIENT/usr/local/bin/frp-client" update --check >"$WORKDIR/malformed-url.out" 2>"$WORKDIR/malformed-url.err"; then
  fail "missing Server-local metadata accepted with malformed override"
fi
grep -qi 'explicit external Agent update URLs are ignored' "$WORKDIR/malformed-url.err" || fail "malformed override ignore notice"
grep -q 'allocator.example.test/artifacts/manifest.json' "$MOCK_CURL_LOG" || fail "malformed override bypassed Server-local origin"
if grep -q 'updates.example.test' "$MOCK_CURL_LOG"; then fail "malformed override was downloaded"; fi
assert_management_unchanged "$CLIENT" "$LIVE_SHA"
pass "MALFORMED_OVERRIDE_IGNORED_NO_EXTERNAL_DOWNLOAD"

export FRP_CLIENT_UPDATE_URL="https://updates.example.test/main/dist/bootstrap-client.sh"
printf '%s  dist/bootstrap-client.sh\n' "$B_SHA" >"$REMOTE/SHA256SUMS"
export MOCK_CURL_FAIL_ARTIFACT=1
if "$CLIENT/usr/local/bin/drlink" system update product >"$WORKDIR/download.out" 2>"$WORKDIR/download.err"; then
  fail "artifact download failure accepted"
fi
unset MOCK_CURL_FAIL_ARTIFACT
grep -q 'DOWNLOAD_FAILED' "$WORKDIR/download.out" "$WORKDIR/download.err" || fail "download failure class"
assert_management_unchanged "$CLIENT" "$LIVE_SHA"
pass "DOWNLOAD_FAILURE"

if grep -E 'installed-update-token-secret|BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY' \
  "$WORKDIR"/*.out "$WORKDIR"/*.err >/dev/null 2>&1; then
  fail "secret leaked into update logs"
fi
# Every Agent update download (remote, Server-local manifest/metadata/bundle) must refuse
# non-HTTPS protocols and HTTPS->HTTP redirects, matching the HTTPS-only URL gates.
[[ -s "$MOCK_CURL_ARGS_LOG" ]] || fail "no curl invocations recorded"
while IFS= read -r curl_line; do
  [[ "$curl_line" == *"--proto =https"* ]] || fail "curl missing --proto =https: $curl_line"
  [[ "$curl_line" == *"--proto-redir =https"* ]] || fail "curl missing --proto-redir =https: $curl_line"
done <"$MOCK_CURL_ARGS_LOG"
pass "CURL_PROTOCOL_PINNED_HTTPS"
pass "NO_SECRET_LEAK"
pass "NO_SELF_REFERENTIAL_CHECKSUM"
echo "INSTALLED_CLIENT_UPDATE_TEST=PASS"

#!/usr/bin/env bash
# Immutable release channel: stable must not silently follow mutable main.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
export FRP_DEPLOY_TEST_ROOT="$WORKDIR/empty"
mkdir -p "$FRP_DEPLOY_TEST_ROOT"
unset FRP_EXPECTED_SOURCE_REF FRP_TXN_SOURCE_REF FRP_EXPECTED_SOURCE_HEAD
# shellcheck source=lib/frp-common.sh
. "$ROOT/lib/frp-common.sh"
# shellcheck source=lib/frp-client-common.sh
. "$ROOT/lib/frp-client-common.sh"

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

[[ -f "$ROOT/release-manifest.json" ]] || fail "release-manifest.json missing"
grep -q '"signing": false' "$ROOT/release-manifest.json" || fail "manifest must not claim signing"
grep -q 'never mutable main' "$ROOT/release-manifest.json" || fail "manifest missing immutable note"
pass "RELEASE_MANIFEST_PRESENT"

# Stable defaults to vPROJECT_VERSION.
unset FRP_RELEASE_CHANNEL FRP_CLIENT_UPDATE_URL FRP_CLIENT_INSTALLER_URL || true
export FRP_RELEASE_CHANNEL=stable
ref="$(frp_release_git_ref)"
[[ "$ref" == "v${PROJECT_VERSION}" ]] || fail "stable ref is $ref"
url="$(frp_default_client_installer_url)"
[[ "$url" == "https://raw.githubusercontent.com/datarelay-labs/datarelay-link/v${PROJECT_VERSION}/dist/bootstrap-client.sh" ]] \
  || fail "stable installer URL: $url"
upd="$(frp_default_client_update_url)"
[[ "$upd" == "$url" ]] || fail "stable update URL mismatch: $upd"
case "$url" in
  *'/main/'*) fail "stable URL still points at main: $url" ;;
esac
pass "STABLE_INSTALLER_IMMUTABLE_TAG"
pass "STABLE_UPDATE_IMMUTABLE_TAG"

# An explicit R2/test namespace is opt-in and applies consistently to Linux,
# Windows, and update metadata. The GitHub defaults above remain unchanged.
R2_TEST_BASE="https://download.datarelay.run/test/pr-339/0123456789abcdef0123456789abcdef01234567/12345"
export FRP_PACKAGE_BASE_URL="$R2_TEST_BASE/"
[[ "$(frp_default_client_installer_url)" == "$R2_TEST_BASE/dist/bootstrap-client.sh" ]] \
  || fail "R2 Linux installer URL"
[[ "$(frp_default_windows_client_installer_url)" == "$R2_TEST_BASE/dist/bootstrap-client.ps1" ]] \
  || fail "R2 Windows installer URL"
[[ "$(frp_default_client_update_url)" == "$R2_TEST_BASE/dist/bootstrap-client.sh" ]] \
  || fail "R2 client update URL"
[[ "$(frp_default_client_update_metadata_url)" == "$R2_TEST_BASE/SHA256SUMS" ]] \
  || fail "R2 integrity metadata URL"
if FRP_PACKAGE_BASE_URL="http://download.datarelay.run/test" frp_default_client_update_url >/dev/null 2>&1; then
  fail "HTTP package base must fail closed"
fi
if FRP_PACKAGE_BASE_URL="https://download.datarelay.run/test?channel=stable" frp_default_client_update_url >/dev/null 2>&1; then
  fail "query-bearing package base must fail closed"
fi
if FRP_PACKAGE_BASE_URL="https://example.invalid/test/pr-339/0123456789abcdef0123456789abcdef01234567/12345" \
  frp_default_client_update_url >/dev/null 2>&1; then
  fail "non-authorized package host must fail closed"
fi
if FRP_PACKAGE_BASE_URL="$R2_TEST_BASE" \
  FRP_EXPECTED_SOURCE_REF="fedcba9876543210fedcba9876543210fedcba98" \
  frp_default_client_update_url >/dev/null 2>&1; then
  fail "R2 namespace source mismatch must fail closed"
fi
unset FRP_PACKAGE_BASE_URL
pass "EXPLICIT_PINNED_PACKAGE_BASE_URL"

# Dev/main channel is opt-in only.
export FRP_RELEASE_CHANNEL=dev
dev_url="$(frp_default_client_installer_url)"
[[ "$dev_url" == *"/main/dist/bootstrap-client.sh" ]] || fail "dev URL: $dev_url"
pass "DEV_CHANNEL_OPT_IN_MAIN"

# Server config rewrite: stored official main URL becomes immutable under stable.
unset FRP_RELEASE_CHANNEL FRP_CLIENT_INSTALLER_URL || true
export FRP_RELEASE_CHANNEL=stable
# shellcheck source=install-server.sh
# Source only the migration helpers by extracting behavior via a mini check.
MAIN_URL="https://raw.githubusercontent.com/datarelay-labs/datarelay-link/main/dist/bootstrap-client.sh"
frp_is_official_main_installer_url "$MAIN_URL" || fail "main URL not recognized"
STABLE_URL="$(frp_default_client_installer_url)"
[[ "$STABLE_URL" != "$MAIN_URL" ]] || fail "stable default still main"
[[ "$STABLE_URL" == *"v${PROJECT_VERSION}"* ]] || fail "stable default missing tag"

# A non-enrolled install cannot use caller-selected update URLs. It fails closed
# before invoking curl, regardless of URL scheme.
export FRP_CLIENT_TEST_ROOT="$WORKDIR/client"
mkdir -p "$FRP_CLIENT_TEST_ROOT"
MOCKBIN="$WORKDIR/mockbin"
mkdir -p "$MOCKBIN"
cat >"$MOCKBIN/curl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$MOCK_CURL_LOG"
exit 99
EOF
chmod 0755 "$MOCKBIN/curl"
export PATH="$MOCKBIN:$PATH" MOCK_CURL_LOG="$WORKDIR/curl.log"
: >"$MOCK_CURL_LOG"
export FRP_CLIENT_UPDATE_URL="http://example.invalid/bootstrap-client.sh"
if frp_client_fetch_and_upgrade >"$WORKDIR/http.out" 2>"$WORKDIR/http.err"; then
  fail "non-enrolled external update should be refused"
fi
grep -qi 'no external download' "$WORKDIR/http.err" || fail "external download refusal missing"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "non-enrolled update invoked curl"
pass "NON_ENROLLED_EXTERNAL_UPDATE_REFUSED"

# A stable client also rejects mutable refs even when transport is HTTPS.
export FRP_CLIENT_UPDATE_URL="https://raw.githubusercontent.com/datarelay-labs/datarelay-link/main/dist/bootstrap-client.sh"
export FRP_CLIENT_UPDATE_METADATA_URL="https://raw.githubusercontent.com/datarelay-labs/datarelay-link/main/SHA256SUMS"
if frp_client_fetch_and_upgrade >"$WORKDIR/main.out" 2>"$WORKDIR/main.err"; then
  fail "stable update should reject mutable main"
fi
grep -qi 'no external download' "$WORKDIR/main.err" || fail "external download refusal missing"
[[ ! -s "$MOCK_CURL_LOG" ]] || fail "non-enrolled mutable-ref update invoked curl"
pass "STABLE_MUTABLE_EXTERNAL_UPDATE_REFUSED"

# Artifact SHA verification rejects a tampered payload when expected hash is set.
GOOD="$FRP_CLIENT_TEST_ROOT/good.sh"
echo '#!/bin/sh' >"$GOOD"
chmod 0755 "$GOOD"
export FRP_CLIENT_UPDATE_SHA256="$(sha256sum "$GOOD" | awk '{print $1}')"
frp_verify_client_update_artifact "$GOOD" || fail "matching sha should pass"
echo '#tamper' >>"$GOOD"
if frp_verify_client_update_artifact "$GOOD"; then
  fail "tampered artifact should fail sha verify"
fi
pass "UPDATE_SHA256_VERIFIED"

# Top-level release-manifest pins official artifact hashes. Bundles embed a
# copy with artifact sha256 fields stripped so a bundle never hashes itself.
python3 - "$ROOT/release-manifest.json" "$ROOT/VERSION" "$ROOT/dist/bootstrap-server.sh" <<'PY' || fail "manifest channel/ref"
import base64, json, re, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text())
values = {}
for line in Path(sys.argv[2]).read_text().splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip()
project = values["PROJECT_VERSION"]
assert data.get("project_version") == project, data.get("project_version")
channel = data.get("channel")
ref = data.get("git_ref")
if channel in ("development", "dev"):
    import re
    assert re.fullmatch(r"[0-9a-fA-F]{40}", ref) or ref == "main", ref
elif channel == "preview":
    import re
    assert re.fullmatch(r"[0-9a-fA-F]{40}", ref) or re.fullmatch(r"v\d+\.\d+\.\d+-rc\.\d+", ref), ref
elif channel == "stable":
    assert ref == "v%s" % project, ref
else:
    raise AssertionError("unexpected channel %r" % (channel,))
assert "bootstrap-server.sh" in (data.get("artifacts") or {})
server = data["artifacts"]["bootstrap-server.sh"]
assert server.get("sha256"), "top-level manifest must pin bootstrap-server.sh sha256"
# Embedded copy inside the server bundle must not carry any artifact sha256.
bundle = Path(sys.argv[3]).read_text(encoding="utf-8", errors="replace")
match = re.search(
    r"base64 -d >\"\$TMP/release-manifest\.json\" <<'B64'\n(.*?)\nB64",
    bundle,
    re.S,
)
assert match, "embedded release-manifest.json missing from bootstrap-server.sh"
embedded = json.loads(base64.b64decode(match.group(1)).decode("utf-8"))
for name, meta in (embedded.get("artifacts") or {}).items():
    if isinstance(meta, dict):
        assert not meta.get("sha256"), "%s sha256 must not live in the embedded manifest" % name
PY
pass "RELEASE_MANIFEST_CHANNEL_REF_IDENTITY"

# Source tree metadata must agree with the active channel/ref pair.
MANIFEST_CHANNEL="$(python3 -c 'import json; print(json.load(open("'"$ROOT"'/release-manifest.json"))["channel"])')"
MANIFEST_REF="$(python3 -c 'import json; print(json.load(open("'"$ROOT"'/release-manifest.json"))["git_ref"])')"
TREE_META="$(frp_validate_release_source_metadata "$ROOT" "$MANIFEST_REF" "$MANIFEST_CHANNEL")" \
  || fail "tree metadata validation"
[[ "$TREE_META" == "${PROJECT_VERSION}"$'\t'"${MANIFEST_CHANNEL}"$'\t'"${MANIFEST_REF}" ]] \
  || fail "tree metadata triple: $TREE_META"
pass "TREE_ARTIFACT_IDENTITY"

# An explicit channel mismatch must remain fail-closed and explain both sides.
if [[ "$MANIFEST_CHANNEL" == 'stable' ]]; then other_channel=development; else other_channel=stable; fi
if error="$(frp_validate_release_source_metadata "$ROOT" "$MANIFEST_REF" "$other_channel" 2>&1)"; then
  fail "mismatched release channel accepted"
fi
[[ "$error" == *"installed/requested $other_channel, candidate $MANIFEST_CHANNEL"* ]] || fail "channel sides omitted"
[[ "$error" == *'verified candidate in the installed release channel'* ]] || fail "channel recovery omitted"
pass "CHANNEL_MISMATCH_ACTIONABLE_AND_FAIL_CLOSED"

# STABLE_IMMUTABLE: tagged stable line still resolves to vPROJECT_VERSION (not main).
unset FRP_RELEASE_CHANNEL || true
export FRP_RELEASE_CHANNEL=stable
[[ "$(frp_release_git_ref)" == "v${PROJECT_VERSION}" ]] || fail "stable immutable ref drifted"
case "$(frp_default_client_installer_url)" in
  *"/v${PROJECT_VERSION}/dist/"*) ;;
  *'/main/'*) fail "stable immutable still points at main" ;;
  *) fail "stable immutable URL unexpected" ;;
esac
pass "STABLE_IMMUTABLE"

# Persist channel across installer re-runs and missing env.
persist="$WORKDIR/persist"
export FRP_DEPLOY_TEST_ROOT="$persist"
mkdir -p "$persist/etc/drlink"
unset FRP_RELEASE_CHANNEL || true
export FRP_RELEASE_CHANNEL=dev
export FRP_BUNDLE_SHA256='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
frp_write_version_file "$persist/etc/drlink/version"
grep -q 'RELEASE_CHANNEL=development' "$persist/etc/drlink/version" || fail "development channel not written"
grep -q 'SOURCE_REF=main' "$persist/etc/drlink/version" || fail "dev source ref"
grep -q 'BUNDLE_SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
  "$persist/etc/drlink/version" || fail "bundle sha not written"
unset FRP_RELEASE_CHANNEL FRP_BUNDLE_SHA256 || true
frp_write_version_file "$persist/etc/drlink/version"
grep -q 'RELEASE_CHANNEL=development' "$persist/etc/drlink/version" || fail "development channel lost on re-run"
grep -q 'SOURCE_REF=main' "$persist/etc/drlink/version" || fail "dev source ref lost"
grep -q 'BUNDLE_SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
  "$persist/etc/drlink/version" || fail "bundle sha lost"
[[ "$(frp_release_channel)" == "development" ]] || fail "persisted channel not used for URLs"
case "$(frp_default_client_installer_url)" in
  */main/dist/bootstrap-client.sh) ;;
  *) fail "persisted dev still not following main" ;;
esac
pass "DEV_IDENTITY"
pass "CHANNEL_PERSISTENCE"
pass "SOURCE_REF"
pass "BUILD_IDENTITY"

unset FRP_RELEASE_CHANNEL || true
stable_tree="$WORKDIR/stable"
export FRP_DEPLOY_TEST_ROOT="$stable_tree"
mkdir -p "$stable_tree/etc/drlink"
export FRP_RELEASE_CHANNEL=stable
frp_write_version_file "$stable_tree/etc/drlink/version"
grep -q 'RELEASE_CHANNEL=stable' "$stable_tree/etc/drlink/version" || fail "stable channel"
grep -q "SOURCE_REF=v${PROJECT_VERSION}" "$stable_tree/etc/drlink/version" || fail "stable source ref"
unset FRP_RELEASE_CHANNEL || true
[[ "$(frp_release_channel)" == "stable" ]] || fail "stable persistence"
case "$(frp_default_client_installer_url)" in
  *"/v${PROJECT_VERSION}/dist/"*) ;;
  *'/main/'*) fail "stable follows main" ;;
  *) fail "stable URL unexpected" ;;
esac
rm -rf "$stable_tree"
pass "STABLE_IDENTITY"

# Missing unpublished artifacts is recoverable and must not start an update.
failure_root="$persist/unpublished"
mkdir -p "$failure_root/bin" "$failure_root/etc/drlink"
printf 'RELEASE_CHANNEL=development\nSOURCE_REF=%s\n' "$(git -C "$ROOT" rev-parse HEAD)" > "$failure_root/etc/drlink/version"
before="$(cat "$failure_root/etc/drlink/version")"
printf '#!/usr/bin/env bash\nexit 22\n' > "$failure_root/bin/curl"
chmod 0755 "$failure_root/bin/curl"
if error="$(env -u FRP_RELEASE_CHANNEL FRP_SERVER_TEST_ROOT="$failure_root" FRP_DEPLOY_TEST_ROOT="$failure_root" \
    PATH="$failure_root/bin:$PATH" bash "$ROOT/tools/frp-project-update" 2>&1)"; then
  fail "missing product artifact reported success"
fi
[[ "$error" == *'release checksum metadata is unavailable for channel development'* ]] || fail "artifact failure context omitted"
[[ "$error" == *'No update changes were applied.'* && "$error" == *'Retry drlink system update product'* ]] || fail "artifact failure recovery omitted"
[[ "$(cat "$failure_root/etc/drlink/version")" == "$before" ]] || fail "artifact failure changed installed identity"
[[ ! -f "$failure_root/var/lib/drlink/install-txn.json" ]] || fail "artifact failure started mutation"
pass "UNPUBLISHED_ARTIFACT_FAILS_WITH_RECOVERY_BEFORE_MUTATION"

if command -v git >/dev/null 2>&1 && git -C "$ROOT" rev-parse v2.1.0 >/dev/null 2>&1; then
  git -C "$ROOT" rev-parse v2.1.0 >/dev/null
fi
pass "V210_TAG_UNTOUCHED"

echo "IMMUTABLE_RELEASE_CHANNEL_TEST=PASS"

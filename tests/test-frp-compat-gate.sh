#!/usr/bin/env bash
# Fail-closed FRP version bump: the check and the bump refuse an archive whose digest is not the expected one.
# Both scripts run unchanged in a copy of the files they read and write; no network.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

REPO="$WORKDIR/repo"
mkdir -p "$REPO/scripts" "$REPO/lib" "$REPO/windows/lib"
cp "$ROOT/scripts/check-frp-compatibility.sh" "$ROOT/scripts/bump-frp-version.sh" "$REPO/scripts/"
cp "$ROOT/lib/frp-common.sh" "$REPO/lib/"
cp "$ROOT/windows/lib/FrpPaths.ps1" "$REPO/windows/lib/"
cp "$ROOT/VERSION" "$REPO/"
CHECK="$REPO/scripts/check-frp-compatibility.sh"
BUMP="$REPO/scripts/bump-frp-version.sh"
pins() { (cd "$REPO" && sha256sum VERSION lib/frp-common.sh windows/lib/FrpPaths.ps1); }
PINS="$(pins)"

# make_stage DIR VERSION: everything the check asks for, with archives whose binaries leave a trace when they run.
make_stage() {
  mkdir -p "$1"
  python3 - "$1" "$2" "$WORKDIR/executed" "$REPO/lib/frp-common.sh" <<'PY'
import hashlib, re, sys, tarfile
from pathlib import Path
stage, version, trace = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
path = re.search(r'FRP_WEBSOCKET_PATH:-([^}]+)\}', Path(sys.argv[4]).read_text()).group(1)
(stage / "websocket.go").write_text('const FrpWebsocketPath = "%s"\n' % path)
sums = []
for arch in ("amd64", "arm64"):
    name = "frp_%s_linux_%s" % (version, arch)
    build = stage / "build" / arch
    build.mkdir(parents=True)
    for tool in ("frps", "frpc"):
        (build / tool).write_text('#!/bin/sh\necho %s >>"%s"\necho %s\n' % (arch, trace, version))
        (build / tool).chmod(0o755)
    archive = stage / (name + ".tar.gz")
    with tarfile.open(str(archive), "w:gz") as tar:
        tar.add(str(build), arcname=name)
    sums.append("%s  %s.tar.gz\n" % (hashlib.sha256(archive.read_bytes()).hexdigest(), name))
(stage / "frp_sha256_checksums.txt").write_text("".join(sums))
PY
  rm -rf "$1/build"
}
check() { # DIR VERSION
  FRP_COMPAT_OFFLINE=1 FRP_COMPAT_STAGE="$1" FRP_COMPAT_RUN_ID=run "$CHECK" "$2" >"$WORKDIR/check.out" 2>"$WORKDIR/check.err"
}
digest() { awk -v n="frp_$2_linux_$3.tar.gz" '$2 == n { print $1 }' "$1/frp_sha256_checksums.txt"; }

# --- One wrong digest: that archive is neither extracted nor executed, and there is no report ---
for arch in amd64 arm64; do
  STAGE="$WORKDIR/stage/wrong-$arch/run"
  make_stage "$STAGE" 0.99.0
  sed -i.bak "s/^[0-9a-f]*  frp_0.99.0_linux_$arch/$(printf '0%.0s' {1..64})  frp_0.99.0_linux_$arch/" "$STAGE/frp_sha256_checksums.txt"
  if check "$STAGE" 0.99.0; then
    fail "an $arch archive with another digest was accepted"
  fi
  grep -q "DIGEST_MISMATCH frp_0.99.0_linux_$arch.tar.gz" "$WORKDIR/check.err" \
    || { cat "$WORKDIR/check.err" >&2; fail "$arch: refused for another reason"; }
  if grep -q "DIGEST_OK_EXTRACTED frp_0.99.0_linux_$arch" "$WORKDIR/check.out"; then
    fail "the unverified $arch archive was extracted"
  fi
  [[ -z "$(find "$STAGE" -name 'frps' -o -name 'report.*')" ]] || fail "$arch: extracted files or a report remain"
  [[ ! -e "$WORKDIR/executed" ]] || fail "a binary ran although the $arch digest is wrong"
done
pass "HASH_MISMATCH_FAIL_CLOSED"
pass "UNVERIFIED_ARCHIVE_NOT_EXTRACTED"
pass "UNVERIFIED_BINARY_NOT_EXECUTED"

# --- No PASS report before the last check ---
STAGE="$WORKDIR/stage/no-path/run"
make_stage "$STAGE" 0.99.0
echo 'const FrpWebsocketPath = "/other"' >"$STAGE/websocket.go"
if check "$STAGE" 0.99.0; then
  fail "a release with another websocket path was accepted"
fi
grep -q 'BREAKING_WEBSOCKET_PATH=FAIL' "$WORKDIR/check.err" || fail "websocket path reason"
[[ -z "$(find "$WORKDIR/stage/no-path" -name 'report.*')" ]] || fail "a report remains after a failed check"
pass "REPORT_ATOMICITY"

# --- The real check passes for matching material and writes the report that the bump reads ---
OK="$WORKDIR/stage/0.99.1/run"
make_stage "$OK" 0.99.1
check "$OK" 0.99.1 || { cat "$WORKDIR/check.err" >&2; fail "matching archives refused"; }
[[ -s "$WORKDIR/executed" ]] || fail "the verified binaries were not tried"
AMD="$(digest "$OK" 0.99.1 amd64)"
ARM="$(digest "$OK" 0.99.1 arm64)"
[[ -n "$AMD" && -n "$ARM" && "$(cat "$OK/report.status")" == PASS ]] || fail "no PASS report"
pass "SUCCESSFUL_EXACT_ARTIFACT"

# --- The bump refuses a report that does not prove this version and these digests ---
export FRP_NEW_SHA256_DARWIN_ARM64 FRP_NEW_SHA256_WINDOWS_AMD64
FRP_NEW_SHA256_DARWIN_ARM64="$(printf 'd%.0s' {1..64})"
FRP_NEW_SHA256_WINDOWS_AMD64="$(printf 'e%.0s' {1..64})"
unset FRP_NEW_SHA256_AMD64 FRP_NEW_SHA256_ARM64 FRP_COMPAT_FORCE || true
refused_bump() { # REASON VERSION REPORT
  if FRP_COMPAT_REPORT="$3" "$BUMP" "$2" --apply >"$WORKDIR/bump.out" 2>"$WORKDIR/bump.err"; then
    fail "accepted, expected: $1"
  fi
  grep -qF -- "$1" "$WORKDIR/bump.err" || { cat "$WORKDIR/bump.err" >&2; fail "refused for another reason than: $1"; }
  [[ "$(pins)" == "$PINS" ]] || fail "a refused bump changed the pinned version: $1"
}
refused_bump "does not match requested '0.99.2'" 0.99.2 "$OK/report.json"
pass "STALE_PASS_REJECTED"
for arch in amd64 arm64; do
  python3 - "$OK/report.json" "$WORKDIR/bad.json" "$arch" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
next(item for item in data["artifacts"] if item["architecture"] == sys.argv[3])["actual_sha256"] = "f" * 64
json.dump(data, open(sys.argv[2], "w"))
PY
  refused_bump "report $arch digest mismatch" 0.99.1 "$WORKDIR/bad.json"
done
FRP_NEW_SHA256_ARM64="$AMD" refused_bump "FRP_NEW_SHA256_ARM64 does not match verified report digest" 0.99.1 "$OK/report.json"
pass "BUMP_SCRIPT_REQUIRES_VALID_PASS_CONTENT"

# --- With the report of the check it pins exactly the verified digests ---
FRP_COMPAT_REPORT="$OK/report.json" "$BUMP" 0.99.1 --apply >"$WORKDIR/bump.out" 2>"$WORKDIR/bump.err" \
  || { cat "$WORKDIR/bump.err" >&2; fail "a valid report was refused"; }
grep -qx 'FRP_VERSION=0.99.1' "$REPO/VERSION" || fail "VERSION not bumped"
for want in "FRP_SHA256_AMD64:-$AMD}" "FRP_SHA256_ARM64:-$ARM}"; do
  grep -qF "$want" "$REPO/lib/frp-common.sh" || fail "digest not pinned: $want"
done
pass "BUMP_PINS_VERIFIED_DIGESTS"

echo "FRP_COMPAT_GATE_TEST=PASS"

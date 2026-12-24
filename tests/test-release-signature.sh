#!/usr/bin/env bash
# An update accepts only a SHA256SUMS that a key of the installed version signed.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/lib" "$WORK/bin" "$WORK/web"
cp "$ROOT/lib/frp-common.sh" "$WORK/lib/"
for name in old new stranger; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$WORK/$name.pem" 2>/dev/null
done
keys() { printf '# comment\n' >"$WORK/lib/release-keys.pem"; for k in "$@"; do openssl pkey -in "$WORK/$k.pem" -pubout >>"$WORK/lib/release-keys.pem"; done; }
printf '%064d  dist/bootstrap-server.sh\n' 7 >"$WORK/SHA256SUMS"
sign() { openssl dgst -sha256 -sign "$WORK/$1.pem" -out "$WORK/web/SHA256SUMS.sig" "$WORK/SHA256SUMS"; }
# The transport is not the subject here: hand out the file, or 404.
cat >"$WORK/bin/curl" <<'SH'
#!/bin/bash
while [[ $# -gt 1 ]]; do [[ "$1" == -o ]] && out="$2"; shift; done
[[ -f "$WEB/${1##*/}" ]] && cp "$WEB/${1##*/}" "$out" || { echo "curl: (22) 404" >&2; exit 22; }
SH
chmod +x "$WORK/bin/curl"
check() {
  rm -rf "$WORK/tmp"; mkdir "$WORK/tmp"
  env WEB="$WORK/web" PATH="$WORK/bin:$PATH" bash -c '. "$1/lib/frp-common.sh"; frp_verify_release_signature "$2" https://r.example/SHA256SUMS.sig "$1/tmp"' \
    _ "$WORK" "${1:-$WORK/SHA256SUMS}" >"$WORK/out" 2>&1
}
accepted() { check "${2:-}" || { cat "$WORK/out"; fail "$1"; }; grep -q ': verified' "$WORK/out" || fail "$1: not verified"; pass "$1"; }
refused() { if check "${3:-}"; then cat "$WORK/out"; fail "$1"; fi; grep -q "$2" "$WORK/out" || { cat "$WORK/out"; fail "$1: reason"; }; pass "$1"; }

keys old; sign old
accepted SIGNED_BY_THE_RELEASE_KEY
{ cat "$WORK/SHA256SUMS"; echo; } >"$WORK/changed"
refused CHANGED_CHECKSUMS 'no release key of this version signed' "$WORK/changed"
sign stranger
refused FOREIGN_KEY 'no release key of this version signed'
printf 'garbage' >"$WORK/web/SHA256SUMS.sig"
refused DAMAGED_SIGNATURE 'no release key of this version signed'
rm "$WORK/web/SHA256SUMS.sig"
refused MISSING_SIGNATURE 'signature of this release is unavailable'
keys old new; sign new
accepted SECOND_KEY_DURING_A_CHANGE
keys new; sign old
refused RETIRED_KEY 'no release key of this version signed'
keys
check || fail "a version without a key must still update"
grep -q 'not checked (this version carries no release key)' "$WORK/out" || fail "a version without a key must say so"
pass NO_KEY_IS_SAID

# The updater asks before it looks at the checksums, and the signing script makes what it accepts.
awk '/^frp_verify_release_signature /{a=NR} /frp_sha256sum_entry "\$sums"/{b=NR} /exec bash "\$bundle"/{c=NR} END{exit !(a && a<b && b<c)}' \
  "$ROOT/tools/frp-project-update" || fail "updater order"
mkdir "$WORK/repo" "$WORK/repo/scripts" "$WORK/repo/lib"
cp "$ROOT/scripts/sign-release.sh" "$WORK/repo/scripts/"; cp "$WORK/SHA256SUMS" "$WORK/repo/"
keys old; cp "$WORK/lib/release-keys.pem" "$WORK/repo/lib/"
"$WORK/repo/scripts/sign-release.sh" "$WORK/old.pem" >/dev/null || fail "sign-release"
cp "$WORK/repo/SHA256SUMS.sig" "$WORK/web/"
accepted SIGN_RELEASE_SCRIPT
if "$WORK/repo/scripts/sign-release.sh" "$WORK/new.pem" >/dev/null 2>&1; then fail "signed with an unlisted key"; fi
pass UNLISTED_KEY_IS_NOT_USED

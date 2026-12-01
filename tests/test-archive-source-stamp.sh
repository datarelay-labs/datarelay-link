#!/usr/bin/env bash
# A `git archive` candidate carries no .git and no provenance env. Its installed
# SOURCE_HEAD must still equal the exact archived commit (git export-subst
# stamp), never the release-manifest's older qualified-content parent.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

STALE_SHA='860c36c6afa54cb69437cb37ebaa3af3874c897c'

# --- the stamp contract lives in tracked files ---
[[ -f "$ROOT/SOURCE_STAMP" ]] || fail "SOURCE_STAMP missing"
grep -qxF 'SOURCE_HEAD=$Format:%H$' "$ROOT/SOURCE_STAMP" || fail "SOURCE_STAMP template"
grep -qE '^SOURCE_STAMP[[:space:]]+export-subst$' "$ROOT/.gitattributes" \
  || fail ".gitattributes export-subst for SOURCE_STAMP"
for f in scripts/update-sha256sums.sh scripts/verify-sha256sums.sh; do
  grep -q 'SOURCE_STAMP' "$ROOT/$f" || fail "$f must exclude SOURCE_STAMP (content differs in archives)"
done
grep -q 'SOURCE_STAMP' "$ROOT/scripts/generate-sbom.py" || fail "generate-sbom.py must exclude SOURCE_STAMP"
pass "STAMP_CONTRACT_TRACKED"

# --- build a throwaway repo whose manifest lags HEAD, then archive it ---
REPO="$WORKDIR/repo"
mkdir -p "$REPO/lib"
cp "$ROOT/SOURCE_STAMP" "$ROOT/.gitattributes" "$ROOT/VERSION" "$REPO/"
cp "$ROOT/lib/frp-common.sh" "$ROOT/lib/drlink_qualified_artifacts.py" "$REPO/lib/"
for dep in "$ROOT"/lib/*.py; do cp -n "$dep" "$REPO/lib/" 2>/dev/null || true; done
printf '{"channel":"dev","git_ref":"%s","source_head":"%s","project_version":"2.4.0"}\n' \
  "$STALE_SHA" "$STALE_SHA" >"$REPO/release-manifest.json"
git -C "$REPO" init -q
git -C "$REPO" -c user.email=t@t -c user.name=t add -A
git -C "$REPO" -c user.email=t@t -c user.name=t commit -q -m candidate
HEAD_SHA="$(git -C "$REPO" rev-parse HEAD)"
[[ "$HEAD_SHA" != "$STALE_SHA" ]] || fail "fixture HEAD collided with stale ref"

ARCHIVE="$WORKDIR/archive"
mkdir -p "$ARCHIVE"
git -C "$REPO" archive HEAD | tar -x -C "$ARCHIVE"
[[ ! -e "$ARCHIVE/.git" ]] || fail "archive must not contain .git"
grep -qxF "SOURCE_HEAD=${HEAD_SHA}" "$ARCHIVE/SOURCE_STAMP" \
  || fail "git archive did not expand SOURCE_STAMP: $(cat "$ARCHIVE/SOURCE_STAMP")"
pass "ARCHIVE_EXPANDS_STAMP"

reset_env() {
  unset FRP_EXPECTED_SOURCE_REF FRP_EXPECTED_SOURCE_HEAD FRP_TXN_SOURCE_REF FRP_RELEASE_CHANNEL || true
}

# --- shell inference (installer/upgrade/agent paths) ---
# shellcheck source=../VERSION
. "$ROOT/VERSION"
# shellcheck source=../lib/frp-common.sh
. "$ROOT/lib/frp-common.sh"
reset_env
frp_infer_expected_source_ref_from_git_source "$ARCHIVE"
frp_infer_expected_source_from_release_manifest "$ARCHIVE"
[[ "${FRP_EXPECTED_SOURCE_HEAD:-}" == "$HEAD_SHA" ]] \
  || fail "shell SOURCE_HEAD=${FRP_EXPECTED_SOURCE_HEAD:-<unset>} want $HEAD_SHA"
[[ "${FRP_EXPECTED_SOURCE_REF:-}" == "$HEAD_SHA" ]] \
  || fail "shell SOURCE_REF=${FRP_EXPECTED_SOURCE_REF:-<unset>} want $HEAD_SHA"
pass "SHELL_INFERS_ARCHIVE_HEAD"

# Untouched git checkout: literal template is not a SHA, real git HEAD wins.
reset_env
frp_infer_expected_source_ref_from_git_source "$REPO"
[[ "${FRP_EXPECTED_SOURCE_HEAD:-}" == "$HEAD_SHA" ]] || fail "git checkout HEAD"
pass "GIT_CHECKOUT_UNCHANGED"

# Explicit env always wins over the stamp.
reset_env
export FRP_EXPECTED_SOURCE_REF="0123456789abcdef0123456789abcdef01234567"
frp_infer_expected_source_ref_from_git_source "$ARCHIVE"
frp_infer_expected_source_from_release_manifest "$ARCHIVE"
[[ "$FRP_EXPECTED_SOURCE_HEAD" == "$FRP_EXPECTED_SOURCE_REF" ]] || fail "env precedence"
reset_env
pass "ENV_PRECEDENCE"

# Un-expanded template in a bare tree must not become a bogus SHA.
BARE="$WORKDIR/bare"
mkdir -p "$BARE"
cp "$ROOT/SOURCE_STAMP" "$BARE/"
reset_env
frp_infer_expected_source_ref_from_git_source "$BARE"
[[ -z "${FRP_EXPECTED_SOURCE_HEAD:-}" ]] || fail "template literal leaked: ${FRP_EXPECTED_SOURCE_HEAD}"
reset_env
pass "UNEXPANDED_TEMPLATE_IGNORED"

# --- python provenance (Server-local artifacts) ---
env -u FRP_EXPECTED_SOURCE_HEAD -u FRP_EXPECTED_SOURCE_REF -u FRP_TXN_SOURCE_REF \
  python3 -I - "$ROOT/lib" "$ARCHIVE" "$HEAD_SHA" <<'PY' || fail "python provenance"
import sys
sys.path.insert(0, sys.argv[1])
from drlink_qualified_artifacts import load_build_provenance

prov = load_build_provenance(sys.argv[2])
want = sys.argv[3]
assert prov["source_head"] == want, prov
assert prov["git_ref"] == want, prov
PY
pass "PYTHON_PROVENANCE_ARCHIVE_HEAD"

echo "ALL PASS archive source stamp"

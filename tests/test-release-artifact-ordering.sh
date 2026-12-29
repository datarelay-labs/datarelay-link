#!/usr/bin/env bash
# Regression: the release artifact chain is acyclic and converges.
#
# The bug this guards against: dist/sbom.spdx.json used to be checksummed into
# SHA256SUMS, while generate-sbom.py builds its inventory *from* SHA256SUMS. The
# SBOM therefore embedded a stale hash of itself, and no number of rebuilds
# could make the two agree.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

HEAD_COMMIT="$(git rev-parse HEAD 2>/dev/null || true)"
TMPDIR_SBOM="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_SBOM"' EXIT

# --- Derived metadata must stay out of SHA256SUMS ----------------------------
for meta in SHA256SUMS release-manifest.json dist/sbom.spdx.json; do
  if grep -qE "(^| )${meta//\//\\/}\$" SHA256SUMS; then
    fail "SHA256SUMS_EXCLUDES_METADATA: SHA256SUMS still checksums ${meta}"
  fi
done
pass "SHA256SUMS_EXCLUDES_METADATA"

# Evidence-only updates must not change the product checksum set, while a
# product-file edit must still be detected. Exercise the real checksum scripts
# in a disposable Git repository so the test never edits this worktree.
EVIDENCE_FIXTURE="$TMPDIR_SBOM/evidence-fixture"
mkdir -p "$EVIDENCE_FIXTURE/scripts" "$EVIDENCE_FIXTURE/run-logs"
cp scripts/update-sha256sums.sh scripts/verify-sha256sums.sh \
  scripts/verify-release-manifest-artifacts.sh "$EVIDENCE_FIXTURE/scripts/"
cp scripts/generate-evidence-manifest.py "$EVIDENCE_FIXTURE/scripts/"
printf 'product-v1\n' >"$EVIDENCE_FIXTURE/product.txt"
mkdir -p "$EVIDENCE_FIXTURE/dist"
for artifact in bootstrap-client.sh bootstrap-client.ps1 bootstrap-server.sh uninstall-client.sh \
  uninstall-server.sh bootstrap-server-online.sh bootstrap-server-core.tar; do
  printf '%s\n' "$artifact" >"$EVIDENCE_FIXTURE/dist/$artifact"
done
python3 - "$EVIDENCE_FIXTURE" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
names = ('bootstrap-client.sh', 'bootstrap-client.ps1', 'bootstrap-server.sh', 'uninstall-client.sh',
         'uninstall-server.sh', 'bootstrap-server-online.sh', 'bootstrap-server-core.tar')
artifacts = {}
for name in names:
    path = root / 'dist' / name
    artifacts[name] = {'path': path.relative_to(root).as_posix(), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
(root / 'release-manifest.json').write_text(json.dumps({'artifacts': artifacts}) + '\n')
PY
(
  cd "$EVIDENCE_FIXTURE"
  git init -q
  git config user.name 'Artifact test'
  git config user.email 'artifact-test@example.invalid'
  git add scripts product.txt release-manifest.json dist
  git -c commit.gpgsign=false commit -qm fixture
  candidate="$(git rev-parse HEAD)"
  ./scripts/update-sha256sums.sh >/dev/null
  # A manifest that omits one shipped artifact must fail even when every
  # artifact it does list is internally consistent.
  cp release-manifest.json manifest.complete
  python3 - <<'PY'
import json
path = 'release-manifest.json'
doc = json.load(open(path))
doc['artifacts'].pop('uninstall-client.sh')
json.dump(doc, open(path, 'w'))
PY
  if ./scripts/verify-release-manifest-artifacts.sh >/dev/null 2>&1; then exit 26; fi
  cp manifest.complete release-manifest.json
  cp SHA256SUMS checksums.before
  printf 'receipt-one\n' >run-logs/receipt.md
  git add run-logs/receipt.md
  ./scripts/update-sha256sums.sh >/dev/null
  cmp -s checksums.before SHA256SUMS || exit 20
  first_manifest="$(python3 ./scripts/generate-evidence-manifest.py --candidate-sha "$candidate")"
  first_digest="${first_manifest#EVIDENCE_MANIFEST_SHA256=}"
  first_digest="${first_digest%%$'\n'*}"
  printf 'receipt-two\n' >run-logs/receipt.md
  second_manifest="$(python3 ./scripts/generate-evidence-manifest.py --candidate-sha "$candidate")"
  second_digest="${second_manifest#EVIDENCE_MANIFEST_SHA256=}"
  second_digest="${second_digest%%$'\n'*}"
  [[ "$first_digest" != "$second_digest" ]] || exit 22
  [[ "$second_manifest" == *"EVIDENCE_CANDIDATE_SHA=$candidate"* ]] || exit 24
  cmp -s checksums.before SHA256SUMS || exit 23
  ./scripts/verify-sha256sums.sh >/dev/null
  printf '{"artifacts":{"evidence":{"path":"run-logs/receipt.md","sha256":"%064d"}}}\n' 0 >release-manifest.json
  if ./scripts/verify-release-manifest-artifacts.sh >/dev/null 2>&1; then exit 25; fi
  printf '{"artifacts":{}}\n' >release-manifest.json
  printf 'product-v2\n' >product.txt
  if ./scripts/verify-sha256sums.sh >/dev/null 2>&1; then exit 21; fi
) || fail "EVIDENCE_EXCLUDED_PRODUCT_INTEGRITY_RETAINED"
pass "EVIDENCE_EXCLUDED_PRODUCT_INTEGRITY_RETAINED"

# The SBOM cannot be tracked: a committed file cannot record the hash of the
# commit that contains it, so a tracked SBOM can never bind to its own release.
if git ls-files --error-unmatch dist/sbom.spdx.json >/dev/null 2>&1; then
  fail "SBOM_NOT_TRACKED: dist/sbom.spdx.json must be generated, not committed"
fi
pass "SBOM_NOT_TRACKED"

if [[ -z "$HEAD_COMMIT" ]]; then
  echo "SKIP SBOM_COMMIT_BINDING (test tree has no Git metadata)"
  echo "RELEASE_ARTIFACT_ORDERING=PASS"
  exit 0
fi

# --- SBOM generation is deterministic for a fixed commit ---------------------
python3 ./scripts/generate-sbom.py -o "$TMPDIR_SBOM/a.json" --source-commit "$HEAD_COMMIT" >/dev/null
python3 ./scripts/generate-sbom.py -o "$TMPDIR_SBOM/b.json" --source-commit "$HEAD_COMMIT" >/dev/null
cmp -s "$TMPDIR_SBOM/a.json" "$TMPDIR_SBOM/b.json" ||
  fail "SBOM_DETERMINISTIC: two runs on the same commit differ"
pass "SBOM_DETERMINISTIC"

# --- SBOM binds to the source commit and refuses a wrong one -----------------
python3 - "$TMPDIR_SBOM/a.json" "$HEAD_COMMIT" <<'PY' || exit 1
import json
import sys

doc = json.loads(open(sys.argv[1], encoding='utf-8').read())
want = sys.argv[2]
root = next(
    p for p in doc['packages'] if p['SPDXID'] == 'SPDXRef-Package-DataRelayLink'
)
refs = {r['referenceType']: r['referenceLocator'] for r in root['externalRefs']}
if refs.get('gitCommit') != want:
    print('FAIL SBOM_COMMIT_BINDING: %r != %r' % (refs.get('gitCommit'), want))
    raise SystemExit(1)

names = {p.get('name') for p in doc['packages']}
for meta in ('SHA256SUMS', 'release-manifest.json', 'dist/sbom.spdx.json'):
    if meta in names:
        print('FAIL SBOM_SELF_REFERENCE: inventory lists %s' % meta)
        raise SystemExit(1)
if any((p.get('name') or '').startswith('run-logs/') for p in doc['packages']):
    print('FAIL SBOM_EVIDENCE_EXCLUSION: run-logs path is in product inventory')
    raise SystemExit(1)
PY
pass "SBOM_COMMIT_BINDING"
pass "SBOM_SELF_REFERENCE"
pass "SBOM_EVIDENCE_EXCLUSION"

WRONG_COMMIT="0000000000000000000000000000000000000000"
if python3 ./scripts/generate-sbom.py -o "$TMPDIR_SBOM/c.json" \
  --source-commit "$WRONG_COMMIT" >/dev/null 2>&1; then
  fail "SBOM_REJECTS_FOREIGN_COMMIT: generator accepted a commit that is not HEAD"
fi
pass "SBOM_REJECTS_FOREIGN_COMMIT"

# --- The gate rejects an SBOM bound to the wrong commit ----------------------
if SBOM_PATH="$TMPDIR_SBOM/a.json" SBOM_EXPECTED_COMMIT="$WRONG_COMMIT" \
  ./scripts/verify-sbom.sh >/dev/null 2>&1; then
  fail "VERIFY_SBOM_REJECTS_MISMATCH: gate passed a mismatched commit"
fi
pass "VERIFY_SBOM_REJECTS_MISMATCH"

# --- Convergence: only a clean tree can assert the full chain ----------------
if [[ -n "$(git status --porcelain)" ]]; then
  echo "SKIP RELEASE_CHAIN_CONVERGES (working tree dirty; run on a clean tree)"
else
  SBOM_PATH="$TMPDIR_SBOM/a.json" SBOM_EXPECTED_COMMIT="$HEAD_COMMIT" \
    ./scripts/verify-sbom.sh >/dev/null ||
    fail "RELEASE_CHAIN_CONVERGES: verify-sbom.sh failed on a clean tree"
  ./scripts/verify-sha256sums.sh >/dev/null ||
    fail "RELEASE_CHAIN_CONVERGES: SHA256SUMS stale on a clean tree"
  pass "RELEASE_CHAIN_CONVERGES"
fi

echo "RELEASE_ARTIFACT_ORDERING=PASS"

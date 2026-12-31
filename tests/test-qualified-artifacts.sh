#!/usr/bin/env bash
# Targeted Server-local Agent/FRP artifact tests (no public fallback).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/frp-common.sh
. "$ROOT/lib/frp-common.sh"

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

python3 "$ROOT/tests/test-qualified-artifacts.py" || fail "python unit tests"

WORKDIR="$(mktemp -d /tmp/drlink-artifact-test.XXXXXX)"
trap 'rm -rf "$WORKDIR"' EXIT

python3 "$ROOT/lib/drlink_qualified_artifacts.py" install \
  --source "$ROOT" --dest "$WORKDIR/artifacts" \
  --agent-linux "$ROOT/dist/bootstrap-client.sh" \
  --agent-windows "$ROOT/dist/bootstrap-client.ps1" \
  >/dev/null || fail "install artifacts"

python3 "$ROOT/lib/drlink_qualified_artifacts.py" verify-tree \
  --root "$WORKDIR/artifacts" >/dev/null || fail "verify-tree after install"
python3 - "$WORKDIR/artifacts" <<'PY' || fail "artifact hash parity"
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1])
manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
sums = {}
for line in (root / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
    digest, rel = line.split()
    sums[rel] = digest
assert len(str(manifest.get("source_head") or "")) == 40, manifest.get("source_head")
for item in manifest["artifacts"]:
    rel = item["relative_path"]
    actual = hashlib.sha256((root / rel).read_bytes()).hexdigest()
    assert actual == item["sha256"] == sums[rel], (rel, actual, item["sha256"], sums[rel])
print("ARTIFACT_HASH_PARITY=PASS")
PY
pass "ARTIFACT_HASH_PARITY"

STALE="$WORKDIR/stale-root"
python3 "$ROOT/lib/drlink_qualified_artifacts.py" install \
  --source "$ROOT" --dest "$STALE" \
  --agent-linux "$ROOT/dist/bootstrap-client.sh" \
  --agent-windows "$ROOT/dist/bootstrap-client.ps1" >/dev/null
OLD_SHA="$(sha256sum "$STALE/agent/bootstrap-client.sh" | awk '{print $1}')"
printf '\n# stale\n' >>"$STALE/agent/bootstrap-client.sh"
python3 - "$STALE" "$OLD_SHA" <<'PY'
from pathlib import Path
import json, sys
root = Path(sys.argv[1])
old = sys.argv[2]
text = (root / "SHA256SUMS").read_text(encoding="utf-8")
(root / "SHA256SUMS").write_text(text.replace(old, "a" * 64), encoding="utf-8")
man = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
for item in man["artifacts"]:
    if item.get("relative_path") == "agent/bootstrap-client.sh":
        item["sha256"] = "b" * 64
(root / "manifest.json").write_text(json.dumps(man, indent=2) + "\n", encoding="utf-8")
PY
if DRLINK_ARTIFACT_INSTALL_FAIL=before-swap python3 "$ROOT/lib/drlink_qualified_artifacts.py" install \
  --source "$ROOT" --dest "$STALE" \
  --agent-linux "$ROOT/dist/bootstrap-client.sh" \
  --agent-windows "$ROOT/dist/bootstrap-client.ps1" >/dev/null 2>"$WORKDIR/fail-swap.err"; then
  fail "failed artifact update should not commit"
fi
grep -q 'No changes were applied' "$WORKDIR/fail-swap.err" || fail "failed update public error"
python3 "$ROOT/lib/drlink_qualified_artifacts.py" install \
  --source "$ROOT" --dest "$STALE" \
  --agent-linux "$ROOT/dist/bootstrap-client.sh" \
  --agent-windows "$ROOT/dist/bootstrap-client.ps1" >/dev/null || fail "repair install"
python3 "$ROOT/lib/drlink_qualified_artifacts.py" verify-tree --root "$STALE" >/dev/null \
  || fail "repaired tree verify"
REPAIRED="$(sha256sum "$STALE/agent/bootstrap-client.sh" | awk '{print $1}')"
[[ "$REPAIRED" == "$OLD_SHA" ]] || fail "repaired linux installer sha"
pass "SERVER_LOCAL_ARTIFACT_ATOMIC_UPDATE"
pass "STALE_ARTIFACT_METADATA_REPAIRED"

EXTRACT="$WORKDIR/extract"
mkdir -p "$EXTRACT"
cp "$ROOT/release-manifest.json" "$EXTRACT/release-manifest.json"
cp "$ROOT/VERSION" "$EXTRACT/VERSION"
unset FRP_EXPECTED_SOURCE_REF FRP_EXPECTED_SOURCE_HEAD FRP_TXN_SOURCE_REF \
  FRP_RELEASE_CHANNEL FRP_BOOTSTRAP_URL FRP_CLIENT_INSTALLER_URL || true
frp_infer_expected_source_from_release_manifest "$EXTRACT"
[[ "${FRP_EXPECTED_SOURCE_HEAD:-}" =~ ^[0-9a-fA-F]{40}$ ]] \
  || fail "extract SOURCE_HEAD missing"
mkdir -p "$WORKDIR/version-dest"
frp_write_version_file "$WORKDIR/version-dest/version"
grep -q "SOURCE_HEAD=${FRP_EXPECTED_SOURCE_HEAD}" "$WORKDIR/version-dest/version" \
  || fail "version file missing SOURCE_HEAD"
pass "ZERO_TOUCH_MANIFEST_SOURCE_HEAD"

python3 "$ROOT/lib/drlink_qualified_artifacts.py" lookup \
  --root "$WORKDIR/artifacts" --type frp-archive \
  --platform linux --architecture amd64 >/dev/null || fail "lookup amd64"

if python3 "$ROOT/lib/drlink_qualified_artifacts.py" lookup \
    --root "$WORKDIR/artifacts" --type frp-archive \
    --platform linux --architecture riscv64 >/dev/null 2>"$WORKDIR/bad-arch.err"; then
  fail "wrong arch should fail"
fi
grep -q 'No changes were applied' "$WORKDIR/bad-arch.err" || fail "wrong-arch public error"

# The Python unit test exercises the product artifact resolver. This fixture checks only the staged files; it is not HTTP-server evidence.
# Corrupt copy fails closed.
cp "$WORKDIR/artifacts/frp/0.72.1/frp_0.72.1_linux_amd64.tar.gz" "$WORKDIR/frp-good.tar.gz"
cp "$WORKDIR/frp-good.tar.gz" "$WORKDIR/frp-bad.tar.gz"
printf x >>"$WORKDIR/frp-bad.tar.gz"
if python3 "$ROOT/lib/drlink_qualified_artifacts.py" verify \
    --file "$WORKDIR/frp-bad.tar.gz" --sha256 "$FRP_SHA256_AMD64" --kind "Relay Engine (FRP)" \
    --platform linux --architecture amd64 >/dev/null 2>"$WORKDIR/corrupt.err"; then
  fail "corrupt artifact should fail"
fi
grep -q 'No changes were applied' "$WORKDIR/corrupt.err" || fail "corrupt public error"
python3 "$ROOT/lib/drlink_qualified_artifacts.py" verify \
  --file "$WORKDIR/frp-good.tar.gz" --sha256 "$FRP_SHA256_AMD64" --kind "Relay Engine (FRP)" \
  --platform linux --architecture amd64 >/dev/null || fail "restored artifact verify"
pass "CORRUPT_ARTIFACT_FAIL_CLOSED"

# install-client download path must require allocator and reject fatedier.
if grep -n 'frp_release_url' "$ROOT/install-client.sh"; then
  fail "install-client still uses frp_release_url"
fi
if grep -n 'github.com/fatedier' "$ROOT/install-client.sh"; then
  fail "install-client still references fatedier"
fi
if ! grep -q 'frp_allocator_curl' "$ROOT/install-client.sh"; then
  fail "install-client Relay Engine (FRP) download must use pinned allocator CA"
fi
if grep -n 'github.com/fatedier/frp/releases' "$ROOT/install-server.sh"; then
  fail "install-server still downloads fatedier releases"
fi
pass "INSTALLER_NO_FATEDIER"

# Zero-Touch installer URL helper consumes the same SHA256SUMS mapping.
python3 - <<PY || fail "zero-touch sums mapping"
import sys
sys.path.insert(0, "$ROOT/lib")
import frp_zero_touch as zt
url = "https://203.0.113.10/artifacts/agent/bootstrap-client.sh"
assert zt.sha256sums_url_for_installer(url) == "https://203.0.113.10/artifacts/SHA256SUMS"
assert zt.linux_installer_sum_names(url) == ("agent/bootstrap-client.sh",)
PY
pass "ZERO_TOUCH_ARTIFACT_MAPPING"

python3 - <<PY || fail "create-client server-local installer resolution"
import importlib.machinery
import importlib.util
path = "$ROOT/tools/frp-create-client"
spec = importlib.util.spec_from_loader(
    "frp_create_client_qa_sh",
    loader=importlib.machinery.SourceFileLoader("frp_create_client_qa_sh", path),
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
cfg = {"allocator_public_url": "https://203.0.113.10:6099/enroll"}
linux = mod.resolve_configured_installer_url(cfg, windows=False)
windows = mod.resolve_configured_installer_url(cfg, windows=True)
assert linux == "https://203.0.113.10:6099/artifacts/agent/bootstrap-client.sh", linux
assert windows == "https://203.0.113.10:6099/artifacts/agent/bootstrap-client.ps1", windows
for url in (linux, windows):
    assert "raw.githubusercontent.com" not in url
    assert "github.com/datarelay-labs" not in url
    assert "github.com/fatedier" not in url
PY
pass "CREATE_CLIENT_NO_PUBLIC_INSTALLER_FALLBACK"

echo "QUALIFIED_ARTIFACT_TESTS=PASS"

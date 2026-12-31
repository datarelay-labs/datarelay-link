#!/usr/bin/env bash
# Version / release governance regressions for v2.4.0 pretags trees.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# One per-run scratch directory; never reuse shared /tmp/vg-*.out files.
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
# shellcheck disable=SC1091
. "$ROOT/VERSION"
# shellcheck source=../lib/frp-common.sh
. "$ROOT/lib/frp-common.sh"

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

# Refusal after validation must not leave VERSION partially bumped. This runs
# before repository-history checks so the fixture also works in proof archives.
python3 - "$ROOT" <<'PY' || fail "FRP bump validation is non-mutating"
import json, os, pathlib, re, shutil, subprocess, sys, tempfile
source = pathlib.Path(sys.argv[1])
with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    (root / "scripts").mkdir()
    (root / "lib").mkdir()
    (root / "windows/lib").mkdir(parents=True)
    shutil.copy(source / "scripts/bump-frp-version.sh", root / "scripts/")
    shutil.copy(source / "VERSION", root / "VERSION")
    shutil.copy(source / "lib/frp-common.sh", root / "lib/frp-common.sh")
    shutil.copy(source / "windows/lib/FrpPaths.ps1", root / "windows/lib/FrpPaths.ps1")
    before = (root / "VERSION").read_bytes()
    paths = root / "windows/lib/FrpPaths.ps1"
    text = paths.read_text()
    common = (root / "lib/frp-common.sh").read_text()
    old_value = re.search(r'FRP_VERSION="\$\{FRP_VERSION:-([^}]+)\}"', common).group(1)
    old_version = "return '" + old_value + "'"
    paths.write_text(text.replace(old_version, "return 'broken-test-version'", 1))
    report = root / "report.json"
    digests = {"amd64": "a" * 64, "arm64": "b" * 64}
    report.write_text(json.dumps({"result": "PASS", "target_frp_version": "0.72.0",
        "artifacts": [{"architecture": key, "result": "PASS", "expected_sha256": value,
                       "actual_sha256": value} for key, value in digests.items()]}))
    env = dict(os.environ, FRP_COMPAT_REPORT=str(report), FRP_NEW_SHA256_DARWIN_ARM64="c" * 64,
               FRP_NEW_SHA256_WINDOWS_AMD64="d" * 64)
    run = subprocess.run(["bash", str(root / "scripts/bump-frp-version.sh"), "0.72.0", "--apply"],
                         env=env, capture_output=True, text=True, timeout=20)
    assert run.returncode != 0, "mismatched Windows version was accepted: " + run.stdout + run.stderr
    assert (root / "VERSION").read_bytes() == before, "failed validation modified VERSION"
PY
pass "FRP_BUMP_VALIDATION_NONMUTATING"

HEAD="$(git rev-parse HEAD)"
SHORT="$(printf '%s' "$HEAD" | cut -c1-7)"
# Isolate output from concurrent worktrees and avoid shared sticky /tmp files.
VG_RESULT_DIR="$(mktemp -d -t drlink-vg.XXXXXX)"
trap 'rm -rf "$VG_RESULT_DIR"' EXIT

# --- SSOT + governance -------------------------------------------------------
[[ "$RELEASE_CHANNEL" == "development" ]] || fail "VERSION RELEASE_CHANNEL"
[[ -f docs/VERSION_POLICY.md ]] || fail "VERSION_POLICY missing"
[[ -f RELEASE_MANIFEST.schema.json ]] || fail "schema missing"
./scripts/check-version-consistency.sh >"$VG_RESULT_DIR/version.out" 2>&1 || {
  cat "$VG_RESULT_DIR/version.out" >&2
  fail "version consistency"
}
pass "VERSION_SSOT"
./scripts/check-release-governance.sh >"$VG_RESULT_DIR/gov.out" 2>&1 || {
  cat "$VG_RESULT_DIR/gov.out" >&2
  fail "release governance"
}
pass "RELEASE_GOVERNANCE"

# CI harness: the lint job that runs release governance must fetch full history/tags.
# A shallow tagless checkout makes HISTORICAL_TAG_PRESENT_* fail even when tags exist.
python3 - <<'PY' || fail "lint.yml release-governance checkout must use fetch-depth: 0"
from pathlib import Path

text = Path(".github/workflows/lint.yml").read_text(encoding="utf-8")
# Isolate the lint job so other checkouts are untouched.
marker = "  full-functional-v24:"
lint_job = text.split(marker, 1)[0]
if "check-release-governance.sh" not in lint_job:
    raise SystemExit("lint job missing release governance step")
# Require the established release-attest pattern on the governance checkout.
if "fetch-depth: 0" not in lint_job:
    raise SystemExit("lint job checkout missing fetch-depth: 0")
print("OK")
PY
pass "LINT_CHECKOUT_FETCHES_HISTORICAL_TAGS"

# CI efficiency / release-boundary policy.
python3 - <<'PYCI' || fail "native CI dedup / expensive gate policy"
from pathlib import Path

EXPECTED_ON = """on:
  push:
    branches:
      - main
    tags:
      - 'v*'
  pull_request:
"""

for rel in (
    ".github/workflows/lint.yml",
    ".github/workflows/macos-client.yml",
    ".github/workflows/windows-client.yml",
):
    text = Path(rel).read_text(encoding="utf-8")
    start = text.index("on:\n")
    end = text.index("\npermissions:", start)
    actual = text[start:end + 1]
    expected = EXPECTED_ON
    if rel.endswith("lint.yml"):
        expected += "    # A PR that leaves the draft state is a merge candidate: the complete suite runs on it.\n"
    expected += "    types: [opened, synchronize, reopened, ready_for_review]\n"
    if rel in (".github/workflows/lint.yml", ".github/workflows/macos-client.yml"):
        # Both workflows retain their explicit manual qualification trigger.
        expected += "  workflow_dispatch:\n"
    if rel == ".github/workflows/macos-client.yml":
        # Artifact preparation is an explicit manual-only opt-in; it must
        # never alter the normal PR, main, or tag qualification paths.
        expected += """    inputs:
      native_assets_only:
        description: 'Build and test native target assets only (not release qualification)'
        type: boolean
        default: false
"""
    if actual.strip() != expected.strip():
        raise SystemExit(f"{rel}: unexpected trigger block:\n{actual}")

lint = Path(".github/workflows/lint.yml").read_text(encoding="utf-8")
full_suite_only_steps = (
    "Version consistency",
    "Release governance",
    "Install Full Suite OS Python deps",
    "Provision pinned official MCP SDK",
    "Full local regression suite",
)
for name in full_suite_only_steps:
    marker = f"      - name: {name}\n"
    pos = lint.find(marker)
    if pos < 0:
        raise SystemExit(f"lint.yml missing full-suite step: {name}")
    tail = lint[pos + len(marker):].splitlines()
    if not tail or tail[0].strip() != "if: github.event_name != 'pull_request'":
        raise SystemExit(f"lint.yml full-suite step must be gated off PR: {name}")

release_only_steps = (
    "Build standalone bundles",
    "SHA256SUMS",
    "SBOM binds to the checked-out commit",
)
for name in release_only_steps:
    marker = f"      - name: {name}\n"
    pos = lint.find(marker)
    if pos < 0:
        raise SystemExit(f"lint.yml missing release-only step: {name}")
    tail = lint[pos + len(marker):].splitlines()
    if not tail or tail[0].strip() != "if: github.event_name != 'pull_request'":
        raise SystemExit(f"lint.yml release-only step not gated off PR: {name}")

# Ordinary PRs use a bounded deterministic fast gate. Full run-all remains
# available only outside pull_request and as explicit release qualification.
fast_marker = "      - name: Fast deterministic PR gate\n"
fast_pos = lint.find(fast_marker)
if fast_pos < 0:
    raise SystemExit("lint.yml missing fast deterministic PR gate")
fast_tail = lint[fast_pos + len(fast_marker):].splitlines()
if not fast_tail or fast_tail[0].strip() != "if: github.event_name == 'pull_request'":
    raise SystemExit("lint.yml fast gate must be PR-only")
if "run: bash tests/run-fast-pr.sh" not in "\n".join(fast_tail[:3]):
    raise SystemExit("lint.yml fast gate must execute run-fast-pr.sh")

fast_script = Path("tests/run-fast-pr.sh").read_text(encoding="utf-8")
for required_gate in (
    "python3 tests/test-public-cli-grammar-parity.py",
    "python3 tests/test-cli-feature-scenario-remediation.py",
    "bash tests/test-change-closure-artifacts.sh",
):
    if required_gate not in fast_script:
        raise SystemExit(
            "run-fast-pr.sh missing bounded change-closure gate: %s" % required_gate
        )

full_marker = "      - name: Full local regression suite\n"
pos = lint.find(full_marker)
if pos < 0:
    raise SystemExit("lint.yml missing full local regression suite")
tail = lint[pos + len(full_marker):].splitlines()
if not tail or tail[0].strip() != "if: github.event_name != 'pull_request'":
    raise SystemExit("lint.yml full suite must be gated off ordinary PRs")

# Owner policy: CI must not reintroduce container-based qualification.
import re
for workflow in Path(".github/workflows").glob("*.y*ml"):
    workflow_text = workflow.read_text(encoding="utf-8")
    if re.search(r"(?im)^\s*(?:container|services|portability-containers)\s*:|\b(?:docker|podman)\s+(?:run|compose|pull|build|exec|create)\b|\brun-(?:distro-matrix|portability-container)\.sh\b|\b(?:kubectl|kind|minikube|lxc|lxd)\s+(?:run|apply|create|launch|start)\b", workflow_text):
        raise SystemExit(f"{workflow} contains a forbidden test environment")

# Explicit v2.4 integration PRs, and PRs to main that are no longer a draft or come from
# qualification/, run the complete suite. Drafts remain bounded.
v24_job = "  full-functional-v24:\n    if: github.event_name == 'pull_request' && (github.base_ref == 'feature/v2.4.0-final-product-closure' || (github.base_ref == 'main' && (!github.event.pull_request.draft || startsWith(github.head_ref, 'qualification/'))))\n"
if v24_job not in lint or "run: bash tests/run-all.sh" not in lint:
    raise SystemExit("lint.yml missing scoped full functional v2.4 PR gate")
for job_text in (lint.split(v24_job, 1)[0], lint.split(v24_job, 1)[1]):
    suite = "run: bash tests/run-all.sh" if "|| 'v2.4 complete functionality' }}\n" in job_text else "run: ./tests/run-all.sh"
    toolchain = "run: rustup toolchain install 1.75.0 --profile minimal --no-self-update"
    if toolchain not in job_text or suite not in job_text or job_text.index(toolchain) > job_text.index(suite):
        raise SystemExit("full regression requires pinned Rust toolchain before execution")
full_script = Path("tests/run-all.sh").read_text(encoding="utf-8")
for command in ('verify-native-mcp-server-assets.py --target "$mcp_target"',
                'verify-native-runtime-assets.py --target "$mcp_target"',
                'DRLINK_MCP_SERVER_BINARY="$ROOT/lib/native/$mcp_target/drlink-mcp-server"',
                'DRLINK_MCP_NATIVE_LIBRARY="$ROOT/lib/native/$mcp_target/libdrlink_mcp_runtime.so"'):
    if command not in full_script:
        raise SystemExit("full regression must exercise verified native MCP package: " + command)

macos = Path(".github/workflows/macos-client.yml").read_text(encoding="utf-8")
asset_gate = "if: github.event_name != 'workflow_dispatch' || !inputs.native_assets_only"
for marker in ("  portable:\n", "      - name: Verify client port\n", "      - name: Verify pinned Relay Engine (FRP) binary\n"):
    if marker not in macos or macos.split(marker, 1)[1].splitlines()[0].strip() != asset_gate:
        raise SystemExit("native asset-only skip must be limited to explicit manual dispatch: " + marker.strip())
if macos.count("inputs.native_assets_only") != 3:
    raise SystemExit("unexpected native asset-only skip scope")
if "  apple-silicon:\n    if: github.event_name != 'pull_request' || github.base_ref == 'feature/v2.4.0-final-product-closure' || (github.base_ref == 'main' && (!github.event.pull_request.draft || startsWith(github.head_ref, 'qualification/')))\n" not in macos:
    raise SystemExit("macOS Apple Silicon qualification must be gated off ordinary PRs")
windows = Path(".github/workflows/windows-client.yml").read_text(encoding="utf-8")
# Native Windows qualification is scoped to source-impacting PRs, not
# regenerated bundle metadata (which changes on unrelated source commits).
for job in ("windows-powershell51", "windows-pwsh7"):
    if f"  {job}:\n    needs: windows-impact\n    if: needs.windows-impact.outputs.required == 'true'\n" not in windows:
        raise SystemExit(f"{job} must depend on the affected-source qualification gate")
# Exercise the actual workflow shell against synthetic merge commits rather
# than only checking an expression. Keep the test entirely in a temp repo.
import os
import subprocess
import tempfile
import textwrap
scope = windows.split("      - id: scope\n", 1)[1].split("\n  windows-powershell51:", 1)[0]
script = textwrap.dedent(scope.split("        run: |\n", 1)[1])
with tempfile.TemporaryDirectory() as tmp:
    env = dict(os.environ, GIT_AUTHOR_NAME="test", GIT_AUTHOR_EMAIL="test@example.invalid",
               GIT_COMMITTER_NAME="test", GIT_COMMITTER_EMAIL="test@example.invalid")
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp, env=env, stderr=subprocess.STDOUT, text=True).strip()
    git("init", "-b", "main")
    git("commit", "--allow-empty", "-m", "base")
    base = git("rev-parse", "HEAD")
    def gate(event="pull_request", target="main", source="fix/example", draft="true"):
        output = Path(tmp, "gate-output")
        output.write_text("")
        subprocess.run(["bash", "-c", script], cwd=tmp, check=True,
                       env=dict(env, EVENT_NAME=event, BASE_REF=target, HEAD_REF=source, DRAFT=draft, GITHUB_OUTPUT=str(output)))
        return output.read_text().strip()
    for index, changed in enumerate(("docs/example.md", "dist/bootstrap-client.ps1", "windows/example.ps1", "tests/windows/example.ps1", "scripts/build-bundles.py", ".github/workflows/windows-client.yml", "VERSION")):
        git("checkout", "-B", "main", base)
        git("checkout", "-b", f"case-{index}")
        path = Path(tmp, changed); path.parent.mkdir(parents=True, exist_ok=True); path.write_text("fixture")
        git("add", changed); git("commit", "-m", "change")
        git("checkout", "main"); git("merge", "--no-ff", "--no-edit", f"case-{index}")
        expected = "false" if index < 2 else "true"
        assert gate() == "required=" + expected, changed
        assert gate(source="qualification/example") == "required=true"
        assert gate(target="feature/v2.4.0-final-product-closure") == "required=true"
        assert gate(event="push") == "required=true"
        assert gate(draft="false") == "required=true", "a PR to main that is no longer a draft"
    git("checkout", "--detach", base)
    assert gate() == "required=true", "ambiguous history must fail safe"
if "  linux-pwsh-cross:\n" not in windows:
    raise SystemExit("Linux pwsh cross-language PR feedback must remain available")

tests = Path(".engineering/tests.yaml").read_text(encoding="utf-8")
start = tests.index("  - id: ADOPTED-TEST-001\n")
end = tests.index("\n  - id: ", start + 1)
scenario = tests[start:end]
required = (
    "name: Project-native affected tests",
    "      - affected",
    'command: "bash tests/run-fast-pr.sh"',
    "release_gate: true",
    '"fast deterministic project-native checks remain green for affected changes"',
)
for needle in required:
    if needle not in scenario:
        raise SystemExit(f"ADOPTED-TEST-001 missing DRLink pre-merge contract: {needle}")
if "cost: cheap" not in scenario:
    raise SystemExit("ADOPTED-TEST-001 must use the cheap PR classification")

project_text = Path(".engineering/project.yaml").read_text(encoding="utf-8")
baseline_line = next(line for line in project_text.splitlines() if line.strip().startswith("baseline: "))
baseline = baseline_line.split(":", 1)[1].strip()
if len(baseline) != 40:
    raise SystemExit(f"invalid Engineering System baseline: {baseline!r}")
for rel in (
    ".engineering/project.yaml",
    ".github/workflows/engineering-release.yml",
    ".github/workflows/engineering-system.yml",
):
    value = Path(rel).read_text(encoding="utf-8")
    if baseline not in value:
        raise SystemExit(f"{rel}: Engineering System baseline drift")

print("OK")
PYCI

# Owner policy (2026-12-12): native Server/Agent installs on registered hosts only. No container
# runtime, image, orchestrator or container-based test environment anywhere in tracked source,
# docs, tests, scripts or CI. Derived output (dist/), vendored third-party code and the
# public-suffix data are not source. Every allowance below is a reviewed exception.
python3 -B - <<'PYNC' || fail "tracked files reintroduce a container runtime/test environment"
import re
import subprocess
import sys

files = subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True).stdout.decode().split("\0")
skip_prefix = ("dist/", "third_party/")
skip_name = ("SHA256SUMS", "release-manifest.json")
# An underscore is a separator here (DOCKER_HOST, run_in_docker), digits and letters are not.
forbidden = re.compile(
    r"(?<![A-Za-z0-9])(?:docker|dockerd|dockerfile|docker-compose|podman|buildah|nerdctl|runc|"
    r"kubernetes|kubectl|k8s|minikube|containerd|containerfile|devcontainer|systemd-nspawn|"
    r"lxc|lxd|containers?|containeri[sz]ed)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
# PowerShell folder type, the only accepted use of the word in Windows scripts.
ps_folder_type = re.compile(r"-PathType\s+Container\b")
# path -> reason. Only these files may mention the words.
allow = {
    "AGENTS.md": "owner native-only policy statement",
    "docs/FULL_USER_E2E_SCENARIOS.md": "owner native-only policy statement",
    "docs/CLI_ONLY_E2E_SCENARIOS.md": "owner native-host policy statement",
    "docs/E2E_EXECUTION_PROCEDURE.md": "owner native-host policy statement",
    "tools/generate_cli_only_e2e_contract.py": "owner native-host policy statement in generated contract source",
    "lib/drlink_mcp_server_executor.py": "deny-list of root-equivalent groups (docker, lxd)",
    "tests/test-mcp-server-local-executor.py": "tests that deny-list",
    "tests/test-version-governance.sh": "this guard",
}
bad = []
for path in files:
    if not path or path.startswith(skip_prefix) or path.rsplit("/", 1)[-1] in skip_name:
        continue
    if path.endswith("public_suffix_list.dat") or path in allow:
        continue
    try:
        raw = open(path, "rb").read()
    except OSError as exc:
        bad.append("%s: unreadable (%s)" % (path, exc.__class__.__name__))
        continue
    if b"\0" in raw:
        continue  # compiled artefact (native libraries), not source text
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        bad.append("%s: text file is not UTF-8 (%s)" % (path, exc.__class__.__name__))
        continue
    is_ps = path.endswith((".ps1", ".psm1", ".psd1"))
    for no, line in enumerate(text.splitlines(), 1):
        if is_ps and ps_folder_type.search(line) and not forbidden.search(ps_folder_type.sub("", line)):
            continue
        if forbidden.search(line):
            bad.append("%s:%d: %s" % (path, no, line.strip()[:100]))
if bad:
    sys.stderr.write("\n".join(bad[:40]) + "\n")
    sys.exit(1)
PYNC
pass "no container runtime or container-based test environment is tracked"

pass "CI_DEDUP_EXPENSIVE_GATE_POLICY"

python3 tests/test-release-manifest-schema.py >"$VG_RESULT_DIR/schema.out" 2>&1 || {
  cat "$VG_RESULT_DIR/schema.out" >&2
  fail "manifest schema tests"
}
pass "RELEASE_MANIFEST_SCHEMA"

# Manifest must not advertise nonexistent v2.4.0 before the tag exists.
MANIFEST_REF="$(python3 -c 'import json;print(json.load(open("release-manifest.json"))["git_ref"])')"
MANIFEST_CH="$(python3 -c 'import json;print(json.load(open("release-manifest.json"))["channel"])')"
[[ "$MANIFEST_CH" == "development" ]] || fail "manifest channel=$MANIFEST_CH"
[[ "$MANIFEST_REF" =~ ^[0-9a-fA-F]{40}$ ]] || fail "manifest ref not exact SHA: $MANIFEST_REF"
[[ "$MANIFEST_REF" != "v${PROJECT_VERSION}" ]] || fail "premature stable tag in manifest"
pass "NONEXISTENT_TAG_404_REGRESSION"

# --- Development / RC / stable identity -------------------------------------
python3 - <<PY || fail "identity derivation"
import sys
sys.path.insert(0, "lib")
from frp_version_identity import derive_display_identity, format_show_version

ident = derive_display_identity(
    project_version="$PROJECT_VERSION",
    channel="development",
    source_head="$HEAD",
)
assert ident["display_identity"] == "2.4.0-dev+g$SHORT", ident
assert ident["channel"] == "development", ident
rc = derive_display_identity(
    project_version="$PROJECT_VERSION",
    channel="preview",
    source_ref="v2.4.0-rc.1",
    source_head="$HEAD",
)
assert rc["display_identity"] == "2.4.0-rc.1", rc
assert rc["channel"] == "preview", rc
stable = derive_display_identity(
    project_version="$PROJECT_VERSION",
    channel="stable",
    source_ref="v2.4.0",
    source_head="$HEAD",
    tag_exists=True,
)
assert stable["display_identity"] == "2.4.0", stable
guard = derive_display_identity(
    project_version="$PROJECT_VERSION",
    channel="stable",
    source_ref="$HEAD",
    source_head="$HEAD",
)
assert guard["channel"] == "development", guard
text = format_show_version(
    display_identity=ident["display_identity"],
    channel=ident["channel"],
    source_head="$HEAD",
    frp_version="$FRP_VERSION",
    role="Server",
)
assert "Data Relay Link: 2.4.0-dev+g$SHORT" in text
assert "Channel: development" in text
assert "Source HEAD: $HEAD" in text
assert "Relay Engine (FRP): $FRP_VERSION" in text
assert "frps" not in text.lower() or "Relay Engine" in text
print("OK")
PY
pass "DEVELOPMENT_IDENTITY"
pass "RC_IDENTITY"
pass "STABLE_IDENTITY_GUARD"
pass "PRODUCT_ENGINE_VERSION_SEPARATION"

# --- system version parity across roles -------------------------------------
# WORKDIR and cleanup trap are initialized at process entry.
for role in client server; do
  tree="$WORKDIR/$role"
  mkdir -p "$tree/etc/drlink" "$tree/usr/local/lib/drlink"
  cp "$ROOT/lib/frp_version_identity.py" "$tree/usr/local/lib/drlink/"
  cat >"$tree/etc/drlink/version" <<EOF
PROJECT_VERSION=${PROJECT_VERSION}
FRP_VERSION=${FRP_VERSION}
RELEASE_CHANNEL=development
SOURCE_REF=${HEAD}
SOURCE_HEAD=${HEAD}
EOF
  # role markers
  case "$role" in
    client)
      mkdir -p "$tree/etc/frp"
      echo '{}' >"$tree/etc/frp/client-state.json"
      ;;
    server)
      mkdir -p "$tree/etc/frp" "$tree/var/lib/drlink"
      echo token >"$tree/etc/frp/server_token"
      echo '{"schema_version":2,"clients":{},"reserved":[]}' >"$tree/var/lib/drlink/registry.json"
      ;;
  esac
  out="$WORKDIR/version-$role.out"
  FRP_CTL_TEST_ROOT="$tree" FRP_DEPLOY_TEST_ROOT="$tree" \
    "$ROOT/tools/drlink" system version >"$out" 2>"$WORKDIR/version-$role.err" || {
      cat "$out" "$WORKDIR/version-$role.err" >&2
      fail "system version $role"
    }
  grep -q "Data Relay Link: 2.4.0-dev+g${SHORT}" "$out" || fail "display $role: $(cat "$out")"
  grep -q "Channel: development" "$out" || fail "channel $role"
  grep -q "Source HEAD: ${HEAD}" "$out" || fail "head $role"
  grep -q "Relay Engine (FRP): ${FRP_VERSION}" "$out" || fail "engine $role"
  grep -q "Project version" "$out" && fail "legacy project version label still present"
  # A product update leaves the engine alone: the installed binary counts, not the version file.
  engine=frps; [[ "$role" == client ]] && engine=frpc
  mkdir -p "$tree/usr/local/bin"
  printf '#!/bin/sh\necho 0.61.0\n' >"$tree/usr/local/bin/$engine"
  chmod 755 "$tree/usr/local/bin/$engine"
  FRP_CTL_TEST_ROOT="$tree" FRP_DEPLOY_TEST_ROOT="$tree" "$ROOT/tools/drlink" system version >"$out" 2>&1 || fail "older engine $role"
  grep -qF "Relay Engine (FRP): 0.61.0 (this release is qualified with ${FRP_VERSION}; next: sudo drlink system update engine)" "$out" \
    || fail "older engine $role: $(cat "$out")"
done
note="$(frp_note_engine_of_release 0.61.0)"
[[ "$note" == *"0.61.0 is installed"*"qualified with ${FRP_VERSION}"*"system update engine"* ]] || fail "engine note: $note"
[[ -z "$(frp_note_engine_of_release "$FRP_VERSION")$(frp_note_engine_of_release unknown)" ]] || fail "engine note without a difference"
tree="$WORKDIR/conflict"
mkdir -p "$tree/etc/drlink" "$tree/etc/frp" "$tree/var/lib/drlink" "$tree/usr/local/lib/drlink"
cp "$ROOT/lib/frp_version_identity.py" "$tree/usr/local/lib/drlink/"
echo '{}' >"$tree/etc/frp/client-state.json"
echo token >"$tree/etc/frp/server_token"
echo '{"schema_version":2,"clients":{},"reserved":[]}' >"$tree/var/lib/drlink/registry.json"
if FRP_CTL_TEST_ROOT="$tree" FRP_DEPLOY_TEST_ROOT="$tree" \
  "$ROOT/tools/drlink" system version >"$WORKDIR/version-conflict.out" \
  2>"$WORKDIR/version-conflict.err"; then
  fail "combined role system version was accepted"
fi
grep -q 'conflicting Server and Agent role markers' "$WORKDIR/version-conflict.err" \
  || fail "combined role system version refusal reason"
pass "SYSTEM_VERSION_PARITY"

# --- Exact-SHA pretags installer refs; no future-tag URL --------------------
unset FRP_RELEASE_CHANNEL FRP_TXN_SOURCE_REF || true
export FRP_EXPECTED_SOURCE_REF="$HEAD"
export FRP_RELEASE_CHANNEL=development
url="$(frp_default_client_installer_url)"
win="$(frp_default_windows_client_installer_url)"
[[ "$url" == *"/${HEAD}/dist/bootstrap-client.sh" ]] || fail "linux URL: $url"
[[ "$win" == *"/${HEAD}/dist/bootstrap-client.ps1" ]] || fail "windows URL: $win"
case "$url$win" in
  *"/v${PROJECT_VERSION}/"*) fail "future tag leaked into installer URL" ;;
esac
pass "PRETAG_EXACT_SHA_REFERENCE"

# Fail-closed: contradictory stable claim with SHA provenance in identity helper
python3 - <<'PY' || fail "fail-closed contradictory provenance"
import sys
sys.path.insert(0, "lib")
from frp_version_identity import derive_display_identity, validate_manifest_dict
ident = derive_display_identity(
    project_version="2.4.0",
    channel="stable",
    source_ref="0123456789abcdef0123456789abcdef01234567",
)
assert ident["channel"] != "stable"
bad = {
    "schema_version": 1,
    "project_version": "2.4.0",
    "frp_version": "0.72.1",
    "channel": "stable",
    "git_ref": "v2.4.0",
    "source_head": "",
    "features": {"mcp_included": False},
    "artifacts": {"a": {"path": "x", "sha256": "a"*64}},
}
errs = validate_manifest_dict(bad)
assert "stable manifest requires source_head" in errs, errs
errs = validate_manifest_dict(dict(bad, source_head="0" * 40))
assert "stable manifest requires source_head" not in errs, errs
print("OK")
PY
pass "FAIL_CLOSED_PROVENANCE"

# MCP included markers
python3 -c 'import json; assert json.load(open("release-manifest.json"))["features"]["mcp_included"] is True'
pass "MCP_V2_4_INCLUDED"

grep -q '^MCP_INCLUDED_IN_V2_4_0=YES$' docs/VERSION_POLICY.md || fail "MCP v2.4 inclusion policy marker"
grep -q '^CHATGPT_OWNER_UI_USER_AUTH_ACCEPTANCE=REQUIRED$' docs/VERSION_POLICY.md || fail "ChatGPT owner/UI auth requirement marker"
grep -q '^CHATGPT_OWNER_UI_USER_AUTH_STATUS=BLOCKED_PENDING_OWNER_UI_AUTH$' docs/VERSION_POLICY.md || fail "ChatGPT owner/UI auth blocker marker"
grep -q 'Real ChatGPT owner/UI authentication on a currently supported full-MCP plan/surface is a mandatory v2.4.0 release gate' docs/RELEASE_CHECKLIST.md || fail "ChatGPT owner/UI release checklist gate"
pass "MCP_V2_4_SCOPE_AND_CHATGPT_AUTH_GATE"

echo "VERSION_GOVERNANCE=PASS"

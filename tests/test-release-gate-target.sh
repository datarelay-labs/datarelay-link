#!/usr/bin/env bash
# Release-gate targets must be explicit, owner-assigned and identity-consistent.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHONDONTWRITEBYTECODE=1 python3 - "$ROOT" <<'PY'
import sys
from pathlib import Path
import yaml
paths = yaml.safe_load((Path(sys.argv[1]) / ".engineering/tests.yaml").read_text())["paths"]
for path in ("lib/drlink_*wizard.py", "lib/drlink_*setup.py", "lib/drlink_ai_readiness.py"):
    assert path in paths, "public-surface invalidation path missing: " + path
    assert "DRLINK-PUBLIC-SURFACE-PARITY-001" in paths[path]["invalidates"]
PY
# shellcheck source=lib/require-release-target.sh
source "$ROOT/tests/lib/require-release-target.sh"

fail() { echo "FAIL $*" >&2; exit 1; }

for rel in \
  tests/run-real-e2e.sh \
  tests/run-real-e2e-matrix.sh \
  tests/run-production-realistic-qualification.sh \
  tests/lib/prod-qual-common.sh \
  tests/run-release-qualification-passes.sh \
  .engineering/release.yaml
do
  if grep -q '221\.139\.249\.113' "$ROOT/$rel"; then
    fail "$rel still references historical .113"
  fi
  if grep -q '129\.225\.184\.60' "$ROOT/$rel"; then
    fail "$rel commits the live release address"
  fi
done
if grep -q '129\.225\.184\.60' "$ROOT/tests/lib/require-release-target.sh"; then
  fail "require-release-target.sh commits the live release address"
fi

FIXTURE_HOME="$(mktemp -d)"
trap 'rm -rf "$FIXTURE_HOME"' EXIT
export HOME="$FIXTURE_HOME"
unset DRLINK_E2E_HOST_INVENTORY
unset FRP_E2E_SERVER_IP FRP_E2E_PUBLIC_HOSTNAME FRP_E2E_SERVER_ALIAS
if frp_require_release_target >/tmp/release-target.out 2>/tmp/release-target.err; then
  fail "empty target was accepted"
fi
grep -q 'explicitly' /tmp/release-target.err || fail "empty target error"

RESOLVER="$(mktemp -d)"
cat >"$RESOLVER/getent" <<'EOF'
#!/bin/sh
if [ "$1" != "ahostsv4" ]; then
  exit 2
fi
case "$2" in
  xyz.example.test) printf '%s\n' "221.139.249.113 STREAM xyz.example.test" ;;
  match.example.test) printf '%s\n' "203.0.113.10 STREAM match.example.test" ;;
  mismatch.example.test) printf '%s\n' "198.51.100.20 STREAM mismatch.example.test" ;;
  *) exit 2 ;;
esac
EOF
cat >"$RESOLVER/ssh" <<'EOF'
#!/bin/sh
alias_name=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-G" ]; then
    alias_name="$arg"
  fi
  prev="$arg"
done
case "$alias_name" in
  frp-e2e-server) printf '%s\n' "hostname 221.139.249.113" ;;
  frp-e2e-rocky8) printf '%s\n' "hostname match.example.test" ;;
  frp-e2e-rocky9) printf '%s\n' "hostname 198.51.100.21" ;;
  *) exit 1 ;;
esac
EOF
chmod 755 "$RESOLVER/getent" "$RESOLVER/ssh"
export PATH="$RESOLVER:$PATH"

export FRP_E2E_SERVER_IP=203.0.113.10
export FRP_E2E_PUBLIC_HOSTNAME=match.example.test
export FRP_E2E_SERVER_ALIAS=frp-e2e-rocky8
frp_require_release_target || fail "assigned alias with a matching explicit target tuple was rejected"

for alias in frp-release-example frp-e2e-macos; do
  export FRP_E2E_SERVER_ALIAS="$alias"
  if frp_require_release_target >/tmp/release-target.out 2>/tmp/release-target.err; then
    fail "unassigned/excluded alias was accepted: $alias"
  fi
  grep -q 'assigned E2E host inventory' /tmp/release-target.err || fail "unassigned alias error: $alias"
done

export FRP_E2E_PUBLIC_HOSTNAME=mismatch.example.test
export FRP_E2E_SERVER_ALIAS=frp-e2e-rocky8
if frp_require_release_target >/tmp/release-target.out 2>/tmp/release-target.err; then
  fail "mismatched hostname/IP was accepted"
fi
grep -q 'FRP_E2E_PUBLIC_HOSTNAME' /tmp/release-target.err || fail "hostname mismatch error"

export FRP_E2E_PUBLIC_HOSTNAME=match.example.test
export FRP_E2E_SERVER_ALIAS=frp-e2e-rocky9
if frp_require_release_target >/tmp/release-target.out 2>/tmp/release-target.err; then
  fail "mismatched alias/IP was accepted"
fi
grep -q 'FRP_E2E_SERVER_ALIAS' /tmp/release-target.err || fail "alias mismatch error"

export FRP_E2E_SERVER_ALIAS=frp-e2e-rocky8
frp_require_release_target || fail "matching assigned alias/hostname/IP rejected"
export FRP_E2E_SERVER_ALIAS=frp-e2e-rocky9
if frp_require_release_target >/tmp/release-target.out 2>/tmp/release-target.err; then
  fail "assigned alias resolving to a different IP was accepted"
fi
grep -q 'FRP_E2E_SERVER_ALIAS' /tmp/release-target.err || fail "alias mismatch error"

# The explicitly reassigned functional server is valid only for the exact
# owner-private tuple. Test with mocked DNS/ssh -G; no host is contacted.
export FRP_E2E_SERVER_IP=221.139.249.113
export FRP_E2E_PUBLIC_HOSTNAME=xyz.example.test
export FRP_E2E_SERVER_ALIAS=frp-e2e-server
export DRLINK_E2E_HOST_INVENTORY="$FIXTURE_HOME/hosts.json"
cat >"$DRLINK_E2E_HOST_INVENTORY" <<'JSON'
{"version":1,"hosts":[{"ssh_alias":"frp-e2e-server","role":"server","disposable":true,"server_purpose":"functional-performance","server_ip":"221.139.249.113","public_hostname":"xyz.example.test"}]}
JSON
chmod 600 "$DRLINK_E2E_HOST_INVENTORY"
frp_require_release_target || fail "explicitly reassigned functional server rejected"
echo "PASS OWNER_ASSIGNED_FUNCTIONAL_SERVER"
unset FRP_E2E_SERVER_ALIAS FRP_E2E_SERVER_IP FRP_E2E_PUBLIC_HOSTNAME
frp_require_release_target || fail "registered server defaults failed"
[[ "$FRP_E2E_SERVER_ALIAS" == frp-e2e-server && "$FRP_E2E_SERVER_IP" == 221.139.249.113 && "$FRP_E2E_PUBLIC_HOSTNAME" == xyz.example.test ]] || fail "functional role tuple mismatch"
echo "PASS OWNER_ASSIGNED_DEFAULTS"
export FRP_E2E_PUBLIC_HOSTNAME=221.139.249.113
if frp_require_release_target; then fail "unassigned public hostname accepted"; fi
export FRP_E2E_PUBLIC_HOSTNAME=xyz.example.test
export FRP_E2E_SERVER_IP=221.139.249.112
if frp_require_release_target; then fail "retired .112 accepted"; fi
export FRP_E2E_SERVER_IP=221.139.249.113
chmod 644 "$DRLINK_E2E_HOST_INVENTORY"
if frp_require_release_target; then fail "non-private inventory accepted"; fi
chmod 600 "$DRLINK_E2E_HOST_INVENTORY"
# An otherwise matching tuple is insufficient if the registry protects the host.
cat >"$DRLINK_E2E_HOST_INVENTORY" <<'JSON'
{"version":1,"hosts":[{"ssh_alias":"frp-e2e-server","role":"reserved","disposable":false,"reason":"protected test fixture","server_purpose":"functional-performance","server_ip":"221.139.249.113","public_hostname":"xyz.example.test"}]}
JSON
if frp_require_release_target; then fail "protected server accepted"; fi
unset DRLINK_E2E_HOST_INVENTORY


PYTHONDONTWRITEBYTECODE=1 python3 -B - "$ROOT" <<'PY'
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

try:
    import yaml
except ImportError:
    raise SystemExit("FAIL YAML release/test contract parsing requires PyYAML")

source = Path(sys.argv[1])
release = yaml.safe_load((source / ".engineering/release.yaml").read_text())
scenarios = yaml.safe_load((source / ".engineering/tests.yaml").read_text())["scenarios"]
by_id = {scenario["id"]: scenario for scenario in scenarios}
assert release["preflight_required"] is True
assert release["preflight_command"] == "python3 scripts/check-pre-release-exhaustive-gates.py --gate all"
assert by_id["DRLINK-CLI-FEATURE-SCENARIO-RELEASE"]["triggers"] == ["release"]
assert by_id["DRLINK-FULL-USER-E2E-RELEASE"]["triggers"] == ["release"]

def fixture(root):
    (root / "tests/lib").mkdir(parents=True)
    (root / "scripts").mkdir()
    (root / "tools").mkdir()
    (root / "tests/run-release-qualification-pass.sh").write_bytes(
        (source / "tests/run-release-qualification-pass.sh").read_bytes())
    (root / "tests/lib/require-release-target.sh").write_text(
        'frp_require_release_target() { return 0; }\n'
        'frp_mcp_endpoint() { printf "%s\\n" "https://mcp.example.test/mcp"; }\n')
    (root / "tests/lib/prod-qual-common.sh").write_bytes(
        (source / "tests/lib/prod-qual-common.sh").read_bytes())
    (root / "tools/e2e_host_inventory.py").write_bytes(
        (source / "tools/e2e_host_inventory.py").read_bytes())
    (root / "scripts/check-pre-release-exhaustive-gates.py").write_text(
        'import os,sys\n'
        'with open(os.environ["MOCK_PREFLIGHT_LOG"],"a") as f: f.write(sys.argv[-1]+"\\n")\n')
    (root / "scripts/check-release-qualification-evidence.py").write_text(
        '#!/usr/bin/env python3\nraise SystemExit(0)\n')
    (root / "scripts/check-release-qualification-evidence.py").chmod(0o700)
    (root / "tests/run-production-realistic-qualification.sh").write_text(r'''#!/usr/bin/env bash
set -euo pipefail
[[ "${MOCK_QUAL_FAIL:-0}" != 1 ]] || exit 19
mkdir -p "$FRP_E2E_QUAL_OUT"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
head="$(git -C "$root" rev-parse HEAD)"
python3 -B - "$FRP_E2E_QUAL_OUT/summary.json" "$1" "$head" <<'PYDOC'
import json,os,sys
path,pass_name,head=sys.argv[1:]
doc={"schema_version":1,"pass_name":pass_name,"git_head":head,
     "final_status":"PASS","public_mcp_endpoint":"https://mcp.example.test/mcp",
     "gates":{"FROZEN_HEAD":head,pass_name+"_HEAD":head,"END_HEAD":head,
              "HEAD_UNCHANGED":"YES","UPGRADE_NATIVE_AGENT_COHORT":"PASS",
              pass_name:"PASS"},
     "evidence_paths":{"summary.txt":True,"matrix.log":True}}
for gate in os.environ["MOCK_MANDATORY_GATES"].split(","):
    doc["gates"][gate] = "PASS"
if os.environ.get("MOCK_MISSING_GATE"):
    doc["gates"].pop(os.environ["MOCK_MISSING_GATE"], None)
open(path,"w").write(json.dumps(doc))
PYDOC
if [[ "${MOCK_CHANGE_HEAD:-0}" == 1 ]]; then
  git -C "$root" -c user.name='Qualification Test' -c user.email='qualification@example.test' \
    commit --allow-empty -qm 'simulate HEAD mutation during PASS1'
fi
''')
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Qualification Test"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "qualification@example.test"], check=True)
    marker = root / "marker"
    marker.write_text("fixture\n")
    subprocess.run(["git", "-C", str(root), "add", "marker"], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture"], check=True)

with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary) / "candidate"
    root.mkdir()
    fixture(root)
    mandatory = subprocess.check_output(
        ["bash", "-c", 'source "$1"; pq_required_pass_gate_names', "bash",
         str(source / "tests/lib/prod-qual-common.sh")], text=True).splitlines()
    env = dict(os.environ, MOCK_PREFLIGHT_LOG=str(root / "preflight.log"),
               MOCK_MANDATORY_GATES=",".join(mandatory))
    run = lambda **extra: subprocess.run(
        ["bash", str(root / "tests/run-release-qualification-pass.sh")],
        env=dict(env, **extra), capture_output=True, text=True, timeout=20)
    first = run()
    assert first.returncode == 0, first.stdout + first.stderr
    state = dict(line.split("=", 1) for line in
                 (root / "e2e-reports/release-qualification/state.env").read_text().splitlines())
    head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    assert state["QUALIFIED_HEAD"] == head and state["NEXT"] == "PASS2"
    second = run()
    assert second.returncode == 0, second.stdout + second.stderr
    final = dict(line.split("=", 1) for line in
                 (root / "e2e-reports/release-qualification/state.env").read_text().splitlines())
    assert final["NEXT"] == "DONE" and (root / "e2e-reports/release-qualification/qualification-evidence.json").is_file()
    rejected = run()
    assert rejected.returncode != 0 and "already recorded" in rejected.stderr, rejected.stdout + rejected.stderr
    assert not list((root / "e2e-reports/release-qualification").glob("state.env.tmp.*"))
    calls = (root / "preflight.log").read_text().splitlines()
    assert calls == ["cli-feature-scenario", "full-user-e2e-pass1",
                     "cli-feature-scenario", "full-user-e2e-pass2"], calls

with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary) / "candidate"
    root.mkdir()
    fixture(root)
    mandatory = subprocess.check_output(
        ["bash", "-c", 'source "$1"; pq_required_pass_gate_names', "bash",
         str(source / "tests/lib/prod-qual-common.sh")], text=True).splitlines()
    env = dict(os.environ, MOCK_PREFLIGHT_LOG=str(root / "preflight.log"),
               MOCK_MANDATORY_GATES=",".join(mandatory),
               MOCK_MISSING_GATE="BACKUP_RESTORE_REAL_FLEET")
    missing = subprocess.run(["bash", str(root / "tests/run-release-qualification-pass.sh")],
                             env=env, capture_output=True, text=True, timeout=20)
    assert missing.returncode != 0 and "mandatory qualification gates" in missing.stderr, missing.stdout + missing.stderr
    assert not (root / "e2e-reports/release-qualification/state.env").exists()

with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary) / "candidate"
    root.mkdir()
    fixture(root)
    env = dict(os.environ, MOCK_PREFLIGHT_LOG=str(root / "preflight.log"), MOCK_QUAL_FAIL="1",
               MOCK_MANDATORY_GATES=",".join(mandatory))
    failed = subprocess.run(["bash", str(root / "tests/run-release-qualification-pass.sh")],
                            env=env, capture_output=True, text=True, timeout=20)
    assert failed.returncode != 0
    assert not (root / "e2e-reports/release-qualification/state.env").exists()

with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary) / "candidate"
    root.mkdir()
    fixture(root)
    env = dict(os.environ, MOCK_PREFLIGHT_LOG=str(root / "preflight.log"), MOCK_CHANGE_HEAD="1",
               MOCK_MANDATORY_GATES=",".join(mandatory))
    changed = subprocess.run(["bash", str(root / "tests/run-release-qualification-pass.sh")],
                             env=env, capture_output=True, text=True, timeout=20)
    assert changed.returncode != 0 and "PASS1 changed HEAD" in changed.stderr, changed.stdout + changed.stderr
    assert not (root / "e2e-reports/release-qualification/state.env").exists()

script = (source / "tests/run-production-realistic-qualification.sh").read_text().splitlines()
logical = []
pending = ""
for line in script:
    part = line.rstrip()
    if not pending and part.lstrip().startswith("#"):
        continue
    pending += part[:-1] + " " if part.endswith("\\") else part
    if not part.endswith("\\"):
        if pending.strip():
            logical.append(pending.strip())
        pending = ""
qualified = []
import shlex
for command in logical:
    try:
        tokens = shlex.split(command)
    except ValueError as exc:
        raise AssertionError("invalid shell quoting in non-comment qualification command: %r: %s" % (command, exc))
    for index, token in enumerate(tokens[:-1]):
        if token == "bash" and tokens[index + 1].startswith("$ROOT/tests/run-real-e2e"):
            qualified.append({item.split("=", 1)[0] for item in tokens[:index] if "=" in item})
required = {"FRP_E2E_SERVER_ALIAS", "FRP_E2E_SERVER_IP", "FRP_E2E_PUBLIC_HOSTNAME"}
assert len(qualified) >= 3, qualified
assert all(required <= assignments for assignments in qualified), qualified
print("PASS RELEASE_QUALIFICATION_BEHAVIOR_AND_STRUCTURE")
PY

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$ROOT" <<'PY'
import re
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(sys.argv[1])
def executable(path):
    return "\n".join(line for line in (root / path).read_text().splitlines()
                     if not line.lstrip().startswith("#"))

qual = executable("tests/run-production-realistic-qualification.sh")
qual_common = executable("tests/lib/prod-qual-common.sh")
run_real = executable("tests/run-real-e2e.sh")
pass_script = executable("tests/run-release-qualification-pass.sh")
assert not re.search(r"\bif\s+!\s+pq_precheck_hosts\b", qual), "qualification must not preflight hosts"
assert re.search(r"^frp_require_release_target\s+\|\|\s+exit 1\s*$", qual, re.M)
run_real_preamble = run_real[:run_real.index("apply_profile() {")]
assert re.search(r'^EXPECTED_SERVER_HOST="\$\{FRP_E2E_SERVER_HOSTNAME:-\}"$', run_real_preamble, re.M)
bad_default_pattern = r'^EXPECTED_SERVER_HOST="\$\{FRP_E2E_SERVER_HOSTNAME:-frp-server\}"$'
assert not re.search(bad_default_pattern, run_real, re.M), "run-real-e2e must not default the target host"

def check_no_default(text):
    executable = "\n".join(line for line in text.splitlines()
                             if not line.lstrip().startswith("#"))
    if re.search(r"\:-frp-server\b", executable):
        raise AssertionError("executable code contains the frp-server fallback")

real_run_source = (root / "tests/run-real-e2e.sh").read_text(encoding="utf-8")
check_no_default(real_run_source)
with tempfile.TemporaryDirectory(prefix="release-target-default-") as tmp:
    real_copy = Path(tmp) / "run-real-e2e.sh"
    real_copy.write_text(real_run_source + '\nFALLBACK=${FRP_E2E_SERVER_HOSTNAME:-frp-server}\n',
                         encoding="utf-8")
    try:
        check_no_default(real_copy.read_text(encoding="utf-8"))
    except AssertionError:
        pass
    else:
        raise AssertionError("whole-file executable check missed mutated real-script negative control")
assert re.search(r"^pq_note \"PHASE=DATA_RELAY_LINK_V2_4_0_FINAL_PRODUCTION_REALISTIC_QUALIFICATION\"$", qual, re.M)
assert "V2_3_1" not in qual
def command_line(source, expression):
    return re.search(expression, source, re.M)

def assert_comment_disables(source, expression):
    match = command_line(source, expression)
    assert match, expression
    line = match.group(0)
    assert not command_line(source.replace(line, "#" + line, 1), expression), line

# The retired v2.3.0 lane was replaced by the native Agent cohort evidence gate.
upgrade_block = qual[qual.index("NATIVE_UPGRADE_EVIDENCE="):qual.index("CHATGPT_OWNER_EVIDENCE=")]
owner_block = qual[qual.index("CHATGPT_OWNER_EVIDENCE="):qual.index('pq_note "==== REAL E2E MATRIX ====')]
final_gate_block = qual[qual.index('MANDATORY_GATE_FAILURES='):]
assert command_line(upgrade_block, r"^\s*pq_gate UPGRADE_NATIVE_AGENT_COHORT BLOCKED$")
assert command_line(owner_block, r"^\s*pq_gate CHATGPT_OWNER_UI_ACCEPTANCE BLOCKED$")
assert command_line(final_gate_block, r'^\s*MANDATORY_GATE_FAILURES="\$\(pq_mandatory_gate_failures')
assert_comment_disables(upgrade_block, r"^\s*pq_gate UPGRADE_NATIVE_AGENT_COHORT BLOCKED$")
assert_comment_disables(owner_block, r"^\s*pq_gate CHATGPT_OWNER_UI_ACCEPTANCE BLOCKED$")
assert_comment_disables(final_gate_block, r'^\s*MANDATORY_GATE_FAILURES="\$\(pq_mandatory_gate_failures')
assert "pq_precheck_hosts()" in qual_common
pass1_block = pass_script[pass_script.index('if [[ ! -f "$STATE" ]]'):pass_script.index('source "$STATE"')]
pass2_block = pass_script[pass_script.index('if [[ "${QUALIFIED_HEAD:-}"') :]
assert command_line(pass1_block, r"^\s*echo \"ERROR: PASS1 changed HEAD from \$HEAD to \$now\" >&2$")
assert command_line(pass2_block, r"^\s*echo \"ERROR: qualification for \$HEAD is already recorded; do not add a commit and reuse it\" >&2$")
assert command_line(pass1_block, r'^\s*mv "\$state_tmp" "\$STATE"$')
assert_comment_disables(pass1_block, r"^\s*echo \"ERROR: PASS1 changed HEAD from \$HEAD to \$now\" >&2$")
assert_comment_disables(pass2_block, r"^\s*echo \"ERROR: qualification for \$HEAD is already recorded; do not add a commit and reuse it\" >&2$")
assert_comment_disables(pass1_block, r'^\s*mv "\$state_tmp" "\$STATE"$')
for original, mutated, expression in (
        (pass1_block, pass1_block.replace('  mv "$state_tmp" "$STATE"', '  # mv "$state_tmp" "$STATE"', 1), r'^\s*mv "\$state_tmp" "\$STATE"$'),
        (pass2_block, pass2_block.replace('  echo "ERROR: qualification for $HEAD is already recorded; do not add a commit and reuse it" >&2', '  # echo "ERROR: qualification for $HEAD is already recorded; do not add a commit and reuse it" >&2', 1), r'^\s*echo "ERROR: qualification for \$HEAD is already recorded; do not add a commit and reuse it" >&2$')):
    assert command_line(original, expression)
    assert not command_line(mutated, expression), "commented-out guard still satisfied its assertion"

# Execute the actual identity guard in isolation: a controller-host match must
# abort before qualification can accept the target.
run_real_lines = (root / "tests/run-real-e2e.sh").read_text().splitlines()
start = run_real_lines.index("assert_host_identity() {")
end = run_real_lines.index("}", start)
guard = "\n".join(run_real_lines[start:end + 1])
probe = subprocess.run(["bash", "-c", guard + "\n" + r'''
SSH_OPTS=(); OUT_DIR=/tmp; CONTROLLER_HOST=controller.example.test
FORBIDDEN_HOST=forbidden.example.test; EXCLUDED_SERVER_HOST=
note() { printf '%s\n' "$*"; }
record() { :; }
ssh() { printf '%s\n' controller.example.test; }
assert_host_identity fixture controller.example.test server
'''], capture_output=True, text=True)
assert probe.returncode == 2, (probe.returncode, probe.stdout, probe.stderr)
assert "ABORT: SSH target resolves to this E2E controller host" in probe.stdout
controller_guard = '''  if [[ -n "$CONTROLLER_HOST" && "$got" == "$CONTROLLER_HOST" ]]; then
    note "ABORT: SSH target resolves to this E2E controller host $CONTROLLER_HOST"
    record "identity-$role" ABORT 2 0
    return 2
  fi'''
assert controller_guard in guard, "controller guard must remain executable in assert_host_identity"
unguarded = subprocess.run(["bash", "-c", guard.replace(controller_guard, "") + "\n" + r'''
SSH_OPTS=(); OUT_DIR=/tmp; CONTROLLER_HOST=controller.example.test
FORBIDDEN_HOST=forbidden.example.test; EXCLUDED_SERVER_HOST=
note() { printf '%s\n' "$*"; }
record() { :; }
ssh() { printf '%s\n' controller.example.test; }
assert_host_identity fixture controller.example.test server
'''], capture_output=True, text=True)
assert unguarded.returncode == 0, (unguarded.returncode, unguarded.stdout, unguarded.stderr)
print("PASS RELEASE_QUALIFICATION_EXECUTABLE_STRUCTURE")
PY

echo "PASS RELEASE_GATE_TARGET"
echo "RELEASE_GATE_TARGET_TEST=PASS"

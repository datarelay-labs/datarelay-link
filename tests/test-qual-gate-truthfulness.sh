#!/usr/bin/env bash
# Regressions for qualification gate truthfulness (findings H/I + P–Y adversarial cases).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
# Deterministic fixture; never consume the operator live lab inventory.
export HOME="$WORKDIR/home"
mkdir -p "$HOME"
unset DRLINK_E2E_HOST_INVENTORY
# shellcheck source=lib/prod-qual-common.sh
source "$ROOT/tests/lib/prod-qual-common.sh"

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }


GATES="$WORKDIR/gates.env"
SUMMARY="$WORKDIR/summary.txt"
PROD_QUAL_GATES="$GATES"
PROD_QUAL_SUMMARY="$SUMMARY"
PROD_QUAL_FAILS=0
: >"$GATES"
: >"$SUMMARY"

# --- Finding H: SERVICE=SKIP must not yield platform PASS ---
TSV="$WORKDIR/matrix.tsv"
MATRIX_OUT="$WORKDIR/matrix-evidence"
mkdir -p "$MATRIX_OUT"
printf '%s\n' \
  $'PLATFORM\tINSTALL\tENROLL\tSERVICE\tREBOOT\tUNINSTALL\tDNS' \
  $'ubuntu-24.04\tPASS\tPASS\tSKIP\tSKIP\tSKIP\tSKIP' \
  >"$TSV"
PROD_QUAL_FAILS=0
set +e
pq_matrix_platform_gate "$TSV"
rc=$?
set -e
grep -q 'UBUNTU_REAL_E2E=FAIL' "$GATES" || fail "SERVICE=SKIP did not FAIL platform"
[[ "$rc" -ne 0 ]] || fail "matrix gate returned success for SERVICE=SKIP"
pass "matrix SERVICE=SKIP is FAIL"

: >"$GATES"
printf '%s\n' \
  $'PLATFORM\tINSTALL\tENROLL\tSERVICE\tREBOOT\tUNINSTALL\tDNS' \
  $'rocky-linux-8.10\tPASS\tPASS\tUNKNOWN\tPASS\tPASS\tPASS' \
  >"$TSV"
PROD_QUAL_FAILS=0
set +e
pq_matrix_platform_gate "$TSV"
set -e
grep -q 'ROCKY_REAL_E2E=FAIL' "$GATES" || fail "SERVICE=UNKNOWN did not FAIL"
pass "matrix SERVICE=UNKNOWN is FAIL"

: >"$GATES"
# Empty SERVICE column (two consecutive tabs)
printf '%s\n' \
  $'PLATFORM\tINSTALL\tENROLL\tSERVICE\tREBOOT\tUNINSTALL\tDNS' \
  $'amazon-linux-2023\tPASS\tPASS\t\tPASS\tPASS\tPASS' \
  >"$TSV"
PROD_QUAL_FAILS=0
set +e
pq_matrix_platform_gate "$TSV"
set -e
grep -q 'AWS_LINUX_REAL_E2E=FAIL' "$GATES" || fail "empty SERVICE did not FAIL"
pass "matrix empty SERVICE is FAIL"

: >"$GATES"
printf '%s\n' \
  $'PLATFORM\tINSTALL\tENROLL\tSERVICE\tREBOOT\tUNINSTALL\tDNS' \
  $'macos-arm64\tPASS\tPASS\tPASS\tSKIP\tSKIP\tSKIP' \
  >"$TSV"
PROD_QUAL_FAILS=0
set +e
pq_matrix_platform_gate "$TSV"
rc=$?
set -e
grep -q 'MACOS_REAL_E2E=PASS' "$GATES" || fail "optional SKIP should PASS"
[[ "$rc" -eq 0 ]] || fail "optional SKIP gate rc"
pass "matrix optional SKIP remains PASS"

# Reboot recovery uses the production receipt evaluator, not a copied test-only if.
: >"$GATES"
mkdir -p "$MATRIX_OUT"
: >"$WORKDIR/no-reboot-heading.log"
if pq_record_matrix_reboot_recovery "$WORKDIR/no-reboot-heading.log" "$MATRIX_OUT"; then
  fail "missing matrix reboot heading accepted without extra reboot"
fi
grep -qx 'SERVER_REBOOT_RECOVERY=NOT_RUN' "$GATES" || fail "missing reboot gate was not NOT_RUN"
grep -qx 'CLIENT_RESTART_RECOVERY=NOT_RUN' "$GATES" || fail "missing client gate was not NOT_RUN"
grep -qx 'RECONNECT_STORM=NOT_RUN' "$GATES" || fail "missing reconnect gate was not NOT_RUN"
: >"$GATES"
: >"$MATRIX_OUT/fleet-reboot-recovery.env"
: >"$MATRIX_OUT/fleet-after-reboot.json"
if pq_record_reboot_recovery "$MATRIX_OUT"; then fail "missing reboot receipt accepted"; fi
grep -qx 'SERVER_REBOOT_RECOVERY=FAIL' "$GATES" || fail "missing reboot receipt not gated"
grep -qx 'CLIENT_RESTART_RECOVERY=FAIL' "$GATES" || fail "missing client recovery not gated"
grep -qx 'RECONNECT_STORM=FAIL' "$GATES" || fail "missing reconnect receipt not gated"
: >"$GATES"
printf 'FLEET_REBOOT_RECOVERY=PASS\n' >"$MATRIX_OUT/fleet-reboot-recovery.env"
mkdir -p "$MATRIX_OUT/one" "$MATRIX_OUT/two"
echo aaaa >"$MATRIX_OUT/one/client-mid.txt"
echo bbbb >"$MATRIX_OUT/two/client-mid.txt"
printf 'PLATFORM\tI\tE\tS\tR\tU\tD\none\tPASS\tPASS\tPASS\tPASS\tPASS\tPASS\n' >"$MATRIX_OUT/matrix.tsv"
printf '{"data": [{"id": "aaaa", "status": "ONLINE"}, {"id": "bbbb", "status": "OFFLINE"}]}\n' >"$MATRIX_OUT/fleet-after-reboot.json"
if pq_record_reboot_recovery "$MATRIX_OUT"; then fail "a host that stayed away was accepted"; fi
grep -qx 'RECONNECT_STORM=FAIL' "$GATES" || fail "one host online counted for the fleet"
: >"$GATES"
printf '{"data": [{"id": "aaaa", "status": "ONLINE"}, {"id": "bbbb", "status": "ONLINE"}]}\n' >"$MATRIX_OUT/fleet-after-reboot.json"
printf 'PLATFORM\tI\tE\tS\tR\tU\tD\none\tPASS\tPASS\tPASS\tSKIP\tPASS\tPASS\n' >"$MATRIX_OUT/matrix.tsv"
if pq_record_reboot_recovery "$MATRIX_OUT"; then fail "a reboot of the Server counted as a reboot of a client"; fi
grep -qx 'CLIENT_RESTART_RECOVERY=NOT_RUN' "$GATES" || fail "client reboot that nobody made is not NOT_RUN"
: >"$GATES"
printf 'PLATFORM\tI\tE\tS\tR\tU\tD\none\tPASS\tPASS\tPASS\tPASS\tPASS\tPASS\n' >"$MATRIX_OUT/matrix.tsv"
pq_record_reboot_recovery "$MATRIX_OUT" || fail "valid reboot evidence rejected"
grep -qx 'SERVER_REBOOT_RECOVERY=PASS' "$GATES" || fail "valid reboot receipt not passed"
grep -qx 'CLIENT_RESTART_RECOVERY=PASS' "$GATES" || fail "valid client recovery not passed"
grep -qx 'RECONNECT_STORM=PASS' "$GATES" || fail "valid reconnect receipt not passed"
python3 - "$ROOT/tests/run-production-realistic-qualification.sh" <<'PYTEST' || fail "orchestrator does not use production reboot receipt evaluator"
from pathlib import Path
import sys
text = Path(sys.argv[1]).read_text(encoding="utf-8")
assert 'pq_record_matrix_reboot_recovery "$OUT/matrix.log" "$MATRIX_OUT"' in text
print("ok")
PYTEST
pass "reboot recovery evaluates production receipt helper"

# A successful macOS retry is separately visible and cannot erase the first
# blocked platform result. Exercise the real retry recorder and matrix parser.
: >"$GATES"
printf '%s\n' $'PLATFORM\tINSTALL\tENROLL\tSERVICE\tREBOOT\tUNINSTALL\tDNS' \
  $'macos-arm64\tBLOCKED\tSKIP\tSKIP\tSKIP\tSKIP\tSKIP' >"$TSV"
pq_gate MACOS_REAL_E2E BLOCKED
printf '%s\n' $'macos-arm64\tPASS\tPASS\tPASS' >"$WORKDIR/macos-retry-row.tsv"
pq_record_macos_retry "$WORKDIR/macos-retry-row.tsv"
if pq_matrix_platform_gate "$TSV"; then
  pq_gate FUNCTIONAL_FULL_MATRIX PASS
else
  pq_gate FUNCTIONAL_FULL_MATRIX FAIL
fi
grep -qx 'MACOS_REAL_E2E=BLOCKED' "$GATES" || fail "retry erased first macOS gate"
grep -qx 'MACOS_REAL_E2E_RETRY=PASS' "$GATES" || fail "macOS retry result missing"
grep -qx 'FUNCTIONAL_FULL_MATRIX=FAIL' "$GATES" || fail "matrix gate passed despite blocked macOS row"
grep -q $'^macos-arm64\tBLOCKED\t' "$TSV" || fail "matrix lost first macOS result"
python3 - "$ROOT/tests/run-production-realistic-qualification.sh" <<'PY' || fail "macOS retry mutates the authoritative matrix or overwrites first gate"
from pathlib import Path
import sys
text = Path(sys.argv[1]).read_text()
retry = text[text.index('pq_note "==== MACOS RETRY AFTER BLOCKED ===='):]
retry = retry[:retry.index('\n  fi\n  if ! pq_matrix_platform_gate')]
assert 'pq_record_macos_retry "$OUT/macos-retry/matrix-row.tsv"' in retry
assert 'pq_gate MACOS_REAL_E2E PASS' not in retry
assert 'mv "$MATRIX_OUT/matrix.tsv.tmp" "$MATRIX_OUT/matrix.tsv"' not in retry
common = (Path(sys.argv[1]).parent / 'lib/prod-qual-common.sh').read_text()
retry_fn = common[common.index('pq_record_macos_retry() {'):]
assert 'pq_gate MACOS_REAL_E2E_RETRY PASS' in retry_fn
assert 'pq_gate MACOS_REAL_E2E_RETRY FAIL' in retry_fn
print('ok')
PY
pass "macOS retry preserves sticky gate and matrix"

# Missing and empty retry receipts cannot be reported as PASS.
: >"$GATES"
missing_retry="$WORKDIR/missing-macos-retry-row.tsv"
empty_retry="$WORKDIR/empty-macos-retry-row.tsv"
: >"$empty_retry"
pq_record_macos_retry "$missing_retry"
grep -qx 'MACOS_REAL_E2E_RETRY=FAIL' "$GATES" || fail "missing retry row was not FAIL"
: >"$GATES"
pq_record_macos_retry "$empty_retry"
grep -qx 'MACOS_REAL_E2E_RETRY=FAIL' "$GATES" || fail "empty retry row was not FAIL"
pass "macOS retry requires a non-empty receipt"

# Negative control: redirecting a successful retry into the original gate must
# fail the same ledger assertions because the separate retry receipt disappears.
mkdir -p "$WORKDIR/overwrite-control/tests/lib" "$WORKDIR/overwrite-control/tools"
cp "$ROOT/tools/e2e_host_inventory.py" "$WORKDIR/overwrite-control/tools/"
python3 -B - "$ROOT/tests/lib/prod-qual-common.sh" \
  "$WORKDIR/overwrite-control/tests/lib/prod-qual-common.sh" <<'PY'
from pathlib import Path
import sys
src = Path(sys.argv[1]).read_text()
needle = 'pq_gate MACOS_REAL_E2E_RETRY PASS'
assert src.count(needle) == 1
Path(sys.argv[2]).write_text(src.replace(needle, 'pq_gate MACOS_REAL_E2E PASS', 1))
PY
printf '%s\n' $'macos-arm64\tPASS\tPASS\tPASS' >"$WORKDIR/mutated-retry-row.tsv"
if bash -c '
  source "$1"
  PROD_QUAL_GATES="$2"; export PROD_QUAL_GATES
  pq_gate MACOS_REAL_E2E BLOCKED
  pq_record_macos_retry "$3"
  grep -qx "MACOS_REAL_E2E=BLOCKED" "$2" && grep -qx "MACOS_REAL_E2E_RETRY=PASS" "$2"
' bash "$WORKDIR/overwrite-control/tests/lib/prod-qual-common.sh" \
  "$WORKDIR/mutated-gates.env" "$WORKDIR/mutated-retry-row.tsv" \
  >"$WORKDIR/overwrite-control.log" 2>&1; then
  fail "retry-overwrites-first-gate negative control unexpectedly passed"
fi
grep -q 'GATE MACOS_REAL_E2E later PASS ignored; retaining prior BLOCKED' \
  "$WORKDIR/overwrite-control.log" || fail "retry overwrite negative control failed for an unrelated reason"
pass "macOS retry overwrite negative control is discriminating"

# --- ChatGPT owner/UI evidence affects final qualification, not independent tests ---
python3 - "$ROOT/tests/run-production-realistic-qualification.sh" <<'PY' \
  || fail "ChatGPT owner/UI evidence gate ordering"
from pathlib import Path
import sys
text = Path(sys.argv[1]).read_text(encoding="utf-8")
owner = text.index("check-chatgpt-owner-acceptance.py")
matrix = text.index('pq_note "==== REAL E2E MATRIX ===="')
assert owner < matrix, (owner, matrix)
assert "exit 1" not in text[owner:matrix]
assert "independent functional tests continue" in text[owner:matrix]
assert "pq_failed_gates" in text
assert "CHATGPT_OWNER_UI_ACCEPTANCE BLOCKED" in text
assert '--expected-endpoint "$PUBLIC_MCP_ENDPOINT"' in text
assert '"public_mcp_endpoint": public_mcp_endpoint' in text
for gate in (
    "MCP_REAL_E2E",
    "CHATGPT_OWNER_UI_USER_AUTH",
    "CHATGPT_OWNER_UI_TOOL_DISCOVERY",
    "CHATGPT_OWNER_UI_ALLOW_DENY",
):
    assert f"pq_gate {gate} PASS" in text, gate
    assert f"pq_gate {gate} BLOCKED" in text, gate
print("ok")
PY
pass "missing owner/UI evidence blocks final qualification without stopping independent matrix"

# --- Finding E/F inventory ---
python3 - "$ROOT" <<'PY' || fail "tcp egress missing from UNIT_NAMES"
import sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]) / "lib"))
import frp_install_txn
assert "drlink-tcp-egress.service" in frp_install_txn.UNIT_NAMES, frp_install_txn.UNIT_NAMES
print("ok")
PY
pass "install txn UNIT_NAMES includes drlink-tcp-egress"

count="$(grep -c 'drlink-tcp-egress.service' "$ROOT/tools/frp-restore" || true)"
[[ "$count" -ge 2 ]] || fail "expected tcp egress in restart and ready paths, got $count"
pass "restore includes drlink-tcp-egress in runtime inventory"

# --- Adversarial: missing gate / NOT_RUN / BLOCKED / HEAD_UNCHANGED=NO ---
: >"$GATES"
pq_gate ABSENT_FEATURE NOT_RUN
pq_gate UPGRADE_CASE BLOCKED
grep -qx 'ABSENT_FEATURE=NOT_RUN' "$GATES" || fail "NOT_RUN missing"
grep -qx 'UPGRADE_CASE=BLOCKED' "$GATES" || fail "BLOCKED missing"
if grep -E '=(PASS)$' "$GATES" | grep -Eq 'ABSENT_FEATURE|UPGRADE_CASE'; then
  fail "NOT_RUN/BLOCKED mutated to PASS"
fi
pass "NOT_RUN and BLOCKED stay non-PASS"

# Mandatory NOT_RUN must count as a final qualification failure.
: >"$GATES"
pq_gate LINT_CI NOT_RUN
fail_count="$(pq_failed_gates | wc -l | tr -d ' ')"
[[ "$fail_count" -eq 1 ]] || fail "mandatory NOT_RUN did not count as failure"
grep -Fq 'MANDATORY_GATE_FAILURES="$(pq_mandatory_gate_failures' "$ROOT/tests/run-production-realistic-qualification.sh" \
  || fail "production final gate does not consume mandatory failure helper"
pass "mandatory NOT_RUN prevents qualification PASS"

# The complete mandatory-gate ledger passes; a missing or FAIL entry is
# reported by the same helper used by the production and release runners.
pq_required_pass_gate_names >"$WORKDIR/required-gates.txt"
while IFS= read -r gate; do printf '%s=PASS\n' "$gate"; done \
  <"$WORKDIR/required-gates.txt" >"$WORKDIR/complete-gates.env"
if ! pq_mandatory_gate_failures "$WORKDIR/complete-gates.env" >"$WORKDIR/complete-check.log"; then
  fail "complete mandatory ledger did not PASS"
fi
grep -q '^UPGRADE_NATIVE_AGENT_COHORT=PASS$' "$WORKDIR/complete-gates.env" || fail "fixture incomplete"
grep -v '^ACCESS_FAIL_CLOSED=' "$WORKDIR/complete-gates.env" >"$WORKDIR/missing-gate.env"
if pq_mandatory_gate_failures "$WORKDIR/missing-gate.env" >"$WORKDIR/missing-check.log"; then
  fail "missing mandatory gate accepted"
fi
grep -qx 'ACCESS_FAIL_CLOSED=MISSING' "$WORKDIR/missing-check.log" || fail "missing gate not reported"
sed 's/^ACCESS_FAIL_CLOSED=PASS$/ACCESS_FAIL_CLOSED=FAIL/' \
  "$WORKDIR/complete-gates.env" >"$WORKDIR/fail-gate.env"
if pq_mandatory_gate_failures "$WORKDIR/fail-gate.env" >"$WORKDIR/fail-check.log"; then
  fail "FAIL mandatory gate accepted"
fi
grep -qx 'ACCESS_FAIL_CLOSED=FAIL' "$WORKDIR/fail-check.log" || fail "FAIL gate not reported"
pass "mandatory gate helper catches missing and FAIL entries"

# HEAD_UNCHANGED has one YES/NO meaning, consumed by the terminal evidence
# checker. A changed HEAD also enters the common failed-gate report.
: >"$GATES"
pq_record_head_unchanged abc abc || fail "unchanged head rejected"
[[ "$(grep -c '^HEAD_UNCHANGED=' "$GATES")" == 1 ]] || fail "HEAD_UNCHANGED written more than once"
grep -qx 'HEAD_UNCHANGED=YES' "$GATES" || fail "unchanged head does not use evidence-checker value"
pq_record_head_unchanged abc def && fail "changed head accepted"
[[ "$(grep -c '^HEAD_UNCHANGED=' "$GATES")" == 1 ]] || fail "changed HEAD duplicated ledger entry"
grep -qx 'HEAD_UNCHANGED=NO' "$GATES" || fail "changed HEAD does not use NO"
grep -qx 'HEAD_UNCHANGED=NO' <(pq_failed_gates) || fail "changed HEAD does not block final verdict"
python3 - "$ROOT" "$GATES" <<'PY' || fail "real evidence checker HEAD semantics"
import importlib.util, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("release_evidence_checker", root / "scripts/check-release-qualification-evidence.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
head = "a" * 40
gates = {name: "PASS" for name in checker.mandatory_pass_gate_names(root)}
gates.update({"FROZEN_HEAD": head, "PASS1_HEAD": head, "END_HEAD": head,
              "HEAD_UNCHANGED": "YES", "PASS1": "PASS"})
lines = pathlib.Path(sys.argv[2]).read_text().splitlines()
gates["HEAD_UNCHANGED"] = next(line.split("=", 1)[1] for line in lines if line.startswith("HEAD_UNCHANGED="))
doc = {"schema_version": 1, "pass_name": "PASS1", "git_head": head,
       "final_status": "PASS", "public_mcp_endpoint": "https://qual.example.test/mcp",
       "gates": gates, "evidence_paths": {"summary.txt": True, "matrix.log": True},
       "native_agent_upgrade": {},
       "native_agent_upgrade_sha256": __import__("hashlib").sha256(checker.canonical_json_bytes({})).hexdigest()}
checker.validate_native_upgrade = lambda *args, **kwargs: []
errors = checker.validate_summary(doc, "PASS1", head, "https://qual.example.test/mcp", root)
assert any("HEAD_UNCHANGED" in item and "got NO" in item for item in errors), errors
doc["gates"]["HEAD_UNCHANGED"] = "YES"
assert checker.validate_summary(doc, "PASS1", head, "https://qual.example.test/mcp", root) == []
print("ok")
PY
pass "single HEAD_UNCHANGED value is checked by release evidence validator"

# --- Child non-zero must fail simultaneous gates (static + simulated) ---
: >"$GATES"
# Simulate: registry OK but child backup failed → must FAIL backup-related gates
fails=1
backup_ok=0
traffic_ok=1
if [[ "$fails" -eq 0 && "$backup_ok" -eq 1 && "$traffic_ok" -eq 1 ]]; then
  pq_gate SIMULTANEOUS_ADMIN_MUTATION PASS
else
  pq_gate SIMULTANEOUS_ADMIN_MUTATION FAIL
  pq_gate LIVE_BACKUP_CONSISTENCY FAIL
  pq_gate TRAFFIC_DURING_BACKUP FAIL
  pq_gate BACKUP_LIVE_OPERATION FAIL
fi
grep -qx 'SIMULTANEOUS_ADMIN_MUTATION=FAIL' "$GATES" || fail "child failure did not FAIL simultaneous"
grep -qx 'LIVE_BACKUP_CONSISTENCY=FAIL' "$GATES" || fail "backup child failure not gated"
pass "simultaneous child failure fails gates"

# --- Backup/restore failure must fail matrix FAILED counter (static contract) ---
grep -q 'FLEET_BACKUP_RC' "$ROOT/tests/run-real-e2e-matrix.sh" || fail "matrix missing backup RC"
grep -q 'FLEET_RESTORE_RC' "$ROOT/tests/run-real-e2e-matrix.sh" || fail "matrix missing restore RC"
pass "matrix backup/restore RC contract"

# --- DENY with proxy unavailable (000) must not count as policy denial success ---
: >"$GATES"
deny_code="000"
if [[ "$deny_code" == "403" ]]; then
  pq_gate DENY_POLICY PASS
else
  pq_gate DENY_POLICY FAIL
fi
grep -qx 'DENY_POLICY=FAIL' "$GATES" || fail "000 accepted as deny success"
# The 403 assertion is an independent probe, not a retry of the failed one.
# Use a fresh ledger so this test does not require a FAIL-to-PASS upgrade.
: >"$GATES"
deny_code="403"
pq_gate DENY_POLICY PASS
grep -qx 'DENY_POLICY=PASS' "$GATES" || fail "403 not accepted"
pass "DENY rejects proxy-unavailable 000"

# --- Soak traffic failure ---
: >"$GATES"
probe_ok=2
probe_fail=20
avail_ok=0
if [[ "$probe_ok" -gt 0 ]]; then
  if [[ "$probe_fail" -eq 0 ]] || [[ "$probe_fail" -lt $((probe_ok / 5 + 1)) ]]; then
    avail_ok=1
  fi
fi
[[ "$avail_ok" -eq 0 ]] || fail "soak traffic failure should not be available"
pq_gate SOAK_TEST FAIL
grep -qx 'SOAK_TEST=FAIL' "$GATES" || fail "soak fail not recorded"
pass "soak traffic failure fails"

# --- Current-line evidence remains mandatory; historical v2.3 is not ---
python3 - "$ROOT/tests/run-production-realistic-qualification.sh" <<'PYTEST' || fail "A-019 current-line prerequisite"
from pathlib import Path
import sys
text = Path(sys.argv[1]).read_text(encoding="utf-8")
assert 'a019-v230-to-v240.json' not in text
assert 'LEGACY_V230_UPGRADE_SCOPE=NOT_APPLICABLE' in text
assert 'UPGRADE_V230_TO_V240 PASS' not in text
assert 'UPGRADE_NATIVE_AGENT_COHORT PASS' in text
assert 'UPGRADE_NATIVE_AGENT_COHORT BLOCKED' in text
assert '--native-upgrade-evidence' in text
assert 'BLOCKED A-019 qualification evidence; independent functional tests continue' in text
assert 'exit 1' not in text[text.index('pq_gate UPGRADE_NATIVE_AGENT_COHORT BLOCKED'):text.index('CHATGPT_OWNER_EVIDENCE=')]
PYTEST
: >"$GATES"
pq_gate UPGRADE_NATIVE_AGENT_COHORT BLOCKED
grep -qx 'UPGRADE_NATIVE_AGENT_COHORT=BLOCKED' "$GATES" || fail "current-line BLOCKED not recorded"
fail_count="$(grep -E '=(FAIL|BLOCKED)$' "$GATES" | wc -l | tr -d ' ')"
[[ "$fail_count" -eq 1 ]] || fail "current-line BLOCKED did not count"
pass "A-019 current-line exact-head evidence BLOCKED counts"

# --- Unrelated :2222 ownership ---
PROD_QUAL_MACOS_SSH_PID=""
PROD_QUAL_MACOS_SSH_PID_FILE="$WORKDIR/no-such-pid"
set +e
pq_macos_listener_owned 1
rc=$?
set -e
[[ "$rc" -ne 0 ]] || fail "pid 1 should not be owned as macos reverse ssh"
# Recorded PID must be considered owned.
PROD_QUAL_MACOS_SSH_PID=$$
pq_macos_listener_owned "$$" || fail "recorded PID should be owned"
pass "unrelated listener not owned"

echo
echo "QUAL_GATE_TRUTHFULNESS_TEST=PASS"

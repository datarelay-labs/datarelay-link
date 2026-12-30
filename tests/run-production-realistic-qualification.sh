#!/usr/bin/env bash
# Production-realistic qualification orchestrator (PASS1 / PASS2).
# Does NOT merge, tag, or release.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/require-release-target.sh
source "$ROOT/tests/lib/require-release-target.sh"
frp_require_release_target || exit 1
# shellcheck source=lib/prod-qual-common.sh
source "$ROOT/tests/lib/prod-qual-common.sh"
PUBLIC_MCP_ENDPOINT="$(frp_mcp_endpoint 2>/dev/null || true)"

PASS_NAME="${1:-PASS1}"
RUN_ID="${FRP_E2E_QUAL_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
OUT="${FRP_E2E_QUAL_OUT:-$ROOT/e2e-reports/prod-qual-${PASS_NAME,,}-$RUN_ID}"
mkdir -p "$OUT"
PROD_QUAL_OUT="$OUT"
PROD_QUAL_SUMMARY="$OUT/summary.txt"
PROD_QUAL_GATES="$OUT/gates.env"
PROD_QUAL_FAILS=0
: >"$PROD_QUAL_SUMMARY"
: >"$PROD_QUAL_GATES"

FROZEN_HEAD="$(pq_head_sha)"
export PROD_QUAL_OUT PROD_QUAL_SUMMARY PROD_QUAL_GATES
export FRP_E2E_PUBLIC_HOSTNAME FRP_E2E_SERVER_IP FRP_E2E_SERVER_ALIAS
export FRP_E2E_SOAK_SECONDS="${FRP_E2E_SOAK_SECONDS:-3600}"
export FRP_E2E_CHURN_SECONDS="${FRP_E2E_CHURN_SECONDS:-300}"
# Matrix already performs a fleet server reboot; extra reboot is optional.
export FRP_E2E_QUAL_SERVER_REBOOT="${FRP_E2E_QUAL_SERVER_REBOOT:-0}"
# CI already green for candidate; local run-all still runs unless skipped.
export FRP_E2E_QUAL_SKIP_LOCAL="${FRP_E2E_QUAL_SKIP_LOCAL:-0}"

pq_note "PHASE=DATA_RELAY_LINK_V2_4_0_FINAL_PRODUCTION_REALISTIC_QUALIFICATION"
pq_note "PASS_NAME=$PASS_NAME RUN_ID=$RUN_ID OUT=$OUT"
pq_note "FROZEN_HEAD=$FROZEN_HEAD"
pq_note "PUBLIC_MCP_ENDPOINT=$PUBLIC_MCP_ENDPOINT"
pq_note "STARTED=$(date -u +%Y-%m-%dT%H:%M:%SZ)"

echo "PASS_NAME=$PASS_NAME" >>"$PROD_QUAL_GATES"
echo "FROZEN_HEAD=$FROZEN_HEAD" >>"$PROD_QUAL_GATES"
echo "${PASS_NAME}_HEAD=$FROZEN_HEAD" >>"$PROD_QUAL_GATES"

# Owner scope 2026-11-30: v2.3.0 to v2.4.0 is retired from qualification.
# Do not stage/downgrade a host or fabricate PASS for the historical lane.
pq_note "LEGACY_V230_UPGRADE_SCOPE=NOT_APPLICABLE (owner retired unused baseline)"
# A-019 retains native current-line Agent receipts on the exact candidate.
NATIVE_UPGRADE_EVIDENCE="${FRP_E2E_NATIVE_AGENT_UPGRADE_EVIDENCE:-$ROOT/e2e-reports/release-qualification/native-agent-upgrade.json}"
if python3 "$ROOT/scripts/check-release-qualification-evidence.py" --root "$ROOT" \
    --native-upgrade-evidence "$NATIVE_UPGRADE_EVIDENCE" \
    --validated-output "$OUT/native-agent-upgrade.json" >"$OUT/native-agent-upgrade.log" 2>&1; then
  pq_gate UPGRADE_NATIVE_AGENT_COHORT PASS
else
  cat "$OUT/native-agent-upgrade.log" >&2 || true
  pq_gate UPGRADE_NATIVE_AGENT_COHORT BLOCKED
  pq_note "BLOCKED A-019 qualification evidence; independent functional tests continue"
fi

# No fleet-wide connection/readiness gate. Actual matrix actions supply
# management evidence. Missing A-019/owner UI evidence blocks qualification,
# not independent native functional testing on the assigned estate.
CHATGPT_OWNER_EVIDENCE="${FRP_E2E_CHATGPT_OWNER_EVIDENCE:-$ROOT/e2e-reports/chatgpt-owner-acceptance.json}"
CHATGPT_OWNER_LOG="$OUT/chatgpt-owner-acceptance.log"
if [[ -n "$PUBLIC_MCP_ENDPOINT" ]] && python3 "$ROOT/scripts/check-chatgpt-owner-acceptance.py" \
    --root "$ROOT" --evidence "$CHATGPT_OWNER_EVIDENCE" \
    --expected-endpoint "$PUBLIC_MCP_ENDPOINT" >"$CHATGPT_OWNER_LOG" 2>&1; then
  cat "$CHATGPT_OWNER_LOG"
  pq_gate CHATGPT_OWNER_UI_ACCEPTANCE PASS
  pq_gate MCP_REAL_E2E PASS
  pq_gate CHATGPT_OWNER_UI_USER_AUTH PASS
  pq_gate CHATGPT_OWNER_UI_TOOL_DISCOVERY PASS
  pq_gate CHATGPT_OWNER_UI_ALLOW_DENY PASS
else
  cat "$CHATGPT_OWNER_LOG" >&2 || true
  pq_gate CHATGPT_OWNER_UI_ACCEPTANCE BLOCKED
  pq_gate MCP_REAL_E2E BLOCKED
  pq_gate CHATGPT_OWNER_UI_USER_AUTH BLOCKED
  pq_gate CHATGPT_OWNER_UI_TOOL_DISCOVERY BLOCKED
  pq_gate CHATGPT_OWNER_UI_ALLOW_DENY BLOCKED
  pq_note "BLOCKED owner/UI qualification evidence; independent functional tests continue"
fi

# --- Multi-OS functional matrix (fleet build) ---
pq_note "==== REAL E2E MATRIX ===="
MATRIX_OUT="$OUT/matrix"
mkdir -p "$MATRIX_OUT"
set +e
env \
  FRP_E2E_MATRIX_OUT="$MATRIX_OUT" \
  FRP_E2E_RUN_ID="${PASS_NAME,,}-matrix-$RUN_ID" \
  FRP_E2E_PUBLIC_HOSTNAME="$FRP_E2E_PUBLIC_HOSTNAME" \
  FRP_E2E_SERVER_IP="$FRP_E2E_SERVER_IP" \
  FRP_E2E_SERVER_ALIAS="$FRP_E2E_SERVER_ALIAS" \
  FRP_E2E_MATRIX_TARGETS="${FRP_E2E_MATRIX_TARGETS:-$PROD_QUAL_MATRIX_TARGETS}" \
  FRP_E2E_MATRIX_FLEET=1 \
  FRP_E2E_MATRIX_IP_FALLBACK=1 \
  bash "$ROOT/tests/run-real-e2e-matrix.sh" \
  | tee "$OUT/matrix.log"
MATRIX_RC=$?
set -uo pipefail
pq_note "MATRIX_RC=$MATRIX_RC"
pq_gate_from_rc FUNCTIONAL_MATRIX_SCRIPT "$MATRIX_RC"

# Always parse matrix.tsv — MATRIX_RC=0 can still include BLOCKED macOS rows.
if pq_matrix_platform_gate "$MATRIX_OUT/matrix.tsv"; then
  pq_gate FUNCTIONAL_FULL_MATRIX PASS
  pq_gate ZERO_TOUCH_REAL_E2E PASS
  pq_gate SERVICE_LIFECYCLE_REAL_E2E PASS
else
  # Retry macOS once if blocked and tunnel recovers.
  if grep -q $'macos-arm64\tBLOCKED' "$MATRIX_OUT/matrix.tsv" 2>/dev/null; then
    pq_note "==== MACOS RETRY AFTER BLOCKED ===="
      set +e
      env \
        FRP_E2E_PROFILE=macos-arm64 \
        FRP_E2E_SCENARIO=full \
        FRP_E2E_SKIP_SERVER_PURGE=1 \
        FRP_E2E_SKIP_SERVER_INSTALL=1 \
        FRP_E2E_OUT_DIR="$OUT/macos-retry" \
        FRP_E2E_RUN_ID="${PASS_NAME,,}-macos-retry-$RUN_ID" \
        FRP_E2E_PUBLIC_HOSTNAME="$FRP_E2E_PUBLIC_HOSTNAME" \
        FRP_E2E_SERVER_IP="$FRP_E2E_SERVER_IP" \
        FRP_E2E_SERVER_ALIAS="$FRP_E2E_SERVER_ALIAS" \
        bash "$ROOT/tests/run-real-e2e.sh" | tee "$OUT/macos-retry.log"
      set -uo pipefail
      # Gate history is sticky: retain the first attempt and record recovery
      # separately. The authoritative matrix also keeps its original BLOCKED row.
      pq_record_macos_retry "$OUT/macos-retry/matrix-row.tsv"
  fi
  if ! pq_matrix_platform_gate "$MATRIX_OUT/matrix.tsv"; then
    pq_gate FUNCTIONAL_FULL_MATRIX FAIL
  else
    pq_gate FUNCTIONAL_FULL_MATRIX PASS
    pq_gate ZERO_TOUCH_REAL_E2E PASS
    pq_gate SERVICE_LIFECYCLE_REAL_E2E PASS
  fi
fi

# Matrix uninstalls macOS/Windows at profile end; re-enroll them for live multi-OS fleet.
pq_note "==== LIVE FLEET REBUILD (macos/windows keep) ===="
set +e
for profile in macos-arm64 windows-10; do
  if [[ "$PROD_QUAL_INVENTORY_CONFIGURED" == yes ]] && ! pq_inventory_alias "$profile" >/dev/null 2>&1; then
    pq_note "BLOCKED fleet-keep $profile: no owner-assigned native host"
    continue
  fi
  env \
    FRP_E2E_PROFILE="$profile" \
    FRP_E2E_SCENARIO=full \
    FRP_E2E_SKIP_UNINSTALL=1 \
    FRP_E2E_SKIP_SERVER_PURGE=1 \
    FRP_E2E_SKIP_SERVER_INSTALL=1 \
    FRP_E2E_CLIENT_REBOOT_REPEAT=0 \
    FRP_E2E_SERVER_REBOOT_REPEAT=0 \
    FRP_E2E_BACKUP_REPEAT=0 \
    FRP_E2E_OUT_DIR="$OUT/fleet-keep-$profile" \
    FRP_E2E_RUN_ID="${PASS_NAME,,}-fleetkeep-$profile-$RUN_ID" \
    FRP_E2E_PUBLIC_HOSTNAME="$FRP_E2E_PUBLIC_HOSTNAME" \
    FRP_E2E_SERVER_IP="$FRP_E2E_SERVER_IP" \
    FRP_E2E_SERVER_ALIAS="$FRP_E2E_SERVER_ALIAS" \
    bash "$ROOT/tests/run-real-e2e.sh" \
    | tee "$OUT/fleet-keep-$profile.log"
done
pq_ssh "$PROD_QUAL_SERVER" 'sudo drlink show managed-hosts' | tee "$OUT/live-fleet-clients.txt"
ONLINE_N="$(grep -ci ONLINE "$OUT/live-fleet-clients.txt" || true)"
pq_note "REAL_CLIENTS_ONLINE=$ONLINE_N"
if [[ "${ONLINE_N:-0}" -ge 3 ]]; then
  pq_gate MULTI_HOST_SIMULTANEOUS_OPERATION PASS
else
  pq_note "WARN live fleet online count low: $ONLINE_N"
  pq_gate MULTI_HOST_SIMULTANEOUS_OPERATION FAIL
fi
# Map server reboot recovery from the matrix's structured receipt when extra reboot skipped.
# A missing heading is still an explicit NOT_RUN result; it cannot disappear
# from the terminal gate ledger.
if [[ "${FRP_E2E_QUAL_SERVER_REBOOT}" != "1" ]]; then
  if pq_record_matrix_reboot_recovery "$OUT/matrix.log" "$MATRIX_OUT"; then :; else :; fi
fi
set -uo pipefail

# --- Feature Real E2Es (reuse) ---
run_feature() {
  local name="$1" script="$2"
  local o="$OUT/features/$name"
  mkdir -p "$o"
  pq_note "==== FEATURE $name ===="
  set +e
  env FRP_E2E_OUT_DIR="$o" FRP_ACCESS_E2E_OUT="$o" FRP_BACKUP_E2E_OUT="$o" \
      FRP_SUPPORT_E2E_OUT="$o" FRP_PROFILES_E2E_OUT="$o" FRP_HEALTH_E2E_OUT="$o" \
      bash "$script" | tee "$o/run.log"
  local rc=$?
  set -uo pipefail
  pq_note "FEATURE_${name}_RC=$rc"
  return "$rc"
}

if run_feature access "$ROOT/tests/run-access-control-e2e.sh"; then
  pq_gate ACCESS_REAL_E2E PASS
  pq_gate ACCESS_FAIL_CLOSED PASS
  pq_gate ACCESS_POLICY_LIVE_UPDATE PASS
else
  pq_gate ACCESS_REAL_E2E FAIL
fi

if run_feature backup "$ROOT/tests/run-backup-restore-integrity-e2e.sh"; then
  pq_gate BACKUP_RESTORE_REAL_FLEET PASS
  pq_gate CORRUPT_CURRENT_RESTORE_CONTRACT PASS
else
  pq_gate BACKUP_RESTORE_REAL_FLEET FAIL
  pq_gate CORRUPT_CURRENT_RESTORE_CONTRACT FAIL
fi

if run_feature support "$ROOT/tests/run-support-bundle-e2e.sh"; then
  pq_gate SUPPORT_BUNDLE_REAL_E2E PASS
  pq_gate SUPPORT_BUNDLE_CONTENT PASS
  pq_gate SECRET_REDACTION PASS
else
  pq_gate SUPPORT_BUNDLE_REAL_E2E FAIL
fi

# Service Profiles and configurable per-service health checks are retired public
# models in v2.4. Their old targeted harnesses must not create release gates.
# Current Service Object + Agent Remote Service lifecycle evidence is owned by
# the real E2E matrix above (SERVICE_LIFECYCLE_REAL_E2E) and Fixed TCP / load
# qualification in run-prod-qual-extended.sh.
if run_feature shorturl "$ROOT/tests/run-short-url-e2e.sh"; then
  pq_gate SHORTURL_REAL_E2E PASS
  pq_gate SHORTURL_SERVER_UPGRADE PASS
  pq_gate SHORTURL_RELEASE_GATE PASS
else
  shorturl_rc=$?
  shorturl_state=FAIL
  # 3: the public address of the test was not there. That is neither a fault of the product nor a PASS.
  [[ "$shorturl_rc" != 3 ]] || shorturl_state=BLOCKED
  pq_gate SHORTURL_REAL_E2E "$shorturl_state"
  pq_gate SHORTURL_SERVER_UPGRADE "$shorturl_state"
  pq_gate SHORTURL_RELEASE_GATE "$shorturl_state"
fi

# Status/doctor truthfulness after fleet
if pq_ssh "$PROD_QUAL_SERVER" 'sudo drlink show status >/dev/null && sudo drlink system diagnostics >/dev/null'; then
  pq_gate STATUS_TRUTHFULNESS PASS
  pq_gate DOCTOR_TRUTHFULNESS PASS
else
  pq_gate STATUS_TRUTHFULNESS FAIL
  pq_gate DOCTOR_TRUTHFULNESS FAIL
fi

# --- Extended load/perf/recovery/UX ---
chmod +x "$ROOT/tests/run-prod-qual-extended.sh" "$ROOT/tests/lib/prod-qual-common.sh"
set +e
PROD_QUAL_OUT="$OUT" PROD_QUAL_PHASE="$PASS_NAME" \
  bash "$ROOT/tests/run-prod-qual-extended.sh" | tee "$OUT/extended.log"
EXT_RC=$?
set -uo pipefail
pq_note "EXTENDED_RC=$EXT_RC"
pq_gate_from_rc EXTENDED_QUALIFICATION_SCRIPT "$EXT_RC"
# Merge extended gates
if [[ -f "$OUT/gates.env" ]]; then
  sort -u "$OUT/gates.env" -o "$OUT/gates.env"
fi

# --- Server reboot recovery (fleet already has one from matrix; optional second) ---
if [[ "${FRP_E2E_QUAL_SERVER_REBOOT:-1}" == "1" ]]; then
  pq_note "==== SERVER REBOOT RECOVERY ===="
  set +e
  boot_id_before="$(pq_ssh "$PROD_QUAL_SERVER" 'cat /proc/sys/kernel/random/boot_id')" boot_id_after=""
  pq_ssh "$PROD_QUAL_SERVER" 'sudo reboot' || true
  for i in $(seq 1 60); do
    boot_id_after="$(pq_ssh "$PROD_QUAL_SERVER" 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null)"
    if [[ -n "$boot_id_after" && "$boot_id_after" != "$boot_id_before" ]]; then break; fi
    sleep 5
  done
  pq_note "SERVER_BOOT_ID before=${boot_id_before:-unknown} after=${boot_id_after:-unknown}"
  sleep 20
  if [[ -n "$boot_id_before" && -n "$boot_id_after" && "$boot_id_after" != "$boot_id_before" ]] && pq_ssh "$PROD_QUAL_SERVER" 'sudo drlink system diagnostics >/dev/null && for unit in drlink-server drlink-allocator drlink-access drlink-egress drlink-tcp-egress; do systemctl is-active --quiet "$unit" || exit 1; done'; then
    pq_gate SERVER_REBOOT_RECOVERY PASS
  else
    pq_gate SERVER_REBOOT_RECOVERY FAIL
  fi
  # Client reconnect convergence
  sleep 30
  pq_ssh "$PROD_QUAL_SERVER" 'sudo drlink show managed-hosts --json' >"$OUT/after-server-reboot-clients.json"
  if pq_fleet_is_online "$MATRIX_OUT" "$OUT/after-server-reboot-clients.json"; then
    pq_gate RECONNECT_STORM PASS
  else
    pq_gate RECONNECT_STORM FAIL
  fi
  if pq_client_reboots_passed "$MATRIX_OUT/matrix.tsv"; then
    pq_gate CLIENT_RESTART_RECOVERY PASS
  else
    pq_note "no client of the matrix was rebooted itself, or one of them failed"
    pq_gate CLIENT_RESTART_RECOVERY FAIL
  fi
  set -uo pipefail
fi

# --- Local automated suite gates (once per PASS; skip heavy if FRP_E2E_QUAL_SKIP_LOCAL=1) ---
if [[ "${FRP_E2E_QUAL_SKIP_LOCAL:-0}" != "1" ]]; then
  pq_note "==== LOCAL AUTOMATED GATES ===="
  set +e
  (cd "$ROOT" && ./tests/run-all.sh) >"$OUT/run-all.log" 2>&1
  echo "RUN_ALL_RC=$?" | tee -a "$PROD_QUAL_GATES"
  (cd "$ROOT" && ./tests/test-orphan-suite-coverage.sh) >"$OUT/orphan.log" 2>&1
  echo "ORPHAN_RC=$?" | tee -a "$PROD_QUAL_GATES"
  (cd "$ROOT" && ./scripts/verify-sha256sums.sh) >"$OUT/sha256.log" 2>&1
  echo "SHA256_RC=$?" | tee -a "$PROD_QUAL_GATES"
  (cd "$ROOT" && ./scripts/secret-scan.sh) >"$OUT/secret.log" 2>&1
  echo "SECRET_RC=$?" | tee -a "$PROD_QUAL_GATES"
  set -uo pipefail
  grep -q 'RUN_ALL_RC=0' "$PROD_QUAL_GATES" && pq_gate RUN_ALL PASS || pq_gate RUN_ALL FAIL
  grep -q 'ORPHAN_RC=0' "$PROD_QUAL_GATES" && pq_gate ORPHAN_TEST_CHECK PASS || pq_gate ORPHAN_TEST_CHECK FAIL
  grep -q 'SHA256_RC=0' "$PROD_QUAL_GATES" && pq_gate SHA256SUMS PASS || pq_gate SHA256SUMS FAIL
  grep -q 'SECRET_RC=0' "$PROD_QUAL_GATES" && pq_gate SECRET_SCAN PASS || pq_gate SECRET_SCAN FAIL
  # Source/dist + public metadata integrity — execute for real.
  set +e
  (cd "$ROOT" && ./scripts/build-bundles.sh >/dev/null && git diff --exit-code -- dist/) >"$OUT/source-dist-parity.log" 2>&1
  echo "SOURCE_DIST_RC=$?" | tee -a "$PROD_QUAL_GATES"
  (cd "$ROOT" && ./scripts/verify-release-manifest-artifacts.sh) >"$OUT/release-manifest.log" 2>&1
  echo "RELEASE_MANIFEST_RC=$?" | tee -a "$PROD_QUAL_GATES"
  (cd "$ROOT" && ./scripts/check-public-metadata.sh) >"$OUT/public-metadata.log" 2>&1
  echo "PUBLIC_METADATA_RC=$?" | tee -a "$PROD_QUAL_GATES"
  set -uo pipefail
  grep -q 'SOURCE_DIST_RC=0' "$PROD_QUAL_GATES" && pq_gate SOURCE_DIST_PARITY PASS || pq_gate SOURCE_DIST_PARITY FAIL
  grep -q 'RELEASE_MANIFEST_RC=0' "$PROD_QUAL_GATES" && pq_gate RELEASE_MANIFEST_CROSSCHECK PASS || pq_gate RELEASE_MANIFEST_CROSSCHECK FAIL
  grep -q 'PUBLIC_METADATA_RC=0' "$PROD_QUAL_GATES" && pq_gate PUBLIC_METADATA_SCAN PASS || pq_gate PUBLIC_METADATA_SCAN FAIL
  # Bundle parity: rebuilt dist matches SHA256SUMS + no dirty dist tree.
  if grep -q 'SHA256_RC=0' "$PROD_QUAL_GATES" && grep -q 'SOURCE_DIST_RC=0' "$PROD_QUAL_GATES"; then
    pq_gate BUNDLE_PARITY PASS
  else
    pq_gate BUNDLE_PARITY FAIL
  fi
  # Targeted tests are the run-all suite for this harness.
  grep -q 'RUN_ALL_RC=0' "$PROD_QUAL_GATES" && pq_gate TARGETED_TESTS PASS || pq_gate TARGETED_TESTS FAIL
  # CI matrices are external; mark NOT_RUN unless GH evidence is provided.
  if [[ -n "${FRP_E2E_QUAL_CI_EVIDENCE:-}" && -f "${FRP_E2E_QUAL_CI_EVIDENCE}" ]]; then
    # shellcheck disable=SC1090
    source "${FRP_E2E_QUAL_CI_EVIDENCE}"
    [[ "${LINT_CI:-}" == "PASS" ]] && pq_gate LINT_CI PASS || pq_gate LINT_CI FAIL
    [[ "${WINDOWS_CI:-}" == "PASS" ]] && pq_gate WINDOWS_CI PASS || pq_gate WINDOWS_CI FAIL
    [[ "${MACOS_CI:-}" == "PASS" ]] && pq_gate MACOS_CI PASS || pq_gate MACOS_CI FAIL
  else
    pq_gate LINT_CI NOT_RUN
    pq_gate WINDOWS_CI NOT_RUN
    pq_gate MACOS_CI NOT_RUN
  fi
else
  pq_note "SKIP local automated gates (FRP_E2E_QUAL_SKIP_LOCAL=1); marking NOT_RUN (not PASS)"
  pq_gate RUN_ALL NOT_RUN
  pq_gate ORPHAN_TEST_CHECK NOT_RUN
  pq_gate SHA256SUMS NOT_RUN
  pq_gate SECRET_SCAN NOT_RUN
  pq_gate TARGETED_TESTS NOT_RUN
  pq_gate SOURCE_DIST_PARITY NOT_RUN
  pq_gate BUNDLE_PARITY NOT_RUN
  pq_gate RELEASE_MANIFEST_CROSSCHECK NOT_RUN
  pq_gate PUBLIC_METADATA_SCAN NOT_RUN
  pq_gate LINT_CI NOT_RUN
  pq_gate WINDOWS_CI NOT_RUN
  pq_gate MACOS_CI NOT_RUN
fi

# Write machine-readable summary only after the terminal PASS/FAIL gate exists.
# A pre-terminal summary can otherwise report UNKNOWN while the shell exits 0.
pq_write_summary() {
  python3 - "$OUT" "$(pq_head_sha)" "$PASS_NAME" "$PUBLIC_MCP_ENDPOINT" <<'PY' || true
import json, sys
from pathlib import Path
out, head, pass_name, public_mcp_endpoint = Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
gates = {}
gates_path = out / "gates.env"
if gates_path.is_file():
    for line in gates_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            gates[k.strip()] = v.strip()
evidence = {}
for rel in ("perf/baseline.json", "summary.txt", "matrix.log", "extended.log", "failures.txt"):
    p = out / rel
    if p.is_file() and p.stat().st_size > 0:
        evidence[rel] = True
    elif rel == "perf/baseline.json":
        evidence[rel] = False
doc = {
    "schema_version": 1,
    "pass_name": pass_name,
    "git_head": head,
    "public_mcp_endpoint": public_mcp_endpoint,
    "gates": gates,
    "evidence_paths": evidence,
    "final_status": gates.get(pass_name, "UNKNOWN"),
}
cohort_path = out / "native-agent-upgrade.json"
if cohort_path.is_file():
    import hashlib
    cohort = json.loads(cohort_path.read_text(encoding="utf-8"))
    doc["native_agent_upgrade"] = cohort
    doc["native_agent_upgrade_sha256"] = hashlib.sha256(
        (json.dumps(cohort, indent=2, sort_keys=True) + "\n").encode("utf-8")
    ).hexdigest()
(out / "summary.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}

# Final HEAD check
END_HEAD="$(pq_head_sha)"
echo "END_HEAD=$END_HEAD" >>"$PROD_QUAL_GATES"
pq_record_head_unchanged "$FROZEN_HEAD" "$END_HEAD"

# Determine pass result. Existing SSH failures remain independent blocking gates.
# Mandatory FAIL, BLOCKED and NOT_RUN gates all prevent qualification.
MANDATORY_GATE_FAILURES="$(pq_mandatory_gate_failures "$PROD_QUAL_GATES" || true)"
OTHER_GATE_FAILURES="$(pq_failed_gates)"
FAIL_COUNT="$(printf '%s\n%s\n' "$MANDATORY_GATE_FAILURES" "$OTHER_GATE_FAILURES" | sed '/^$/d' | sort -u | wc -l | tr -d ' ')"
FINAL_RC=0
if [[ "${FAIL_COUNT:-0}" -eq 0 ]]; then
  pq_gate "$PASS_NAME" PASS
  pq_note "FINAL_${PASS_NAME}=PASS"
else
  pq_gate "$PASS_NAME" FAIL
  pq_note "FINAL_${PASS_NAME}=FAIL FAIL_COUNT=$FAIL_COUNT"
  { printf '%s\n' "$MANDATORY_GATE_FAILURES"; printf '%s\n' "$OTHER_GATE_FAILURES"; } \
    | sed '/^$/d' | sort -u | tee "$OUT/failures.txt"
  FINAL_RC=1
fi

pq_write_summary
exit "$FINAL_RC"

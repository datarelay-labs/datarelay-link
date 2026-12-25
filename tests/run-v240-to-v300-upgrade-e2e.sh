#!/usr/bin/env bash
# Live prior-stable v2.4.0 -> v3.0.0 candidate upgrade qualification.
# Destructive by design: requires an explicitly acknowledged disposable target.
# FRP_E2E_AGENT_ALIAS names a second disposable host. It becomes a real Managed Host
# before the upgrade, because an empty inventory proves nothing.
# FRP_E2E_SERVER_HOSTNAME and FRP_E2E_AGENT_HOSTNAME are what `hostname` prints on the two
# hosts. The script compares them before it changes anything.
# FRP_E2E_UPGRADE_REHEARSAL=YES runs the Server part on one host from a supplied tree. It
# has no Agent and no reboot, leaves those items NOT_RUN and writes no release evidence.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/tests/lib/prod-qual-common.sh"
source "$ROOT/tests/lib/require-release-target.sh"
V30_ROOT="$ROOT"; source "$ROOT/tests/lib/v30-host-common.sh"
OUT="${FRP_E2E_OUT_DIR:-$ROOT/e2e-reports/v240-to-v300-upgrade-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$OUT"; PROD_QUAL_SUMMARY="$OUT/summary.txt"; PROD_QUAL_GATES="$OUT/gates.env"; PROD_QUAL_FAILS=0
: >"$PROD_QUAL_SUMMARY"; : >"$PROD_QUAL_GATES"
SERVER="${FRP_E2E_SERVER_ALIAS:-}"; AGENT="${FRP_E2E_AGENT_ALIAS:-}"; PRIOR_VERSION=2.4.0; PRIOR_TAG=v2.4.0
HEAD="$(pq_head_sha)"; PROJECT_VERSION="$(awk -F= '/^PROJECT_VERSION=/{print $2}' "$ROOT/VERSION")"
SOURCE_HEAD="$(python3 - "$ROOT/release-manifest.json" <<'PY'
import json,sys; print(json.load(open(sys.argv[1])).get('source_head',''))
PY
)"
CANONICAL="${FRP_E2E_UPGRADE_CANONICAL_EVIDENCE:-$ROOT/e2e-reports/release-qualification/upgrade-v240-to-v300.json}"
PRIOR_TREE="${FRP_V240_TREE:-${FRP_PRIOR_STABLE_TREE:-}}"
fail_out(){ pq_gate LIVE_V240_TO_V300_UPGRADE FAIL; pq_note "$*"; exit 1; }
[[ "$PROJECT_VERSION" == 3.0.0 ]] || fail_out "current tree must be PROJECT_VERSION=3.0.0"
[[ "${FRP_E2E_UPGRADE_DISPOSABLE:-}" == YES ]] || fail_out "v2.4 -> v3.0 upgrade requires FRP_E2E_UPGRADE_DISPOSABLE=YES"
REHEARSAL="${FRP_E2E_UPGRADE_REHEARSAL:-NO}"
if [[ "$REHEARSAL" == YES ]]; then
  [[ -n "$PRIOR_TREE" ]] || fail_out "a rehearsal needs FRP_V240_TREE"
else
  [[ -n "$AGENT" && "$AGENT" != "$SERVER" ]] || fail_out "FRP_E2E_AGENT_ALIAS must name a second disposable host"
fi
WORKTREE_CLEAN_START=false; [[ -n "$(git -C "$ROOT" status --porcelain --untracked-files=no)" ]] || WORKTREE_CLEAN_START=true
[[ "$WORKTREE_CLEAN_START" == true ]] || fail_out "the source tree has changes; qualify one commit"
frp_require_release_target >"$OUT/release-target-preflight.log" 2>&1 || fail_out "upgrade target failed release-target guard"
v30_confirm_host "$SERVER" "${FRP_E2E_SERVER_HOSTNAME:-}" FRP_E2E_SERVER_HOSTNAME || fail_out "the Server host is not confirmed"
[[ "$REHEARSAL" == YES ]] || v30_confirm_host "$AGENT" "${FRP_E2E_AGENT_HOSTNAME:-}" FRP_E2E_AGENT_HOSTNAME || fail_out "the Agent host is not confirmed"
pq_gate UPGRADE_RELEASE_TARGET_PREFLIGHT PASS
[[ "$SOURCE_HEAD" =~ ^[0-9a-f]{40}$ ]] || fail_out "release-manifest source_head invalid"
pq_gate UPGRADE_SOURCE_PROVENANCE_BINDING PASS
if pq_ssh "$SERVER" 'sudo test -e /etc/drlink -o -e /var/lib/drlink'; then
  [[ "${FRP_E2E_UPGRADE_ALLOW_CURRENT_PURGE:-}" == YES ]] || fail_out "target contains current DRLink state; refusing purge"
fi
if [[ "$REHEARSAL" != YES ]]; then
  if pq_ssh "$AGENT" 'sudo test -e /etc/drlink -o -e /etc/frp'; then
    fail_out "the Agent host already has Data Relay Link"
  fi
  pq_ssh "$AGENT" 'sudo -n true' || fail_out "the Agent host is not reachable with sudo"
fi
pq_gate UPGRADE_DISPOSABLE_TARGET_PRECHECK PASS
# Only the published tag is a qualified baseline. A supplied tree is a rehearsal.
BASELINE_QUALIFIED=false
if [[ -z "$PRIOR_TREE" ]] && git -C "$ROOT" rev-parse --verify "refs/tags/$PRIOR_TAG" >/dev/null 2>&1; then
  PRIOR_TREE="$OUT/prior-$PRIOR_TAG"; mkdir -p "$PRIOR_TREE"; git -C "$ROOT" archive "$PRIOR_TAG" | tar -x -C "$PRIOR_TREE"
  BASELINE_QUALIFIED=true
fi
[[ -n "$PRIOR_TREE" && -f "$PRIOR_TREE/dist/bootstrap-server.sh" ]] || fail_out "immutable v2.4.0 tree missing (set FRP_V240_TREE or provide tag v2.4.0)"
grep -q '^PROJECT_VERSION=2.4.0$' "$PRIOR_TREE/VERSION" || fail_out "prior tree is not v2.4.0"
# Purge only after all safety/precondition checks above.
pq_ssh "$SERVER" "sudo bash -s -- --purge --yes" <"$ROOT/dist/uninstall-server.sh" >"$OUT/purge-current.log" 2>&1 || true
remote_prior_uninstall=/var/tmp/drlink-v240-uninstall-server.sh
pq_ssh "$SERVER" "cat > '$remote_prior_uninstall' && chmod 700 '$remote_prior_uninstall'" <"$PRIOR_TREE/dist/uninstall-server.sh"
pq_ssh "$SERVER" "sudo bash '$remote_prior_uninstall' --purge --yes" >"$OUT/purge-prior.log" 2>&1 || true
pq_ssh "$SERVER" "rm -f '$remote_prior_uninstall'" >/dev/null 2>&1 || true
# Install immutable v2.4.
remote=/var/tmp/drlink-upgrade-v240-bootstrap.sh
pq_ssh "$SERVER" "cat > '$remote' && chmod 700 '$remote'" <"$PRIOR_TREE/dist/bootstrap-server.sh"
pq_gate V240_BOOTSTRAP_STAGED PASS
pq_ssh "$SERVER" "sudo sh -c 'umask ${FRP_E2E_UMASK:-022}; exec \"\$@\"' sh env FRP_NONINTERACTIVE=1 FRP_PUBLIC_IP='${FRP_E2E_SERVER_IP}' FRP_PUBLIC_HOST='${FRP_E2E_SERVER_IP}' FRP_PUBLIC_HOSTNAME='${FRP_E2E_PUBLIC_HOSTNAME}' FRP_RELEASE_CHANNEL=stable ${FRP_E2E_CONTROL_PORT:+FRP_CONTROL_PORT=$FRP_E2E_CONTROL_PORT} bash '$remote'" >"$OUT/v240-install.log" 2>&1
pq_ssh "$SERVER" "sudo drlink system version" >"$OUT/v240-version.txt" 2>&1
grep -q '2\.4\.0' "$OUT/v240-version.txt" || fail_out "installed prior runtime is not v2.4.0"
pq_gate V240_VERSION_IDENTITY PASS
# Seed durable v2.4 state exclusively through public CLI.
pq_ssh "$SERVER" "sudo drlink set network-object upgrade-src type ip value 198.51.100.10 && sudo drlink set network-object upgrade-dst type ip value 198.51.100.20 && sudo drlink set service-object upgrade-ssh type tcp port 22 && sudo drlink set remote-access upgrade-preserve mode whitelist source upgrade-src destination upgrade-dst service upgrade-ssh enabled" >"$OUT/v240-seed.log" 2>&1
[[ "$REHEARSAL" == YES ]] || v30_enroll_agent "$SERVER" "$AGENT" upgrade-host "$OUT/v240-agent.log" || fail_out "the v2.4 Agent did not register with a Remote Service"
# v2.4 makes an AI Identity only while a real client signs in, so a person does it.
if [[ "${FRP_E2E_PAUSE_FOR_AI_SIGN_IN:-}" == YES ]]; then
  read -r -p "Connect one ChatGPT or Claude client to $FRP_E2E_PUBLIC_HOSTNAME now, then press Enter: "
fi
pq_gate V240_STATE_SEED PASS
# Backup + isolated validation before upgrade.
pq_ssh "$SERVER" "sudo drlink system backup /var/tmp/drlink-v240-upgrade-backup.tar.gz" >"$OUT/v240-backup.log" 2>&1
pq_gate V240_BACKUP PASS
pq_ssh "$SERVER" "sudo drlink system backup validate /var/tmp/drlink-v240-upgrade-backup.tar.gz" >"$OUT/v240-backup-validate.log" 2>&1
pq_gate V240_BACKUP_RESTORABLE PASS
v30_observe "$SERVER" "$OUT/before-state.json" || fail_out "the v2.4 state could not be read"
PRIOR_SOURCE_HEAD="$(sed -n 's/^Source HEAD:[[:space:]]*//p' "$OUT/v240-version.txt")"
UPGRADE_ENV="FRP_NONINTERACTIVE=1 FRP_PUBLIC_HOST='${FRP_E2E_PUBLIC_HOSTNAME}' FRP_RELEASE_CHANNEL=development"
state_same(){ # FILE KEY...: the named results of comparing FILE with the v2.4 state are PASS
  local file="$1"; shift
  python3 "$ROOT/tests/lib/v30_upgrade_observations.py" compare "$OUT/before-state.json" "$file" >"$file.compare" 2>&1 || true
  python3 - "$file.compare" "$@" <<'PY'
import json,sys
result=json.loads(open(sys.argv[1]).read())
sys.exit(0 if all(result.get(key)=="PASS" for key in sys.argv[2:]) else 1)
PY
}
# An upgrade that fails its health check must bring v2.4 back with its own database.
if v30_run_script "$SERVER" "$ROOT/dist/bootstrap-server.sh" "$OUT/v300-upgrade-forced-failure.log" "$UPGRADE_ENV FRP_INSTALL_HOOK_HEALTH_FAIL=1" --upgrade; then
  fail_out "an upgrade with a failing health check reported success"
fi
grep -q 'simulated health check failure' "$OUT/v300-upgrade-forced-failure.log" || fail_out "the forced failure did not reach the health check"
v30_wait_running "$SERVER" "$OUT/rolled-back-running.json" || fail_out "v2.4 services do not run after the failed upgrade"
pq_ssh "$SERVER" "sudo drlink system version" >"$OUT/rolled-back-version.txt" 2>&1
cmp -s "$OUT/v240-version.txt" "$OUT/rolled-back-version.txt" || fail_out "the failed upgrade left another version"
v30_observe "$SERVER" "$OUT/rolled-back-state.json"
cmp -s "$OUT/before-state.json" "$OUT/rolled-back-state.json" || fail_out "the failed upgrade changed the v2.4 state"
pq_gate UPGRADE_FAILURE_ROLLBACK PASS
# Upgrade to the exact current candidate artifact.
v30_run_script "$SERVER" "$ROOT/dist/bootstrap-server.sh" "$OUT/v300-upgrade.log" "$UPGRADE_ENV" --upgrade || fail_out "the upgrade failed"
pq_gate V300_BOOTSTRAP_STAGED PASS
v30_wait_running "$SERVER" "$OUT/v300-running.json" || fail_out "v3.0 services do not run"
pq_ssh "$SERVER" 'sudo drlink system diagnostics && sudo drlink system version' >"$OUT/v300-health.txt" 2>&1 || fail_out "v3.0 diagnostics failed"
python3 "$ROOT/tests/lib/v30_upgrade_observations.py" runtime "$OUT/v300-health.txt" "$SOURCE_HEAD" "$PROJECT_VERSION" || fail_out "the installed runtime is not the candidate"
pq_gate UPGRADE_RUNTIME_HEALTH PASS
v30_observe "$SERVER" "$OUT/after-state.json" || fail_out "the v3.0 state could not be read"
state_same "$OUT/after-state.json" policy || fail_out "v2.4 policy state not preserved"
pq_gate UPGRADE_POLICY_STATE_PRESERVED PASS
[[ "$REHEARSAL" == YES ]] || state_same "$OUT/after-state.json" managed_hosts || fail_out "v2.4 Managed Host state not preserved"
if [[ "$REHEARSAL" == YES ]]; then pq_gate UPGRADE_MANAGED_HOST_STATE_PRESERVED NOT_RUN
else pq_gate UPGRADE_MANAGED_HOST_STATE_PRESERVED PASS; fi
state_same "$OUT/after-state.json" control_db || fail_out "the control database was not migrated"
v30_check "$SERVER" "$OUT/after-database.json" database || fail_out "the migrated database is not sound"
pq_gate UPGRADE_CONTROL_DB_MIGRATED PASS
python3 - "$OUT/before-state.json" <<'PY' | while read -r line; do pq_note "$line"; done
import json,sys
count=json.load(open(sys.argv[1]))["tables"].get("ai_oauth_tokens",{}).get("count",0)
print("R-01 MCP sign-in: %s"%("%d sign-ins compared; now use the client once more"%count if count else "NOT_RUN (no client was connected before the upgrade)"))
PY
pq_ssh "$SERVER" 'sudo test -s /var/tmp/drlink-v240-upgrade-backup.tar.gz'
pq_gate UPGRADE_V240_BACKUP_RETAINED PASS
# v2.4 code must refuse the v3.0 database and leave its content alone.
tar -C "$PRIOR_TREE" -cf - lib | pq_ssh "$SERVER" "sudo rm -rf /var/tmp/drlink-qual-v240 && sudo mkdir -m 700 /var/tmp/drlink-qual-v240 && sudo tar -C /var/tmp/drlink-qual-v240 -xf -"
pq_ssh "$SERVER" "sudo python3 -" >"$OUT/v240-on-v300-database.txt" 2>&1 <<'PY' || fail_out "v2.4 code did not refuse the v3.0 database"
import hashlib,shutil,sqlite3,sys
from pathlib import Path
base=Path("/var/tmp/drlink-qual-v240"); sys.path.insert(0,str(base/"lib"))
source=sqlite3.connect("file:/var/lib/drlink/drlink.db?mode=ro",uri=True); copy=base/"copy.db"
target=sqlite3.connect(str(copy)); source.backup(target); target.close(); source.close()
def content():
    conn=sqlite3.connect("file:%s?mode=ro"%copy,uri=True)
    try: return hashlib.sha256("\n".join(conn.iterdump()).encode()).hexdigest()
    finally: conn.close()
before=content()
import drlink_control_db as db
try:
    db.connect(copy,create=False)
except db.SchemaTooNewError as exc:
    print(exc); refused=True
else:
    refused=False
same=before==content(); shutil.rmtree(str(base)); print("refused=%s content_same=%s"%(refused,same))
sys.exit(0 if refused and same else 1)
PY
pq_gate UPGRADE_OLD_VERSION_REFUSES_DATABASE PASS
# The upgrade adds no Web package on its own.
v30_check "$SERVER" "$OUT/web-absent.json" web-absent || fail_out "the Core upgrade brought the optional Web"
pq_gate UPGRADE_WEB_OPTIONALITY_PRESERVED PASS
if [[ "$REHEARSAL" == YES ]]; then
  pq_gate UPGRADE_REBOOT_RECOVERY NOT_RUN
  [[ "$(git -C "$ROOT" rev-parse HEAD)" == "$HEAD" ]] || fail_out "candidate HEAD changed during upgrade"
  pq_gate UPGRADE_HEAD_UNCHANGED PASS
  pq_gate LIVE_V240_TO_V300_UPGRADE NOT_RUN
  printf 'V30_UPGRADE_REHEARSAL=PASS\n'
  exit 3
fi
# Reboot recovery is mandatory for this destructive upgrade lane.
v30_boot_id "$SERVER" >"$OUT/boot-before.txt"
pq_ssh "$SERVER" 'sudo systemctl reboot' >/dev/null 2>&1 || true
v30_wait_reboot "$SERVER" "$(cat "$OUT/boot-before.txt")" >"$OUT/boot-after.txt" || fail_out "server reboot recovery did not complete"
v30_wait_running "$SERVER" "$OUT/reboot-running.json" || fail_out "services do not run after reboot"
pq_ssh "$SERVER" 'sudo drlink system diagnostics && sudo drlink system version' >"$OUT/reboot-health.txt" 2>&1 || fail_out "runtime unhealthy after reboot"
v30_observe "$SERVER" "$OUT/reboot-state.json"
state_same "$OUT/reboot-state.json" policy managed_hosts control_db || fail_out "state changed over the reboot"
pq_gate UPGRADE_REBOOT_RECOVERY PASS
[[ "$(git -C "$ROOT" rev-parse HEAD)" == "$HEAD" ]] || fail_out "candidate HEAD changed during upgrade"
pq_gate UPGRADE_HEAD_UNCHANGED PASS
pq_gate LIVE_V240_TO_V300_UPGRADE PASS
python3 "$ROOT/tests/lib/v30_upgrade_observations.py" manifest --evidence-root "$OUT" --prior-source-head "$PRIOR_SOURCE_HEAD" --source-head "$SOURCE_HEAD" >"$OUT/observations.json" || fail_out "the retained observations do not prove the upgrade"
python3 - "$CANONICAL" "$HEAD" "$SOURCE_HEAD" "$PROD_QUAL_GATES" "$OUT/observations.json" "$BASELINE_QUALIFIED" "$(git -C "$ROOT" status --porcelain --untracked-files=no | head -1)" <<'PY'
import json,sys
from pathlib import Path
out,head,source,gates,seen,qualified,dirty=Path(sys.argv[1]),sys.argv[2],sys.argv[3],Path(sys.argv[4]),Path(sys.argv[5]),sys.argv[6],sys.argv[7]
labels=dict(line.split("=",1) for line in gates.read_text().splitlines() if "=" in line)
doc=json.loads(seen.read_text())
doc.update(schema_version=1,kind="upgrade_evidence",git_head=head,provenance_head=head,source_head=source,
           end_head=head,head_unchanged=True,worktree_clean_start=True,worktree_clean_end=not dirty,
           release_target_qualified=True,baseline_release_qualified=qualified=="true",
           final_status="PASS",gates=labels)
out.parent.mkdir(parents=True,exist_ok=True); out.write_text(json.dumps(doc,indent=2,sort_keys=True)+"\n")
PY
[[ "$BASELINE_QUALIFIED" == true ]] || pq_note "The baseline was a supplied tree, not the published $PRIOR_TAG. This run is a rehearsal."
printf 'LIVE_V240_TO_V300_UPGRADE=PASS\n'

#!/usr/bin/env bash
# Post-v2.1.3 core correctness: revoke, txn markers, purge, uninstall, allocator deps.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/frp-common.sh
. "$ROOT/lib/frp-common.sh"

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
TREE="$WORK/tree"
mkdir -p \
  "$TREE/etc/drlink" \
  "$TREE/var/lib/drlink/enrollments" \
  "$TREE/var/lib/drlink/bootstrap" \
  "$TREE/usr/local/lib/drlink" \
  "$TREE/usr/local/sbin" \
  "$TREE/usr/local/bin" \
  "$TREE/etc/frp"

python3 - "$TREE" <<'PY'
import json, sys, time
from pathlib import Path
root = Path(sys.argv[1])
now = int(time.time())
(root / 'etc/drlink/config.json').write_text(json.dumps({
  'enrollments_dir': '/var/lib/drlink/enrollments',
  'bootstrap_dir': '/var/lib/drlink/bootstrap',
  'registry_file': '/var/lib/drlink/registry.json',
}) + '\n')
(root / 'var/lib/drlink/registry.json').write_text(
    json.dumps({'schema_version': 2, 'clients': {}}) + '\n'
)
eid = 'aa11bb22cc33dd44'
tid = 'bb22cc33dd44ee55'
(root / 'var/lib/drlink/enrollments' / (eid + '.json')).write_text(json.dumps({
  'id': eid,
  'secret': 'a' * 64,
  'expires_at': now + 600,
  'bound_machine_id': None,
  'used_at': None,
}) + '\n')
(root / 'var/lib/drlink/bootstrap' / (tid + '.json')).write_text(json.dumps({
  'id': tid,
  'enrollment_id': eid,
  'secret_hash': 'b' * 64,
  'expires_at': now + 600,
}) + '\n')
PY

export FRP_DEPLOY_TEST_ROOT="$TREE"
REVOKE="$ROOT/tools/frp-enrollment-revoke"
EID=aa11bb22cc33dd44
TID=bb22cc33dd44ee55

# --- Revoke fail-closed: enrollment first ---
export FRP_REVOKE_HOOK_FAIL_AFTER_ENROLLMENT=1
if "$REVOKE" "$TID" >/dev/null 2>"$WORK/revoke-after.err"; then
  fail "revoke should error after enrollment write when ticket step blocked"
fi
unset FRP_REVOKE_HOOK_FAIL_AFTER_ENROLLMENT
python3 - "$TREE" "$EID" <<'PY' || fail "enrollment not revoked after partial"
import json,sys
from pathlib import Path
rec=json.loads((Path(sys.argv[1])/'var/lib/drlink/enrollments'/(sys.argv[2]+'.json')).read_text())
assert rec.get('revoked_at'), rec
PY
# Ticket may still be unrevoked — credential (enrollment) must be unusable.
python3 - "$TREE" "$TID" <<'PY'
import json,sys
from pathlib import Path
rec=json.loads((Path(sys.argv[1])/'var/lib/drlink/bootstrap'/(sys.argv[2]+'.json')).read_text())
# ticket may or may not be revoked depending on hook point; enrollment is what matters
print('ticket_revoked', bool(rec.get('revoked_at')))
PY
pass "REVOKE_PAIR_FAIL_CLOSED (enrollment invalidated first)"

# Fail before enrollment: neither should be revoked on a fresh pair
python3 - "$TREE" <<'PY'
import json,sys,time
from pathlib import Path
root=Path(sys.argv[1]); now=int(time.time())
eid='cc33dd44ee55ff66'; tid='dd44ee55ff667788'
(root/'var/lib/drlink/enrollments'/(eid+'.json')).write_text(json.dumps({
  'id':eid,'secret':'c'*64,'expires_at':now+600,'bound_machine_id':None,'used_at':None
})+'\n')
(root/'var/lib/drlink/bootstrap'/(tid+'.json')).write_text(json.dumps({
  'id':tid,'enrollment_id':eid,'secret_hash':'d'*64,'expires_at':now+600
})+'\n')
PY
export FRP_REVOKE_HOOK_FAIL_BEFORE_ENROLLMENT=1
if FRP_DEPLOY_TEST_ROOT="$TREE" "$REVOKE" dd44ee55ff667788 >/dev/null 2>"$WORK/revoke-before.err"; then
  fail "revoke should fail before enrollment write"
fi
unset FRP_REVOKE_HOOK_FAIL_BEFORE_ENROLLMENT
python3 - "$TREE" <<'PY' || fail "pre-enrollment failure mutated records"
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
en = json.loads((root / 'var/lib/drlink/enrollments' / 'cc33dd44ee55ff66.json').read_text())
tk = json.loads((root / 'var/lib/drlink/bootstrap' / 'dd44ee55ff667788.json').read_text())
assert not en.get('revoked_at'), en
assert not tk.get('revoked_at'), tk
PY
pass "revoke fail-before leaves pair intact"

# Successful revoke (enrollment-id path)
FRP_DEPLOY_TEST_ROOT="$TREE" "$REVOKE" cc33dd44ee55ff66 >/dev/null
python3 - "$TREE" <<'PY' || fail "full revoke incomplete"
import json, os
from pathlib import Path
root=Path(os.environ['FRP_DEPLOY_TEST_ROOT'])
en=json.loads((root/'var/lib/drlink/enrollments'/'cc33dd44ee55ff66.json').read_text())
tk=json.loads((root/'var/lib/drlink/bootstrap'/'dd44ee55ff667788.json').read_text())
assert en.get('revoked_at') and tk.get('revoked_at')
PY
pass "REVOKE_PAIR_FAIL_CLOSED"

# --- Role-specific txn markers ---
unset FRP_TXN_ROLE || true
export FRP_UPDATE_ROOT="$TREE"
export FRP_TXN_ROLE=server
FRP_TXN_MUTATION_STARTED=true frp_txn_write project-update commit "2.1.2" "2.1.3"
[[ -f "$TREE/var/lib/drlink/server-update-pending.json" ]] || fail "server marker missing"
[[ ! -f "$TREE/var/lib/drlink/client-update-pending.json" ]] || fail "client marker should be absent"
export FRP_TXN_ROLE=client
FRP_TXN_MUTATION_STARTED=true frp_txn_write client-update commit "2.1.2" "2.1.3"
[[ -f "$TREE/var/lib/drlink/client-update-pending.json" ]] || fail "client marker missing"
[[ -f "$TREE/var/lib/drlink/server-update-pending.json" ]] || fail "server marker cleared by client write"
frp_txn_clear client
[[ ! -f "$TREE/var/lib/drlink/client-update-pending.json" ]] || fail "client clear failed"
[[ -f "$TREE/var/lib/drlink/server-update-pending.json" ]] || fail "server marker cleared by client clear"
pass "ROLE_SPECIFIC_TXN_MARKERS"
pass "ROLE_SPECIFIC_TRANSACTION_MARKER_ISOLATION"

# Legacy adopt
rm -f "$TREE/var/lib/drlink/server-update-pending.json" \
  "$TREE/var/lib/drlink/client-update-pending.json"
echo '{"operation":"project-update","phase":"commit","release_channel":"dev","source_ref":"main"}' \
  >"$TREE/var/lib/drlink/update-pending.json"
export FRP_TXN_ROLE=server
frp_txn_adopt_legacy_marker server || fail "legacy server adopt"
[[ -f "$TREE/var/lib/drlink/server-update-pending.json" ]] || fail "adopt target missing"
[[ ! -f "$TREE/var/lib/drlink/update-pending.json" ]] || fail "legacy remains"
echo '{"operation":"mystery","phase":"x"}' >"$TREE/var/lib/drlink/update-pending.json"
if frp_txn_adopt_legacy_marker server 2>/dev/null; then
  fail "ambiguous legacy should fail closed"
fi
rm -f "$TREE/var/lib/drlink/update-pending.json"
pass "LEGACY_TXN_MARKER_HANDLING"

# Unknown journal formats must never be consumed by an older updater.
for platform in Linux Darwin; do
  (
    export FRP_TEST_UNAME_S="$platform"
    export FRP_MACOS_STATE_ROOT="$WORK/mac-state"
    export FRP_MACOS_PREFIX="$WORK/mac-prefix"
    export FRP_UPDATE_ROOT="$WORK/journal-$platform"
    for role in server client; do
      export FRP_TXN_ROLE="$role"
      operation=project-update
      [[ "$role" != client ]] || operation=client-update
      marker="$(frp_txn_marker_path "$role")"
      legacy="$(frp_txn_legacy_marker_path)"
      mkdir -p "$(dirname "$marker")"
      for path in "$marker" "$legacy"; do
        for raw in \
          '{"schema_version":99,"operation":"OP","phase":"commit"}' \
          '{"schema_version":true,"operation":"OP","phase":"commit"}' \
          '{"schema_version":2,"operation":"OP","phase":"future"}' \
          '[]' 'not-json'; do
          printf '%s\n' "${raw/OP/$operation}" >"$path"
          cp "$path" "$WORK/journal-before"
          if frp_txn_adopt_legacy_marker "$role" >/dev/null 2>&1; then fail "accepted unknown $platform journal"; fi
          if frp_txn_write "$operation" commit 2.4.0 2.4.0 >/dev/null 2>&1; then fail "overwrote unknown $platform journal"; fi
          if frp_txn_clear "$role" >/dev/null 2>&1; then fail "cleared unknown $platform journal"; fi
          cmp "$path" "$WORK/journal-before" || fail "journal changed"
          rm -f "$path"
        done
      done
      printf '{"operation":"%s","phase":"commit","source_ref":"main"}\n' "$operation" >"$legacy"
      [[ "$(frp_txn_field source_ref)" == main ]] || fail "legacy read"
      [[ -f "$legacy" && ! -e "$marker" ]] || fail "read moved legacy marker"
      frp_txn_adopt_legacy_marker "$role"
      frp_txn_clear "$role"
      [[ ! -e "$marker" ]] || fail "known legacy marker not cleared"
      if [[ "$role" == server ]]; then
        for raw in '{"operation":"update","phase":"commit"}' '{"operation":"install","phase":"systemd-apply"}'; do
          printf '%s\n' "$raw" >"$marker"
          frp_txn_validate_role server
          frp_txn_clear server
        done
      fi
    done
  )
done
pass "UPDATE_JOURNAL_SCHEMA_COMPATIBILITY"

# --- Purge compatibility: --purge is an alias for complete single-role uninstall ---
mkdir -p "$TREE/usr/local/lib/drlink" "$TREE/etc/drlink"
echo 'shared' >"$TREE/usr/local/lib/drlink/frp-common.sh"
echo '{}' >"$TREE/var/lib/drlink/registry.json"
echo '{}' >"$TREE/etc/drlink/config.json"
# Copy minimal project files helper into tree for uninstall
cp "$ROOT/lib/frp_project_files.py" "$TREE/usr/local/lib/drlink/"
cp "$ROOT/lib/server-project-files.manifest" "$TREE/usr/local/lib/drlink/"

if ! FRP_UNINSTALL_TEST_ROOT="$TREE" FRP_UNINSTALL_HOOK_SKIP_SYSTEMD=1 \
    env -u FRP_PURGE_CONFIRM bash "$ROOT/uninstall-server.sh" --purge >/dev/null 2>"$WORK/purge-alias.err"; then
  cat "$WORK/purge-alias.err" >&2
  fail "uninstall --purge alias should succeed without FRP_PURGE_CONFIRM"
fi
for gone in usr/local/lib/drlink/frp-common.sh usr/local/lib/drlink/server-project-files.manifest \
  etc/drlink/config.json var/lib/drlink/registry.json var/lib/drlink/enrollments var/lib/drlink/bootstrap; do
  [[ ! -e "$TREE/$gone" ]] || fail "uninstall --purge left $gone"
done
pass "PURGE_COMPAT_ALIAS"

# Conflicting Server and Agent identity must refuse uninstall without mutation.
mkdir -p "$TREE/usr/local/lib/drlink" \
  "$TREE/var/lib/drlink" \
  "$TREE/etc/frp" \
  "$TREE/etc/drlink"
echo 'shared' >"$TREE/usr/local/lib/drlink/frp-common.sh"
echo '{}' >"$TREE/var/lib/drlink/registry.json"
echo '{"machine_id":"m1"}' >"$TREE/etc/frp/client-state.json"
echo '{}' >"$TREE/etc/drlink/config.json"
cp "$ROOT/lib/frp_project_files.py" "$TREE/usr/local/lib/drlink/"
cp "$ROOT/lib/server-project-files.manifest" "$TREE/usr/local/lib/drlink/"
before_conflict="$(find "$TREE" -type f -print0 | sort -z | xargs -0 sha256sum)"
if FRP_UNINSTALL_TEST_ROOT="$TREE" FRP_UNINSTALL_HOOK_SKIP_SYSTEMD=1 \
    bash "$ROOT/uninstall-server.sh" --purge --yes >/dev/null 2>"$WORK/conflict-uninstall.err"; then
  fail "Server uninstall accepted conflicting Server/Agent identities"
fi
grep -qi 'conflict\|refusing' "$WORK/conflict-uninstall.err" || {
  cat "$WORK/conflict-uninstall.err" >&2
  fail "conflicting-role uninstall did not report refusal"
}
after_conflict="$(find "$TREE" -type f -print0 | sort -z | xargs -0 sha256sum)"
[[ "$after_conflict" == "$before_conflict" ]] || fail "conflicting-role uninstall mutated installed data"
pass "CONFLICTING_ROLE_UNINSTALL_NO_MUTATION"

# --- Allocator runtime helpers list ---
# shellcheck source=lib/frp-server-upgrade.sh
. "$ROOT/lib/frp-server-upgrade.sh"
for need in frp_mgmt_auth.py frp_pki.py frp_client_registry.py \
  frp_enrollment_lifecycle.py frp_zero_touch.py frp_audit.py drlink_v24.py; do
  found=0
  for rel in "${FRP_ALLOCATOR_RUNTIME_HELPERS[@]}"; do
    [[ "$rel" == "$need" ]] && found=1
  done
  [[ "$found" == "1" ]] || fail "allocator helper missing: $need"
done
# tests/test-upgrade-restart-closure.py proves the restart itself.
pass "ALLOCATOR_RUNTIME_HELPERS_LISTED"

# --- Working-tree artifact identity (dev/main or stable/vVERSION) ---
want_channel="$(python3 -c 'import json; print(json.load(open("'"$ROOT"'/release-manifest.json"))["channel"])')"
want_ref="$(python3 -c 'import json; print(json.load(open("'"$ROOT"'/release-manifest.json"))["git_ref"])')"
meta="$(frp_validate_release_source_metadata "$ROOT" "$want_ref" "$want_channel")" \
  || fail "tree metadata validate"
channel="$(printf '%s' "$meta" | awk -F'\t' '{print $2}')"
ref="$(printf '%s' "$meta" | awk -F'\t' '{print $3}')"
[[ "$channel" == "$want_channel" ]] || fail "channel=$channel want=$want_channel"
[[ "$ref" == "$want_ref" ]] || fail "ref=$ref want=$want_ref"
pass "TREE_ARTIFACT_IDENTITY"

# A stable candidate is identified by its version tag and by nothing else.
stable_tree="$WORK/stable-candidate"
mkdir -p "$stable_tree"
cp "$ROOT/VERSION" "$stable_tree/VERSION"
stable_ref="v$PROJECT_VERSION"
write_stable_manifest() {
  printf '{"project_version":"%s","channel":"stable","git_ref":"%s"}\n' "$PROJECT_VERSION" "$1" \
    >"$stable_tree/release-manifest.json"
}
write_stable_manifest "$stable_ref"
[[ "$(frp_validate_release_source_metadata "$stable_tree" "" stable)" == "$PROJECT_VERSION"$'\t'stable$'\t'"$stable_ref" ]] \
  || fail "stable candidate with its version tag refused"
for mutable in main "$(printf 'a%.0s' {1..40})"; do
  write_stable_manifest "$mutable"
  if frp_validate_release_source_metadata "$stable_tree" "" stable >/dev/null 2>"$WORK/stable.err"; then
    fail "stable candidate accepted with source $mutable"
  fi
  grep -q 'channel/ref disagreement' "$WORK/stable.err" || fail "stable candidate refused for another reason"
done
pass "STABLE_IMMUTABLE_CHANNEL"

echo
echo "CORE_CORRECTNESS_LIFECYCLE_TEST=PASS"

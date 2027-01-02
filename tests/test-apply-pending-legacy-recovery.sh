#!/usr/bin/env bash
# A journal left by an older release has no original candidate, so the normal
# authenticated Apply recovery can never resume it. Only the one state that
# local evidence proves complete is cleared automatically; everything else stays
# preserved (fail closed).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

export FRP_CLIENT_TEST_ROOT="$WORK/root"
mkdir -p "$FRP_CLIENT_TEST_ROOT/etc/frp"
# shellcheck source=lib/frp-client-common.sh
. "$ROOT/lib/frp-client-common.sh"

STATE="$(frp_client_state_path)"
PENDING="$(frp_client_pending_path)"
printf '{"services":{"ssh":{"enabled":true}}}\n' >"$STATE"
STATE_SHA="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$STATE")"
OTHER_SHA="$(printf '%064d' 7)"

# write_journal <phase> <server_mutation> <candidate_sha> <new_format:0|1> [prior_sha]
write_journal() {
  rm -f "$PENDING"
  python3 - "$PENDING" "$1" "$2" "$3" "$4" "${5:-$(printf '%064d' 0)}" <<'PY'
import json, sys
from pathlib import Path
path, phase, outcome, candidate, new_format, prior = sys.argv[1:7]
marker = {
    'schema_version': 1,
    'operation_id': 'deadbeefdeadbeef',
    'phase': phase,
    'server_mutation': outcome,
    'service_ids': ['ssh'],
    'prior_state_sha256': prior,
    'candidate_state_sha256': candidate,
}
if new_format == '1':
    marker.update({'operation_id': 'a' * 32, 'intent_sha256': 'b' * 64, 'expected_ports': {'ssh': 6001}})
Path(path).write_text(json.dumps(marker, indent=2) + '\n', encoding='utf-8')
Path(path).chmod(0o600)
PY
}

run_recover() {
  RECOVER_OUT=""
  RECOVER_RC=0
  RECOVER_OUT="$(frp_pending_recover_legacy 2>"$WORK/recover.err")" || RECOVER_RC=$?
}

# 1. Legacy journal whose local commit is provably complete is cleared.
write_journal local_commit ok "$STATE_SHA" 0
run_recover
[[ "$RECOVER_RC" == 0 ]] || fail "complete legacy journal: rc=$RECOVER_RC"
[[ "$RECOVER_OUT" == "PENDING_JOURNAL_RECOVERED=LEGACY_LOCAL_COMMIT" ]] || fail "complete legacy journal: out=$RECOVER_OUT"
[[ ! -e "$PENDING" ]] || fail "complete legacy journal was not removed"
[[ "$(cat "$STATE")" == '{"services":{"ssh":{"enabled":true}}}' ]] || fail "client state was modified"
pass "LEGACY_LOCAL_COMMIT_JOURNAL_RECOVERED"

# 2. Every state that local evidence cannot prove complete stays preserved.
preserved_case() {
  local label="$1" phase="$2" outcome="$3" candidate="$4"
  write_journal "$phase" "$outcome" "$candidate" 0
  cp "$PENDING" "$WORK/before.json"
  run_recover
  [[ "$RECOVER_RC" == 0 ]] || fail "$label: rc=$RECOVER_RC"
  [[ "$RECOVER_OUT" == PENDING_JOURNAL_PRESERVED=* ]] || fail "$label: out=$RECOVER_OUT"
  cmp -s "$PENDING" "$WORK/before.json" || fail "$label: journal changed"
  pass "LEGACY_JOURNAL_PRESERVED_$label"
}
preserved_case LOCAL_STATE_NOT_AT_CANDIDATE local_commit ok "$OTHER_SHA"
preserved_case SERVER_MUTATION_PHASE server_mutation ok "$STATE_SHA"
preserved_case PREPARE_PHASE prepare pending "$STATE_SHA"
preserved_case UNVERIFIABLE_CANDIDATE_DIGEST local_commit ok def
preserved_case EMPTY_CANDIDATE_DIGEST local_commit ok ""

# 3. A journal that carries its original intent is left to the authenticated
#    recovery path, even when the local state already equals the candidate.
write_journal local_commit ok "$STATE_SHA" 1
cp "$PENDING" "$WORK/before.json"
run_recover
[[ "$RECOVER_RC" == 0 && "$RECOVER_OUT" == "PENDING_JOURNAL_NOT_LEGACY" ]] || fail "current-format journal: rc=$RECOVER_RC out=$RECOVER_OUT"
cmp -s "$PENDING" "$WORK/before.json" || fail "current-format journal changed"
pass "CURRENT_FORMAT_JOURNAL_LEFT_TO_AUTHENTICATED_RECOVERY"

# 4. Missing local state proves nothing.
write_journal local_commit ok "$STATE_SHA" 0
mv "$STATE" "$WORK/state.saved"
run_recover
[[ "$RECOVER_OUT" == PENDING_JOURNAL_PRESERVED=* && -e "$PENDING" ]] || fail "missing state: out=$RECOVER_OUT"
mv "$WORK/state.saved" "$STATE"
pass "MISSING_LOCAL_STATE_PRESERVES_JOURNAL"

# 5. An unsupported schema or unsafe journal is never interpreted or removed.
write_journal local_commit ok "$STATE_SHA" 0
python3 - "$PENDING" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
d = json.loads(p.read_text())
d['schema_version'] = 2
p.write_text(json.dumps(d) + '\n')
PY
run_recover
[[ "$RECOVER_RC" != 0 && -e "$PENDING" ]] || fail "unsupported schema was handled: rc=$RECOVER_RC"
pass "UNSUPPORTED_SCHEMA_JOURNAL_PRESERVED"

write_journal local_commit ok "$STATE_SHA" 0
chmod 666 "$PENDING"
run_recover
[[ "$RECOVER_RC" != 0 && -e "$PENDING" ]] || fail "unsafe journal was handled: rc=$RECOVER_RC"
pass "UNSAFE_JOURNAL_PRESERVED"

# A candidate identical to the prior state proves nothing about the earlier
# steps (the state file is written last), so that journal is preserved.
write_journal local_commit ok "$STATE_SHA" 0 "$STATE_SHA"
run_recover
[[ "$RECOVER_RC" == 0 ]] || fail "no-state-change journal: rc=$RECOVER_RC"
[[ "$RECOVER_OUT" == "PENDING_JOURNAL_PRESERVED=no_state_change" ]] || fail "no-state-change journal: out=$RECOVER_OUT"
[[ -e "$PENDING" ]] || fail "no-state-change journal must stay preserved"
pass "NO_STATE_CHANGE_JOURNAL_PRESERVED"

# An unsafe journal must not stop an upgrade from installing the new release.
python3 - "$ROOT" <<'PYUP'
import re, sys
text = open(sys.argv[1] + "/lib/frp-client-common.sh", encoding="utf-8").read()
m = re.search(r'legacy_journal_status="\$\(frp_pending_recover_legacy\)"([^\n]*)\n', text)
assert m, "upgrade recovery call missing"
assert "return 1" not in m.group(1), "upgrade must not abort on an unsafe journal"
PYUP
pass "UPGRADE_NOT_BLOCKED_BY_UNSAFE_JOURNAL"

# 6. No journal is a no-op.
rm -f "$PENDING"
run_recover
[[ "$RECOVER_RC" == 0 && "$RECOVER_OUT" == "PENDING_JOURNAL_NONE" ]] || fail "no journal: rc=$RECOVER_RC out=$RECOVER_OUT"
pass "NO_JOURNAL_IS_NOOP"

# 7. The recovery runs under the client lock before any resume or upgrade work,
#    and a check-only update never mutates.
python3 - "$ROOT" <<'PY'
import re, sys
from pathlib import Path
root = Path(sys.argv[1])
common = (root / 'lib/frp-client-common.sh').read_text(encoding='utf-8')
tool = (root / 'tools/frp-client').read_text(encoding='utf-8')

def body(text, name):
    m = re.search(r'^%s\(\) [{(]$' % re.escape(name), text, re.M)
    assert m, name
    end = re.search(r'^[})]$', text[m.end():], re.M)
    return text[m.end(): m.end() + end.start()]

apply_body = body(tool, 'frp_client_recover_apply_locked')
assert apply_body.index('frp_pending_recover_legacy') < apply_body.index('frp_pending_resume'), 'apply order'
upgrade_body = body(common, 'frp_client_apply_upgrade')
call = upgrade_body.index('frp_pending_recover_legacy')
assert upgrade_body.index('frp_acquire_client_lock') < call, 'upgrade must hold the client lock'
guard = upgrade_body.rfind('if [[ "$check_only" != 1 ]]; then', 0, call)
assert guard != -1, 'check-only guard missing'
assert '\n  fi\n' not in upgrade_body[guard:call], 'recovery must sit inside the non-check-only guard'
PY
pass "RECOVERY_RUNS_UNDER_LOCK_AND_NEVER_IN_CHECK_ONLY"

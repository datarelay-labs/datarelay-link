#!/usr/bin/env bash
# Unified show enrollments / create tracking ID / state normalization.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
TREE="$WORK/tree"
mkdir -p \
  "$TREE/etc/drlink/pki" \
  "$TREE/var/lib/drlink/enrollments" \
  "$TREE/var/lib/drlink/bootstrap"

# A hermetic Private-CA endpoint must carry an IP SAN matching the allocator.
# An invented DNS name is not a publicly trusted compact Zero-Touch issuer.
python3 "$ROOT/lib/frp_pki.py" ensure --pki-dir "$TREE/etc/drlink/pki" --public-host 203.0.113.10 >/dev/null
python3 - "$TREE" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
(root / 'etc/drlink/config.json').write_text(json.dumps({
  'role': 'server',
  'enrollments_dir': '/var/lib/drlink/enrollments',
  'bootstrap_dir': '/var/lib/drlink/bootstrap',
  'tls_ca_cert': '/etc/drlink/pki/ca.crt',
  'deployment_mode': 'direct',
  'enrollment_retention_days': 90,
  'public_ip': '203.0.113.10',
  'frp_control_public_port': 8443,
  'allocator_public_url': 'https://203.0.113.10:8443/enroll',
  'client_installer_url': 'https://example.test/bootstrap-client.sh',
}) + '\n')
PY

export FRP_DEPLOY_TEST_ROOT="$TREE"
ENROLL="$ROOT/tools/frp-enrollments"
CREATE="$ROOT/tools/frp-create-client"
REVOKE="$ROOT/tools/frp-enrollment-revoke"

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

python3 - "$ROOT" <<'PY'
import sys
sys.path.insert(0, sys.argv[1] + '/lib')
import frp_ctl_grammar as grammar
cases = {
    ('show', 'enrollments'): 'show_enrollments',
    ('show', 'enrollment', '0123456789abcdef'): 'show_enrollment',
    ('unset', 'enrollment', '0123456789abcdef'): 'unset_enrollment',
}
for tokens, action in cases.items():
    result = grammar.match(list(tokens), 'server')
    assert result.get('action') == action, (tokens, result)
PY
pass "PUBLIC_ENROLLMENT_GRAMMAR_LIFECYCLE_ROUTE"

# --- Manual enrollment visible + tracking ID ---
python3 "$CREATE" --client-name manual-a --note 'manual note' >"$WORK/manual.out"
MANUAL_ID="$(awk '/^Enrollment ID:/{print $3; exit}' "$WORK/manual.out")"
MANUAL_CODE="$(awk '/^Enrollment Code:/{getline; print; exit}' "$WORK/manual.out")"
MANUAL_SECRET="${MANUAL_CODE#*.}"
[[ -n "$MANUAL_ID" && ${#MANUAL_ID} -eq 16 ]] || fail "CREATE_ENROLLMENT_TRACKING_ID missing"
grep -q "Enrollment ID: $MANUAL_ID" "$WORK/manual.out" || fail "CREATE_ENROLLMENT_TRACKING_ID"
pass "CREATE_ENROLLMENT_TRACKING_ID"

python3 "$ENROLL" >"$WORK/list1.out"
grep -q 'ID.*TYPE.*LABEL.*CREATED.*EXPIRES.*STATE' "$WORK/list1.out" || fail "header"
grep -q 'Terminal records are automatically retained for 90 days\.' "$WORK/list1.out" \
  || fail "SHOW_ENROLLMENTS_CONFIGURED_RETENTION"
pass "SHOW_ENROLLMENTS_CONFIGURED_RETENTION"
python3 - "$TREE/etc/drlink/config.json" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
cfg = json.loads(path.read_text())
cfg['enrollment_retention_days'] = 'invalid'
path.write_text(json.dumps(cfg) + '\n')
PY
python3 "$ENROLL" >"$WORK/list-invalid-retention.out"
grep -q 'Terminal records are automatically retained for unavailable (ERROR: enrollment_retention_days must be an integer' \
  "$WORK/list-invalid-retention.out" || fail "SHOW_ENROLLMENTS_INVALID_RETENTION_VISIBLE"
! grep -q 'automatically retained for 30 days' "$WORK/list-invalid-retention.out" \
  || fail "SHOW_ENROLLMENTS_INVALID_RETENTION_NOT_SILENTLY_DEFAULTED"
pass "SHOW_ENROLLMENTS_INVALID_RETENTION_VISIBLE"
python3 - "$TREE/etc/drlink/config.json" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
cfg = json.loads(path.read_text())
cfg['enrollment_retention_days'] = 90
path.write_text(json.dumps(cfg) + '\n')
PY
grep -E "^${MANUAL_ID}[[:space:]]+manual[[:space:]]+manual-a" "$WORK/list1.out" | grep -q 'pending' \
  || fail "MANUAL_ENROLLMENT_VISIBLE_IN_SHOW / MANUAL_PENDING_STATE"
pass "MANUAL_ENROLLMENT_VISIBLE_IN_SHOW"
pass "MANUAL_PENDING_STATE"
python3 "$ENROLL" "$MANUAL_ID" >"$WORK/manual-detail.out"
grep -q "^ID      : $MANUAL_ID$" "$WORK/manual-detail.out" || fail "MANUAL_ENROLLMENT_DETAIL"
grep -q '^State   : pending$' "$WORK/manual-detail.out" || fail "MANUAL_ENROLLMENT_DETAIL_STATE"
[[ "$(python3 "$ENROLL" "$MANUAL_ID" --state-only)" == "pending" ]] || fail "MANUAL_ENROLLMENT_STATE_ONLY"
pass "MANUAL_ENROLLMENT_DETAIL_STATE"
FRP_CTL_BIN_DIR="$ROOT/tools" FRP_CTL_TEST_ROOT="$TREE" FRP_DEPLOY_TEST_ROOT="$TREE" \
  "$ROOT/tools/frpctl" show enrollments >"$WORK/public-list.out"
grep -E "^${MANUAL_ID}[[:space:]]+manual" "$WORK/public-list.out" | grep -q 'pending' \
  || fail "PUBLIC_SHOW_ENROLLMENTS_LIFECYCLE_AUTHORITY"
FRP_CTL_BIN_DIR="$ROOT/tools" FRP_CTL_TEST_ROOT="$TREE" FRP_DEPLOY_TEST_ROOT="$TREE" \
  "$ROOT/tools/frpctl" show enrollment "$MANUAL_ID" >"$WORK/public-detail.out"
grep -q "^ID      : $MANUAL_ID$" "$WORK/public-detail.out" || fail "PUBLIC_SHOW_ENROLLMENT_DETAIL"
pass "PUBLIC_ENROLLMENT_READS_USE_LIFECYCLE_AUTHORITY"
python3 "$CREATE" --client-name public-unset --note 'public unset' >"$WORK/public-unset-create.out"
PUBLIC_UNSET_ID="$(awk '/^Enrollment ID:/{print $3; exit}' "$WORK/public-unset-create.out")"
if FRP_CTL_BIN_DIR="$ROOT/tools" FRP_CTL_TEST_ROOT="$TREE" FRP_DEPLOY_TEST_ROOT="$TREE" \
  "$ROOT/tools/frpctl" unset enrollment "$PUBLIC_UNSET_ID" </dev/null \
  >"$WORK/public-unset-no-confirm.out" 2>"$WORK/public-unset-no-confirm.err"; then
  fail "PUBLIC_UNSET_ENROLLMENT_REQUIRES_CONFIRMATION"
fi
[[ "$(python3 "$ENROLL" "$PUBLIC_UNSET_ID" --state-only)" == "pending" ]] \
  || fail "PUBLIC_UNSET_ENROLLMENT_NO_CONFIRM_MUTATED"
grep -q "requires confirmation" "$WORK/public-unset-no-confirm.err" \
  || fail "PUBLIC_UNSET_ENROLLMENT_CONFIRMATION_GUIDANCE"

if printf '\n' | FRP_CTL_BIN_DIR="$ROOT/tools" FRP_CTL_TEST_ROOT="$TREE" FRP_DEPLOY_TEST_ROOT="$TREE" \
  "$ROOT/tools/frpctl" unset enrollment "$PUBLIC_UNSET_ID" >"$WORK/public-unset-default-no.out"; then
  fail "PUBLIC_UNSET_ENROLLMENT_DEFAULT_NO_RC"
fi
[[ "$(python3 "$ENROLL" "$PUBLIC_UNSET_ID" --state-only)" == "pending" ]] \
  || fail "PUBLIC_UNSET_ENROLLMENT_DEFAULT_NO_MUTATED"
grep -q "Cancelled." "$WORK/public-unset-default-no.out" \
  || fail "PUBLIC_UNSET_ENROLLMENT_DEFAULT_NO_GUIDANCE"

printf 'y\n' | FRP_CTL_BIN_DIR="$ROOT/tools" FRP_CTL_TEST_ROOT="$TREE" FRP_DEPLOY_TEST_ROOT="$TREE" \
  "$ROOT/tools/frpctl" unset enrollment "$PUBLIC_UNSET_ID" >"$WORK/public-unset-revoke.out"
[[ "$(python3 "$ENROLL" "$PUBLIC_UNSET_ID" --state-only)" == "revoked" ]] \
  || fail "PUBLIC_UNSET_ENROLLMENT_REVOKE"

if FRP_ENROLLMENT_PURGE_YES=yes FRP_CTL_BIN_DIR="$ROOT/tools" FRP_CTL_TEST_ROOT="$TREE" FRP_DEPLOY_TEST_ROOT="$TREE" \
  "$ROOT/tools/frpctl" unset enrollment "$PUBLIC_UNSET_ID" </dev/null \
  >"$WORK/public-unset-purge-no-confirm.out" 2>"$WORK/public-unset-purge-no-confirm.err"; then
  fail "PUBLIC_UNSET_ENROLLMENT_PURGE_REQUIRES_CONFIRMATION"
fi
[[ "$(python3 "$ENROLL" "$PUBLIC_UNSET_ID" --state-only)" == "revoked" ]] \
  || fail "PUBLIC_UNSET_ENROLLMENT_PURGE_NO_CONFIRM_MUTATED"

printf 'y\n' | FRP_CTL_BIN_DIR="$ROOT/tools" FRP_CTL_TEST_ROOT="$TREE" FRP_DEPLOY_TEST_ROOT="$TREE" \
  "$ROOT/tools/frpctl" unset enrollment "$PUBLIC_UNSET_ID" >"$WORK/public-unset-purge.out"
if python3 "$ENROLL" "$PUBLIC_UNSET_ID" --state-only >/dev/null 2>&1; then
  fail "PUBLIC_UNSET_ENROLLMENT_PURGE"
fi
pass "PUBLIC_UNSET_ENROLLMENT_CONFIRMATION"
pass "PUBLIC_UNSET_ENROLLMENT_LIFECYCLE_AUTHORITY"
! grep -Fq "$MANUAL_SECRET" "$WORK/list1.out" || fail "ENROLLMENT_SECRET_NOT_SHOWN"
! grep -Fq "$MANUAL_SECRET" "$WORK/manual-detail.out" || fail "ENROLLMENT_DETAIL_SECRET_NOT_SHOWN"
pass "ENROLLMENT_SECRET_NOT_SHOWN"
grep -qE 'sudo drlink (unset|revoke) enrollment <ID>' "$WORK/list1.out" \
  || fail "SHOW_ENROLLMENTS_REVOKE_GUIDANCE"
! grep -q 'drlink enrollment revoke' "$WORK/list1.out" || fail "SHOW_ENROLLMENTS_OLD_SYNTAX"
! grep -q 'purge enrollment' "$WORK/list1.out" || fail "PUBLIC_PURGE_VOCABULARY"
grep -qE 'sudo drlink (unset|delete) enrollment <ID>|unset removes the retained record' "$WORK/list1.out" \
  || fail "SHOW_ENROLLMENTS_DELETE_GUIDANCE"
pass "SHOW_ENROLLMENTS_REVOKE_GUIDANCE"

# --- Manual completed / expired / revoked states ---
python3 - "$TREE" "$MANUAL_ID" <<'PY'
import json, sys, time
from pathlib import Path
root = Path(sys.argv[1])
eid = sys.argv[2]
path = root / 'var/lib/drlink/enrollments' / (eid + '.json')
rec = json.loads(path.read_text())
rec['used_at'] = '2026-08-30T01:00:00Z'
rec['bound_machine_id'] = 'aabbccddeeff0011'
path.write_text(json.dumps(rec, indent=2) + '\n')
PY
python3 "$ENROLL" >"$WORK/completed.out"
grep -E "^${MANUAL_ID}[[:space:]]+manual" "$WORK/completed.out" | grep -q 'completed' \
  || fail "MANUAL_COMPLETED_STATE"
pass "MANUAL_COMPLETED_STATE"

python3 - "$TREE" <<'PY'
import json, sys, time
from pathlib import Path
root = Path(sys.argv[1])
eid = 'aaaaaaaaaaaaaaaa'
path = root / 'var/lib/drlink/enrollments' / (eid + '.json')
now = int(time.time())
rec = {
  'id': eid,
  'secret': 'deadbeef' * 8,
  'created_at': '2026-08-01T00:00:00Z',
  'expires_at': now - 3600,
  'expires_at_iso': '2026-08-01T01:00:00Z',
  'bound_machine_id': None,
  'used_at': None,
  'label': 'expired-m',
  'note': '',
}
path.write_text(json.dumps(rec, indent=2) + '\n')
PY
python3 "$ENROLL" >"$WORK/expired.out"
grep -E '^aaaaaaaaaaaaaaaa[[:space:]]+manual' "$WORK/expired.out" | grep -q 'expired' \
  || fail "MANUAL_EXPIRED_STATE"
pass "MANUAL_EXPIRED_STATE"
! grep -Fq 'deadbeefdeadbeef' "$WORK/expired.out" || fail "secret in expired list"

python3 - "$TREE" <<'PY'
import json, sys, time
from pathlib import Path
root = Path(sys.argv[1])
eid = 'bbbbbbbbbbbbbbbb'
path = root / 'var/lib/drlink/enrollments' / (eid + '.json')
now = int(time.time())
rec = {
  'id': eid,
  'secret': 'cafebabe' * 8,
  'created_at': '2026-08-30T00:00:00Z',
  'expires_at': now + 600,
  'expires_at_iso': '2026-08-30T01:00:00Z',
  'bound_machine_id': None,
  'used_at': None,
  'revoked_at': '2026-08-30T00:05:00Z',
  'label': 'revoked-m',
  'note': '',
}
path.write_text(json.dumps(rec, indent=2) + '\n')
PY
python3 "$ENROLL" >"$WORK/revoked-m.out"
grep -E '^bbbbbbbbbbbbbbbb[[:space:]]+manual' "$WORK/revoked-m.out" | grep -q 'revoked' \
  || fail "MANUAL_REVOKED_STATE"
pass "MANUAL_REVOKED_STATE"

# --- Zero-touch visible + no duplicate ---
python3 "$CREATE" --one-line --client-name zt-a --note 'zt note' >"$WORK/zt.out"
ZT_ID="$(awk '/^Enrollment ID:/{print $3; exit}' "$WORK/zt.out")"
ZT_SECRET="$(sed -nE 's~^curl -kfsS https://[^/]+/([A-Za-z0-9_-]{8})\|sudo bash$~\1~p' "$WORK/zt.out")"
[[ -n "$ZT_ID" && ${#ZT_ID} -eq 16 ]] || fail "zero-touch tracking id"
python3 - "$ZT_SECRET" "$ZT_ID" "$TREE/var/lib/drlink/bootstrap" <<'PYINDEX'
import hashlib,json,sys,re
from pathlib import Path
locator,tid,root=sys.argv[1:]
assert re.fullmatch(r'[A-Za-z0-9_-]{8}',locator)
digest=hashlib.sha256(locator.encode()).hexdigest()
index=json.loads((Path(root)/'entry-locators'/(digest+'.json')).read_text())
assert index['ticket_id']==tid
assert json.loads((Path(root)/(tid+'.json')).read_text())['entry_locator_hash']==digest
PYINDEX

python3 "$ENROLL" >"$WORK/zt-list.out"
grep -E "^${ZT_ID}[[:space:]]+zero-touch[[:space:]]+zt-a" "$WORK/zt-list.out" | grep -q 'pending' \
  || fail "ZERO_TOUCH_ENROLLMENT_VISIBLE_IN_SHOW / BOOTSTRAP_PENDING_STATE"
pass "ZERO_TOUCH_ENROLLMENT_VISIBLE_IN_SHOW"
pass "BOOTSTRAP_PENDING_STATE"
! grep -Fq "$ZT_SECRET" "$WORK/zt-list.out" || fail "BOOTSTRAP_SECRET_NOT_SHOWN"
pass "BOOTSTRAP_SECRET_NOT_SHOWN"

# Paired enrollment record must not appear as a second row.
PAIR_COUNT="$(grep -cE 'zero-touch|manual' "$WORK/zt-list.out" || true)"
# Count how many times ZT_ID appears as an ID column start
ID_HITS="$(grep -cE "^${ZT_ID}[[:space:]]" "$WORK/zt-list.out" || true)"
[[ "$ID_HITS" -eq 1 ]] || fail "NO_DUPLICATE_LOGICAL_ENROLLMENT id hits=$ID_HITS"
# Enrollment-side paired file exists but must not be listed under its own id.
PAIR_EID="$(python3 - "$TREE" "$ZT_ID" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
tid = sys.argv[2]
rec = json.loads((root / 'var/lib/drlink/bootstrap' / (tid + '.json')).read_text())
print(rec['enrollment_id'])
PY
)"
! grep -E "^${PAIR_EID}[[:space:]]" "$WORK/zt-list.out" || fail "NO_DUPLICATE_LOGICAL_ENROLLMENT paired enrollment listed"
pass "NO_DUPLICATE_LOGICAL_ENROLLMENT"

# --- Bootstrap bound / completed / expired / revoked ---
python3 - "$TREE" "$ZT_ID" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
tid = sys.argv[2]
path = root / 'var/lib/drlink/bootstrap' / (tid + '.json')
rec = json.loads(path.read_text())
rec['bound_machine_id'] = 'machinebound0001'
rec['completed_at'] = None
path.write_text(json.dumps(rec, indent=2) + '\n')
PY
python3 "$ENROLL" >"$WORK/bound.out"
grep -E "^${ZT_ID}[[:space:]]+zero-touch" "$WORK/bound.out" | grep -q 'bound' \
  || fail "BOOTSTRAP_BOUND_STATE"
pass "BOOTSTRAP_BOUND_STATE"

python3 - "$TREE" "$ZT_ID" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
tid = sys.argv[2]
path = root / 'var/lib/drlink/bootstrap' / (tid + '.json')
rec = json.loads(path.read_text())
rec['completed_at'] = '2026-08-30T02:00:00Z'
path.write_text(json.dumps(rec, indent=2) + '\n')
PY
python3 "$ENROLL" >"$WORK/zt-done.out"
grep -E "^${ZT_ID}[[:space:]]+zero-touch" "$WORK/zt-done.out" | grep -q 'completed' \
  || fail "BOOTSTRAP_COMPLETED_STATE"
pass "BOOTSTRAP_COMPLETED_STATE"

python3 - "$TREE" <<'PY'
import json, sys, time
from pathlib import Path
root = Path(sys.argv[1])
tid = 'cccccccccccccccc'
path = root / 'var/lib/drlink/bootstrap' / (tid + '.json')
now = int(time.time())
rec = {
  'schema': 1,
  'id': tid,
  'secret_hash': 'hash-not-a-secret-value-xxxxxxxx',
  'enrollment_id': 'dddddddddddddddd',
  'created_at': '2026-08-01T00:00:00Z',
  'expires_at': now - 120,
  'bound_machine_id': None,
  'completed_at': None,
  'label': 'expired-z',
  'note': '',
  'services': [],
}
path.write_text(json.dumps(rec, indent=2) + '\n')
# paired enrollment (must be omitted from listing as duplicate)
ep = root / 'var/lib/drlink/enrollments' / 'dddddddddddddddd.json'
ep.write_text(json.dumps({
  'id': 'dddddddddddddddd',
  'secret': 'shouldneverappear0000000000000000000000000000000000000000000000',
  'created_at': '2026-08-01T00:00:00Z',
  'expires_at': now - 120,
  'label': 'expired-z',
}, indent=2) + '\n')
PY
python3 "$ENROLL" >"$WORK/zt-exp.out"
grep -E '^cccccccccccccccc[[:space:]]+zero-touch' "$WORK/zt-exp.out" | grep -q 'expired' \
  || fail "BOOTSTRAP_EXPIRED_STATE"
! grep -E '^dddddddddddddddd[[:space:]]' "$WORK/zt-exp.out" || fail "paired expired duplicate"
! grep -Fq 'shouldneverappear' "$WORK/zt-exp.out" || fail "paired secret leaked"
pass "BOOTSTRAP_EXPIRED_STATE"

python3 - "$TREE" <<'PY'
import json, sys, time
from pathlib import Path
root = Path(sys.argv[1])
tid = 'eeeeeeeeeeeeeeee'
path = root / 'var/lib/drlink/bootstrap' / (tid + '.json')
now = int(time.time())
rec = {
  'schema': 1,
  'id': tid,
  'secret_hash': 'another-hash-value-not-secret',
  'enrollment_id': 'ffffffffffffffff',
  'created_at': '2026-08-30T00:00:00Z',
  'expires_at': now + 600,
  'bound_machine_id': None,
  'completed_at': None,
  'revoked_at': '2026-08-30T00:10:00Z',
  'label': 'revoked-z',
  'note': '',
  'services': [],
}
path.write_text(json.dumps(rec, indent=2) + '\n')
PY
python3 "$ENROLL" >"$WORK/zt-rev.out"
grep -E '^eeeeeeeeeeeeeeee[[:space:]]+zero-touch' "$WORK/zt-rev.out" | grep -q 'revoked' \
  || fail "BOOTSTRAP_REVOKED_STATE"
pass "BOOTSTRAP_REVOKED_STATE"

# Live revoke of a fresh pending zero-touch via show-enrollments ID
python3 "$CREATE" --one-line --client-name zt-revokable >"$WORK/zt2.out"
ZT2="$(awk '/^Enrollment ID:/{print $3; exit}' "$WORK/zt2.out")"
python3 "$REVOKE" "$ZT2" >"$WORK/revoke2.out"
python3 "$ENROLL" >"$WORK/after-revoke.out"
grep -E "^${ZT2}[[:space:]]+zero-touch" "$WORK/after-revoke.out" | grep -q 'revoked' \
  || fail "revoke via listing id"

# Live revoke of a fresh manual enrollment
python3 "$CREATE" --client-name manual-rev >"$WORK/manual2.out"
M2="$(awk '/^Enrollment ID:/{print $3; exit}' "$WORK/manual2.out")"
python3 "$REVOKE" "$M2" >"$WORK/revoke-m2.out"
python3 "$ENROLL" >"$WORK/after-mrevoke.out"
grep -E "^${M2}[[:space:]]+manual" "$WORK/after-mrevoke.out" | grep -q 'revoked' \
  || fail "manual revoke via listing id"

echo "SHOW_ENROLLMENTS_UNIFIED=PASS"
echo "ENROLLMENT_LISTING_TESTS=PASS"

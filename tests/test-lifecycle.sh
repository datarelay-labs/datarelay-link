#!/usr/bin/env bash
# P2.9 lifecycle hardening: transactions, idempotency, recovery, failure injection.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
ALLOC_PID=""
# shellcheck source=lib/frp-test-procs.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/frp-test-procs.sh"
frp_test_arm_cleanup

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

files_equal() {
  python3 - "$1" "$2" <<'PY'
import sys
from pathlib import Path
a, b = Path(sys.argv[1]), Path(sys.argv[2])
raise SystemExit(0 if a.is_file() and b.is_file() and a.read_bytes() == b.read_bytes() else 1)
PY
}

chmod +x "$ROOT/tools/frp-client"

make_frpc() {
  local dest="$1"
  mkdir -p "$(dirname "$dest")"
  cat >"$dest" <<'EOF'
#!/bin/sh
if [ "$1" = verify ]; then
  exit 0
fi
exit 0
EOF
  chmod +x "$dest"
}

start_allocator() {
  local cfg="$1"
  python3 "$ROOT/server/frp-port-allocator.py" --config "$cfg" >"$WORKDIR/alloc.log" 2>&1 &
  ALLOC_PID=$!
  local i
  for i in $(seq 1 50); do
    if curl -fsS --cacert "$ALLOC_ROOT/pki/ca.crt" "https://127.0.0.1:${ALLOC_PORT}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  cat "$WORKDIR/alloc.log" >&2 || true
  fail "allocator did not start"
}

write_enrollment() {
  local dir="$1" eid="$2" secret="$3"
  python3 - "$dir" "$eid" "$secret" <<'PY'
import json, sys, time
from pathlib import Path
d, eid, secret = sys.argv[1], sys.argv[2], sys.argv[3]
now = int(time.time())
Path(d).mkdir(parents=True, exist_ok=True)
Path(d, f'{eid}.json').write_text(json.dumps({
    'id': eid,
    'secret': secret,
    'expires_at': now + 600,
    'bound_machine_id': None,
    'used_at': None,
}, indent=2) + '\n')
PY
}

ALLOC_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
ALLOC_ROOT="$WORKDIR/allocator"
mkdir -p "$ALLOC_ROOT/enrollments"
python3 "$ROOT/lib/frp_pki.py" ensure --pki-dir "$ALLOC_ROOT/pki" --public-host 127.0.0.1 >/dev/null
CA_FP="$(python3 "$ROOT/lib/frp_pki.py" fingerprint --cert "$ALLOC_ROOT/pki/ca.crt")"
python3 - "$ALLOC_ROOT" "$ALLOC_PORT" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
port = int(sys.argv[2])
pki = root / 'pki'
(root / 'server_token').write_text('test-enroll-token-do-not-use\n')
(root / 'server_token').chmod(0o600)
(root / 'registry.json').write_text(json.dumps({
    'schema_version': 2, 'reserved': [], 'clients': {},
}, indent=2) + '\n')
(root / 'config.json').write_text(json.dumps({
    'public_host': '203.0.113.10',
    'public_ip': '203.0.113.10',
    'frp_control_public_port': 8443,
    'frp_control_listen_port': 443,
    'port_start': 18400,
    'port_end': 18430,
    'listen_host': '127.0.0.1',
    'listen_port': port,
    'allocator_listen_port': port,
    'allocator_public_port': port,
    'tls_ca_cert': str(pki / 'ca.crt'),
    'tls_server_cert': str(pki / 'server.crt'),
    'tls_server_key': str(pki / 'server.key'),
    'registry_file': str(root / 'registry.json'),
    'enrollments_dir': str(root / 'enrollments'),
    'token_file': str(root / 'server_token'),
    'control_plane_root': str(root),
}, indent=2) + '\n')
PY
start_allocator "$ALLOC_ROOT/config.json"

EID='abcdef0123456789'
SECRET='enroll-secret-abcdef0123456789abcdef0123456789ab'
write_enrollment "$ALLOC_ROOT/enrollments" "$EID" "$SECRET"

TREE="$WORKDIR/client"
mkdir -p "$TREE/etc/frp" "$TREE/usr/local/bin" "$TREE/usr/local/lib/drlink"
make_frpc "$TREE/usr/local/bin/frpc"

export FRP_CLIENT_TEST_ROOT="$TREE"
export FRP_CLIENT_LIB="$ROOT/lib/frp-client-common.sh"
export FRP_SKIP_DOWNLOAD=1
export FRP_SKIP_SYSTEMD=1
export FRP_SKIP_CONNECTIVITY_CHECK=1
export FRP_TEST_HOSTNAME='dp-lifecycle'
export FRP_TEST_MACHINE_ID='aabbccddeeff00112233445566778899'
export FRP_ALLOCATOR_URL="https://127.0.0.1:${ALLOC_PORT}/enroll"
export FRP_ALLOCATOR_CA_SHA256="$CA_FP"
export FRP_ENROLLMENT_CODE="${EID}.${SECRET}"
export FRP_SERVICES_JSON='[{"id":"ssh","name":"SSH","protocol":"tcp","local_ip":"127.0.0.1","local_port":22,"preset":"ssh"}]'
export FRP_CLIENT_SOURCED=1
# shellcheck source=../install-client.sh
. "$ROOT/install-client.sh"
frp_client_main >"$WORKDIR/install.out"

STATE="$TREE/etc/frp/client-state.json"
HOOK="$WORKDIR/hook.log"
: >"$HOOK"
export FRP_CLIENT_HOOK_LOG="$HOOK"

apply_cand() {
  export FRP_CLIENT_CANDIDATE="$1"
  unset FRP_ENROLLMENT_CODE || true
  "$ROOT/tools/frp-client" apply
}

# A background reconciliation pass must exclude even a no-change Apply.
cp "$STATE" "$WORKDIR/worker-lock-candidate.json"
cp "$STATE" "$WORKDIR/worker-lock-before.json"
exec {WORKER_FD}>>"$TREE/etc/frp/client-software-upgrade.lock"
flock -n "$WORKER_FD"
if apply_cand "$WORKDIR/worker-lock-candidate.json" >"$WORKDIR/worker-lock.out" 2>&1; then
  fail "Apply bypassed lifecycle worker lock"
fi
grep -q 'Agent lifecycle reconciliation is running' "$WORKDIR/worker-lock.out" || fail "worker lock guidance"
files_equal "$STATE" "$WORKDIR/worker-lock-before.json" || fail "busy worker changed Agent state"
[[ ! -e "$TREE/etc/frp/apply-pending.json" ]] || fail "busy worker created pending journal"
flock -u "$WORKER_FD"
exec {WORKER_FD}>&-
pass "APPLY_SHARES_LIFECYCLE_WORKER_BARRIER"

# --- add grafana ---
CAND="$WORKDIR/cand-add.json"
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['grafana']={
  'id':'grafana','name':'Grafana','preset':'custom','protocol':'tcp',
  'local_ip':'127.0.0.1','local_port':3000,'enabled':True,
}
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
apply_cand "$CAND" >"$WORKDIR/add.out"
python3 - "$STATE" "$TREE/etc/frp/frpc.toml" "$ALLOC_ROOT/registry.json" <<'PY' || fail "add grafana consistency"
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
toml=Path(sys.argv[2]).read_text()
reg=json.loads(Path(sys.argv[3]).read_text())
assert d['services']['grafana']['remote_port']==18401
assert 'grafana' in toml
mid=d['machine_id']
assert reg['clients'][mid]['services']['grafana']['remote_port']==18401
assert reg['clients'][mid]['services']['ssh']['remote_port']==18400
PY
[[ ! -f "$TREE/etc/frp/apply-pending.json" ]] || fail "pending marker left after success"
pass "add service success is consistent"

# A lost process after durable prepare may retry the same operation only after
# signed proof of the captured prior generation and mutation-time CAS.
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['grafana']['local_port']=3001
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
cp "$ALLOC_ROOT/registry.json" "$WORKDIR/prepared-registry.before"
export FRP_CLIENT_HOOK_AFTER_PREPARE=1
if apply_cand "$CAND" >"$WORKDIR/prepare-interrupt.out" 2>&1; then
  fail "after-prepare interruption unexpectedly succeeded"
fi
unset FRP_CLIENT_HOOK_AFTER_PREPARE
PENDING="$TREE/etc/frp/apply-pending.json"
python3 - "$PENDING" <<'PY' || fail "prepare journal lacks CAS authority"
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
assert d['phase']=='prepare'
assert len(d['operation_id'])==32
assert len(d['prior_authority_sha256'])==64
PY
files_equal "$ALLOC_ROOT/registry.json" "$WORKDIR/prepared-registry.before" || fail "prepare interruption mutated Server"
first_operation="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["operation_id"])' "$PENDING")"
export FRP_CLIENT_HOOK_AFTER_SERVER_MUTATION=1
if "$ROOT/tools/frp-client" apply-pending >"$WORKDIR/prepare-replay-interrupt.out" 2>&1; then
  fail "post-CAS interruption unexpectedly succeeded"
fi
unset FRP_CLIENT_HOOK_AFTER_SERVER_MUTATION
second_operation="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["operation_id"])' "$PENDING")"
[[ "$first_operation" == "$second_operation" ]] || fail "prepare retry changed operation ID"
python3 - "$PENDING" "$ALLOC_ROOT/registry.json" <<'PY' || fail "prior-authority CAS replay did not apply once"
import json,sys
from pathlib import Path
journal,registry=(json.loads(Path(p).read_text()) for p in sys.argv[1:])
assert journal['phase']=='server_mutation'
svc=registry['clients'][journal['original_candidate']['machine_id']]['services']['grafana']
assert svc['local_port']==3001 and svc['remote_port']==18401
PY
"$ROOT/tools/frp-client" apply-pending >"$WORKDIR/prepare-replay-finalize.out"
python3 - "$STATE" "$PENDING" <<'PY' || fail "prepare retry did not finish local commit"
import json,sys
from pathlib import Path
state=json.loads(Path(sys.argv[1]).read_text())
assert state['services']['grafana']['local_port']==3001
assert state['services']['grafana']['remote_port']==18401
assert not Path(sys.argv[2]).exists()
PY
pass "PREPARE_RETRY_REQUIRES_PRIOR_AUTHORITY_CAS_AND_REUSES_OPERATION"

# --- duplicate add retry ---
cp "$STATE" "$CAND"
: >"$HOOK"
apply_cand "$CAND" >"$WORKDIR/dup.out"
grep -q 'No pending changes.' "$WORKDIR/dup.out" || fail "duplicate add should be no-op"
if grep -qx enroll "$HOOK"; then fail "duplicate add contacted allocator"; fi
python3 - "$STATE" "$ALLOC_ROOT/registry.json" <<'PY' || fail "duplicate add ports"
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
reg=json.loads(Path(sys.argv[2]).read_text())
assert d['services']['grafana']['remote_port']==18401
assert len(reg['clients'][d['machine_id']]['services'])==2
PY
pass "duplicate add retry is idempotent"

# --- edit target preserves port ---
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['grafana']['local_port']=3100
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
apply_cand "$CAND" >"$WORKDIR/edit.out"
python3 - "$STATE" <<'PY' || fail "edit port"
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
assert d['services']['grafana']['local_port']==3100
assert d['services']['grafana']['remote_port']==18401
PY
pass "edit target preserves public port"

# --- disable / enable loop ---
for step in disable disable enable enable disable enable; do
  python3 - "$STATE" "$CAND" "$step" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['grafana']['enabled'] = (sys.argv[3] == 'enable')
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
  apply_cand "$CAND" >"$WORKDIR/loop.out" || fail "enable/disable loop $step"
done
python3 - "$STATE" "$TREE/etc/frp/frpc.toml" "$ALLOC_ROOT/registry.json" <<'PY' || fail "loop semantics"
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
toml=Path(sys.argv[2]).read_text()
reg=json.loads(Path(sys.argv[3]).read_text())
assert d['services']['grafana']['enabled'] is True
assert d['services']['grafana']['remote_port']==18401
assert 'grafana' in toml
mid=d['machine_id']
assert reg['clients'][mid]['services']['grafana']['remote_port']==18401
assert sorted(reg['clients'][mid]['services'])==['grafana','ssh']
PY
pass "disable/enable loop reuses the same port"

# --- after-server-mutation failure preserves previous local state ---
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['grafana']['local_ip']='10.10.20.40'
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
cp "$STATE" "$WORKDIR/state.before"
cp "$TREE/etc/frp/frpc.toml" "$WORKDIR/toml.before"
export FRP_CLIENT_HOOK_AFTER_SERVER_MUTATION=1
if apply_cand "$CAND" >"$WORKDIR/after-mut.out" 2>"$WORKDIR/after-mut.err"; then
  fail "after-server-mutation hook should fail apply"
fi
unset FRP_CLIENT_HOOK_AFTER_SERVER_MUTATION
files_equal "$STATE" "$WORKDIR/state.before" || fail "after-mutation changed state"
files_equal "$TREE/etc/frp/frpc.toml" "$WORKDIR/toml.before" || fail "after-mutation changed toml"
grep -q 'FAILURE_CLASS=FAILED_WITH_RESERVATION_PRESERVED' "$WORKDIR/after-mut.out" "$WORKDIR/after-mut.err" \
  || fail "after-mutation class (out=$(tr '\n' '|' <"$WORKDIR/after-mut.out"); err=$(tr '\n' '|' <"$WORKDIR/after-mut.err"))"
python3 - "$ALLOC_ROOT/registry.json" "$STATE" <<'PY' || fail "reservation preserved"
import json,sys
from pathlib import Path
reg=json.loads(Path(sys.argv[1]).read_text())
d=json.loads(Path(sys.argv[2]).read_text())
svc=reg['clients'][d['machine_id']]['services']['grafana']
assert svc['remote_port']==18401
assert svc['local_ip']=='10.10.20.40'
PY
pass "allocator success / local interrupt preserves previous state"

# A locally consistent old candidate is not an authenticated completion.
PENDING="$TREE/etc/frp/apply-pending.json"
cp "$PENDING" "$WORKDIR/pending.before"
# Losing the interactive session must not lose the original intent.
# All ordinary draft edits and discard must refuse while the journal exists.
DRAFT="$TREE/var/lib/drlink/client-draft.json"
mkdir -p "$(dirname "$DRAFT")"
cp "$CAND" "$DRAFT"
cp "$DRAFT" "$WORKDIR/draft.before"
if "$ROOT/tools/frp-client" set-service grafana target-port 4321 >"$WORKDIR/draft-edit.out" 2>&1; then
  fail "pending Apply allowed a draft edit"
fi
files_equal "$DRAFT" "$WORKDIR/draft.before" || fail "pending draft changed"
if "$ROOT/tools/frp-client" discard-pending >"$WORKDIR/draft-discard.out" 2>&1; then
  fail "pending Apply allowed draft discard"
fi
files_equal "$PENDING" "$WORKDIR/pending.before" || fail "draft action changed journal"
FRP_CLIENT_TEST_INPUT=$'7\n8\n' "$ROOT/tools/frp-client" >"$WORKDIR/menu-pending.out" 2>&1
grep -q 'RECOVERY_REQUIRED' "$WORKDIR/menu-pending.out" || fail "interactive discard did not warn"
files_equal "$DRAFT" "$WORKDIR/draft.before" || fail "interactive changed draft"
# Simulate loss of the original draft only in this isolated test.
rm "$DRAFT"
# A damaged embedded candidate must not be accepted or delete the journal.
python3 - "$PENDING" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1]);d=json.loads(p.read_text())
d['original_candidate']['services']['grafana']['local_ip']='10.10.20.254'
p.write_text(json.dumps(d))
PY
cp "$PENDING" "$WORKDIR/damaged-journal.json"
if "$ROOT/tools/frp-client" apply-pending >"$WORKDIR/damaged-recovery.out" 2>&1; then
  fail "damaged embedded candidate accepted"
fi
grep -q 'original candidate digest mismatch' "$WORKDIR/damaged-recovery.out" || fail "damaged candidate guidance"
files_equal "$PENDING" "$WORKDIR/damaged-journal.json" || fail "damaged journal modified"
files_equal "$STATE" "$WORKDIR/state.before" || fail "damaged journal changed local state"
# Restore the deliberately damaged test fixture only.
cp "$WORKDIR/pending.before" "$PENDING"
pass "PENDING_APPLY_PROTECTS_DRAFT_AND_INTERACTIVE_SESSION"
pass "DAMAGED_ORIGINAL_CANDIDATE_REJECTED"
cp "$STATE" "$WORKDIR/unrelated.json"
: >"$HOOK"
if apply_cand "$WORKDIR/unrelated.json" >"$WORKDIR/pending-noop.out" 2>&1; then
  fail "unrelated no-op falsely completed pending Apply"
fi
files_equal "$PENDING" "$WORKDIR/pending.before" || fail "unrelated no-op changed journal"
! grep -qx enroll "$HOOK" || fail "unrelated no-op contacted allocator"
grep -q RECOVERY_REQUIRED "$WORKDIR/pending-noop.out" || fail "pending no-op guidance"
pass "UNRELATED_NOOP_PRESERVES_PENDING_APPLY"
# Legacy Server and signed stale-receipt responses must both fail closed.
# Only the HTTP transport is substituted, not the receipt verifier.
export ROOT
for receipt_case in legacy stale_nonce; do
  if FRP_CLIENT_TOOL_SOURCED=1 bash -c '
    source "$ROOT/tools/frp-client"
    export FRP_CLIENT_OPERATION_ID="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"operation_id\"])" "$(frp_client_pending_path)")"
    mid="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"machine_id\"])" "$1")"
    host="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"hostname\"])" "$1")"
    frp_allocator_curl() {
      [[ " $* " == *"X-Mgmt-Reconcile: 1"* ]] || return 1
      MGMT_MAC_KEY="$(frp_identity_load_mac)" python3 - <<'"'"'PY'"'"'
import hashlib,hmac,json,os,sys
d={"frp_server":"203.0.113.10","frp_server_port":443,"frp_transport":"tcp","registry_service_ids":["ssh","grafana"]}
if os.environ["RECEIPT_CASE"]=="stale_nonce":
    d.update(apply_recovery_verified=True, operation_id=os.environ["FRP_CLIENT_OPERATION_ID"], request_nonce="old-nonce", services=[])
d["response_hmac"]=hmac.new(os.environ["MGMT_MAC_KEY"].encode(),json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode(),hashlib.sha256).hexdigest()
print(json.dumps(d))
PY
    }
    export RECEIPT_CASE="$4"
    frp_enroll_services "$FRP_ALLOCATOR_URL" "" "" "$mid" "$host" "$1" "$2" "$3" identity 1
  ' _ "$CAND" "$WORKDIR/invalid-receipt-allocated.json" "$WORKDIR/invalid-receipt-meta.json" "$receipt_case" >"$WORKDIR/receipt-$receipt_case.out" 2>&1; then
    fail "accepted $receipt_case recovery receipt"
  fi
  grep -q 'did not prove current pending Apply authority' "$WORKDIR/receipt-$receipt_case.out" || fail "missing receipt rejection guidance: $receipt_case"
  [[ ! -e "$WORKDIR/invalid-receipt-allocated.json" && ! -e "$WORKDIR/invalid-receipt-meta.json" ]] || fail "invalid receipt wrote outputs"
  files_equal "$PENDING" "$WORKDIR/pending.before" || fail "invalid receipt changed journal"
done
pass "RECOVERY_REJECTS_OLD_SERVER_AND_STALE_NONCE"
# Simulate an independent, authenticated change to the isolated Server.
# A recovery query must not silently overwrite that later authority.
cp "$CAND" "$WORKDIR/server-conflict.json"
python3 - "$WORKDIR/server-conflict.json" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1]); d=json.loads(p.read_text())
d['services']['grafana']['local_ip']='10.10.20.99'
p.write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
mutate_fixture_server() {
  FRP_CLIENT_TOOL_SOURCED=1 bash -c '
    source "$ROOT/tools/frp-client"
    mid="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"machine_id\"])" "$1")"
    host="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"hostname\"])" "$1")"
    frp_enroll_services "$FRP_ALLOCATOR_URL" "" "" "$mid" "$host" "$1" "$2" "$3" identity
  ' _ "$1" "$WORKDIR/mutate-allocated.json" "$WORKDIR/mutate-meta.json"
}
export ROOT
mutate_fixture_server "$WORKDIR/server-conflict.json"
cp "$ALLOC_ROOT/registry.json" "$WORKDIR/registry-conflict.before"
if apply_cand "$CAND" >"$WORKDIR/server-conflict.out" 2>&1; then
  fail "recovery overwrote independent Server change"
fi
files_equal "$PENDING" "$WORKDIR/pending.before" || fail "conflict changed journal"
files_equal "$ALLOC_ROOT/registry.json" "$WORKDIR/registry-conflict.before" || fail "conflict mutated registry"
files_equal "$STATE" "$WORKDIR/state.before" || fail "conflict changed local state"
grep -q RECOVERY_REQUIRED "$WORKDIR/server-conflict.out" || fail "conflict recovery guidance"
pass "SIGNED_RECOVERY_REJECTS_CHANGED_SERVER_AUTHORITY"
# Only the test fixture's separate authenticated actor restores the original
# intended authority. The product recovery query itself remains read-only.
mutate_fixture_server "$CAND"
cp "$ALLOC_ROOT/registry.json" "$WORKDIR/recovery-registry.before"
# retry the same logical edit — lost-response recovery
unset FRP_CLIENT_HOOK_AFTER_SERVER_MUTATION || true
# Public Apply Pending recovers from the durable original candidate even
# after the original temporary candidate/draft has disappeared.
cp "$CAND" "$WORKDIR/original-candidate.json"
rm "$CAND"
"$ROOT/tools/frp-client" apply-pending >"$WORKDIR/retry.out"
cp "$STATE" "$CAND"
python3 - "$STATE" <<'PY' || fail "retry after lost apply"
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
assert d['services']['grafana']['local_ip']=='10.10.20.40'
assert d['services']['grafana']['remote_port']==18401
PY
files_equal "$ALLOC_ROOT/registry.json" "$WORKDIR/recovery-registry.before" || fail "recovery wrote Server registry"
[[ ! -e "$PENDING" ]] || fail "verified recovery did not clear journal"
pass "lost-response retry commits the same reservation"

# --- state write failure ---
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['grafana']['local_ip']='10.10.20.41'
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
cp "$STATE" "$WORKDIR/state.before"
export FRP_CLIENT_HOOK_STATE_WRITE=1
if apply_cand "$CAND" >"$WORKDIR/state-write.out" 2>"$WORKDIR/state-write.err"; then
  fail "state write failure should fail apply"
fi
unset FRP_CLIENT_HOOK_STATE_WRITE
python3 - "$STATE" <<'PY' || fail "state write left invalid json"
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
assert d['services']['grafana']['local_ip']=='10.10.20.40'
PY
grep -q 'FAILURE_CLASS=LOCAL_STATE_WRITE_FAILED' "$WORKDIR/state-write.out" "$WORKDIR/state-write.err" || fail "state write class"
mode="$(python3 - "$STATE" <<'PY'
import os,stat,sys
print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))
PY
)"
[[ "$mode" == "0o600" ]] || fail "state mode after write fail $mode"
pass "state write failure preserves previous JSON"
# Finish the same failed transaction before starting an unrelated one.
apply_cand "$CAND" >"$WORKDIR/state-write-recover.out"
[[ ! -e "$PENDING" ]] || fail "local commit recovery left journal"
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
assert d['services']['grafana']['local_ip']=='10.10.20.41'
d['services']['grafana']['local_ip']='10.10.20.40'
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
apply_cand "$CAND" >"$WORKDIR/restore-baseline.out"
pass "LOCAL_COMMIT_RECOVERY_REQUIRES_SIGNED_AUTHORITY"

# --- config generation failure ---
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['grafana']['local_ip']='10.10.20.42'
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
cp "$TREE/etc/frp/frpc.toml" "$WORKDIR/toml.before"
export FRP_CLIENT_HOOK_CONFIG_GENERATION=1
export FRP_CLIENT_ENROLL_COUNT_FILE="$WORKDIR/enroll.count"
echo 0 >"$FRP_CLIENT_ENROLL_COUNT_FILE"
if apply_cand "$CAND" >"$WORKDIR/cfg.out" 2>"$WORKDIR/cfg.err"; then
  fail "config generation failure should fail apply"
fi
unset FRP_CLIENT_HOOK_CONFIG_GENERATION
files_equal "$TREE/etc/frp/frpc.toml" "$WORKDIR/toml.before" || fail "config fail rewrote toml"
grep -q 'LOCAL_ROLLBACK=PASS' "$WORKDIR/cfg.out" "$WORKDIR/cfg.err" || fail "config local rollback"
grep -q 'FAILURE_CLASS=CONFIG_GENERATION_FAILED' "$WORKDIR/cfg.out" "$WORKDIR/cfg.err" || fail "config class"
pass "config generation failure rolls back locally"

# --- missing existing FRP token: a successful Server compensation must clear
# the journal and report a failure class (parity with the decrypt-failure path).
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['grafana']['local_ip']='10.10.20.44'
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
cp "$TREE/etc/frp/frpc.toml" "$WORKDIR/toml.with-token"
grep -v '^[[:space:]]*auth\.token' "$WORKDIR/toml.with-token" >"$WORKDIR/toml.no-token" || true
cat "$WORKDIR/toml.no-token" >"$TREE/etc/frp/frpc.toml"
echo 0 >"$FRP_CLIENT_ENROLL_COUNT_FILE"
if apply_cand "$CAND" >"$WORKDIR/notok.out" 2>"$WORKDIR/notok.err"; then
  fail "missing existing token should fail apply"
fi
cat "$WORKDIR/toml.with-token" >"$TREE/etc/frp/frpc.toml"
grep -q 'SERVER_ROLLBACK=PASS' "$WORKDIR/notok.out" "$WORKDIR/notok.err" || fail "missing-token server rollback"
[[ ! -e "$PENDING" ]] || fail "missing-token compensation left a stuck journal"
grep -q 'FAILURE_CLASS=CONFIG_GENERATION_FAILED' "$WORKDIR/notok.out" "$WORKDIR/notok.err" || fail "missing-token class"
pass "missing existing token compensates the Server and clears the journal"

# --- restart failure rollback ---
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['grafana']['local_ip']='10.10.20.43'
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
export FRP_CLIENT_HOOK_RESTART_FAIL=1
echo 0 >"$FRP_CLIENT_ENROLL_COUNT_FILE"
if apply_cand "$CAND" >"$WORKDIR/rst.out" 2>"$WORKDIR/rst.err"; then
  fail "restart failure should fail apply"
fi
unset FRP_CLIENT_HOOK_RESTART_FAIL
grep -q 'LOCAL_ROLLBACK=PASS' "$WORKDIR/rst.out" "$WORKDIR/rst.err" || fail "restart local rollback"
grep -q 'FAILURE_CLASS=FRPC_RESTART_FAILED' "$WORKDIR/rst.out" "$WORKDIR/rst.err" || fail "restart class"
python3 - "$STATE" <<'PY' || fail "restart left new target"
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
assert d['services']['grafana']['local_ip']=='10.10.20.40'
PY
toml_mode="$(python3 - "$TREE/etc/frp/frpc.toml" <<'PY'
import os,stat,sys
print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))
PY
)"
[[ "$toml_mode" == "0o600" ]] || fail "toml mode after rollback $toml_mode"
python3 - "$ALLOC_ROOT/registry.json" "$STATE" <<'PY'
import json,sys
from pathlib import Path
registry, state = (json.loads(Path(p).read_text()) for p in sys.argv[1:])
server = registry['clients'][state['machine_id']]['services']
assert server['grafana']['local_ip'] == state['services']['grafana']['local_ip']
assert server['grafana']['remote_port'] == state['services']['grafana']['remote_port']
PY
pass "frpc restart failure restores prior runtime"
# A failed compensation must never start the old runtime against the
# still-mutated Server. Capture the actual shell activation sequence.
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['grafana']['local_ip']='10.10.20.46'
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
: >"$HOOK"
export FRP_CLIENT_HOOK_RESTART_FAIL=1 FRP_CLIENT_HOOK_COMPENSATE_FAIL=1
echo 0 >"$FRP_CLIENT_ENROLL_COUNT_FILE"
if apply_cand "$CAND" >"$WORKDIR/unsafe-rollback.out" 2>&1; then
  fail "failed rollback compensation returned success"
fi
unset FRP_CLIENT_HOOK_RESTART_FAIL FRP_CLIENT_HOOK_COMPENSATE_FAIL
[[ "$(grep -cx restart "$HOOK")" == 1 ]] || fail "old runtime restarted without Server compensation"
grep -qx stop "$HOOK" || fail "runtime not stopped after failed compensation"
[[ -f "$PENDING" ]] || fail "failed compensation lost journal"
grep -q RECOVERY_REQUIRED "$WORKDIR/unsafe-rollback.out" || fail "missing recovery guidance"
pass "FAILED_COMPENSATION_NEVER_RESTARTS_OLD_RUNTIME"
apply_cand "$CAND" >"$WORKDIR/unsafe-rollback-recover.out"
[[ ! -e "$PENDING" ]] || fail "recovery left journal"
# Return to the baseline only through a separate normal Apply.
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['grafana']['local_ip']='10.10.20.40'
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
apply_cand "$CAND" >"$WORKDIR/rollback-baseline.out"

# --- compensation failure reported ---
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['grafana']['local_ip']='10.10.20.44'
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
export FRP_CLIENT_HOOK_VERIFY_FAIL=1
export FRP_CLIENT_HOOK_COMPENSATE_FAIL=1
echo 0 >"$FRP_CLIENT_ENROLL_COUNT_FILE"
if apply_cand "$CAND" >"$WORKDIR/comp.out" 2>"$WORKDIR/comp.err"; then
  fail "compensation-fail path should fail apply"
fi
unset FRP_CLIENT_HOOK_VERIFY_FAIL FRP_CLIENT_HOOK_COMPENSATE_FAIL
grep -q 'SERVER_ROLLBACK=FAIL' "$WORKDIR/comp.out" "$WORKDIR/comp.err" || fail "compensation failure not reported"
grep -q 'FAILURE_CLASS=RECOVERY_REQUIRED' "$WORKDIR/comp.out" "$WORKDIR/comp.err" || fail "rollback-fail class"
pass "rollback failure is reported"
# The Server still owns the attempted target after failed compensation.
# Recover that exact intent instead of deleting the unresolved journal.
apply_cand "$CAND" >"$WORKDIR/comp-recover.out"
[[ ! -e "$PENDING" ]] || fail "compensation recovery left journal"
pass "FAILED_COMPENSATION_RECOVERED_WITHOUT_REPLAY"

# --- interrupted apply marker ---
python3 - "$TREE/etc/frp/apply-pending.json" <<'PY'
import json,sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps({
  'schema_version':1,
  'operation_id':'deadbeefdeadbeef',
  'phase':'server_mutation',
  'server_mutation':'ok',
  'service_ids':['ssh','grafana'],
  'prior_state_sha256':'abc',
  'candidate_state_sha256':'def',
}, indent=2)+'\n')
PY
"$ROOT/tools/frp-client" status >"$WORKDIR/pending-status.out"
grep -q 'RECOVERY_REQUIRED' "$WORKDIR/pending-status.out" || fail "status pending marker"
cp "$STATE" "$CAND"
cp "$PENDING" "$WORKDIR/legacy.before"
if apply_cand "$CAND" >"$WORKDIR/pending-apply.out" 2>&1; then
  fail "legacy marker without authenticated intent was cleared"
fi
files_equal "$PENDING" "$WORKDIR/legacy.before" || fail "legacy marker changed"
grep -q RECOVERY_REQUIRED "$WORKDIR/pending-apply.out" || fail "legacy recovery guidance"
# Remove only the deliberately fabricated journal inside this isolated test
# fixture, not a real pending operation.
rm "$PENDING"
pass "LEGACY_UNVERIFIED_APPLY_JOURNAL_PRESERVED"

# --- missing access-info ---
rm -f "$TREE/etc/frp/access-info.txt"
: >"$HOOK"
cp "$STATE" "$CAND"
apply_cand "$CAND" >"$WORKDIR/access-miss.out"
[[ -f "$TREE/etc/frp/access-info.txt" ]] || fail "access-info not regenerated"
if grep -qx enroll "$HOOK"; then fail "missing access-info contacted allocator"; fi
pass "missing access-info regenerates locally"

# --- missing frpc.toml from backup token ---
cp "$TREE/etc/frp/frpc.toml" "$WORKDIR/toml.keep"
# force a backup that contains the token
"$ROOT/tools/frp-client" status >/dev/null
python3 - "$TREE" <<'PY'
import shutil, sys
from pathlib import Path
root = Path(sys.argv[1])
backup = root / 'etc/frp/backups/19990101T000000Z'
backup.mkdir(parents=True, exist_ok=True)
for name in ('client-state.json','frpc.toml','access-info.txt'):
    src = root / 'etc/frp' / name
    if src.is_file():
        shutil.copy2(src, backup / name)
PY
rm -f "$TREE/etc/frp/frpc.toml"
: >"$HOOK"
cp "$STATE" "$CAND"
apply_cand "$CAND" >"$WORKDIR/toml-miss.out"
[[ -f "$TREE/etc/frp/frpc.toml" ]] || fail "frpc.toml not regenerated"
if grep -qx enroll "$HOOK"; then fail "missing toml contacted allocator"; fi
if grep -q 'Enrollment Code' "$WORKDIR/toml-miss.out"; then fail "missing toml required enrollment"; fi
grep -q 'grafana' "$TREE/etc/frp/frpc.toml" || fail "regenerated toml missing grafana"
pass "missing frpc.toml regenerates from backup token"

# --- stale local target vs server reservation ---
python3 - "$STATE" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1])
d=json.loads(p.read_text())
d['services']['grafana']['local_ip']='127.0.0.1'
d['services']['grafana']['local_port']=3000
p.write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['grafana']['local_ip']='10.10.20.50'
d['services']['grafana']['local_port']=3200
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
apply_cand "$CAND" >"$WORKDIR/stale.out"
python3 - "$STATE" "$ALLOC_ROOT/registry.json" <<'PY' || fail "stale reconcile"
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
reg=json.loads(Path(sys.argv[2]).read_text())
assert d['services']['grafana']['local_ip']=='10.10.20.50'
assert d['services']['grafana']['local_port']==3200
assert d['services']['grafana']['remote_port']==18401
assert reg['clients'][d['machine_id']]['services']['grafana']['remote_port']==18401
PY
pass "stale client state reconciles without reallocating"

# --- backup retention ---
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['ssh']['name']='SSH-keep'
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
for i in $(seq 1 8); do
  python3 - "$STATE" "$CAND" "$i" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['ssh']['name']='SSH-'+sys.argv[3]
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
  apply_cand "$CAND" >/dev/null
done
backup_n="$(python3 - "$TREE/etc/frp/backups" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
print(sum(1 for p in root.iterdir() if p.is_dir()) if root.is_dir() else 0)
PY
)"
if [[ "$backup_n" -gt 5 ]]; then
  fail "backup retention grew to $backup_n"
fi
pass "backup retention stays at 5"

# --- local-only still skips allocator ---
python3 - "$STATE" "$CAND" <<'PY'
import json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
d['services']['ssh']['name']='ssh-local'
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
: >"$HOOK"
apply_cand "$CAND" >"$WORKDIR/local.out"
if grep -qx enroll "$HOOK"; then fail "local-only contacted allocator"; fi
if grep -qx restart "$HOOK"; then fail "local-only restarted"; fi
pass "local-only metadata still skips allocator"

# --- conditional compensation on signed prior generation ---
# Use an independent authenticated actor and a real isolated HTTPS allocator.
cp "$STATE" "$WORKDIR/cas-prior.json"
python3 - "$STATE" "$WORKDIR/cas-applied.json" "$WORKDIR/cas-later.json" "$WORKDIR/cas-wrong-port.json" <<'PY'
import json, sys
from pathlib import Path
prior = json.loads(Path(sys.argv[1]).read_text())
for path, target in zip(sys.argv[2:4], ('10.10.20.71', '10.10.20.72')):
    d = json.loads(json.dumps(prior))
    d['services']['grafana']['local_ip'] = target
    Path(path).write_text(json.dumps(d))
prior['services']['grafana']['remote_port'] += 1
Path(sys.argv[4]).write_text(json.dumps(prior))
PY
cas_request() {
  FRP_CLIENT_OPERATION_ID=0123456789abcdef0123456789abcdef FRP_CLIENT_TOOL_SOURCED=1 bash -c '
    source "$ROOT/tools/frp-client"
    mid="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"machine_id\"])" "$1")"
    host="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"hostname\"])" "$1")"
    frp_enroll_services "$FRP_ALLOCATOR_URL" "" "" "$mid" "$host" "$1" "$2" "$3" identity "$4" "${5:-}"
  ' _ "$1" "$WORKDIR/cas-allocated.json" "$2" "$3" "${4:-}"
}
cas_request "$WORKDIR/cas-applied.json" "$WORKDIR/cas-receipt.json" 0
cp "$ALLOC_ROOT/registry.json" "$WORKDIR/cas-before.json"
if cas_request "$WORKDIR/cas-wrong-port.json" "$WORKDIR/cas-out.json" 2 "$WORKDIR/cas-receipt.json" >"$WORKDIR/cas-port.out" 2>&1; then
  fail "compensation accepted changed reservation"
fi
files_equal "$ALLOC_ROOT/registry.json" "$WORKDIR/cas-before.json" || fail "wrong reservation mutated registry"
pass "COMPENSATION_REJECTS_CHANGED_RESERVATION"
cas_request "$WORKDIR/cas-later.json" "$WORKDIR/cas-later-receipt.json" 0
cp "$ALLOC_ROOT/registry.json" "$WORKDIR/cas-before.json"
if cas_request "$WORKDIR/cas-prior.json" "$WORKDIR/cas-out.json" 2 "$WORKDIR/cas-receipt.json" >"$WORKDIR/cas-drift.out" 2>&1; then
  fail "compensation overwrote later Server generation"
fi
files_equal "$ALLOC_ROOT/registry.json" "$WORKDIR/cas-before.json" || fail "stale compensation mutated registry"
grep -q 'authority changed' "$WORKDIR/cas-drift.out" || fail "missing conditional compensation guidance"
pass "COMPENSATION_REJECTS_LATER_SERVER_GENERATION"
printf '{}\n' >"$WORKDIR/cas-old-server.json"
: >"$HOOK"
if cas_request "$WORKDIR/cas-prior.json" "$WORKDIR/cas-out.json" 2 "$WORKDIR/cas-old-server.json" >"$WORKDIR/cas-old.out" 2>&1; then
  fail "compensation accepted missing capability"
fi
files_equal "$ALLOC_ROOT/registry.json" "$WORKDIR/cas-before.json" || fail "unverified compensation mutated registry"
grep -q 'capability unverified' "$WORKDIR/cas-old.out" || fail "missing capability guidance"
pass "COMPENSATION_REQUIRES_AUTHENTICATED_CAPABILITY"
cas_request "$WORKDIR/cas-prior.json" "$WORKDIR/cas-out.json" 2 "$WORKDIR/cas-later-receipt.json"
python3 - "$ALLOC_ROOT/registry.json" "$WORKDIR/cas-prior.json" <<'PY'
import json,sys
from pathlib import Path
reg, prior = (json.loads(Path(p).read_text()) for p in sys.argv[1:])
for sid, svc in prior['services'].items():
    if svc.get('enabled', True) is not False:
        actual = reg['clients'][prior['machine_id']]['services'][sid]
        assert actual['local_ip'] == svc['local_ip'] and actual['remote_port'] == svc['remote_port']
PY
pass "CONDITIONAL_COMPENSATION_RESTORES_EXACT_RESERVATIONS"

# Drift after the first signed recovery receipt, before final activation
# confirmation. The independent test actor changes Server authority at the
# deterministic proxy-wait boundary, not through the recovery request.
cp "$STATE" "$WORKDIR/drift-prior.json"
python3 - "$STATE" "$WORKDIR/drift-candidate.json" "$WORKDIR/drift-later.json" <<'PY'
import json,sys
from pathlib import Path
prior=json.loads(Path(sys.argv[1]).read_text())
for path, target in zip(sys.argv[2:], ('10.10.20.81', '10.10.20.82')):
    d=json.loads(json.dumps(prior))
    d['services']['grafana']['local_ip']=target
    Path(path).write_text(json.dumps(d, indent=2, sort_keys=True)+'\n')
PY
export FRP_CLIENT_HOOK_AFTER_SERVER_MUTATION=1
if apply_cand "$WORKDIR/drift-candidate.json" >"$WORKDIR/drift-interrupt.out" 2>&1; then
  fail "drift setup interruption unexpectedly succeeded"
fi
unset FRP_CLIENT_HOOK_AFTER_SERVER_MUTATION
: >"$HOOK"
if FRP_CLIENT_TOOL_SOURCED=1 bash -c '
  source "$ROOT/tools/frp-client"
  CANDIDATE_FILE="$1"
  export FRP_CLIENT_CANDIDATE="$1"
  frp_load_client_state "$(frp_client_state_path)"
  frp_acquire_client_lock
  trap frp_release_client_lock EXIT
  # Bind independent actor inputs before frp_client_wait_proxies is invoked.
  drift_candidate="$2"; drift_allocated="$3"; drift_meta="$4"
  frp_client_wait_proxies() {
    FRP_CLIENT_OPERATION_ID=9876543210abcdef9876543210abcdef frp_enroll_services \
      "$FRP_ALLOCATOR_URL" "" "" "$machine_id" "$hostname_value" \
      "$drift_candidate" "$drift_allocated" "$drift_meta" identity
  }
  frp_apply_candidate
' _ "$WORKDIR/drift-candidate.json" "$WORKDIR/drift-later.json" "$WORKDIR/drift-allocated.json" "$WORKDIR/drift-meta.json" >"$WORKDIR/drift-recover.out" 2>&1; then
  fail "recovered activation accepted changed Server binding"
fi
grep -q 'Server authority changed during recovered activation' "$WORKDIR/drift-recover.out" || { cat "$WORKDIR/drift-recover.out"; fail "drift recovery guidance"; }
grep -qx stop "$HOOK" || fail "drift recovery did not stop runtime"
[[ -f "$PENDING" ]] || fail "drift recovery discarded journal"
python3 - "$ALLOC_ROOT/registry.json" "$STATE" <<'PY'
import json,sys
from pathlib import Path
reg,state=(json.loads(Path(p).read_text()) for p in sys.argv[1:])
assert reg['clients'][state['machine_id']]['services']['grafana']['local_ip']=='10.10.20.82'
assert state['services']['grafana']['local_ip']=='10.10.20.81'
PY
pass "RECOVERY_DETECTS_DRIFT_DURING_ACTIVATION"
# Only a separate authenticated test actor restores matching authority.
mutate_fixture_server "$WORKDIR/drift-candidate.json"
"$ROOT/tools/frp-client" apply-pending >"$WORKDIR/drift-resolved.out"
[[ ! -e "$PENDING" ]] || fail "resolved drift retained journal"
pass "DRIFT_RECOVERY_RESUMES_FROM_ORIGINAL_JOURNAL"
echo
echo "LIFECYCLE_TEST=PASS"

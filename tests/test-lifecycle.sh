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
TOML="$TREE/etc/frp/frpc.toml"
PENDING="$TREE/etc/frp/apply-pending.json"
REGISTRY="$ALLOC_ROOT/registry.json"
CAND="$WORKDIR/candidate.json"
HOOK="$WORKDIR/hook.log"
: >"$HOOK"
export FRP_CLIENT_HOOK_LOG="$HOOK" ROOT
unset FRP_ENROLLMENT_CODE FRP_SERVICES_JSON

# --- frp-client is no second CLI for Remote Services -----------------------
before="$(sha256sum "$STATE" "$TOML" "$REGISTRY")"
for command in '' status list sync reconcile apply add-service set-service enable-service disable-service discard-pending; do
  rc=0
  FRP_CLIENT_TEST_INPUT=$'1\n1\n\n\n\n6\nY\n8\n' "$ROOT/tools/frp-client" ${command:+"$command"} >"$WORKDIR/gone.out" 2>&1 || rc=$?
  [[ "$rc" == "$([[ -z "$command" ]] && echo 0 || echo 2)" ]] || fail "frp-client '$command' ended with $rc"
  grep -q 'sudo drlink' "$WORKDIR/gone.out" || fail "frp-client '$command' does not name the CLI"
  [[ "$(sha256sum "$STATE" "$TOML" "$REGISTRY")" == "$before" && ! -e "$PENDING" ]] || fail "frp-client '$command' changed something"
done
"$ROOT/tools/frp-client" apply-pending | grep -q 'No interrupted change' || fail "apply-pending without a journal"
pass "NO_SECOND_CLI_FOR_REMOTE_SERVICES"

# --- an Apply that an earlier release began --------------------------------
mutate_fixture_server() {
  # The Server accepts the candidate, as it did for the earlier release.
  FRP_CLIENT_TOOL_SOURCED=1 bash -c '
    source "$ROOT/tools/frp-client"
    mid="$(frp_client_state_value "$1" machine_id)"
    host="$(frp_client_state_value "$1" hostname)"
    frp_enroll_services "$FRP_ALLOCATOR_URL" "" "" "$mid" "$host" "$1" "$2" "$3" identity
  ' _ "$1" "$WORKDIR/mutate-allocated.json" "$WORKDIR/mutate-meta.json"
}

candidate() {
  # candidate FILE LOCAL_IP: the state with grafana at that target
  python3 - "$STATE" "$1" "$2" <<'PY'
import json, sys
from pathlib import Path
d = json.loads(Path(sys.argv[1]).read_text())
item = d['services'].setdefault('grafana', {
    'id': 'grafana', 'name': 'Grafana', 'preset': 'custom', 'protocol': 'tcp', 'local_port': 3000, 'enabled': True})
item['local_ip'] = sys.argv[3]
Path(sys.argv[2]).write_text(json.dumps(d, indent=2, sort_keys=True) + '\n')
PY
}

begin_apply() {
  # begin_apply LOCAL_IP prepare|lost|server_mutation: the journal of the
  # earlier release, cut off before the Server changed, before its answer
  # arrived, or before the local files were written.
  candidate "$CAND" "$1"
  python3 - "$STATE" "$CAND" "$REGISTRY" "$PENDING" <<'PY'
import hashlib, json, os, sys
from pathlib import Path
state, cand, registry, dest = map(Path, sys.argv[1:])
def compact(value, **kw):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), **kw).encode()
sha = lambda raw: hashlib.sha256(raw).hexdigest()
original, now = json.loads(cand.read_text()), json.loads(state.read_text())
intent = json.loads(cand.read_text())
for key in ('frp_server', 'frp_server_port', 'frp_transport', 'public_hostname'):
    intent.pop(key, None)
for rec in intent['services'].values():
    rec.pop('remote_port', None)
held = json.loads(registry.read_text())['clients'][now['machine_id']]['services']
dest.write_text(json.dumps({
    'schema_version': 1, 'operation_id': os.urandom(16).hex(), 'phase': 'prepare', 'server_mutation': 'pending',
    'started_at': '2026-01-01T00:00:00Z', 'service_ids': sorted(original['services']),
    'expected_ports': {k: v['remote_port'] for k, v in now['services'].items()},
    'prior_state_sha256': sha(state.read_bytes()), 'candidate_state_sha256': sha(cand.read_bytes()),
    'intent_sha256': sha(compact(intent)), 'prior_authority_sha256': sha(compact(held, ensure_ascii=False)),
    'original_candidate': original, 'original_candidate_sha256': sha(compact(original))}, indent=2, sort_keys=True) + '\n')
dest.chmod(0o600)
PY
  [[ "$2" != prepare ]] || return 0
  FRP_CLIENT_OPERATION_ID="$(journal operation_id)" mutate_fixture_server "$CAND"
  [[ "$2" == server_mutation ]] || return 0
  python3 - "$PENDING" "$REGISTRY" <<'PY'
import json, sys
from pathlib import Path
p, reg = Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text())
d = json.loads(p.read_text())
held = reg['clients'][d['original_candidate']['machine_id']]['services']
d.update(phase='server_mutation', server_mutation='ok', expected_ports={k: v['remote_port'] for k, v in held.items()})
p.write_text(json.dumps(d, indent=2, sort_keys=True) + '\n')
PY
}
journal() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$PENDING" "$1"; }

recovers() {
  # recovers LOCAL_IP NAME: completed, with one port per service everywhere
  "$ROOT/tools/frp-client" apply-pending >"$WORKDIR/recover.out" 2>&1 || { cat "$WORKDIR/recover.out" >&2; fail "$2 was not completed"; }
  python3 - "$STATE" "$TOML" "$REGISTRY" "$1" <<'PY' || fail "$2: local and Server state differ"
import json, sys
from pathlib import Path
state, toml, reg = json.loads(Path(sys.argv[1]).read_text()), Path(sys.argv[2]).read_text(), json.loads(Path(sys.argv[3]).read_text())
held = reg['clients'][state['machine_id']]['services']
for sid, port in (('ssh', 18400), ('grafana', 18401)):
    assert state['services'][sid]['remote_port'] == held[sid]['remote_port'] == port
    assert 'remotePort = %d\n' % port in toml
assert state['services']['grafana']['local_ip'] == held['grafana']['local_ip'] == sys.argv[4]
assert 'localIP = "%s"' % sys.argv[4] in toml
PY
  [[ ! -e "$PENDING" ]] || fail "$2: the journal is still there"
}
refuses() {
  # refuses TEXT NAME: RECOVERY_REQUIRED, and the journal stays as it was
  local kept
  kept="$(sha256sum "$PENDING")"
  if "$ROOT/tools/frp-client" apply-pending >"$WORKDIR/refuse.out" 2>&1; then fail "$2 was accepted"; fi
  grep -q "$1" "$WORKDIR/refuse.out" || { cat "$WORKDIR/refuse.out" >&2; fail "$2: no reason"; }
  [[ "$(sha256sum "$PENDING")" == "$kept" ]] || fail "$2: the journal changed"
}

# The reconciliation worker and the recovery exclude each other.
begin_apply 10.10.20.1 prepare
exec {WORKER_FD}>>"$TREE/etc/frp/client-software-upgrade.lock"
flock -n "$WORKER_FD"
refuses 'reconciliation is running' "recovery beside the lifecycle worker"
flock -u "$WORKER_FD"
exec {WORKER_FD}>&-
pass "APPLY_SHARES_LIFECYCLE_WORKER_BARRIER"

# Cut off before the Server changed: the same operation runs once, against the
# generation that was reviewed.
first_operation="$(journal operation_id)"
if FRP_CLIENT_HOOK_AFTER_SERVER_MUTATION=1 "$ROOT/tools/frp-client" apply-pending >"$WORKDIR/interrupt.out" 2>&1; then
  fail "the interruption after the Server change went unnoticed"
fi
[[ "$(journal operation_id) $(journal phase)" == "$first_operation server_mutation" ]] || fail "the retry is another operation"
[[ "$(sha256sum "$STATE" "$TOML" | sort)" == "$(sort <<<"$(head -n 2 <<<"$before")")" ]] || fail "local files changed too early"
recovers 10.10.20.1 "an Apply cut off before the Server changed"
pass "PREPARE_RETRY_REQUIRES_PRIOR_AUTHORITY_CAS_AND_REUSES_OPERATION"

# The answer was lost: nothing is sent again.
begin_apply 10.10.20.2 lost
cp "$REGISTRY" "$WORKDIR/registry.before"
recovers 10.10.20.2 "an Apply whose answer was lost"
files_equal "$REGISTRY" "$WORKDIR/registry.before" || fail "a read-only recovery wrote the Server registry"
pass "LOST_RESPONSE_RETRY_COMMITS_THE_SAME_RESERVATION"

begin_apply 10.10.20.3 server_mutation
cp "$PENDING" "$WORKDIR/journal.good"
python3 - "$PENDING" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1]); d = json.loads(p.read_text())
d['original_candidate']['services']['grafana']['local_ip'] = '10.10.20.254'
p.write_text(json.dumps(d))
PY
refuses 'original candidate digest mismatch' "a damaged journal"
cp "$WORKDIR/journal.good" "$PENDING"
pass "DAMAGED_ORIGINAL_CANDIDATE_REJECTED"

# Only the HTTP transport is substituted, not the receipt verifier.
for receipt_case in legacy stale_nonce; do
  if RECEIPT_CASE="$receipt_case" FRP_CLIENT_TOOL_SOURCED=1 bash -c '
    source "$ROOT/tools/frp-client"
    export FRP_CLIENT_OPERATION_ID="$(frp_client_state_value "$(frp_client_pending_path)" operation_id)"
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
    frp_enroll_services "$FRP_ALLOCATOR_URL" "" "" "$(frp_client_state_value "$1" machine_id)" host "$1" "$2" "$3" identity 1
  ' _ "$CAND" "$WORKDIR/invalid-allocated.json" "$WORKDIR/invalid-meta.json" >"$WORKDIR/receipt.out" 2>&1; then
    fail "accepted $receipt_case recovery receipt"
  fi
  grep -q 'did not prove current pending Apply authority' "$WORKDIR/receipt.out" || fail "missing receipt rejection guidance: $receipt_case"
  [[ ! -e "$WORKDIR/invalid-allocated.json" && ! -e "$WORKDIR/invalid-meta.json" ]] || fail "invalid receipt wrote outputs"
done
pass "RECOVERY_REJECTS_OLD_SERVER_AND_STALE_NONCE"

# Somebody else changed the Server meanwhile: never overwritten.
candidate "$WORKDIR/conflict.json" 10.10.20.99
mutate_fixture_server "$WORKDIR/conflict.json"
cp "$REGISTRY" "$WORKDIR/registry.before"
cp "$STATE" "$WORKDIR/state.before"
refuses RECOVERY_REQUIRED "a later change of the Server"
files_equal "$REGISTRY" "$WORKDIR/registry.before" || fail "the recovery overwrote a later Server change"
files_equal "$STATE" "$WORKDIR/state.before" || fail "the conflict changed the local state"
mutate_fixture_server "$CAND"
recovers 10.10.20.3 "an Apply after the conflict was settled"
pass "SIGNED_RECOVERY_REJECTS_CHANGED_SERVER_AUTHORITY"

# The last local step fails, or the Agent does not start: run again.
for hook in STATE_WRITE RESTART_FAIL PROXY_FAIL; do
  begin_apply "10.10.20.$((40 + ${#hook}))" server_mutation
  : >"$HOOK"
  if env "FRP_CLIENT_HOOK_$hook=1" "$ROOT/tools/frp-client" apply-pending >"$WORKDIR/fail.out" 2>&1; then fail "$hook went unnoticed"; fi
  grep -q 'FAILURE_CLASS=RECOVERY_REQUIRED' "$WORKDIR/fail.out" || fail "$hook: failure class"
  [[ "$(journal phase)" == local_commit ]] || fail "$hook: the journal is not at the local step"
  python3 -m json.tool "$STATE" >/dev/null || fail "$hook left an unreadable state"
  [[ "$(stat -c %a "$STATE")" == 600 ]] || fail "$hook: mode of the state"
  [[ "$hook" == STATE_WRITE ]] || grep -qx stop "$HOOK" || fail "$hook: the Agent was not stopped"
  recovers "10.10.20.$((40 + ${#hook}))" "the retry after $hook"
done
pass "LOCAL_COMMIT_RECOVERY_REQUIRES_SIGNED_AUTHORITY"

# A paused Agent stays closed, and the proxy of the customer stays the way out,
# also while the file is prepared in another directory.
printf '%s\n' '{"version":1,"url":"http://proxy.example.test:3128"}' >"$TREE/etc/frp/agent-proxy.json"
chmod 600 "$TREE/etc/frp/agent-proxy.json"
"$ROOT/tools/frp-client" pause >/dev/null
begin_apply 10.10.20.60 server_mutation
: >"$HOOK"
recovers 10.10.20.60 "an Apply of a paused Agent"
grep -q 'transport.proxyURL = "http://proxy.example.test:3128"' "$TOML" || fail "the recovery dropped the customer proxy"
! grep -qx restart "$HOOK" || fail "the recovery started a paused Agent"
grep -q 'system resume' "$WORKDIR/recover.out" || fail "the paused Agent is not mentioned"
grep -q paused "$TREE/var/lib/drlink/agent-lifecycle.json" || fail "the pause was lost"
"$ROOT/tools/frp-client" resume >/dev/null
grep -qx restart "$HOOK" || fail "resume did not start the Agent"
rm "$TREE/etc/frp/agent-proxy.json"
pass "RECOVERY_KEEPS_PAUSE_AND_CUSTOMER_PROXY"

# The approval of AI commands is what this Host holds now, not what the journal copied.
begin_apply 10.10.20.61 server_mutation
python3 - "$STATE" "$PENDING" <<'PY'
import hashlib, json, sys
from pathlib import Path
state, pending = map(Path, sys.argv[1:])
d = json.loads(state.read_text()); d['execution_identity'] = {'account': 'approved-now'}
state.write_text(json.dumps(d, indent=2, sort_keys=True) + '\n')
j = json.loads(pending.read_text()); j['prior_state_sha256'] = hashlib.sha256(state.read_bytes()).hexdigest()
pending.write_text(json.dumps(j, indent=2, sort_keys=True) + '\n')
PY
"$ROOT/tools/frp-client" apply-pending >"$WORKDIR/approval.out" 2>&1 || fail "recovery with a newer approval: $(cat "$WORKDIR/approval.out")"
python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["execution_identity"]=={"account":"approved-now"}' "$STATE" \
  || fail "the recovery changed the execution approval"
pass "RECOVERY_KEEPS_EXECUTION_APPROVAL"

# A journal without its original candidate proves nothing.
python3 - "$PENDING" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
p.write_text(json.dumps({'schema_version': 1, 'operation_id': 'deadbeefdeadbeef', 'phase': 'server_mutation',
                         'server_mutation': 'ok', 'service_ids': ['ssh', 'grafana'], 'prior_state_sha256': 'abc',
                         'candidate_state_sha256': 'def'}, indent=2) + '\n')
p.chmod(0o600)
PY
refuses RECOVERY_REQUIRED "a journal without intent"
rm "$PENDING"
pass "LEGACY_UNVERIFIED_APPLY_JOURNAL_PRESERVED"

for day in 1 2 3 4 5 6 7; do mkdir -p "$TREE/etc/frp/backups/2020010${day}T000000Z"; done
begin_apply 10.10.20.62 server_mutation

# Drift after the first signed receipt, before the final confirmation. The
# independent actor changes the Server while the Agent starts.
candidate "$WORKDIR/drift-later.json" 10.10.20.82
: >"$HOOK"
if FRP_CLIENT_TOOL_SOURCED=1 bash -c '
  source "$ROOT/tools/frp-client"
  drift_candidate="$1"; drift_allocated="$2"; drift_meta="$3"
  frp_client_wait_proxies() {
    FRP_CLIENT_OPERATION_ID=9876543210abcdef9876543210abcdef frp_enroll_services \
      "$FRP_ALLOCATOR_URL" "" "" "$machine_id" "$hostname_value" \
      "$drift_candidate" "$drift_allocated" "$drift_meta" identity
  }
  frp_client_apply_pending
' _ "$WORKDIR/drift-later.json" "$WORKDIR/drift-allocated.json" "$WORKDIR/drift-meta.json" >"$WORKDIR/drift.out" 2>&1; then
  fail "recovered activation accepted changed Server binding"
fi
grep -q 'the Server changed what it holds' "$WORKDIR/drift.out" || { cat "$WORKDIR/drift.out" >&2; fail "drift recovery guidance"; }
grep -qx stop "$HOOK" || fail "drift recovery did not stop runtime"
[[ -f "$PENDING" ]] || fail "drift recovery discarded journal"
pass "RECOVERY_DETECTS_DRIFT_DURING_ACTIVATION"
mutate_fixture_server "$CAND"
recovers 10.10.20.62 "the Apply after the drift was settled"
pass "DRIFT_RECOVERY_RESUMES_FROM_ORIGINAL_JOURNAL"
[[ "$(ls "$TREE/etc/frp/backups" | wc -l)" == 5 ]] || fail "backups are not bounded"
pass "BACKUP_RETENTION_STAYS_AT_5"
echo
echo "LIFECYCLE_TEST=PASS"

#!/usr/bin/env bash
# Finding A - Zero-Touch lost-response recovery.
#
# If the HTTPS response from /bootstrap/entry/redeem or /enroll is lost, or the
# client crashes after the allocator commits but before local state
# (client-state.json + frpc.toml + management identity) is written, the
# client must be able to resume from a local crash-safe pending-enrollment
# transaction (lib/frp-client-common.sh: frp_pending_enroll_write/_load/
# _clear) instead of losing the Enrollment Secret and requiring a fresh
# Enrollment Code. A used Bootstrap Ticket must never be redeemed again;
# resume relies on the allocator's existing idempotent replay of a used
# Enrollment Code (server/frp-port-allocator.py
# _used_enrollment_idempotent_replay).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
ALLOC_PID=""
# shellcheck source=lib/frp-test-procs.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/frp-test-procs.sh"
frp_test_arm_cleanup

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

extract_bootstrap_ticket() {
  python3 "$ROOT/tests/lib/resolve-short-bootstrap-ticket.py" "$1" "$LIVE_TREE"
}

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

ALLOC_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
ALLOC_ROOT="$WORKDIR/allocator"
LIVE_TREE="$WORKDIR/live-server"
mkdir -p "$LIVE_TREE/etc/drlink" "$LIVE_TREE/var/lib/drlink/enrollments" \
  "$LIVE_TREE/var/lib/drlink/bootstrap" "$LIVE_TREE/etc/frp"
python3 "$ROOT/lib/frp_pki.py" ensure --pki-dir "$ALLOC_ROOT/pki" --public-host 127.0.0.1 >/dev/null
CA_FP="$(python3 "$ROOT/lib/frp_pki.py" fingerprint --cert "$ALLOC_ROOT/pki/ca.crt")"
python3 - "$ALLOC_ROOT" "$ALLOC_PORT" "$LIVE_TREE" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
port = int(sys.argv[2])
live_tree = Path(sys.argv[3])
pki = root / 'pki'
(root / 'server_token').write_text('test-enroll-token-do-not-use\n')
(root / 'server_token').chmod(0o600)
(live_tree / 'var/lib/drlink/registry.json').write_text(json.dumps({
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
    'registry_file': str(live_tree / 'var/lib/drlink/registry.json'),
    'enrollments_dir': str(live_tree / 'var/lib/drlink/enrollments'),
    # The product rejects symlinked secret directories. Share the exact
    # isolated directory with the test Server instead of aliasing it.
    'bootstrap_dir': str(live_tree / 'var/lib/drlink/bootstrap'),
    'token_file': str(root / 'server_token'),
    'control_plane_root': str(root),
    'client_installer_url': 'https://raw.githubusercontent.com/datarelay-labs/datarelay-link/main/dist/bootstrap-client.sh',
    'allocator_public_url': 'https://127.0.0.1:%s/enroll' % port,
}, indent=2) + '\n')
PY
start_allocator "$ALLOC_ROOT/config.json"

# Enrollment recovery should exercise successful pre-redeem SSH port readiness
# without requiring root, a local sshd, or an actual login account. The
# product preflight checks TCP connectability only; this loopback fixture
# provides that one precondition on a private ephemeral port.
SSH_PROBE_FILE="$WORKDIR/ssh-ready-port"
python3 -u - "$SSH_PROBE_FILE" <<'PY_SSH_PROBE' >"$WORKDIR/ssh-probe.log" 2>&1 &
import socket, sys
from pathlib import Path
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.bind(('127.0.0.1', 0))
    listener.listen(32)
    Path(sys.argv[1]).write_text(str(listener.getsockname()[1]))
    while True:
        client, _ = listener.accept()
        client.close()
PY_SSH_PROBE
LISTEN_PID=$!
for attempt in $(seq 1 40); do
  [[ -s "$SSH_PROBE_FILE" ]] && break
  kill -0 "$LISTEN_PID" 2>/dev/null || fail "SSH TCP preflight fixture exited"
  sleep 0.1
done
[[ -s "$SSH_PROBE_FILE" ]] || fail "SSH TCP preflight fixture did not start"
SSH_PROBE_PORT="$(cat "$SSH_PROBE_FILE")"

# Server-side tree used only by frp-create-client to mint tickets.
cp -a "$ALLOC_ROOT/pki" "$LIVE_TREE/etc/drlink/pki"
python3 - "$LIVE_TREE" "$ALLOC_PORT" <<'PY'
import json, sys
from pathlib import Path
tree = Path(sys.argv[1])
port = int(sys.argv[2])
(tree / 'etc/drlink/config.json').write_text(json.dumps({
    'public_host': '203.0.113.10',
    'public_ip': '203.0.113.10',
    'frp_control_public_port': 8443,
    'frp_control_listen_port': 443,
    'allocator_public_url': 'https://127.0.0.1:%s/enroll' % port,
    'tls_ca_cert': '/etc/drlink/pki/ca.crt',
    'tls_server_cert': '/etc/drlink/pki/server.crt',
    'tls_server_key': '/etc/drlink/pki/server.key',
    'client_installer_url': 'https://raw.githubusercontent.com/datarelay-labs/datarelay-link/main/dist/bootstrap-client.sh',
    'enrollments_dir': '/var/lib/drlink/enrollments',
    'bootstrap_dir': str(tree / 'var/lib/drlink/bootstrap'),
    'registry_file': '/var/lib/drlink/registry.json',
    'token_file': '/etc/frp/server_token',
    'control_plane_root': str(tree),
}, indent=2) + '\n')
PY
ln -sfn "$ALLOC_ROOT/server_token" "$LIVE_TREE/etc/frp/server_token"

issue_ticket() {
  local note="$1"
  for state_dir in "$LIVE_TREE/var/lib/drlink/enrollments" "$LIVE_TREE/var/lib/drlink/bootstrap"; do
    [[ -d "$state_dir" && ! -L "$state_dir" ]] || fail "protected test state directory is not a real directory"
  done
  FRP_DEPLOY_TEST_ROOT="$LIVE_TREE" python3 "$ROOT/tools/frp-create-client" \
    --one-line --ssh --ssh-port "$SSH_PROBE_PORT" --note "$note"
}

run_client() {
  # run_client TREE TICKET MACHINE_ID OUT [EXTRA_ENV...]
  local tree="$1" ticket="$2" machine="$3" out="$4"
  shift 4
  mkdir -p "$tree/etc/frp" "$tree/usr/local/bin" "$tree/usr/local/lib/drlink"
  make_frpc "$tree/usr/local/bin/frpc"
  (
    export FRP_CLIENT_TEST_ROOT="$tree"
    export FRP_CLIENT_LIB="$ROOT/lib/frp-client-common.sh"
    export FRP_SKIP_DOWNLOAD=1
    export FRP_SKIP_SYSTEMD=1
    export FRP_TEST_HOSTNAME="pending-recovery"
    export FRP_TEST_MACHINE_ID="$machine"
    export FRP_ALLOCATOR_URL="https://127.0.0.1:${ALLOC_PORT}/enroll"
    export FRP_ALLOCATOR_CA_SHA256="$CA_FP"
    export FRP_CLIENT_SOURCED=1
    export FRP_CLIENT_HOOK_LOG="${out}.hook"
    : >"$FRP_CLIENT_HOOK_LOG"
    if [[ -n "$ticket" ]]; then
      export FRP_BOOTSTRAP_LOCATOR="$ticket"
      export FRP_ZERO_TOUCH=1
      # Enrollment recovery does not depend on a local SSH login account.
      export FRP_SSH_PORT="$SSH_PROBE_PORT"
    else
      unset FRP_BOOTSTRAP_LOCATOR FRP_ZERO_TOUCH FRP_SSH_PORT 2>/dev/null || true
    fi
    for kv in "$@"; do
      export "$kv"
    done
    # shellcheck source=../install-client.sh
    . "$ROOT/install-client.sh"
    set +e
    frp_client_main >"$out" 2>"${out%.out}.err" </dev/null
    rc=$?
    set -e
    exit "$rc"
  )
}

pending_path() { printf '%s' "$1/etc/frp/enroll-pending.json"; }

# ---------------------------------------------------------------------------
# 1. "redeemed" phase resume: /bootstrap/entry/redeem succeeds and is persisted,
#    but the /enroll response is lost (simulated: FRP_CLIENT_HOOK_ENROLL_FAIL
#    short-circuits before any network call reaches the allocator). Resuming
#    with no ticket must exact-replay /enroll using the persisted secret and
#    complete the install without ever redeeming the ticket twice.
# ---------------------------------------------------------------------------
issue_ticket customer-redeemed >"$WORKDIR/t1-create.out"
T1_TICKET="$(extract_bootstrap_ticket "$WORKDIR/t1-create.out")"
T1_TREE="$WORKDIR/client-redeemed"
T1_MACHINE='11112222333344445555666677778888'

if run_client "$T1_TREE" "$T1_TICKET" "$T1_MACHINE" "$WORKDIR/t1-a.out" \
    "FRP_CLIENT_HOOK_ENROLL_FAIL=1"; then
  fail "attempt 1 (enroll hook failure) unexpectedly succeeded"
fi
[[ -f "$(pending_path "$T1_TREE")" ]] || fail "pending file missing after redeemed-phase crash"
PENDING1_PHASE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["phase"])' "$(pending_path "$T1_TREE")")"
[[ "$PENDING1_PHASE" == "redeemed" ]] || fail "expected phase=redeemed, got $PENDING1_PHASE"
PENDING1_OPERATION_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("operation_id") or "")' "$(pending_path "$T1_TREE")")"
[[ "$PENDING1_OPERATION_ID" =~ ^[0-9a-f]{32}$ ]] || fail "pending operation id missing/invalid"
[[ ! -f "$T1_TREE/etc/frp/client-state.json" ]] || fail "client-state.json must not exist yet"
grep -q bootstrap_redeem "$WORKDIR/t1-a.out.hook" || fail "attempt 1 did not redeem"
grep -q '^enroll$' "$WORKDIR/t1-a.out.hook" || fail "attempt 1 did not attempt enroll"

# Resume: no ticket, no zero-touch env at all.
if ! run_client "$T1_TREE" "" "$T1_MACHINE" "$WORKDIR/t1-b.out"; then
  cat "$WORKDIR/t1-b.out" "$WORKDIR/t1-b.err" >&2
  fail "resume from redeemed phase did not succeed"
fi
grep -qi 'resuming from local crash-safe recovery state' "$WORKDIR/t1-b.out" "$WORKDIR/t1-b.err" \
  || fail "resume did not announce recovery"
if grep -q bootstrap_redeem "$WORKDIR/t1-b.out.hook"; then
  fail "resume re-redeemed an already-bound bootstrap ticket"
fi
grep -q '^enroll$' "$WORKDIR/t1-b.out.hook" || fail "resume did not exact-replay /enroll"
[[ -f "$T1_TREE/etc/frp/client-state.json" ]] || fail "resume did not commit client-state.json"
[[ ! -f "$(pending_path "$T1_TREE")" ]] || fail "pending file must be cleared after successful resume"
python3 - "$T1_TREE/etc/frp/client-state.json" <<'PY' || fail "resumed state missing ssh service"
import json, sys
from pathlib import Path
state = json.loads(Path(sys.argv[1]).read_text())
assert state['services']['ssh']['remote_port'], state
PY
pass "REDEEMED_PHASE_EXACT_REPLAY_RESUME"
pass "REDEEMED_PHASE_NO_TICKET_REUSE"
pass "REDEEMED_PHASE_PENDING_CLEARED_AFTER_SUCCESS"

# Ticket is now fully consumed: a third attempt with the *original* ticket
# (e.g. an admin re-pasting the one-liner after resume already finished)
# must be rejected, proving the recovery path never weakened single-use
# ticket semantics.
T1_AGAIN="$WORKDIR/client-redeemed-again"
if run_client "$T1_AGAIN" "$T1_TICKET" 'ffff1111222233334444555566667777' "$WORKDIR/t1-c.out"; then
  fail "reusing a fully-consumed ticket on another machine should fail"
fi
grep -qE 'BOOTSTRAP_TICKET_INVALID' "$WORKDIR/t1-c.out" "$WORKDIR/t1-c.err" \
  || fail "expected ticket-used/bound rejection after full completion"
grep -q 'unset managed-host' "$WORKDIR/t1-c.err" \
  || fail "invalid ticket should include prior Managed Host hint"
pass "TICKET_SINGLE_USE_PRESERVED_AFTER_RECOVERY"

# ---------------------------------------------------------------------------
# 2. "enrolled" phase resume: /enroll succeeds and the allocator commits the
#    reservation, but the client crashes before client-state.json is
#    written (simulated: FRP_CLIENT_HOOK_CRASH_AFTER_ENROLL). Resuming must
#    ask the Server once whether it still has the Host, then reuse the cached
#    response and finish the local commit WITHOUT another /enroll (or
#    /bootstrap/entry/redeem) round trip.
# ---------------------------------------------------------------------------
issue_ticket customer-enrolled >"$WORKDIR/t2-create.out"
T2_TICKET="$(extract_bootstrap_ticket "$WORKDIR/t2-create.out")"
T2_TREE="$WORKDIR/client-enrolled"
T2_MACHINE='22223333444455556666777788889999'

if run_client "$T2_TREE" "$T2_TICKET" "$T2_MACHINE" "$WORKDIR/t2-a.out" \
    "FRP_CLIENT_HOOK_CRASH_AFTER_ENROLL=1"; then
  fail "attempt 1 (crash-after-enroll hook) unexpectedly succeeded"
fi
[[ -f "$(pending_path "$T2_TREE")" ]] || fail "pending file missing after enrolled-phase crash"
PENDING2_PHASE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["phase"])' "$(pending_path "$T2_TREE")")"
[[ "$PENDING2_PHASE" == "enrolled" ]] || fail "expected phase=enrolled, got $PENDING2_PHASE"
[[ ! -f "$T2_TREE/etc/frp/client-state.json" ]] || fail "client-state.json must not exist yet"
python3 - "$(pending_path "$T2_TREE")" <<'PY' || fail "cached enroll response missing from pending file"
import json, sys
from pathlib import Path
rec = json.loads(Path(sys.argv[1]).read_text())
assert rec['enroll_meta']['token_ciphertext']
assert rec['allocated_services'][0]['remote_port']
assert rec.get('mgmt_fingerprint')
PY

if ! run_client "$T2_TREE" "" "$T2_MACHINE" "$WORKDIR/t2-b.out"; then
  cat "$WORKDIR/t2-b.out" "$WORKDIR/t2-b.err" >&2
  fail "resume from enrolled phase did not succeed"
fi
grep -qi 'reusing the previously completed enrollment response' "$WORKDIR/t2-b.out" \
  || fail "resume did not reuse cached response"
if grep -q bootstrap_redeem "$WORKDIR/t2-b.out.hook"; then
  fail "resume re-redeemed an already-bound bootstrap ticket"
fi
if grep -q '^enroll$' "$WORKDIR/t2-b.out.hook"; then
  fail "resume made an unnecessary /enroll round trip despite a cached response"
fi
[[ "$(grep -c '^host_check$' "$WORKDIR/t2-b.out.hook")" == 1 ]] || fail "resume did not ask the Server for the Host"
[[ -f "$T2_TREE/etc/frp/client-state.json" ]] || fail "resume did not commit client-state.json"
[[ ! -f "$(pending_path "$T2_TREE")" ]] || fail "pending file must be cleared after successful resume"
pass "ENROLLED_PHASE_CACHED_RESUME_NO_NEW_ENROLLMENT"
pass "ENROLLED_PHASE_PENDING_CLEARED_AFTER_SUCCESS"

# ---------------------------------------------------------------------------
# 2b. The terminal is lost after the Agent files are installed: before the
#     local state is written, and after it but before the last steps. The host
#     then looks installed. Running the installer again must finish the
#     remaining steps, not answer that the Agent is already installed.
# ---------------------------------------------------------------------------
cut=0
for point in runtime state; do
  cut=$((cut + 1))
  issue_ticket "customer-cut-$point" >"$WORKDIR/cut-create.out"
  CUT_TICKET="$(extract_bootstrap_ticket "$WORKDIR/cut-create.out")"
  CUT_TREE="$WORKDIR/client-cut-$point"
  CUT_MACHINE="${cut}444555566667777888899990000aaaa"
  if run_client "$CUT_TREE" "$CUT_TICKET" "$CUT_MACHINE" "$WORKDIR/cut-a.out" \
      "FRP_CLIENT_HOOK_INTERRUPT_AT=$point"; then
    fail "interruption at $point unexpectedly succeeded"
  fi
  [[ -x "$CUT_TREE/usr/local/bin/drlink" ]] || { cat "$WORKDIR/cut-a.out" "$WORKDIR/cut-a.err" >&2; fail "interruption at $point came before the Agent files"; }
  [[ -f "$(pending_path "$CUT_TREE")" ]] || fail "nothing to resume after an interruption at $point"
  if ! run_client "$CUT_TREE" "$CUT_TICKET" "$CUT_MACHINE" "$WORKDIR/cut-b.out"; then
    cat "$WORKDIR/cut-b.out" "$WORKDIR/cut-b.err" >&2
    fail "running the installer again did not finish an installation cut at $point"
  fi
  if grep -qi 'already installed' "$WORKDIR/cut-b.out" "$WORKDIR/cut-b.err"; then
    fail "an installation cut at $point was reported as complete"
  fi
  [[ -f "$CUT_TREE/etc/frp/client-state.json" ]] || fail "resume after $point did not commit client-state.json"
  [[ ! -f "$(pending_path "$CUT_TREE")" ]] || fail "pending file must be cleared after resuming from $point"
done
pass "INTERRUPTED_AFTER_FILES_RESUMES_TO_THE_END"

# ---------------------------------------------------------------------------
# 3. Pending file storage properties: root-only 0600 while it exists, and
#    the enrollment secret it legitimately holds must never leak into the
#    committed client-state.json.
# ---------------------------------------------------------------------------
issue_ticket customer-mode-check >"$WORKDIR/t3-create.out"
T3_TICKET="$(extract_bootstrap_ticket "$WORKDIR/t3-create.out")"
T3_TREE="$WORKDIR/client-mode-check"
T3_MACHINE='33334444555566667777888899990000'
if run_client "$T3_TREE" "$T3_TICKET" "$T3_MACHINE" "$WORKDIR/t3-a.out" \
    "FRP_CLIENT_HOOK_CRASH_AFTER_ENROLL=1"; then
  fail "mode-check attempt unexpectedly succeeded"
fi
MODE="$(stat -c '%a' "$(pending_path "$T3_TREE")")"
[[ "$MODE" == "600" ]] || fail "pending file mode expected 600, got $MODE"

if ! run_client "$T3_TREE" "" "$T3_MACHINE" "$WORKDIR/t3-b.out"; then
  cat "$WORKDIR/t3-b.out" "$WORKDIR/t3-b.err" >&2
  fail "mode-check resume failed"
fi
if grep -qi 'secret' "$T3_TREE/etc/frp/client-state.json"; then
  fail "client-state.json must never contain the word secret"
fi
pass "PENDING_FILE_MODE_0600"
pass "PENDING_FILE_SECRET_NEVER_IN_CLIENT_STATE"

# ---------------------------------------------------------------------------
# 3b. An unfinished setup that the Server refuses for good, or that belongs to
#     another Server, gives way to a new command. A wrong clock does not count.
# ---------------------------------------------------------------------------
stale_setup() {
  # stale_setup TREE MACHINE NAME: leaves an unfinished setup before /enroll
  issue_ticket "customer-$3" >"$WORKDIR/$3-create.out"
  if run_client "$1" "$(extract_bootstrap_ticket "$WORKDIR/$3-create.out")" "$2" "$WORKDIR/$3-a.out" \
      "FRP_CLIENT_HOOK_ENROLL_FAIL=1"; then
    fail "$3: first attempt unexpectedly succeeded"
  fi
  [[ -f "$(pending_path "$1")" ]] || fail "$3: no unfinished setup"
}
change_pending() { python3 - "$(pending_path "$1")" "$LIVE_TREE/var/lib/drlink/enrollments" "$2" <<'PY'
import json, sys
from pathlib import Path
pending, enrollments, what = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
data = json.loads(pending.read_text())
if what in ('expire', 'revoke'):
    path = enrollments / (data['enroll_id'] + '.json')
    record = json.loads(path.read_text())
    record.update({'expires_at': 1} if what == 'expire' else {'revoked_at': '2026-01-01T00:00:00Z'})
    path.write_text(json.dumps(record))
    path.chmod(0o600)
else:
    data['allocator_url'] = 'https://old-server.example.test/enroll'
    pending.write_text(json.dumps(data))
    pending.chmod(0o600)
PY
}
for reason in expire revoke other-server; do
  STALE_TREE="$WORKDIR/client-stale-$reason"
  STALE_MACHINE="$(printf '%s' "$reason" | sha256sum | cut -c1-32)"
  stale_setup "$STALE_TREE" "$STALE_MACHINE" "stale-$reason"
  change_pending "$STALE_TREE" "$reason"
  before="$(sha256sum "$(pending_path "$STALE_TREE")")"
  if [[ "$reason" != other-server ]]; then
    # The old command again: refused, and nothing is lost or half replaced.
    if run_client "$STALE_TREE" "$(extract_bootstrap_ticket "$WORKDIR/stale-$reason-create.out")" "$STALE_MACHINE" \
        "$WORKDIR/stale-$reason-old.out"; then
      fail "an expired setup was accepted"
    fi
    grep -q 'Create a new setup command' "$WORKDIR/stale-$reason-old.err" || fail "no way out was shown"
    [[ -f "$(pending_path "$STALE_TREE")" ]] || fail "the record was lost before a new one existed"
  fi
  issue_ticket "customer-again-$reason" >"$WORKDIR/again-$reason-create.out"
  if ! run_client "$STALE_TREE" "$(extract_bootstrap_ticket "$WORKDIR/again-$reason-create.out")" "$STALE_MACHINE" \
      "$WORKDIR/again-$reason.out"; then
    cat "$WORKDIR/again-$reason.out" "$WORKDIR/again-$reason.err" >&2
    fail "$reason: the new command did not replace the unfinished setup"
  fi
  [[ -s "$STALE_TREE/etc/frp/client-state.json" && ! -e "$(pending_path "$STALE_TREE")" ]] || fail "$reason: not completed"
done
pass "STALE_PENDING_GIVES_WAY_TO_A_NEW_COMMAND"

# ---------------------------------------------------------------------------
# 3c. The Host was registered, the rest of the installation did not run, and
#     the administrator removed the Host and made a new command. The kept
#     answer of the first registration must not install an Agent that the
#     Server does not know. While the Server cannot be asked, nothing changes.
# ---------------------------------------------------------------------------
forget_host() { python3 - "$(pending_path "$1")" "$ALLOC_ROOT" "$LIVE_TREE" "$2" <<'PY'
import json, sqlite3, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text())
machine, found = sys.argv[4], 0
for root in map(Path, sys.argv[2:4]):
    for path in root.rglob('*.json'):
        try:
            state = json.loads(path.read_text())
        except ValueError:
            continue
        if isinstance(state, dict) and isinstance(state.get('clients'), dict) and state['clients'].pop(machine, None):
            path.write_text(json.dumps(state))
            path.chmod(0o600)
            found += 1
assert found, 'the Host is not in an inventory of the test'
PY
}
for point in enrolled state; do
  GONE_TREE="$WORKDIR/client-gone-$point"
  GONE_MACHINE="$(printf 'gone-%s' "$point" | sha256sum | cut -c1-32)"
  issue_ticket "customer-gone-$point" >"$WORKDIR/gone-$point-create.out"
  hook=FRP_CLIENT_HOOK_CRASH_AFTER_ENROLL=1
  [[ "$point" == enrolled ]] || hook="FRP_CLIENT_HOOK_INTERRUPT_AT=$point"
  if run_client "$GONE_TREE" "$(extract_bootstrap_ticket "$WORKDIR/gone-$point-create.out")" "$GONE_MACHINE" \
      "$WORKDIR/gone-$point-a.out" "$hook"; then
    fail "$point: first attempt unexpectedly succeeded"
  fi
  issue_ticket "customer-gone-new-$point" >"$WORKDIR/gone-$point-new.out"
  NEW_TICKET="$(extract_bootstrap_ticket "$WORKDIR/gone-$point-new.out")"
  # The Server does not answer: no decision, no change, the record stays.
  before="$(sha256sum "$(pending_path "$GONE_TREE")")"
  if run_client "$GONE_TREE" "$NEW_TICKET" "$GONE_MACHINE" "$WORKDIR/gone-$point-off.out" \
      "FRP_CLIENT_HOOK_ENROLL_FAIL=1"; then
    fail "$point: finished without an answer of the Server"
  fi
  [[ "$(sha256sum "$(pending_path "$GONE_TREE")")" == "$before" ]] || fail "$point: the record changed without an answer"
  grep -q 'could not confirm' "$WORKDIR/gone-$point-off.err" || fail "$point: no reason for the stop"
  forget_host "$GONE_TREE" "$GONE_MACHINE"
  if ! run_client "$GONE_TREE" "$NEW_TICKET" "$GONE_MACHINE" "$WORKDIR/gone-$point-b.out"; then
    cat "$WORKDIR/gone-$point-b.out" "$WORKDIR/gone-$point-b.err" >&2
    fail "$point: the new command did not replace the setup of a removed Host"
  fi
  grep -q bootstrap_redeem "$WORKDIR/gone-$point-b.out.hook" || fail "$point: the new command was not used"
  [[ -s "$GONE_TREE/etc/frp/client-state.json" && ! -e "$(pending_path "$GONE_TREE")" ]] || fail "$point: not completed"
  python3 - "$GONE_MACHINE" "$ALLOC_ROOT" "$LIVE_TREE" <<'PY' || fail "$point: the Server does not know the installed Agent"
import json, sys
from pathlib import Path
def clients(path):
    try:
        state = json.loads(path.read_text())
    except ValueError:
        return {}
    return (state.get('clients') if isinstance(state, dict) else None) or {}
assert any(sys.argv[1] in clients(path) for root in sys.argv[2:] for path in Path(root).rglob('*.json'))
PY
done
pass "REMOVED_HOST_IS_NOT_INSTALLED_FROM_A_KEPT_ANSWER"

# The Agent state is written and only the last steps are missing: a command of
# another Server must not mix the two registrations.
OTHER_TREE="$WORKDIR/client-other-state"
OTHER_MACHINE="$(printf other-state | sha256sum | cut -c1-32)"
issue_ticket customer-other-state >"$WORKDIR/other-state-create.out"
OTHER_TICKET="$(extract_bootstrap_ticket "$WORKDIR/other-state-create.out")"
if run_client "$OTHER_TREE" "$OTHER_TICKET" "$OTHER_MACHINE" "$WORKDIR/other-state-a.out" \
    "FRP_CLIENT_HOOK_INTERRUPT_AT=state"; then
  fail "other-state: first attempt unexpectedly succeeded"
fi
before="$(sha256sum "$OTHER_TREE/etc/frp/client-state.json" "$(pending_path "$OTHER_TREE")")"
if run_client "$OTHER_TREE" "$OTHER_TICKET" "$OTHER_MACHINE" "$WORKDIR/other-state-b.out" \
    "FRP_ALLOCATOR_URL=https://other-server.example.test/enroll"; then
  fail "a command of another Server was accepted over a written Agent state"
fi
grep -q 'already enrolled to a different' "$WORKDIR/other-state-b.err" || fail "other-state: no guidance"
[[ "$(sha256sum "$OTHER_TREE/etc/frp/client-state.json" "$(pending_path "$OTHER_TREE")")" == "$before" ]] \
  || fail "other-state: something changed"
pass "WRITTEN_AGENT_STATE_KEEPS_ITS_SERVER"

# The live allocator is only needed by scenarios 1-3. Reap it here instead
# of relying solely on the script EXIT trap so later helper-only scenarios
# cannot leave a test-owned allocator visible to subsequent run-all gates.
if [[ -n "$ALLOC_PID" ]]; then
  frp_test_stop_pid "$ALLOC_PID" || fail "allocator cleanup after recovery scenarios failed"
  ALLOC_PID=""
fi
pass "PENDING_RECOVERY_ALLOCATOR_REAPED"

# ---------------------------------------------------------------------------
# 4. Manual (non zero-touch) enrollment also gets crash-safe recovery: the
#    pending write/load/clear helpers work independent of the Bootstrap
#    Ticket path itself. Exercise the bash helpers directly.
# ---------------------------------------------------------------------------
(
  set -euo pipefail
  # shellcheck source=../lib/frp-common.sh
  . "$ROOT/lib/frp-common.sh"
  # shellcheck source=../lib/frp-client-common.sh
  . "$ROOT/lib/frp-client-common.sh"
  export FRP_CLIENT_TEST_ROOT="$WORKDIR/helper-unit"
  mkdir -p "$FRP_CLIENT_TEST_ROOT/etc/frp"
  SVC_FILE="$WORKDIR/helper-services.json"
  printf '%s' '[{"id":"web","name":"web","preset":"custom","local_ip":"127.0.0.1","local_port":8080}]' >"$SVC_FILE"
  export FRP_CLIENT_OPERATION_ID="0123456789abcdef0123456789abcdef"
  frp_pending_enroll_write redeemed "unit-machine-id" "unit-host" "https://example.test/enroll" \
    "abc123" "s3cr3t-value" "$SVC_FILE"
  [[ -f "$(frp_pending_enroll_path)" ]] || { echo "FAIL helper write did not create file" >&2; exit 1; }
  MODE="$(stat -c '%a' "$(frp_pending_enroll_path)")"
  [[ "$MODE" == "600" ]] || { echo "FAIL helper file mode $MODE" >&2; exit 1; }
  frp_pending_enroll_exists_for "unit-machine-id" || { echo "FAIL exists_for should match" >&2; exit 1; }
  if frp_pending_enroll_exists_for "other-machine-id"; then
    echo "FAIL exists_for should not match a different machine id" >&2
    exit 1
  fi
  OUT_SVC="$WORKDIR/helper-out-services.json"
  OUT_ALLOC="$WORKDIR/helper-out-allocated.json"
  OUT_META="$WORKDIR/helper-out-meta.json"
  : >"$OUT_ALLOC"
  : >"$OUT_META"
  frp_pending_enroll_load "unit-machine-id" "$OUT_SVC" "$OUT_ALLOC" "$OUT_META" \
    LOADED_PHASE LOADED_ID LOADED_SECRET LOADED_OPERATION_ID
  [[ "$LOADED_PHASE" == "redeemed" ]] || { echo "FAIL loaded phase $LOADED_PHASE" >&2; exit 1; }
  [[ "$LOADED_ID" == "abc123" ]] || { echo "FAIL loaded id $LOADED_ID" >&2; exit 1; }
  [[ "$LOADED_SECRET" == "s3cr3t-value" ]] || { echo "FAIL loaded secret mismatch" >&2; exit 1; }
  [[ "$LOADED_OPERATION_ID" == "$FRP_CLIENT_OPERATION_ID" ]] || { echo "FAIL loaded operation id mismatch" >&2; exit 1; }
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d[0]["id"]=="web"' "$OUT_SVC"
  frp_pending_enroll_clear
  [[ ! -f "$(frp_pending_enroll_path)" ]] || { echo "FAIL clear did not remove file" >&2; exit 1; }
  echo "HELPER_UNIT_OK"
)
pass "PENDING_ENROLL_HELPERS_WRITE_LOAD_CLEAR"

# ---------------------------------------------------------------------------
# 5. Malformed allocator responses fail cleanly. The parser must return
#    nonzero immediately and never leak a Python traceback or continue into
#    later metadata processing.
# ---------------------------------------------------------------------------
(
  set -euo pipefail
  . "$ROOT/lib/frp-common.sh"
  . "$ROOT/lib/frp-client-common.sh"
  export FRP_CLIENT_TEST_ROOT="$WORKDIR/malformed-response"
  mkdir -p "$FRP_CLIENT_TEST_ROOT/etc/frp"
  SVC="$WORKDIR/malformed-services.json"
  ALLOC="$WORKDIR/malformed-allocated.json"
  META="$WORKDIR/malformed-meta.json"
  printf '%s\n' '[{"id":"web","name":"web","preset":"custom","local_ip":"127.0.0.1","local_port":8080}]' >"$SVC"
  : >"$ALLOC"; : >"$META"
  frp_allocator_curl() { printf '%s' '{not-json'; }
  set +e
  OUTPUT="$(frp_enroll_services 'https://example.test/enroll' '0123456789abcdef' 'fresh-secret' \
    'unit-machine' 'unit-host' "$SVC" "$ALLOC" "$META" 2>&1)"
  RC=$?
  set -e
  [[ "$RC" -ne 0 ]] || { echo "FAIL malformed enrollment response returned success" >&2; exit 1; }
  [[ "$OUTPUT" == *'malformed enrollment response'* ]] || { echo "FAIL malformed response guidance missing" >&2; exit 1; }
  [[ "$OUTPUT" != *'Traceback (most recent call last)'* ]] || { echo "FAIL malformed response leaked traceback" >&2; exit 1; }
  [[ ! -s "$META" ]] || { echo "FAIL malformed response wrote enrollment metadata" >&2; exit 1; }
)
pass "MALFORMED_ENROLLMENT_RESPONSE_FAILS_CLEANLY"

# ---------------------------------------------------------------------------
# 6. An explicitly supplied fresh Manual Enrollment Code overrides pending
#    resume selection, while an ordinary retry still selects exact replay.
#    The old pending transaction is not cleared by selection itself.
# ---------------------------------------------------------------------------
(
  set -euo pipefail
  export FRP_CLIENT_SOURCED=1
  export FRP_CLIENT_TEST_ROOT="$WORKDIR/pending-selection"
  export FRP_TEST_MACHINE_ID='unit-machine-id'
  . "$ROOT/install-client.sh"
  frp_pending_enroll_exists_for() { return 0; }
  frp_pending_enroll_allocator_url() { printf '%s' 'https://example.test/enroll'; }
  frp_client_has_existing_install() { return 0; }
  frp_client_existing_install_message() { :; }
  frp_zero_touch_active() { return 1; }

  unset FRP_ENROLLMENT_CODE FRP_ALLOCATOR_URL 2>/dev/null || true
  set +e
  frp_client_main >/dev/null 2>&1
  set -e
  [[ "$FRP_RESUME_PENDING" == "1" && "$FRP_REPLACE_PENDING" == "0" ]] \
    || { echo "FAIL ordinary retry did not select pending exact replay" >&2; exit 1; }

  export FRP_ENROLLMENT_CODE='fedcba9876543210.fresh-secret-value'
  unset FRP_ALLOCATOR_URL 2>/dev/null || true
  set +e
  frp_client_main >/dev/null 2>&1
  set -e
  [[ "$FRP_RESUME_PENDING" == "0" && "$FRP_REPLACE_PENDING" == "1" ]] \
    || { echo "FAIL fresh Manual Code did not supersede pending selection" >&2; exit 1; }
)
pass "FRESH_MANUAL_CODE_SUPERSEDES_PENDING_SELECTION"

echo
echo "PENDING_ENROLL_RECOVERY_TEST=PASS"

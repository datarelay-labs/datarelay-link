#!/usr/bin/env bash
# Partial/broken Linux client install classification and safe repair.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

install_class() {
  if frp_client_has_existing_install; then echo complete; elif frp_client_has_partial_install; then echo partial; else echo none; fi
}
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

export FRP_CLIENT_SOURCED=1
export FRP_SKIP_SYSTEMD=1
export FRP_SKIP_DOWNLOAD=1
export FRP_SKIP_CONNECTIVITY_CHECK=1
# shellcheck source=../install-client.sh
. "$ROOT/install-client.sh"

write_state() {
  local tree="$1"
  mkdir -p "$tree/etc/frp"
  python3 - "$tree/etc/frp/client-state.json" <<'PY'
import json, sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps({
    "schema_version": 1,
    "allocator_url": "https://203.0.113.10:6099/enroll",
    "frp_server": "203.0.113.10",
    "frp_server_port": 443,
    "hostname": "dp1",
    "machine_id": "dddddddddddddddddddddddddddddddd",
    "host_id": "dp1-dddddddd",
    "services": {"ssh": {"id": "ssh", "remote_port": 18300, "enabled": True, "local_ip": "127.0.0.1", "local_port": 22}},
}, indent=2) + "\n")
PY
  chmod 600 "$tree/etc/frp/client-state.json"
}

write_toml_identity() {
  local tree="$1"
  mkdir -p "$tree/etc/frp"
  cat >"$tree/etc/frp/frpc.toml" <<'EOF'
serverAddr = "203.0.113.10"
serverPort = 443
auth.method = "token"
auth.token = "test-frp-token-do-not-use"
EOF
  chmod 600 "$tree/etc/frp/frpc.toml"
  python3 "$ROOT/lib/frp_mgmt_auth.py" gen-key \
    "$tree/etc/frp/client-identity.key" "$tree/etc/frp/client-identity.pub"
  chmod 600 "$tree/etc/frp/client-identity.key"
}

write_frpc() {
  local dest="$1"
  mkdir -p "$(dirname "$dest")"
  cat >"$dest" <<'EOF'
#!/bin/sh
exit 0
EOF
  chmod 0755 "$dest"
}

write_complete_runtime() {
  local tree="$1"
  mkdir -p "$tree/usr/local/bin" "$tree/usr/local/lib/drlink"
  write_frpc "$tree/usr/local/bin/frpc"
  printf '#!/bin/sh\necho drlink client\n' >"$tree/usr/local/bin/drlink"
  printf '#!/bin/sh\necho frpctl\n' >"$tree/usr/local/lib/drlink/frpctl"
  echo 'common' >"$tree/usr/local/lib/drlink/frp-client-common.sh"
  chmod 0755 "$tree/usr/local/bin/drlink" "$tree/usr/local/lib/drlink/frpctl"
}

assert_class() {
  local tree="$1" want="$2" label="$3"
  export FRP_CLIENT_TEST_ROOT="$tree"
  local got
  got="$(install_class)"
  [[ "$got" == "$want" ]] || fail "$label class=$got want=$want"
}

# --- Fresh host -------------------------------------------------------------
FRESH="$WORKDIR/fresh"
mkdir -p "$FRESH/etc/frp"
assert_class "$FRESH" none "fresh"
pass "FRESH_INSTALL_CLASSIFICATION"

# A rejected ticket leaves pre-enrollment keys but no committed Agent state.
# A fresh operator-issued ticket may retry using exactly the same identity.
KEY_ONLY="$WORKDIR/key-only"
mkdir -p "$KEY_ONLY/etc/frp"
python3 "$ROOT/lib/frp_mgmt_auth.py" gen-key "$KEY_ONLY/etc/frp/client-identity.key" "$KEY_ONLY/etc/frp/client-identity.pub"
KEY_ONLY_BEFORE="$(sha256sum "$KEY_ONLY/etc/frp/client-identity.key" | awk '{print $1}')"
assert_class "$KEY_ONLY" none "pre-enrollment identity"
frp_identity_ensure || fail "pre-enrollment identity retry"
[[ "$(sha256sum "$KEY_ONLY/etc/frp/client-identity.key" | awk '{print $1}')" == "$KEY_ONLY_BEFORE" ]] || fail "pre-enrollment identity changed"
pass "REJECTED_TICKET_PRE_ENROLLMENT_IDENTITY_RETRY"

# --- State file only --------------------------------------------------------
STATE_ONLY="$WORKDIR/state-only"
write_state "$STATE_ONLY"
assert_class "$STATE_ONLY" partial "state-only"
if frp_client_has_existing_install; then
  fail "state-only must not be complete"
fi
if frp_client_partial_is_safe_to_repair; then
  fail "state-only must not auto-repair"
fi
export FRP_CLIENT_TEST_ROOT="$STATE_ONLY"
if frp_client_main >"$WORKDIR/state-only.out" 2>"$WORKDIR/state-only.err"; then
  fail "state-only should fail closed"
fi
if grep -q 'This Agent is already installed' "$WORKDIR/state-only.err" \
  || grep -q 'already has a Data Relay Link Agent installed' "$WORKDIR/state-only.err"; then
  fail "state-only false already-installed"
fi
grep -qi 'partial or broken' "$WORKDIR/state-only.err" || fail "state-only recovery wording"
grep -q 'RECOVERY_REQUIRED' "$WORKDIR/state-only.out" "$WORKDIR/state-only.err" \
  || fail "state-only recovery class"
pass "STATE_ONLY_PARTIAL_FAIL_CLOSED"

# --- Config + identity, missing CLI/service --------------------------------
CFG_ID="$WORKDIR/cfg-id"
write_state "$CFG_ID"
write_toml_identity "$CFG_ID"
write_frpc "$CFG_ID/usr/local/bin/frpc"
assert_class "$CFG_ID" partial "config+identity"
pass "CONFIG_IDENTITY_MISSING_CLI_PARTIAL"

# --- CLI present, incomplete runtime/service --------------------------------
CLI_ONLY="$WORKDIR/cli-only"
mkdir -p "$CLI_ONLY/usr/local/bin"
printf '#!/bin/sh\necho drlink\n' >"$CLI_ONLY/usr/local/bin/drlink"
chmod 0755 "$CLI_ONLY/usr/local/bin/drlink"
assert_class "$CLI_ONLY" partial "cli-only"
pass "CLI_PRESENT_INCOMPLETE_PARTIAL"

# --- DP1 exact remnant ------------------------------------------------------
DP1="$WORKDIR/dp1"
write_state "$DP1"
write_toml_identity "$DP1"
write_frpc "$DP1/usr/local/bin/frpc"
printf '#!/bin/sh\necho frp-client\n' >"$DP1/usr/local/bin/frp-client"
chmod 0755 "$DP1/usr/local/bin/frp-client"
assert_class "$DP1" partial "dp1"
if frp_client_has_existing_install; then
  fail "DP1_COMPLETE_INSTALL_DETECTED"
fi
frp_client_has_partial_install || fail "DP1_PARTIAL_OR_BROKEN_DETECTED"
KEY_BEFORE="$(sha256sum "$DP1/etc/frp/client-identity.key" | awk '{print $1}')"
TOML_BEFORE="$(sha256sum "$DP1/etc/frp/frpc.toml" | awk '{print $1}')"
STATE_BEFORE="$(sha256sum "$DP1/etc/frp/client-state.json" | awk '{print $1}')"
export FRP_CLIENT_TEST_ROOT="$DP1"
export FRP_ZERO_TOUCH=1
export FRP_ALLOCATOR_URL='https://203.0.113.10:6099/enroll'
export FRP_BOOTSTRAP_LOCATOR='A3xK9mP2'
export FRP_CLIENT_HOOK_LOG="$WORKDIR/dp1.hook"
: >"$FRP_CLIENT_HOOK_LOG"
set +e
frp_client_main >"$WORKDIR/dp1.out" 2>"$WORKDIR/dp1.err"
dp1_rc=$?
set -e
unset FRP_ZERO_TOUCH FRP_BOOTSTRAP_LOCATOR
[[ "$dp1_rc" -eq 0 ]] || {
  cat "$WORKDIR/dp1.out" "$WORKDIR/dp1.err" >&2
  fail "DP1_REPAIR_PATH"
}
if grep -q 'This Agent is already installed' "$WORKDIR/dp1.out" "$WORKDIR/dp1.err"; then
  fail "DP1_ALREADY_INSTALLED_MESSAGE"
fi
grep -qi 'partial or broken' "$WORKDIR/dp1.err" "$WORKDIR/dp1.out" || fail "DP1 repair wording"
[[ -x "$DP1/usr/local/bin/drlink" ]] || fail "CANONICAL_DRLINK_RESTORED"
[[ -x "$DP1/usr/local/lib/drlink/frpctl" ]] || fail "runtime payload restored"
[[ "$(sha256sum "$DP1/etc/frp/client-identity.key" | awk '{print $1}')" == "$KEY_BEFORE" ]] \
  || fail "DP1 identity changed"
[[ "$(sha256sum "$DP1/etc/frp/frpc.toml" | awk '{print $1}')" == "$TOML_BEFORE" ]] \
  || fail "DP1 toml changed"
[[ "$(sha256sum "$DP1/etc/frp/client-state.json" | awk '{print $1}')" == "$STATE_BEFORE" ]] \
  || fail "DP1 state changed"
if grep -q bootstrap_redeem "$WORKDIR/dp1.hook"; then
  fail "DP1 redeemed ticket"
fi
export FRP_CLIENT_TEST_ROOT="$DP1"
[[ "$(install_class)" == "complete" ]] || fail "FINAL_INSTALL_CLASS"
pass "DP1_PARTIAL_AUTO_REPAIR"

# --- DP2-DP4 repair must not hide a command that names a different Server ----
write_allocator_ca() {
  local tree="$1" key
  mkdir -p "$tree/etc/drlink"
  key="$(mktemp)"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=partial-repair-fixture" \
    -keyout "$key" -out "$tree/etc/drlink/allocator-ca.crt" >/dev/null 2>&1
  rm -f "$key"
}

prepare_dp_remnant() {
  local tree="$1"
  write_state "$tree"
  write_toml_identity "$tree"
  write_frpc "$tree/usr/local/bin/frpc"
  printf '#!/bin/sh\necho frp-client\n' >"$tree/usr/local/bin/frp-client"
  chmod 0755 "$tree/usr/local/bin/frp-client"
}

run_repair_with_ca() {
  # $1=tree $2=FRP_ALLOCATOR_CA_SHA256 value ("" leaves it unset); sets RUN_RC and RUN_PREFIX
  local tree="$1" ca="$2"
  RUN_PREFIX="$WORKDIR/$(basename "$tree")"
  export FRP_CLIENT_TEST_ROOT="$tree"
  export FRP_ZERO_TOUCH=1
  export FRP_ALLOCATOR_URL='https://198.51.100.20:6099/enroll'
  export FRP_BOOTSTRAP_LOCATOR='A3xK9mP2'
  export FRP_CLIENT_HOOK_LOG="$RUN_PREFIX.hook"
  : >"$FRP_CLIENT_HOOK_LOG"
  if [[ -n "$ca" ]]; then
    export FRP_ALLOCATOR_CA_SHA256="$ca"
  else
    unset FRP_ALLOCATOR_CA_SHA256
  fi
  set +e
  frp_client_main >"$RUN_PREFIX.out" 2>"$RUN_PREFIX.err"
  RUN_RC=$?
  set -e
  unset FRP_ZERO_TOUCH FRP_BOOTSTRAP_LOCATOR FRP_ALLOCATOR_CA_SHA256
}

DP2="$WORKDIR/dp2"
prepare_dp_remnant "$DP2"
write_allocator_ca "$DP2"
OTHER_CA="$(printf 'a%.0s' $(seq 1 64))"
KEY2_BEFORE="$(sha256sum "$DP2/etc/frp/client-identity.key" | awk '{print $1}')"
TOML2_BEFORE="$(sha256sum "$DP2/etc/frp/frpc.toml" | awk '{print $1}')"
STATE2_BEFORE="$(sha256sum "$DP2/etc/frp/client-state.json" | awk '{print $1}')"
run_repair_with_ca "$DP2" "$OTHER_CA"
[[ "$RUN_RC" -ne 0 ]] || fail "DP2_DIFFERENT_SERVER_REPAIR_MUST_REFUSE"
grep -qi 'different Data Relay Link Server' "$RUN_PREFIX.err" || fail "DP2 mismatch wording"
if grep -q 'Repair complete' "$RUN_PREFIX.out" "$RUN_PREFIX.err"; then
  fail "DP2 reported repair success for a different Server"
fi
grep -q 'RECOVERY_REQUIRED' "$RUN_PREFIX.out" "$RUN_PREFIX.err" || fail "DP2 recovery class"
grep -q 'Bootstrap Ticket was not used' "$RUN_PREFIX.err" || fail "DP2 ticket-not-used wording"
[[ ! -e "$DP2/usr/local/bin/drlink" ]] || fail "DP2 mutated the install tree"
[[ "$(sha256sum "$DP2/etc/frp/client-identity.key" | awk '{print $1}')" == "$KEY2_BEFORE" ]] \
  || fail "DP2 identity changed"
[[ "$(sha256sum "$DP2/etc/frp/frpc.toml" | awk '{print $1}')" == "$TOML2_BEFORE" ]] \
  || fail "DP2 toml changed"
[[ "$(sha256sum "$DP2/etc/frp/client-state.json" | awk '{print $1}')" == "$STATE2_BEFORE" ]] \
  || fail "DP2 state changed"
if grep -q bootstrap_redeem "$RUN_PREFIX.hook"; then
  fail "DP2 redeemed ticket"
fi
pass "DP2_DIFFERENT_SERVER_REPAIR_REFUSED"

# Control: the same Server (fingerprint written in a different case) still repairs.
DP3="$WORKDIR/dp3"
prepare_dp_remnant "$DP3"
write_allocator_ca "$DP3"
CA3="$(openssl x509 -in "$DP3/etc/drlink/allocator-ca.crt" -outform DER | sha256sum | awk '{print $1}')"
run_repair_with_ca "$DP3" "$(printf '%s' "$CA3" | tr 'a-f' 'A-F')"
[[ "$RUN_RC" -eq 0 ]] || { cat "$RUN_PREFIX.out" "$RUN_PREFIX.err" >&2; fail "DP3_SAME_SERVER_REPAIR"; }
grep -q 'Repair complete' "$RUN_PREFIX.err" || fail "DP3 repair wording"
[[ -x "$DP3/usr/local/bin/drlink" ]] || fail "DP3 CLI not restored"
pass "DP3_SAME_SERVER_REPAIR_STILL_WORKS"

# Boundary: without an installed CA or without a supplied fingerprint nothing can be
# compared, so the established repair behavior is unchanged.
DP4="$WORKDIR/dp4"
prepare_dp_remnant "$DP4"
run_repair_with_ca "$DP4" "$OTHER_CA"
[[ "$RUN_RC" -eq 0 ]] || { cat "$RUN_PREFIX.out" "$RUN_PREFIX.err" >&2; fail "DP4_NO_INSTALLED_CA_REPAIR"; }
DP5="$WORKDIR/dp5"
prepare_dp_remnant "$DP5"
write_allocator_ca "$DP5"
run_repair_with_ca "$DP5" ""
[[ "$RUN_RC" -eq 0 ]] || { cat "$RUN_PREFIX.out" "$RUN_PREFIX.err" >&2; fail "DP5_NO_INPUT_FINGERPRINT_REPAIR"; }
pass "DP4_DP5_UNCOMPARABLE_INPUT_KEEPS_REPAIR"

# --- Complete install protection -------------------------------------------
COMPLETE="$WORKDIR/complete"
write_state "$COMPLETE"
write_toml_identity "$COMPLETE"
write_complete_runtime "$COMPLETE"
assert_class "$COMPLETE" complete "complete"
KEY_C="$(sha256sum "$COMPLETE/etc/frp/client-identity.key" | awk '{print $1}')"
export FRP_CLIENT_TEST_ROOT="$COMPLETE"
export FRP_ALLOCATOR_URL='https://203.0.113.10:6099/enroll'
export FRP_ENROLLMENT_CODE='deadbeef.deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef'
if frp_client_main >"$WORKDIR/complete.out" 2>"$WORKDIR/complete.err"; then
  fail "complete install must refuse re-enrollment"
fi
grep -q 'already has a Data Relay Link Agent installed' "$WORKDIR/complete.err" \
  || fail "complete refuse message"
[[ "$(sha256sum "$COMPLETE/etc/frp/client-identity.key" | awk '{print $1}')" == "$KEY_C" ]] \
  || fail "complete re-enroll mutated identity"
pass "COMPLETE_INSTALL_CLASSIFICATION"
pass "COMPLETE_INSTALL_REENROLLMENT_PROTECTION"

# --- Fresh zero-touch classification stays none until files exist ----------
FRESH2="$WORKDIR/fresh2"
mkdir -p "$FRESH2/etc/frp" "$FRESH2/usr/local/bin" "$FRESH2/usr/local/lib/drlink"
assert_class "$FRESH2" none "fresh2"
pass "FRESH_ZERO_TOUCH_INSTALL_CLASS"

echo "ALL_PARTIAL_CLIENT_INSTALL_RECOVERY_PASS"

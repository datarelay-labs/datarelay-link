#!/usr/bin/env bash
# First-time guided installer prompt coverage.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
reset_test_input_fixture() { rm -f "$(frp_test_input_path)"; }
trap 'reset_test_input_fixture; rm -rf "$WORKDIR"' EXIT

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

export FRP_CLIENT_SOURCED=1
export FRP_SKIP_CONNECTIVITY_CHECK=1
# shellcheck source=../install-client.sh
. "$ROOT/install-client.sh"

need() {
  local file="$1" needle="$2" label="$3"
  grep -q "$needle" "$file" || fail "$label (missing: $needle)"
}

# --- Guidance text ----------------------------------------------------------
{
  frp_ux_intro
  frp_ux_enrollment_help
  frp_ux_service_id_help ssh
  frp_ux_target_host_help
  for preset in ssh http https custom; do frp_ux_target_port_help "$preset"; done
  frp_ux_add_service_menu
  frp_ux_empty_services_help
  frp_ux_configured_services_help
} >"$WORKDIR/guide.out"
need "$WORKDIR/guide.out" 'Enrollment Code' 'enrollment heading'
need "$WORKDIR/guide.out" 'sudo drlink set enrollment' 'enrollment source command'
grep -qE 'sudo drlink (create zero-touch|create enrollment|set enrollment|set client)' \
  "$WORKDIR/guide.out" || fail "enrollment alternate command"
need "$WORKDIR/guide.out" 'short-lived' 'short-lived enrollment'
need "$WORKDIR/guide.out" 'not stored' 'code not stored'
need "$WORKDIR/guide.out" 'not the Link Control token' 'not the Link Control token'
need "$WORKDIR/guide.out" 'Service ID' 'service id heading'
need "$WORKDIR/guide.out" 'lowercase and case-insensitive' 'service id case'
need "$WORKDIR/guide.out" 'public port' 'service id persistence'
need "$WORKDIR/guide.out" 'Target host' 'target host heading'
need "$WORKDIR/guide.out" '127.0.0.1' 'local target example'
need "$WORKDIR/guide.out" 'another reachable internal IP' 'remote internal target'
need "$WORKDIR/guide.out" 'Target port' 'target port heading'
need "$WORKDIR/guide.out" 'Standard SSH uses port 22' 'ssh port help'
need "$WORKDIR/guide.out" 'Standard HTTP uses port 80' 'http port help'
need "$WORKDIR/guide.out" 'Standard HTTPS uses port 443' 'https port help'
need "$WORKDIR/guide.out" 'Grafana' 'custom port examples'
! grep -qE 'SSH user \[|SSH user \(optional|username \[' "$WORKDIR/guide.out" || fail "SSH user prompt/help remains"
need "$WORKDIR/guide.out" 'without terminating TLS' 'https passthrough'
need "$WORKDIR/guide.out" 'Custom TCP' 'custom tcp type'
need "$WORKDIR/guide.out" 'SSH is optional' 'ssh optional'
need "$WORKDIR/guide.out" 'assigned automatically by the Data Relay Link server' 'auto public port'
need "$WORKDIR/guide.out" 'one or more services' 'multiple services'
pass "guided field explanations"

# --- Defaults: SSH / HTTP / HTTPS ------------------------------------------
run_preset() {
  local input="$1" outfile="$2"
  reset_test_input_fixture
  export FRP_CLIENT_TEST_INPUT="$input"
  local payload=""
  frp_ux_prompt_new_service payload >"$WORKDIR/preset.out" 2>"$WORKDIR/preset.err"
  printf '%s\n' "$payload" >"$outfile"
  unset FRP_CLIENT_TEST_INPUT
  reset_test_input_fixture
}

run_preset $'1\n\n\n\n\n' "$WORKDIR/ssh.json"
python3 - "$WORKDIR/ssh.json" <<'PY' || fail "ssh defaults"
import json,sys
p=json.loads(open(sys.argv[1]).read())
assert p['id']=='ssh', p
assert p['preset']=='ssh'
assert p['local_ip']=='127.0.0.1'
assert int(p['local_port'])==22
assert 'ssh_user' not in p
PY
pass "SSH defaults accepted by Enter"

run_preset $'2\n\n\n\n' "$WORKDIR/http.json"
python3 - "$WORKDIR/http.json" <<'PY' || fail "http defaults"
import json,sys
p=json.loads(open(sys.argv[1]).read())
assert p['id']=='http', p
assert p['preset']=='http'
assert p['local_ip']=='127.0.0.1'
assert int(p['local_port'])==80
PY
pass "HTTP defaults accepted by Enter"

run_preset $'3\n\n\n\n' "$WORKDIR/https.json"
python3 - "$WORKDIR/https.json" <<'PY' || fail "https defaults"
import json,sys
p=json.loads(open(sys.argv[1]).read())
assert p['id']=='https', p
assert p['preset']=='https'
assert p['local_ip']=='127.0.0.1'
assert int(p['local_port'])==443
PY
run_preset $'3\nretry-https\n192.0.2.25\n65536\ninvalid\n443\n' "$WORKDIR/https-retry.json"
python3 - "$WORKDIR/https-retry.json" <<'PY' || fail "invalid port preserves service draft"
import json,sys
p=json.loads(open(sys.argv[1]).read())
assert p['id']=='retry-https', p
assert p['local_ip']=='192.0.2.25', p
assert int(p['local_port'])==443, p
PY
need "$WORKDIR/preset.out" 'Stay on this step' 'invalid port retries its own step'
pass "Invalid target port retries without losing service ID or host"
pass "HTTPS defaults accepted by Enter"

run_preset $'4\ngrafana\nGrafana\n\n3000\n' "$WORKDIR/custom.json"
python3 - "$WORKDIR/custom.json" <<'PY' || fail "custom tcp"
import json,sys
p=json.loads(open(sys.argv[1]).read())
assert p['id']=='grafana', p
assert p['name']=='Grafana'
assert p['preset']=='custom'
assert p['local_ip']=='127.0.0.1'
assert int(p['local_port'])==3000
PY
pass "Custom TCP prompt"

# --- Initial onboarding requires at least one service --------------------
SERVICES_FILE="$WORKDIR/services.json"
services_init
reset_test_input_fixture
export FRP_CLIENT_TEST_INPUT=$'3\n'
if collect_services_interactive >"$WORKDIR/mgmt.out" 2>"$WORKDIR/mgmt.err"; then
  fail "empty-menu cancel should exit non-zero"
fi
! grep -qi 'Install management-only' "$WORKDIR/mgmt.out" \
  || fail "management-only install option must be removed"
grep -qi 'Cancelled' "$WORKDIR/mgmt.out" "$WORKDIR/mgmt.err" || fail "cancel message missing"
unset FRP_CLIENT_TEST_INPUT
reset_test_input_fixture
pass "management-only initial onboarding removed"

# --- Cancel from empty menu -----------------------------------------------
SERVICES_FILE="$WORKDIR/services.json"
services_init
reset_test_input_fixture
export FRP_CLIENT_TEST_INPUT=$'3\n'
if collect_services_interactive >"$WORKDIR/cancel.out" 2>"$WORKDIR/cancel.err"; then
  fail "cancel should exit non-zero"
fi
grep -qi 'Cancelled' "$WORKDIR/cancel.out" "$WORKDIR/cancel.err" || fail "cancel message missing"
unset FRP_CLIENT_TEST_INPUT
reset_test_input_fixture
pass "empty-menu cancel"
# --- Install confirmation: No returns to menu ------------------------------
SERVICES_FILE="$WORKDIR/services.json"
services_init
reset_test_input_fixture
# empty menu -> default add; SSH with defaults; Install; No; Cancel
export FRP_CLIENT_TEST_INPUT=$'\n1\n\n\n\n\n3\nn\n4\n'
if collect_services_interactive >"$WORKDIR/noconfirm.out" 2>"$WORKDIR/noconfirm.err"; then
  fail "cancel after No should exit non-zero"
fi
grep -q 'Ready to install' "$WORKDIR/noconfirm.out" || fail "install summary missing"
grep -q 'assigned automatically' "$WORKDIR/noconfirm.out" || fail "auto port on summary"
grep -q 'Returning to the service configuration menu' "$WORKDIR/noconfirm.out" || fail "No did not return to menu"
[[ "$(services_count)" == "1" ]] || fail "No should keep configured services"
unset FRP_CLIENT_TEST_INPUT
reset_test_input_fixture
pass "install confirmation No returns to menu"

# --- Install confirmation Yes proceeds -------------------------------------
SERVICES_FILE="$WORKDIR/services.json"
services_init
reset_test_input_fixture
export FRP_CLIENT_TEST_INPUT=$'\n1\n\n\n\n\n3\nY\n'
if ! collect_services_interactive >"$WORKDIR/yes.out" 2>"$WORKDIR/yes.err"; then
  fail "Yes should complete collect_services_interactive"
fi
grep -q 'Ready to install' "$WORKDIR/yes.out" || fail "summary before yes"
grep -q 'install Relay Engine (FRP) v0.72.1' "$WORKDIR/yes.out" || fail "frp version in summary"
grep -q 'Public port : assigned automatically' "$WORKDIR/yes.out" || fail "public port automatic"
[[ "$(services_count)" == "1" ]] || fail "yes count"
python3 - "$SERVICES_FILE" <<'PY' || fail "yes ssh payload"
import json,sys
data=json.loads(open(sys.argv[1]).read())
assert data[0]['id']=='ssh'
assert data[0]['local_ip']=='127.0.0.1'
assert int(data[0]['local_port'])==22
PY
unset FRP_CLIENT_TEST_INPUT
reset_test_input_fixture
pass "install confirmation Yes proceeds"

# --- Completion screen -----------------------------------------------------
cat >"$WORKDIR/done-services.json" <<'EOF'
[{"id":"ssh","name":"SSH","preset":"ssh","local_ip":"127.0.0.1","local_port":22,"remote_port":6002}]
EOF
print_complete "203.0.113.10" "$WORKDIR/done-services.json" >"$WORKDIR/complete.out"
need "$WORKDIR/complete.out" 'Data Relay Link Installation Complete' 'complete header'
need "$WORKDIR/complete.out" 'Your Data Relay Link Agent is running successfully' 'success line'
need "$WORKDIR/complete.out" 'Local target : 127.0.0.1:22' 'complete target'
need "$WORKDIR/complete.out" 'Public port  : 6002' 'complete public'
need "$WORKDIR/complete.out" 'ssh -p 6002 <username>@203.0.113.10' 'complete ssh'
need "$WORKDIR/complete.out" 'sudo drlink' 'complete drlink'
need "$WORKDIR/complete.out" 'sudo drlink' 'complete manage'
need "$WORKDIR/complete.out" 'sudo drlink show status' 'complete status'
need "$WORKDIR/complete.out" 'sudo drlink system info' 'complete info'
pass "installation complete screen"

# The name for people first, the address of the Server as the way that always works.
print_complete "203.0.113.10" "$WORKDIR/done-services.json" "access.example.com" >"$WORKDIR/complete-name.out"
need "$WORKDIR/complete-name.out" 'ssh -p 6002 <username>@access.example.com' 'preferred host'
need "$WORKDIR/complete-name.out" 'ssh -p 6002 <username>@203.0.113.10' 'fallback host'
pass "FRESH_INSTALL_OUTPUT_MATCHES_INFO"

echo
echo "GUIDED_UX_TEST=PASS"

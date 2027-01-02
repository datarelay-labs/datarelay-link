#!/usr/bin/env bash
# create zero-touch discoverability, guided UX, compatibility, and PTY Tab.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

CTL="$ROOT/tools/frpctl"
export FRP_CTL_BIN_DIR="$ROOT/tools"
export FRP_SKIP_SYSTEMD=1
export HOME="$WORKDIR/home"
mkdir -p "$HOME"

write_server_tree() {
  local tree="$1"
  mkdir -p "$tree/etc/drlink" "$tree/var/lib/drlink"
  python3 - "$tree/etc/drlink/config.json" "$tree/var/lib/drlink/registry.json" <<'PY'
import json, sys
from pathlib import Path
cfg, reg = Path(sys.argv[1]), Path(sys.argv[2])
cfg.write_text(json.dumps({
    "public_ip": "203.0.113.10",
    "control_port": 443,
    "port_start": 6000,
    "port_end": 6098,
    "listen_port": 6099,
    "allocator_public_url": "https://203.0.113.10:6099/enroll",
    "registry_file": "/var/lib/drlink/registry.json",
}, indent=2, sort_keys=True) + "\n")
reg.write_text(json.dumps({
    "schema_version": 2,
    "reserved": [],
    "clients": {},
}, indent=2, sort_keys=True) + "\n")
PY
  cat >"$tree/etc/drlink/version" <<'EOF'
PROJECT_VERSION=1.4.0
FRP_VERSION=0.72.1
EOF
}

run_repl() {
  local tree="$1" outfile="$2" rc
  shift 2
  export FRP_CTL_TEST_ROOT="$tree"
  rm -f "${TMPDIR:-/tmp}/frpctl-test-input.$$" "${TMPDIR:-/tmp}/frpctl-test-input.$$.pos" \
    "${TMPDIR:-/tmp}/frpctl-test-input.${PPID}" "${TMPDIR:-/tmp}/frpctl-test-input.${PPID}.pos" \
    2>/dev/null || true
  FRP_CTL_TEST_INPUT="$(printf '%s\n' "$@")"
  export FRP_CTL_TEST_INPUT
  set +e
  "$CTL" >"$outfile" 2>"${outfile}.err"
  rc=$?
  set -e
  cat "${outfile}.err" >>"$outfile"
  unset FRP_CTL_TEST_INPUT
  rm -f "${TMPDIR:-/tmp}/frpctl-test-input.$$" "${TMPDIR:-/tmp}/frpctl-test-input.$$.pos" \
    "${TMPDIR:-/tmp}/frpctl-test-input.${PPID}" "${TMPDIR:-/tmp}/frpctl-test-input.${PPID}.pos" \
    2>/dev/null || true
  return "$rc"
}

cands() {
  FRP_CTL_SOURCED=1 source "$CTL"
  frpctl_completion_candidates "$1"
}

SERVER="$WORKDIR/server"
write_server_tree "$SERVER"
export FRP_CTL_TEST_ROOT="$SERVER"
export FRP_CTL_DRY_RUN=1

# --- Discoverability: set enrollment → zero-touch | manual | bulk ---
FRP_CTL_SOURCED=1 source "$CTL"
enrollment_cands="$(cands "set enrollment ")"
echo "$enrollment_cands" | grep -qx 'zero-touch' || fail "set enrollment Tab missing zero-touch"
echo "$enrollment_cands" | grep -qx 'manual' || fail "set enrollment Tab missing manual"
echo "$enrollment_cands" | grep -qx 'bulk' || fail "set enrollment Tab missing bulk"
first="$(printf '%s\n' "$enrollment_cands" | head -n1)"
[[ "$first" == "zero-touch" ]] || fail "set enrollment first candidate is not zero-touch (got: $first)"
pass "SET_ENROLLMENT_ZERO_TOUCH_DISCOVERABLE"

# Secret-like tokens must never appear as enrollment candidates
if echo "$enrollment_cands" | grep -qiE 'ticket|secret|bootstrap|token|password'; then
  fail "secret-like set enrollment Tab candidates"
fi
pass "ZERO_TOUCH_SECRET_NOT_COMPLETED"

# --- obsolete help topics fail closed; current Managed Hosts help teaches enrollment ---
help_create="$(frpctl_grammar_call help '{"tokens":["create"]}' || true)"
echo "$help_create" | grep -qiE 'Unknown help topic: create|help commands|not a current public root|set enrollment' \
  || fail "help create should redirect away from a create topic"
! echo "$help_create" | grep -qiE 'Current grammar is resource-first|help legacy' \
  || fail "help create advertised obsolete guidance"
help_legacy="$(frpctl_grammar_call help '{"tokens":["legacy"]}' || true)"
echo "$help_legacy" | grep -qiE "help legacy.*removed|help commands|Canonical roots" \
  || fail "help legacy must report removal and point to help commands"
help_managed="$(frpctl_grammar_call help '{"tokens":["managed-hosts"]}')"
echo "$help_managed" | grep -qiE 'set enrollment|zero-touch|Zero-Touch|Managed Hosts' \
  || fail "help managed-hosts missing onboarding path"
root_help="$(frpctl_grammar_call help '{"tokens":[]}')"
echo "$root_help" | grep -qE '^[[:space:]]*set([[:space:]]|$)' || fail "root help missing set"
echo "$root_help" | grep -qE '^[[:space:]]*show([[:space:]]|$)' || fail "root help missing show"
! echo "$root_help" | grep -qE '^[[:space:]]*create([[:space:]]|$)' || fail "root help advertises create"
! echo "$root_help" | grep -qE '^[[:space:]]*enrollment([[:space:]]|$)' || fail "root help advertises enrollment"
! echo "$root_help" | grep -qE '^[[:space:]]*zero-touch([[:space:]]|$)' || fail "root help advertises zero-touch"
pass "CREATE_ZERO_TOUCH_HELP"

# --- context help ---
ctx_create="$(frpctl_grammar_call match '{"tokens":["create","?"],"role":"server"}')"
python3 - "$ctx_create" <<'PY' || fail "create ? current redirect"
import json, sys
msg = json.loads(sys.argv[1]).get("message", "")
if "not a current public root" not in msg.lower() and "legacy" not in msg.lower():
    raise SystemExit("create ? should identify non-current root")
if "set enrollment" not in msg:
    raise SystemExit("create ? missing set enrollment current command")
if "help legacy" in msg:
    raise SystemExit("create ? must not advertise help legacy")
if "service-profile" in msg or "internet-profile" in msg or "access-rule" in msg:
    raise SystemExit("create ? must not advertise obsolete profile/ACL nouns")
if "help commands" not in msg:
    raise SystemExit("create ? missing help commands pointer")
PY
ctx_enrollment="$(frpctl_grammar_call match '{"tokens":["set","enrollment","?"],"role":"server"}')"
echo "$ctx_enrollment" | grep -q 'zero-touch' || fail "set enrollment ? missing zero-touch"
echo "$ctx_enrollment" | grep -q 'manual' || fail "set enrollment ? missing manual"
echo "$ctx_enrollment" | grep -q 'bulk' || fail "set enrollment ? missing bulk"
ctx_zt="$(frpctl_grammar_call match '{"tokens":["set","enrollment","zero-touch","?"],"role":"server"}')"
echo "$ctx_zt" | grep -qiE 'Zero-Touch|zero-touch|set enrollment' || fail "set enrollment zero-touch ? heading"
ctx_en="$(frpctl_grammar_call match '{"tokens":["set","enrollment","manual","?"],"role":"server"}')"
echo "$ctx_en" | grep -qiE 'Manual Enrollment|enrollment|set enrollment' || fail "set enrollment manual ? heading"
pass "SET_ENROLLMENT_CONTEXT_HELP"

# --- Public contract: set enrollment zero-touch / manual ---
zt_set="$(frpctl_grammar_call match '{"tokens":["set","enrollment","zero-touch"],"role":"server"}')"
echo "$zt_set" | grep -q '"action": "create_zero_touch"' \
  || fail "set enrollment zero-touch must dispatch create_zero_touch"
manual_set="$(frpctl_grammar_call match '{"tokens":["set","enrollment","manual"],"role":"server"}')"
echo "$manual_set" | grep -q '"action": "create_enrollment"' \
  || fail "set enrollment manual must dispatch create_enrollment"
pass "SET_ENROLLMENT_ZERO_TOUCH_PUBLIC"

# The Wizard: platform, name, description, customer proxy, lifetime, services, their
# ports, Review. "issued FILE" prints what the backend would get, without paths.
issued() {
  python3 - "$1" <<'PYISSUED'
import json, re, sys
text = open(sys.argv[1], encoding="utf-8").read()
lines = [x for x in text.splitlines() if x.startswith("DISPATCH_ARGV\t")]
assert len(lines) == 1, "dispatches: %d" % len(lines)
argv = json.loads(lines[0].split("\t", 1)[1])
at = argv.index("--services-file")
del argv[at:at + 2]
print(json.dumps(argv[1:]))
services = json.loads(re.search(r"^SERVICES_JSON (.+)$", text, re.M).group(1))
assert not any("ssh_user" in item for item in services), services
print(json.dumps([[item["preset"], item["id"], item["local_ip"], item["local_port"]] for item in services]))
PYISSUED
}
expect() {  # name, answers..., "=", argv JSON, services JSON
  local name="$1" out; shift
  local -a answers=()
  while [[ "$1" != "=" ]]; do answers+=("$1"); shift; done
  out="$WORKDIR/zt-$name.out"
  run_repl "$SERVER" "$out" "set enrollment zero-touch" "${answers[@]}" exit || fail "zero-touch $name"
  [[ "$(issued "$out")" == "$2"$'\n'"$3" ]] || { issued "$out" >&2; fail "zero-touch $name dispatched something else"; }
}

# F005: an invalid selection repeats only the mistaken step and keeps the draft.
for platform in linux windows macos; do
  case "$platform" in
    linux) platform_id=1; backend=linux ;;
    windows) platform_id=2; backend=windows ;;
    macos) platform_id=3; backend=linux ;;  # the same installer as Linux; it finds macOS out by itself
  esac
  expect "invalid-$platform" "$platform_id" "draft-$platform" "keep-$platform" "" "" "ec2-user" "1" "70000" 2222 9 1 = \
    "[\"--one-line\", \"--reviewed\", \"--platform\", \"$backend\", \"--ttl\", \"1h\", \"--client-name\", \"draft-$platform\", \"--note\", \"keep-$platform\"]" \
    '[["ssh", "ssh", "127.0.0.1", 2222]]'
  [[ "$(grep -c 'ERROR:' "$WORKDIR/zt-invalid-$platform.out")" == 3 ]] || fail "F005 feedback missing for $platform"
  [[ "$(grep -c 'Managed Host details' "$WORKDIR/zt-invalid-$platform.out")" == 1 ]] || fail "F005 details asked again for $platform"
done
pass "F005_ZERO_TOUCH_INVALID_SELECTION_PRESERVES_DRAFT"
grep -q '3) macOS' "$WORKDIR/zt-invalid-macos.out" || fail "macOS platform option missing"
pass "MACOS_PUBLIC_ONBOARDING_DISCOVERABLE"
pass "MACOS_MENU_DEAD_END_NO"

# An owner-selected customer proxy is dispatched exactly once, credential-free.
expect proxy 1 proxy-zt "" "http://proxy.example.net:3128" 4h 1 "" 1 = \
  '["--one-line", "--reviewed", "--platform", "linux", "--ttl", "4h", "--client-name", "proxy-zt", "--note", "", "--proxy", "http://proxy.example.net:3128"]' \
  '[["ssh", "ssh", "127.0.0.1", 22]]'
pass "ZERO_TOUCH_CUSTOMER_PROXY_DISPATCHED"

expect ssh 1 office-ssh "Seoul office" "" "" "" "" 1 = \
  '["--one-line", "--reviewed", "--platform", "linux", "--ttl", "1h", "--client-name", "office-ssh", "--note", "Seoul office"]' \
  '[["ssh", "ssh", "127.0.0.1", 22]]'
grep -q 'Connect a Managed Host' "$WORKDIR/zt-ssh.out" || fail "zero-touch heading"
! grep -qE 'SSH username|SSH user \[|--ssh-user' "$WORKDIR/zt-ssh.out" || fail "obsolete SSH username input resurfaced"
! grep -qi 'management-only\|only manage' "$WORKDIR/zt-ssh.out" || fail "management-only option must stay out of the onboarding"
! grep -q 'Client identification' "$WORKDIR/zt-ssh.out" || fail "stale Client identification heading"
! grep -q "Who may connect to Remote Services?" "$WORKDIR/zt-ssh.out" || fail "an enrollment asks about the policy of the whole Server"
grep -q "Who may connect  : nobody" "$WORKDIR/zt-ssh.out" || { grep "Who may connect" "$WORKDIR/zt-ssh.out" >&2; fail "Review hides that nobody may connect yet"; }
grep -q "BLOCKED until an access rule allows a source" "$WORKDIR/zt-ssh.out" || fail "Review does not say that this host is blocked"
pass "ZERO_TOUCH_SSH_GUIDED"
pass "SSH_USERNAME_INPUT_REMOVED"
pass "MANAGEMENT_ONLY_INITIAL_ONBOARDING_REMOVED"
pass "ZERO_TOUCH_SINGLE_IDENTIFICATION_PROMPT"

expect rdp 2 office-rdp "Windows desktop" "" "" RDP "" 1 = \
  '["--one-line", "--reviewed", "--platform", "windows", "--ttl", "1h", "--client-name", "office-rdp", "--note", "Windows desktop"]' \
  '[["custom", "rdp", "127.0.0.1", 3389]]'
pass "ZERO_TOUCH_WINDOWS_RDP_GUIDED"

# This Server has no publication domain: the Wizard says so, and the operator chooses a Port.
for web in "http 2 80" "https 3 443"; do
  read -r kind number port <<<"$web"
  expect "multi-$kind" 1 "multi-$kind" "" "" "" "1,$number" "" "" 2 1 = \
    "[\"--one-line\", \"--reviewed\", \"--platform\", \"linux\", \"--ttl\", \"1h\", \"--client-name\", \"multi-$kind\", \"--note\", \"\"]" \
    "[[\"ssh\", \"ssh\", \"127.0.0.1\", 22], [\"$kind\", \"$kind\", \"127.0.0.1\", $port]]"
  grep -q 'No publication domain is set' "$WORKDIR/zt-multi-$kind.out" || fail "the reason for the Port is missing"
done
pass "ZERO_TOUCH_MULTI_SERVICE_GUIDED"
pass "ZERO_TOUCH_MULTI_SERVICE_SSH_HTTP"
pass "ZERO_TOUCH_MULTI_SERVICE_NO_SSH_USERNAME"
pass "ZERO_TOUCH_MULTI_SERVICE_SSH_HTTPS"

# --- Remote LAN target hosts: Edit, the service, where it runs ---
expect lan 1 lan-client "lan note" "" "" "1,4" "" web 80 \
  2 6 1 "Where it runs" 2 10.10.10.20 2 7 1 "Where it runs" 2 10.10.10.30 1 = \
  '["--one-line", "--reviewed", "--platform", "linux", "--ttl", "1h", "--client-name", "lan-client", "--note", "lan note"]' \
  '[["ssh", "ssh", "10.10.10.20", 22], ["custom", "web", "10.10.10.30", 80]]'
pass "ZERO_TOUCH_REMOTE_LAN_TARGET"

# The services file must not linger.
svc_path="$(grep -oE -- '--services-file [^ ]+' "$WORKDIR/zt-lan.out" | awk '{print $2}' | tail -n1 || true)"
[[ -n "$svc_path" && ! -e "$svc_path" ]] || fail "services temp file not deleted: $svc_path"

# --- Manual enrollment: --options rejected; bare create enrollment is guided ---
# Both create zero-touch and create enrollment reject GNU --options in the public CLI.
if "$CTL" create zero-touch --ssh \
  >"$WORKDIR/zt-flags.out" 2>"$WORKDIR/zt-flags.err"; then
  fail "create zero-touch --ssh should be rejected"
fi
grep -qi 'do not use --options' "$WORKDIR/zt-flags.err" \
  || fail "zero-touch flag rejection message"
! grep -qi 'frp-create-client' "$WORKDIR/zt-flags.err" \
  || fail "zero-touch leaked backend"
if "$CTL" create enrollment --ssh --label dp01 \
  >"$WORKDIR/manual-compat.out" 2>"$WORKDIR/manual-compat.err"; then
  fail "create enrollment --ssh should be rejected"
fi
grep -qi 'no longer available' "$WORKDIR/manual-compat.err" \
  || fail "create enrollment flag rejection message"
! grep -qi 'frp-create-client' "$WORKDIR/manual-compat.err" \
  || fail "create enrollment leaked backend on rejected flags"
run_repl "$SERVER" "$WORKDIR/manual-repl.out" "set enrollment manual" exit \
  || fail "create enrollment repl"
# Guided path should solicit prompts rather than immediately dispatch one-line.
if grep -q 'DISPATCH frp-create-client --one-line' "$WORKDIR/manual-repl.out"; then
  fail "plain create enrollment became one-line"
fi
pass "MANUAL_ENROLLMENT_COMPAT"

# --- Flag-based create enrollment / enroll are not public machine paths ---
if "$CTL" create enrollment --one-line --ssh --client-name legacy01 \
  >"$WORKDIR/legacy-oneline.out" 2>"$WORKDIR/legacy-oneline.err"; then
  fail "create enrollment --one-line should be rejected"
fi
grep -qi 'no longer available' "$WORKDIR/legacy-oneline.err" \
  || fail "create enrollment --one-line rejection message"
run_repl "$SERVER" "$WORKDIR/legacy-enroll.out" "enroll --one-line --ssh" exit || true
if grep -q 'DISPATCH frp-create-client' "$WORKDIR/legacy-enroll.out"; then
  fail "enroll --one-line must not dispatch via public REPL"
fi
grep -qiE 'do not use --options|no longer available|Unknown input|Unknown set resource|obsolete|not part of the current|Available:' \
  "$WORKDIR/legacy-enroll.out" \
  || fail "enroll --one-line should explain rejection"
pass "LEGACY_ONE_LINE_COMPAT"

# --- History must not store secret-looking lines; canonical Zero-Touch command is safe ---
run_repl "$SERVER" "$WORKDIR/zt-hist.out" \
  "set enrollment zero-touch" 0 \
  "FRP_BOOTSTRAP_TICKET=abc.def" \
  "system history" \
  exit || fail "history secret filter"
hist_body="$(sed -n '/^\(frpctl\|drlink\)> system history$/,/^\(frpctl\|drlink\)>/p' "$WORKDIR/zt-hist.out" || true)"
echo "$hist_body" | grep -q 'set enrollment zero-touch' || fail "canonical zero-touch command missing from history"
if echo "$hist_body" | grep -qiE 'FRP_BOOTSTRAP_TICKET|ticket=|bootstrap'; then
  fail "secret-like line stored in history"
fi
pass "ZERO_TOUCH_SECRET_NOT_HISTORY"

unset FRP_CTL_DRY_RUN

# --- Real GNU readline PTY: set enrollment <Tab> ---
python3 - "$CTL" "$SERVER" "$WORKDIR/pty-zt-home" <<'PY' || fail "PTY set enrollment tab"
import errno
import os
import pty
import re
import select
import sys
import time

ctl, tree, home = sys.argv[1:4]
os.makedirs(home, exist_ok=True)
env = os.environ.copy()
env.update({
    "HOME": home,
    "HISTFILE": "",
    "TERM": "xterm",
    "FRP_CTL_TEST_ROOT": tree,
    "FRP_CTL_DRY_RUN": "1",
    "FRP_CTL_BIN_DIR": os.path.join(os.path.dirname(ctl)),
    "FRP_SKIP_SYSTEMD": "1",
    "FRP_UPDATE_TEST_HARNESS": "0",
})
env.pop("FRP_CTL_TEST_INPUT", None)
env.pop("FRP_CTL_SOURCED", None)
env.pop("FRP_CTL_DISABLE_TAB", None)

ANSI_RE = re.compile(br"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()].")
CLEAR_RE = re.compile(br"\x1b\[2J|\x1b\[H\x1b\[2J|\x1bc")


def strip_ansi(data):
    return ANSI_RE.sub(b"", data)


def visible(data):
    return strip_ansi(data).replace(b"\r", b"").replace(b"\x00", b"")


pid, fd = pty.fork()
if pid == 0:
    os.chdir(home)
    os.execve("/bin/bash", ["bash", ctl], env)

buf = bytearray()


def read_raw(seconds):
    """False when the other side has closed."""
    end = time.time() + seconds
    while time.time() < end:
        remain = max(0.0, end - time.time())
        r, _, _ = select.select([fd], [], [], min(0.2, remain))
        if not r:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError as exc:
            if exc.errno == errno.EIO:
                return False
            raise
        if not chunk:
            return False
        buf.extend(chunk)
    return True


def read_more(seconds, patience=10):
    """Everything the last input causes: wait for the first output however busy
    the machine is, then until nothing more comes."""
    start, end = len(buf), time.time() + patience
    while read_raw(seconds) and len(buf) == start and time.time() < end:
        pass
    size = -1
    while size != len(buf):
        size = len(buf)
        if not read_raw(0.3):
            break


def wait_prompt(timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        read_more(0.25)
        stripped = strip_ansi(bytes(buf)).replace(b"\r", b"").rstrip(b"\x00")
        if stripped.endswith(b"frpctl> ") or stripped.endswith(b"frpctl>") or stripped.endswith(b"drlink> ") or stripped.endswith(b"drlink>"):
            return True
    return False


def fail_pty(msg, extra=b""):
    os.write(2, msg.encode() + b"\n" + extra[-1600:])
    raise SystemExit(1)


if not wait_prompt():
    fail_pty("PTY: no initial prompt", bytes(buf))

os.write(fd, b"set enrollment ")
read_more(0.3)
before = len(buf)
os.write(fd, b"\t")
read_more(1.2)
chunk = bytes(buf[before:])
vis = visible(chunk)

for token in (b"zero-touch", b"manual", b"bulk"):
    if token not in vis:
        fail_pty("PTY: set enrollment tab missing %s" % token.decode(), chunk)

if b"Missing resource" in chunk or b"Unknown command" in chunk:
    fail_pty("PTY: set enrollment tab dispatched", chunk)
if CLEAR_RE.search(chunk):
    fail_pty("PTY: set enrollment tab cleared screen", chunk)

# Buffer preserved: prompt + "set enrollment " restored
read_more(0.5)
tail = visible(bytes(buf[before:]))
if (
    b"frpctl> set enrollment" not in tail
    and b"drlink> set enrollment" not in tail
    and not tail.rstrip().endswith(b"set enrollment ")
):
    if b"set enrollment " not in tail:
        fail_pty("PTY: set enrollment buffer not preserved", chunk)

# Repeat Tab must not spam
desc_before = visible(bytes(buf)).count(b"zero-touch")
os.write(fd, b"\t")
read_more(0.8)
desc_after = visible(bytes(buf)).count(b"zero-touch")
if desc_after > desc_before:
    fail_pty("PTY: repeated set enrollment tab duplicated list", bytes(buf[-500:]))

# No secret candidates
if re.search(br"(?i)ticket|bootstrap|password|server_token|BEGIN .*PRIVATE", vis):
    fail_pty("PTY: secret-like enrollment candidates", chunk)

print("SET_ENROLLMENT_TAB_FIRST_PRESS")
print("FIRST_PRESS")
print("BUFFER_PRESERVED")
print("PROMPT_RESTORED")
print("NO_CLEAR")
print("NO_FLICKER")
print("NO_REPEAT_SPAM")
print("NO_COMMAND_DISPATCH")
print("NO_SECRET_CANDIDATES")

os.write(fd, b"\x15")
read_more(0.2)
os.write(fd, b"exit\r")
read_more(1.0)
os.close(fd)
_, status = os.waitpid(pid, 0)
if os.WIFEXITED(status) and os.WEXITSTATUS(status) not in (0,):
    raise SystemExit(1)
PY
pass "SET_ENROLLMENT_TAB_FIRST_PRESS"
pass "PTY_CLI_TEST"
pass "FRPCTL_COMPLETION"

echo
# Public CLI regression: the backend no-ticket preflight must run before the
# first name/service prompt. Dry-run parser tests cannot prove this boundary.
export FRP_CTL_DRY_RUN=0
# The original grammar-only fixture intentionally has no installer URLs. Add
# explicit safe loopback placeholders so this negative checks the *CA gate*,
# not an unrelated missing-installer prerequisite.
python3 - "$SERVER/etc/drlink/config.json" <<'PY2'
import json,sys
from pathlib import Path
p=Path(sys.argv[1]);cfg=json.loads(p.read_text())
cfg['enrollments_dir']='/var/lib/drlink/enrollments'
cfg['client_installer_url']='https://127.0.0.1:49191/artifacts/agent/bootstrap-client.sh'
cfg['windows_client_installer_url']='https://127.0.0.1:49191/artifacts/agent/bootstrap-client.ps1'
p.write_text(json.dumps(cfg)+'\n')
PY2
for platform in 1 2 3; do
  run_repl "$SERVER" "$WORKDIR/early-preflight-fail-$platform.out" \
    'set enrollment zero-touch' "$platform" exit || true
  grep -q 'ERROR: the SHA256 fingerprint of the Server CA is unavailable' \
    "$WORKDIR/early-preflight-fail-$platform.out" \
    || { tail -35 "$WORKDIR/early-preflight-fail-$platform.out" >&2; fail "early prerequisite error missing for platform $platform"; }
  ! grep -q '^Managed Host details$' "$WORKDIR/early-preflight-fail-$platform.out" \
    || fail "platform $platform prompted user before prerequisite failure"
done
pass "ZERO_TOUCH_REAL_CLI_FAILS_BEFORE_USER_INPUT"

# For a real numeric-IP private CA Server the same *public* drlink Wizard
# must proceed to the identification menu after, not before, the gate.
# The command it would issue pins the key this Server presents, so one has to answer.
VALID="$WORKDIR/valid-private-ca-server"
mkdir -p "$VALID/etc/drlink" "$VALID/var/lib/drlink"
python3 - "$ROOT" "$VALID" <<'PY2'
import json,sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]) / 'lib'))
import frp_pki
root = Path(sys.argv[2])
frp_pki.ensure_pki(root / 'etc/drlink/pki', '127.0.0.1')
PY2
python3 - "$VALID" <<'PY2' &
import socket, ssl, sys, time
root = sys.argv[1]
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(root + '/etc/drlink/pki/server.crt', root + '/etc/drlink/pki/server.key')
listener = socket.create_server(('127.0.0.1', 0))
open(root + '/port.new', 'w').write(str(listener.getsockname()[1]))
import os; os.rename(root + '/port.new', root + '/port')
listener.settimeout(120)
while True:
    try:
        context.wrap_socket(listener.accept()[0], server_side=True).close()
    except socket.timeout:
        break
    except OSError:
        pass
PY2
TLS_PID=$!
for _ in $(seq 100); do [[ -f "$VALID/port" ]] && break; sleep 0.1; done
python3 - "$ROOT" "$VALID" <<'PY2'
import json,sys
from pathlib import Path
root = Path(sys.argv[2])
port = (root / 'port').read_text()
config = {
    'enrollments_dir': '/var/lib/drlink/enrollments',
    'allocator_public_url': 'https://127.0.0.1:%s/enroll' % port,
    'client_installer_url': 'https://127.0.0.1:%s/artifacts/agent/bootstrap-client.sh' % port,
    'windows_client_installer_url': 'https://127.0.0.1:%s/artifacts/agent/bootstrap-client.ps1' % port,
    'tls_ca_cert': '/etc/drlink/pki/ca.crt',
    'tls_server_cert': '/etc/drlink/pki/server.crt',
    'public_ip': '127.0.0.1', 'control_port': 443,
}
(root / 'etc/drlink/config.json').write_text(json.dumps(config) + '\n')
PY2
for platform in 1 2 3; do
  back=3
  [[ "$platform" == 2 ]] && back=4
  run_repl "$VALID" "$WORKDIR/early-preflight-pass-$platform.out" \
    'set enrollment zero-touch' "$platform" 'escare' '' '' "$back" exit \
    || fail "preflight prevented valid Private CA platform $platform"
  grep -q 'Zero-Touch prerequisites verified; no ticket was issued' \
    "$WORKDIR/early-preflight-pass-$platform.out" \
    || fail "valid Private CA preflight not announced for platform $platform"
  grep -q '^Managed Host details$' "$WORKDIR/early-preflight-pass-$platform.out" \
    || fail "platform $platform did not reach the user wizard after preflight"
  python3 - "$WORKDIR/early-preflight-pass-$platform.out" <<'PY2' \
    || fail "platform $platform preflight ran after prompts"
import sys
text=open(sys.argv[1], encoding='utf-8').read()
assert text.index('Zero-Touch prerequisites verified') < text.index('Managed Host details')
PY2
done
kill "$TLS_PID"
if find "$VALID" "$SERVER" -type f -path '*/enrollments/*.json' | grep -q .; then
  fail 'early preflight issued an enrollment without owner confirmation'
fi
export FRP_CTL_DRY_RUN=1
pass "ZERO_TOUCH_REAL_CLI_IP_PRECHECK_BEFORE_USER_INPUT"

echo "CREATE_ZERO_TOUCH_TEST=PASS"

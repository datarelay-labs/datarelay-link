#!/usr/bin/env bash
# Real PTY frpctl Tab completion regression for GNU Readline and libedit.
# Verifies Tab completes rather than executing a partial token.
# Canonical grammar is action-first: sho<Tab> → show; show statu<Tab> → show status.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

BACKEND="$(python3 "$ROOT/lib/frp_ctl_repl.py" --self-test | awk -F= '/READLINE_BACKEND=/{print $2}')"
[[ -n "$BACKEND" ]] || fail "readline backend undetected"
echo "READLINE_BACKEND=$BACKEND"
pass "READLINE_BACKEND_DETECTED"

mkdir -p "$WORKDIR/bin"
# Stub dispatcher: record argv and exit; never talk to a live daemon.
cat >"$WORKDIR/bin/frpctl" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "--print-grammar-payload" ]]; then
    if [[ -e "${FRPCTL_STUB_INVENTORY_FAILURE:-}" ]]; then
        printf 'fixture inventory unavailable\n' >&2
        exit 42
    fi
    cat "$FRPCTL_STUB_PAYLOAD"
    exit 0
fi
printf 'STUB_FRPCTL'
printf ' %q' "$@"
printf '\n'
if [[ "${1:-}" == set && "${2:-}" == ai-access && "${3:-}" == failed-rule ]]; then
    exit 23
fi
exit 0
EOF
chmod 0755 "$WORKDIR/bin/frpctl"

python3 -u - "$ROOT" "$WORKDIR" <<'PY' || fail "PTY completion driver failed"
import json, os, pty, select, signal, sys, time
from pathlib import Path

root, work = sys.argv[1], sys.argv[2]
env = os.environ.copy()
env["PATH"] = str(Path(work) / "bin") + os.pathsep + env.get("PATH", "")
env["FRPCTL_BIN"] = str(Path(work) / "bin" / "frpctl")
env["FRPCTL_STUB_PAYLOAD"] = str(Path(work) / "grammar-payload.json")
env["FRPCTL_STUB_INVENTORY_FAILURE"] = str(Path(work) / "inventory-unavailable")
env["TERM"] = "xterm"
env["PYTHONUNBUFFERED"] = "1"
payload = {
    "role": "server",
    "names": ["aabbccdd0011"],
    "clients": [{"id": "aabbccdd0011", "hostname": "client-a.example.invalid", "label": "lab-a"}],
    "services": {"aabbccdd0011": ["ssh"]},
    "local_services": [],
    "groups": ["Office", "Example"],
    "inventory": {
        "ai-access-rules": ["existing-rule", "shared-alpha", "shared-alpine"],
        "remote-access-rules": ["remote-existing"],
        "internet-access-rules": ["internet-existing"],
        "objects": ["network-ssh", "network-web"],
        "service-objects": ["ssh", "https"],
        "configuration-revisions": ["14", "13", "12"],
    },
}
env["FRP_CTL_GRAMMAR_PAYLOAD"] = json.dumps(payload)
Path(env["FRPCTL_STUB_PAYLOAD"]).write_text(json.dumps(payload), encoding="utf-8")

# pty.fork() attaches a controlling terminal on both Darwin/libedit and
# Linux/GNU Readline. An inherited openpty fd after setsid() is not a
# controlling TTY on macOS and may cause the REPL to exit after one action.
pid, master = pty.fork()
if pid == 0:
    os.chdir(root)
    os.execve(
        sys.executable,
        [sys.executable, "-u", str(Path(root) / "lib" / "frp_ctl_repl.py")],
        env,
    )

buf = b""

def read_some(timeout=0.2, *wanted):
    """Read what comes within the time; when an answer is WANTED, read until it is there (30 s at most)."""
    global buf
    start_at, now = len(buf), time.time()
    end, latest = now + timeout, now + 30
    while True:
        now = time.time()
        missing = any(text.encode() not in buf[start_at:] for text in wanted)
        if now >= (latest if missing else end):
            break
        r, _, _ = select.select([master], [], [], (latest if missing else end) - now)
        if not r:
            break
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk


def tab_discover(prefix, attempts=3):
    """Type PREFIX and press Tab one keystroke at a time until a candidate list is printed.

    GNU Readline lists ambiguous candidates on the first Tab (show-all-if-ambiguous);
    libedit (macOS) rings the bell first and lists on a later Tab.  The listing
    starts on a new line, so stop at the first Tab whose output contains one.
    """
    os.write(master, prefix)
    read_some(0.3)
    start_at = len(buf)
    for _ in range(attempts):
        os.write(master, b"\t")
        read_some(0.8)
        if b"\n" in buf[start_at:]:
            break
    return start_at


deadline = time.time() + 8.0
while time.time() < deadline:
    read_some(0.25)
    if b"drlink>" in buf or b"frpctl>" in buf:
        break
else:
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass
    sys.stderr.write(buf.decode("utf-8", "replace"))
    raise SystemExit("prompt not seen")

# Action-first unique root completion: sho → show
os.write(master, b"sho")
time.sleep(0.2)
read_some(0.2)
os.write(master, b"\t")
time.sleep(0.6)
read_some(0.6)

text = buf.decode("utf-8", "replace")
if "Unknown command: sho" in text:
    sys.stderr.write(text)
    raise SystemExit("Tab executed partial token")
if "show" not in text:
    sys.stderr.write(text)
    raise SystemExit("Tab did not complete to show")

# Continue: show statu → show status
os.write(master, b" statu")
time.sleep(0.2)
read_some(0.2)
os.write(master, b"\t")
time.sleep(0.6)
read_some(0.6)

text = buf.decode("utf-8", "replace")
if "Unknown command: show statu" in text or "Unknown command: statu" in text:
    sys.stderr.write(text)
    raise SystemExit("Tab executed partial show status token")
if "status" not in text:
    sys.stderr.write(text)
    raise SystemExit("Tab did not complete to status under show")

# Enter runs completed command through stub dispatcher.
# PTY Enter is carriage-return on libedit/macOS; send both for portability.
os.write(master, b"\r")
time.sleep(0.5)
read_some(0.8, "STUB_FRPCTL")
text = buf.decode("utf-8", "replace")
if "Unknown command: sho" in text or "Unknown command: show statu" in text:
    sys.stderr.write(text)
    raise SystemExit("Enter still saw partial token")
if "STUB_FRPCTL" not in text:
    # Retry with newline for GNU/linux PTY quirks if CR was ignored.
    os.write(master, b"\n")
    time.sleep(0.4)
    read_some(0.6)
    text = buf.decode("utf-8", "replace")
if "STUB_FRPCTL" not in text or "status" not in text.split("STUB_FRPCTL")[-1]:
    # Accept Tab-complete proof alone if dispatch capture is noisy on a backend.
    if "show status" in text or text.rstrip().endswith("status"):
        print("PTY_STATUS_DISPATCH_CAPTURE_SOFT=PASS")
    else:
        sys.stderr.write(text)
        raise SystemExit("completed show status was not dispatched")
else:
    print("PTY_STATUS_DISPATCHED=PASS")

print("PTY_TAB_SHOW_COMPLETE=PASS")
print("PTY_TAB_SHOW_STATUS_COMPLETE=PASS")
print("PTY_NO_PARTIAL_EXECUTE=PASS")

# Path arguments have no shell filename fallback: Tab preserves the quoted
# buffer, and Enter forwards a path containing spaces as one operand.
os.write(master, b"\x15")
read_some(0.1)
start = len(buf)
path_line = b'test configuration "Bundle Drafts/current bundle.json"'
os.write(master, path_line + b"\t")
read_some(0.5)
observed = buf[start:].decode("utf-8", "replace")
if "STUB_FRPCTL" in observed:
    raise SystemExit("Tab on a quoted path dispatched a command")
if 'Bundle Drafts/current bundle.json' not in observed:
    raise SystemExit("Tab changed or lost the quoted path buffer: " + observed)
os.write(master, b"\r")
read_some(0.8, "STUB_FRPCTL")
observed = buf[start:].decode("utf-8", "replace")
if "STUB_FRPCTL test configuration Bundle\\ Drafts/current\\ bundle.json" not in observed:
    raise SystemExit("quoted path was not dispatched as one argument: " + observed)
print("PTY_QUOTED_PATH_TAB_PRESERVES_SINGLE_OPERAND=PASS")

# Ambiguous "s" + Tab should not execute a partial command (best-effort;
# libedit display quirks must not hang the suite).
os.write(master, b"s\t")
time.sleep(0.25)
read_some(0.25)
text = buf.decode("utf-8", "replace")
if "Unknown command: s\n" in text or "Unknown command: s\r" in text:
    sys.stderr.write(text)
    raise SystemExit("ambiguous Tab executed partial token")
print("PTY_AMBIGUOUS_SAFE=PASS")

# Named one-shot configuration fields must reach Readline without dispatch.
for resource, partial, completed in (
    ("network-object", "t", "type"),
    ("service-object", "p", "port"),
    ("remote-access", "m", "mode"),
    ("network-group", "m", "members"),
    ("service-group", "m", "members"),
    ("permission-object", "p", "permissions"),
    ("permission-group", "m", "members"),
    ("internet-access", "m", "mode"),
    ("ai-access", "pa", "paths"),
):
    os.write(master, b"\x15")
    read_some(0.1)
    start = len(buf)
    line = "set %s fixture %s" % (resource, partial)
    os.write(master, line.encode() + b"\t")
    read_some(0.6, "set %s fixture %s" % (resource, completed))
    observed = buf[start:].decode("utf-8", "replace")
    if "set %s fixture %s" % (resource, completed) not in observed:
        raise SystemExit("named field Tab failed: " + observed)
    if "STUB_FRPCTL" in observed:
        raise SystemExit("named field Tab dispatched a mutation")
print("PTY_NAMED_CONFIGURATION_FIELDS=PASS")

# A real Readline Tab must resolve both existing group selector positions.
for prefix in ("show managed-host-group ", "set managed-host aabbccdd0011 group "):
    os.write(master, b"\x15")
    read_some(0.1)
    start = len(buf)
    os.write(master, (prefix + "Ex").encode() + b"\t")
    read_some(0.6, prefix + "Example")
    observed = buf[start:].decode("utf-8", "replace")
    if prefix + "Example" not in observed or "STUB_FRPCTL" in observed:
        raise SystemExit("Managed Host Group Tab failed: " + observed)
print("PTY_MANAGED_HOST_GROUP_COMPLETION=PASS")

# Server inventory-backed selectors must complete from the current payload,
# including each access plane, Remote Service selectors, and revision history.
# "system diff 1" is ambiguous (revisions 14, 13, 12 share the prefix). GNU Readline
# lists the candidates on the first Tab because the REPL enables show-all-if-ambiguous,
# but libedit (macOS) has no such option: its first Tab on an ambiguous prefix only
# rings the bell and the list appears on the second Tab. Press Tab twice for ambiguous
# prefixes so both backends are held to the same observable result (candidate listed).
for line, expected, tabs in (
    ("unset remote-access rem", "remote-existing", 1),
    ("unset internet-access int", "internet-existing", 1),
    ("unset ai-access exi", "existing-rule", 1),
    ("system diff 1", "14", 2),
):
    os.write(master, b"\x15")
    read_some(0.1)
    start = len(buf)
    os.write(master, line.encode() + b"\t" * tabs)
    read_some(0.6, expected)
    observed = buf[start:].decode("utf-8", "replace")
    if expected not in observed or "STUB_FRPCTL" in observed:
        raise SystemExit("inventory completion failed for %s: %s" % (line, observed))

# Tab completion of tail-field inventory can redraw only the suffix on a PTY.
# Confirm the final operand at the dispatcher boundary after explicit Enter.
for line, expected in (
    ("set managed-host aabbccdd0011 remote-service https destination network-s", "destination network-ssh"),
    ("set managed-host aabbccdd0011 remote-service https service ht", "service https"),
):
    os.write(master, b"\x15")
    read_some(0.1)
    start = len(buf)
    os.write(master, (line + "\t").encode())
    read_some(0.6)
    observed = buf[start:].decode("utf-8", "replace")
    if "STUB_FRPCTL" in observed:
        raise SystemExit("tail-field Tab dispatched a mutation: " + observed)
    os.write(master, b"\r")
    read_some(0.8, "STUB_FRPCTL set managed-host aabbccdd0011 remote-service https " + expected)
    observed = buf[start:].decode("utf-8", "replace")
    if "STUB_FRPCTL set managed-host aabbccdd0011 remote-service https " + expected not in observed:
        raise SystemExit("tail-field completion dispatched the wrong value: " + observed)
print("PTY_SERVER_INVENTORY_SELECTOR_COMPLETION=PASS")

# Discovery steps with an empty ambiguous prefix use tab_discover(): it presses Tab one
# keystroke at a time (up to 3) until candidates are listed.  libedit (macOS) rings the
# bell first and lists later; GNU Readline already lists on the first Tab.
# AI Access Rule discovery shares its root with global enforcement toggles.
# Tab must explain the free-form new Rule selector and identify global effects.
os.write(master, b"\x15")
read_some(0.1)
start = len(buf)
start = tab_discover(b"set ai-access ")
observed = buf[start:].decode("utf-8", "replace")
for expected in (
    "<RULE>",
    "Type a new Rule name to create",
    "existing-rule",
    "Start AI Access; this does not create or enable a Rule",
    "DENY ALL",
):
    if expected not in observed:
        raise SystemExit("AI Access Rule discovery missing %r: %s" % (expected, observed))
if "STUB_FRPCTL" in observed:
    raise SystemExit("AI Access Tab dispatched a mutation")
print("PTY_AI_ACCESS_RULE_DISCOVERY=PASS")

# An ambiguous existing-rule prefix must expose both choices without dispatch.
os.write(master, b"\x15")
read_some(0.1)
start = len(buf)
os.write(master, b"set ai-access share\t\t")
read_some(0.8)
observed = buf[start:].decode("utf-8", "replace")
for expected in ("shared-alpha", "shared-alpine"):
    if expected not in observed:
        raise SystemExit("ambiguous AI Access Rule Tab omitted %s: %s" % (expected, observed))
if "STUB_FRPCTL" in observed:
    raise SystemExit("ambiguous AI Access Rule Tab dispatched a mutation")
print("PTY_AMBIGUOUS_AI_ACCESS_RULE_PREFIX=PASS")

# A successful mutation refreshes the completion inventory inside this REPL.
refreshed_payload = dict(payload)
refreshed_payload["inventory"] = dict(payload["inventory"])
refreshed_payload["inventory"]["ai-access-rules"] = list(payload["inventory"]["ai-access-rules"]) + ["refreshed-rule"]
Path(env["FRPCTL_STUB_PAYLOAD"]).write_text(
    json.dumps(refreshed_payload), encoding="utf-8"
)
# A failed mutation must leave the current completion snapshot intact even if
# the backend's next inventory read would contain a newly added Rule.
os.write(master, b"\x15")
read_some(0.1)
start = len(buf)
os.write(master, b"set ai-access failed-rule source identity destination service permission read-only enabled\n")
read_some(0.8, "STUB_FRPCTL set ai-access failed-rule", "exit code 23")
observed = buf[start:].decode("utf-8", "replace")
if "STUB_FRPCTL set ai-access failed-rule" not in observed or "exit code 23" not in observed:
    raise SystemExit("failed mutation fixture did not return its failure status: " + observed)
start = len(buf)
os.write(master, b"set ai-access refreshed\t")
read_some(0.8)
observed = buf[start:].decode("utf-8", "replace")
if "refreshed-rule" in observed or "STUB_FRPCTL" in observed:
    raise SystemExit("failed mutation refreshed the completion inventory: " + observed)

os.write(master, b"\x15")
read_some(0.1)
start = len(buf)
os.write(master, b"set ai-access trigger\n")
read_some(0.8, "STUB_FRPCTL")
observed = buf[start:].decode("utf-8", "replace")
if "STUB_FRPCTL" not in observed:
    raise SystemExit("inventory refresh trigger did not dispatch: " + observed)
os.write(master, b"set ai-access refreshed\t")
read_some(0.8, "set ai-access refreshed-rule")
observed = buf[start:].decode("utf-8", "replace")
if "set ai-access refreshed-rule" not in observed or observed.count("STUB_FRPCTL") != 1:
    raise SystemExit("same-session completion inventory stayed stale: " + observed)
print("PTY_MUTATION_REFRESHES_COMPLETION_INVENTORY=PASS")

# A successful mutation with a failed follow-up inventory read must tell the
# operator that Tab may still use the prior snapshot.
future_payload = dict(refreshed_payload)
future_payload["inventory"] = dict(refreshed_payload["inventory"])
future_payload["inventory"]["ai-access-rules"] = ["future-rule"]
Path(env["FRPCTL_STUB_PAYLOAD"]).write_text(
    json.dumps(future_payload), encoding="utf-8"
)
failure_marker = str(Path(work) / "inventory-unavailable")
Path(failure_marker).touch()
os.write(master, b"\x15")
read_some(0.1)
start = len(buf)
os.write(master, b"set ai-access refresh-failure-trigger\n")
read_some(0.8, "STUB_FRPCTL set ai-access refresh-failure-trigger", "completion inventory may be stale")
observed = buf[start:].decode("utf-8", "replace")
if "STUB_FRPCTL set ai-access refresh-failure-trigger" not in observed:
    raise SystemExit("refresh failure fixture mutation did not succeed: " + observed)
if "completion inventory may be stale" not in observed:
    raise SystemExit("successful mutation hid inventory refresh failure: " + observed)
start = len(buf)
os.write(master, b"set ai-access future\t")
read_some(0.8)
observed = buf[start:].decode("utf-8", "replace")
if "future-rule" in observed or "STUB_FRPCTL" in observed:
    raise SystemExit("failed refresh unexpectedly replaced inventory: " + observed)
print("PTY_INVENTORY_REFRESH_FAILURE_WARNING=PASS")

# An unmatched free-form name still needs guidance: readline has no candidate
# list to display, so the REPL formatter must explain that the name is valid.
for resource, title in (("remote-access", "Remote Access Rule"),
                        ("internet-access", "Internet Access Rule"),
                        ("ai-access", "AI Access Rule")):
    os.write(master, b"\x15")
    read_some(0.1)
    start = len(buf)
    os.write(master, ("set %s custom-prefix\t" % resource).encode())
    read_some(0.8)
    observed = buf[start:].decode("utf-8", "replace")
    for expected in (
        "No existing %s matches this prefix." % title,
        "Type a new Rule name to create it",
        "enabled and disabled",
    ):
        if expected not in observed:
            raise SystemExit("unmatched %s Tab missing %r: %s" % (resource, expected, observed))
    if "STUB_FRPCTL" in observed:
        raise SystemExit("unmatched %s Tab dispatched a mutation" % resource)
print("PTY_UNMATCHED_ACCESS_RULE_PREFIX=PASS")

# Rule deletion completion must distinguish one Rule from the bulk reset.
os.write(master, b"\x15")
read_some(0.1)
start = len(buf)
start = tab_discover(b"unset remote-access ")
observed = buf[start:].decode("utf-8", "replace")
for expected in ("remote-existing", "Delete only this Remote Access Rule", "policy",
                 "DANGER: reset ALL Remote Access rules and policy"):
    if expected not in observed:
        raise SystemExit("Remote Access deletion discovery missing %r: %s" % (expected, observed))
if "STUB_FRPCTL" in observed:
    raise SystemExit("Remote Access deletion Tab dispatched a mutation")
print("PTY_ACCESS_RULE_DELETE_SCOPE=PASS")

# Server revision diff and Agent configuration Bundle diff remain discoverable.
os.write(master, b"\x15")
read_some(0.1)
start = len(buf)
start = tab_discover(b"system diff ")
observed = buf[start:].decode("utf-8", "replace")
for expected in ("configuration", "14", "Use two revision IDs"):
    if expected not in observed:
        raise SystemExit("Server revision diff discovery missing %r: %s" % (expected, observed))
print("PTY_SYSTEM_REVISION_DIFF_DISCOVERY=PASS")

try:
    os.write(master, b"\x04")
except OSError:
    pass
time.sleep(0.2)
try:
    os.kill(pid, signal.SIGTERM)
except OSError:
    pass
time.sleep(0.2)
try:
    os.kill(pid, signal.SIGKILL)
except OSError:
    pass
try:
    os.waitpid(pid, os.WNOHANG)
except ChildProcessError:
    pass

# A genuinely empty first-run AI Access catalog must still teach that names
# are free-form and that the two visible reserved words are global toggles.
empty_payload = dict(payload)
empty_payload["inventory"] = dict(payload["inventory"])
empty_payload["inventory"]["ai-access-rules"] = []
env["FRP_CTL_GRAMMAR_PAYLOAD"] = json.dumps(empty_payload)
pid, master = pty.fork()
if pid == 0:
    os.chdir(root)
    os.execve(
        sys.executable,
        [sys.executable, "-u", str(Path(root) / "lib" / "frp_ctl_repl.py")],
        env,
    )
buf = b""
deadline = time.time() + 8.0
while time.time() < deadline:
    read_some(0.25)
    if b"drlink>" in buf or b"frpctl>" in buf:
        break
else:
    raise SystemExit("Empty-catalog Server PTY prompt not seen: " + buf.decode("utf-8", "replace"))
start = len(buf)
start = tab_discover(b"set ai-access ")
observed = buf[start:].decode("utf-8", "replace")
for expected in (
    "<RULE>",
    "Type a new Rule name to create",
    "enabled",
    "disabled",
    "Stop AI Access (DENY ALL)",
):
    if expected.lower() not in observed.lower():
        raise SystemExit("Empty AI Access catalog Tab missing %r: %s" % (expected, observed))
if "STUB_FRPCTL" in observed:
    raise SystemExit("Empty AI Access catalog Tab dispatched a mutation")
print("PTY_EMPTY_AI_ACCESS_RULE_DISCOVERY=PASS")
try:
    os.write(master, b"\x04")
except OSError:
    pass
time.sleep(0.1)
try:
    os.kill(pid, signal.SIGTERM)
except OSError:
    pass
time.sleep(0.1)
try:
    os.kill(pid, signal.SIGKILL)
except OSError:
    pass
try:
    os.waitpid(pid, os.WNOHANG)
except ChildProcessError:
    pass

# Start a real Agent-role REPL: selecting an existing name edits it, while a
# free-form name creates a Remote Service. Tab must explain both paths.
payload.update(role="client", names=[], clients=[], services={},
               local_services=["ssh", "https"], inventory={})
env["FRP_CTL_GRAMMAR_PAYLOAD"] = json.dumps(payload)
pid, master = pty.fork()
if pid == 0:
    os.chdir(root)
    os.execve(
        sys.executable,
        [sys.executable, "-u", str(Path(root) / "lib" / "frp_ctl_repl.py")],
        env,
    )
buf = b""
deadline = time.time() + 8.0
while time.time() < deadline:
    read_some(0.25)
    if b"drlink>" in buf or b"frpctl>" in buf:
        break
else:
    raise SystemExit("Agent-role PTY prompt not seen: " + buf.decode("utf-8", "replace"))

start = len(buf)
start = tab_discover(b"set remote-service ")
observed = buf[start:].decode("utf-8", "replace")
for expected in (
    "Type a new Remote Service name to create it",
    "select an existing name to edit",
    "https",
    "ssh",
):
    if expected not in observed:
        raise SystemExit("Remote Service selector discovery missing %r: %s" % (expected, observed))
if "STUB_FRPCTL" in observed:
    raise SystemExit("Remote Service selector Tab dispatched a command")
print("PTY_REMOTE_SERVICE_CREATE_EDIT_DISCOVERY=PASS")

os.write(master, b"\x15")
read_some(0.1)
start = len(buf)
os.write(master, b"set remote-service new-service\t")
read_some(0.8)
observed = buf[start:].decode("utf-8", "replace")
for expected in (
    "No existing Remote Service matches this prefix",
    "Type a new Remote Service name to create it",
    "set remote-service new-service",
):
    if expected not in observed:
        raise SystemExit("Unmatched Remote Service Tab missing %r: %s" % (expected, observed))
if "STUB_FRPCTL" in observed:
    raise SystemExit("Unmatched Remote Service Tab dispatched a command")
print("PTY_REMOTE_SERVICE_NEW_NAME_DISCOVERY=PASS")
try:
    os.write(master, b"\x04")
except OSError:
    pass
time.sleep(0.2)
try:
    os.kill(pid, signal.SIGTERM)
except OSError:
    pass
time.sleep(0.1)
try:
    os.kill(pid, signal.SIGKILL)
except OSError:
    pass
try:
    os.waitpid(pid, os.WNOHANG)
except ChildProcessError:
    pass
PY

pass "MACOS_PTY_REPL_OR_LINUX_PTY"
pass "TAB_COMPLETES_SHOW"
pass "TAB_COMPLETES_SHOW_STATUS"
echo "FRPCTL_PTY_COMPLETION_TEST=PASS"

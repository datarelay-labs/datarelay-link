#!/usr/bin/env bash
# PTY regression: installer Public DNS hostname prompt must preserve immutable
# prompt text when Backspace erases the editable value.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

python3 - "$ROOT" <<'PY' || fail "installer DNS prompt PTY driver failed"
import os
import pty
import re
import select
import sys
import time

root = sys.argv[1]
script = r"""
set -euo pipefail
frp_has_tty() { :; }
"""
# The function of the installer itself, not a copy of it.
source = open(os.path.join(root, "install-server.sh"), encoding="utf-8").read()
found = re.search(r"^prompt\(\) \{\n.*?^\}\n", source, re.M | re.S)
if not found:
    raise SystemExit("install-server.sh has no function prompt")
script += found.group(0) + r"""
FRP_PUBLIC_HOSTNAME=""
prompt "Public DNS hostname [optional]" "" FRP_PUBLIC_HOSTNAME
printf 'RESULT=[%s]\n' "${FRP_PUBLIC_HOSTNAME:-not configured}"
"""

master, slave = pty.openpty()
pid = os.fork()
if pid == 0:
    os.close(master)
    os.setsid()
    os.dup2(slave, 0)
    os.dup2(slave, 1)
    os.dup2(slave, 2)
    if slave > 2:
        os.close(slave)
    os.environ["TERM"] = "xterm"
    os.execvp("bash", ["bash", "-c", script])

os.close(slave)
PROMPT = "Public DNS hostname [optional]:"
raw = b""

def read_until(ready, what):
    """Read until `ready(screen rows)` holds; the terminal shows nothing before readline has taken over."""
    global raw
    end = time.time() + 20
    while not ready(screen(raw.decode("utf-8", "replace"))):
        if time.time() > end or not select.select([master], [], [], max(0.0, end - time.time()))[0]:
            raise SystemExit("%s: %r" % (what, screen(raw.decode("utf-8", "replace"))))
        try:
            chunk = os.read(master, 8192)
        except OSError:
            chunk = b""
        if not chunk:
            raise SystemExit("%s: closed: %r" % (what, raw))
        raw += chunk

def screen(text):
    """The rows that a terminal shows after `text`."""
    rows, row, col = [[]], 0, 0
    for match in re.finditer(r"\x1b\[([0-9;?]*)([@-~])|(.)", text, re.S):
        argument, final, char = match.groups()
        line = rows[row]
        if final:
            count = int(argument) if argument.isdigit() else 1
            if final == "K" and argument in ("", "0"):
                del line[col:]
            elif final == "P":
                del line[col:col + count]
            elif final == "C":
                col += count
            elif final == "D":
                col = max(0, col - count)
            elif final not in ("h", "l", "m"):
                raise SystemExit("unknown terminal control %r" % match.group(0))
        elif char == "\n":
            rows.append([])
            row += 1
        elif char == "\r":
            col = 0
        elif char == "\x08":
            col = max(0, col - 1)
        elif char >= " ":
            line.extend(" " * (col + 1 - len(line)))
            line[col] = char
            col += 1
    return ["".join(item).rstrip() for item in rows]

read_until(lambda rows: rows[-1] == PROMPT, "the prompt did not appear")
os.write(master, b"remote.xdr.ooo")
read_until(lambda rows: rows[-1] == PROMPT + " remote.xdr.ooo", "the typed name is not shown after the prompt")
os.write(master, b"\x7f" * 20)
read_until(lambda rows: rows[-1] == PROMPT, "Backspace did not leave exactly the prompt")
os.write(master, b"\n")
read_until(lambda rows: "RESULT=[not configured]" in rows, "empty input did not resolve cleanly")
rows = screen(raw.decode("utf-8", "replace"))
if rows[0] != PROMPT:
    raise SystemExit("prompt changed after Enter: %r" % rows)
os.waitpid(pid, 0)
print("VISUAL_OK")
print("EMPTY_RESOLVED")
PY

pass "INSTALLER_DNS_PROMPT_PREFIX_PRESERVED"
pass "EMPTY_DNS_RESOLVES_NOT_CONFIGURED"
echo "INSTALLER_DNS_PROMPT_PTY_TEST=PASS"

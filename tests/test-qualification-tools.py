#!/usr/bin/env python3
"""The tools that qualify a release must be able to fail. Local only: no host, no root, no network."""
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
MATRIX, EXTENDED = ROOT / "tests/run-real-e2e-matrix.sh", ROOT / "tests/run-prod-qual-extended.sh"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Proxy:
    """Answers CONNECT. Keeps at most ``limit`` tunnels, ends them after ``life`` seconds, and may talk in them."""
    def __init__(self, limit, life=None, chatty=False, refuse_after=None):
        self.limit, self.life, self.chatty, self.refuse_after, self.open, self.count = limit, life, chatty, refuse_after, 0, 0
        self.lock, self.server = threading.Lock(), socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                channel = self.server.accept()[0]
            except OSError:
                return
            threading.Thread(target=self.one, args=(channel,), daemon=True).start()

    def one(self, channel):
        with channel:
            channel.recv(4096)
            with self.lock:
                self.count += 1
                admitted = self.open < self.limit and (self.refuse_after is None or self.count <= self.refuse_after)
                self.open += admitted
            if not admitted:
                channel.sendall(b"HTTP/1.1 503 Service Unavailable\r\n\r\n")
                return
            channel.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            if self.chatty:
                threading.Event().wait(0.3)
                channel.sendall(b"hello")
            channel.settimeout(self.life)
            try:
                channel.recv(1)
            except OSError:
                pass
            with self.lock:
                self.open -= 1


class CapacityProbeTest(unittest.TestCase):
    def probe(self, proxy, *more):
        self.addCleanup(proxy.server.close)
        got = subprocess.run([sys.executable, str(ROOT / "tests/lib/connection-capacity-probe.py"), "127.0.0.1", str(proxy.port),
                              "--each", "14", "--expect-open", "10", "--hold", "4", *more], capture_output=True, text=True, timeout=90)
        self.assertRegex(got.stdout, r"(?m)^(NOT_)?OK \{", got.stderr)
        return got.returncode, json.loads(got.stdout.splitlines()[-1].split(" ", 1)[1])

    def test_a_load_that_stays_passes_also_when_data_arrives(self):
        for proxy in (Proxy(10), Proxy(10, chatty=True)):
            code, seen = self.probe(proxy)
            self.assertEqual((code, seen["least_open_in_hold"], seen["replaced"]), (0, 10, 0), seen)

    def test_an_ended_tunnel_is_replaced(self):
        code, seen = self.probe(Proxy(10, life=1.5))
        self.assertEqual(code, 0, seen)
        self.assertGreater(seen["replaced"], 0)

    def test_a_load_that_fades_away_is_no_pass(self):
        code, seen = self.probe(Proxy(10, life=1.5, refuse_after=14))
        self.assertNotEqual(code, 0, seen)
        self.assertLess(seen["least_open_in_hold"], 9)


class IdentityLimitTest(unittest.TestCase):
    def test_a_neighbour_with_other_errors_is_no_pass(self):
        run = load("mcp_acceptance", ROOT / "tests/run-mcp-acceptance.py")
        good = {"answered_before_the_limit": 600, "limit": 600, "refused": 10, "sent_after": 10, "neighbour_sent": 150, "neighbour_answered": 150}
        self.assertEqual(run.identity_limit_verdict(good), "PASS")
        for change in ({"neighbour_answered": 149}, {"neighbour_answered": 0}, {"refused": 0}, {"answered_before_the_limit": 599},
                       {"neighbour_sent": 0, "neighbour_answered": 0}):
            with self.subTest(change=change):
                self.assertEqual(run.identity_limit_verdict(dict(good, **change)), "FAIL")


class RebootTest(unittest.TestCase):
    """The reboot part of the matrix, with a stand-in for ssh."""
    def run_part(self, after, external=True):
        text = MATRIX.read_text()
        start = text.index('  note "==== FLEET server reboot ===="')
        end = text.index('note "FLEET_REBOOT_RECOVERY=FAIL"', start)
        end = text.index("\n  fi\n", end) + 6
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp, "part.sh")
            script.write_text('''set -uo pipefail
OUT_ROOT=%s; SERVER_ALIAS=server; SERVER_IP=192.0.2.1; SSH_OPTS=(-o x=y); FAILED=0; RAN=0
SSH_KEY=k; fleet_profiles=(p)
mkdir -p "$OUT_ROOT/p"; echo 1 >"$OUT_ROOT/p/ssh-public-port.txt"; echo u >"$OUT_ROOT/p/ssh-user.txt"; echo same >"$OUT_ROOT/fleet-ports-before-reboot.json"
note() { printf '%%s\\n' "$*"; }
sleep() { :; }
ssh() {
  case "$*" in
    *boot_id*) if [[ -e "$OUT_ROOT/rebooted" ]]; then printf '%%s' %r; else echo before; fi ;;
    *"sudo reboot"*) : >"$OUT_ROOT/rebooted"; return 255 ;;
    *hostname*) %s ;;
    *) echo same ;;
  esac
}
''' % (tmp, after, "echo host" if external else "return 255") + text[start:end])
            env = dict(os.environ, PATH=tmp + ":" + os.environ["PATH"])
            return subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=120, env=env).stdout

    def test_only_another_boot_id_is_a_reboot(self):
        out = self.run_part("after")
        self.assertIn("FLEET_SERVER_REBOOTED=PASS", out)
        self.assertIn("FLEET_REBOOT_RECOVERY=PASS", out)
        self.assertIn("FLEET_REBOOT_RECOVERY=FAIL", self.run_part("after", external=False))
        for after in ("before", ""):
            with self.subTest(after=after):
                out = self.run_part(after)
                self.assertIn("FLEET_SERVER_REBOOTED=FAIL", out)
                self.assertIn("FLEET_REBOOT_RECOVERY=FAIL", out)


class WindowsAuditTest(unittest.TestCase):
    """The rows of the Server log that count for the Windows host."""
    def check(self, rows):
        text = EXTENDED.read_text()
        start = text.index("egress-windows-audit.err\" <<'PY'\n")
        body = text[text.index("\n", start) + 1:text.index("\nPY\n", start)]
        import base64
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp, "log")
            log.write_text("".join(json.dumps(r) + "\n" for r in [{"hostname": "example.com", "decision": "ALLOW", "source_ip": "192.0.2.5"}] + rows))
            return subprocess.run([sys.executable, "-", "1", base64.urlsafe_b64encode(str(log).encode()).decode(), "windows-1.drlink-e2e.invalid"],
                                  input=body, capture_output=True, text=True, timeout=60)

    def test_requests_of_another_host_do_not_count(self):
        row = lambda name, decision, ip: {"hostname": name, "decision": decision, "source_ip": ip}
        mark = row("windows-1.drlink-e2e.invalid", "DENY", "192.0.2.9")
        ours, other = row("example.com", "ALLOW", "192.0.2.9"), row("example.com", "ALLOW", "192.0.2.5")
        self.assertEqual(self.check([mark, ours, ours]).returncode, 0)
        for rows in ([mark, other, other], [mark, ours, other], [ours, ours], [mark, mark, ours, ours],
                     [dict(mark, decision="ALLOW"), ours, ours], []):
            with self.subTest(rows=rows):
                self.assertNotEqual(self.check(rows).returncode, 0)


class SuiteListTest(unittest.TestCase):
    def test_every_windows_test_is_listed_once(self):
        text = (ROOT / "tests/windows/run-all.ps1").read_text()
        block = text[text.index("$tests"):]
        names = re.findall(r"^\s*'(test-[\w-]+\.ps1)',?\s*$", block[:block.index("\n)")], re.M)
        self.assertGreater(len(names), 40)
        self.assertEqual(sorted(n for n in set(names) if names.count(n) > 1), [])
        self.assertIn("$twice.Count", text)

    def test_the_privileged_run_takes_back_only_what_it_added(self):
        text = (ROOT / "tests/run-privileged.sh").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp, "log")
            tools = Path(tmp, "bin")
            tools.mkdir()
            for name in ("useradd", "groupadd", "usermod", "gpasswd", "userdel", "groupdel"):
                (tools / name).write_text("#!/bin/sh\necho %s \"$@\" >>%s\n" % (name, log))
                (tools / name).chmod(0o755)
            for present in (True, False):
                log.write_text("")
                (tools / "id").write_text("#!/bin/sh\n" + ("echo drlink-egress drlink-run\n" if present else "exit 1\n"))
                (tools / "getent").write_text("#!/bin/sh\nexit %d\n" % (0 if present else 2))
                for name in ("id", "getent"):
                    (tools / name).chmod(0o755)
                start = text.index("made=()")
                cleanup = text[start:text.index("\n}\n", start) + 3]
                begin = text.index("if ! id drlink-egress")
                accounts = text[begin:text.index("usermod -a -G drlink-run drlink-egress\nfi\n", begin) + len("usermod -a -G drlink-run drlink-egress\nfi\n")]
                script = "set -u\nwork=%s/none\n%s\n%s\ncleanup\n" % (tmp, cleanup, accounts)
                got = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60,
                                     env=dict(os.environ, PATH="%s:%s" % (tools, os.environ["PATH"])))
                said = log.read_text()
                with self.subTest(present=present, said=said, err=got.stderr):
                    self.assertEqual("useradd" in said, not present)
                    self.assertEqual("userdel drlink-egress" in said, not present)
                    self.assertEqual("gpasswd -d drlink-egress drlink-run" in said, not present)


if __name__ == "__main__":
    unittest.main()

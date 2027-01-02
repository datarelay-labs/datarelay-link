#!/usr/bin/env python3
"""The short URL E2E closes the public address it opened, on every way out, and only its own.

The real runner runs here with real processes. Only the hosts, cloudflared and the internet are stand-ins:
"ssh HOST COMMAND" runs the command on this machine, and curl to a public name goes to the proxy of the run.
"""
import json
import os
import signal
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tests/run-short-url-e2e.sh"

SSH = """#!/bin/bash
[ "$1" = -G ] && { echo "hostname 192.0.2.8"; exit 0; }
while [ "$1" = -o ]; do shift 2; done
shift
exec bash -c "$*"
"""
SUDO = """#!/bin/bash
echo "$*" >> "$STAND/sudo"
exit 0
"""
CLOUDFLARED = """#!/bin/bash
[ -n "$NO_ADDRESS" ] && { echo "failed to request quick Tunnel"; exec sleep 600; }
echo "INF |  https://stand-in-name.trycloudflare.com  |"
exec sleep 600
"""
# The installer is public. The temporary name answers as the test says.
CURL = """#!/bin/bash
url="${@: -1}"
case "$url" in
  *raw.githubusercontent.com*) echo 200; exit 0 ;;
  https://stand-in-name.trycloudflare.com/*) echo x >> "$STAND/asked"
    [ "$EDGE" = arrives ] && exec /usr/bin/curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:$SHORT_URL_PROXY_PORT/${url#https://*/}"
    echo "curl: (6) Could not resolve host: stand-in-name.trycloudflare.com" >&2; echo 000; exit 6 ;;
  *) exec /usr/bin/curl "$@" ;;
esac
"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def processes(text):
    found = []
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            if text.encode() in path.read_bytes():
                found.append(int(path.parent.name))
        except OSError:
            pass
    return found


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.stand, self.runs, bin_dir = self.dir / "stand", self.dir / "runs", self.dir / "bin"
        for d in (self.stand, self.runs, bin_dir):
            d.mkdir()
        for name, text in (("ssh", SSH), ("sudo", SUDO), ("cloudflared", CLOUDFLARED), ("curl", CURL)):
            (bin_dir / name).write_text(text)
            (bin_dir / name).chmod(0o755)
        inventory = self.dir / "hosts.json"
        inventory.write_text(json.dumps({"version": 1, "hosts": [
            {"ssh_alias": "stand-in-server", "role": "server", "disposable": True, "server_ip": "192.0.2.8",
             "public_hostname": "192.0.2.8", "server_purpose": "functional-performance"},
            {"ssh_alias": "stand-in-agent", "role": "agent", "disposable": True, "profile": "ubuntu-24.04",
             "platform_kind": "linux", "expected_hostname": "agent", "tunnel_user": "tester"}]}))
        inventory.chmod(0o600)
        digest = subprocess.run(["sha256sum", str(bin_dir / "cloudflared")], capture_output=True, text=True).stdout.split()[0]
        self.port, self.run_id = free_port(), "test-%d-%d" % (os.getpid(), time.monotonic_ns() % 10**9)
        self.own = str(self.runs / ("drlink-short-url-" + self.run_id))
        self.env = {**{k: v for k, v in os.environ.items() if not k.startswith(("FRP_", "SHORT_URL_"))},
                    "PATH": "%s:%s" % (bin_dir, os.environ["PATH"]), "STAND": str(self.stand), "SHORT_URL_BASE": str(self.runs),
                    "SHORT_URL_PROXY_PORT": str(self.port), "SHORT_URL_UPSTREAM_PORT": str(free_port()), "SHORT_URL_EDGE_ATTEMPTS": "3", "SHORT_URL_EDGE_SECONDS": "0.2",
                    "DRLINK_E2E_HOST_INVENTORY": str(inventory), "FRP_E2E_RUN_ID": self.run_id, "FRP_E2E_OUT_DIR": str(self.dir / "out"),
                    "FRP_E2E_SERVER_ALIAS": "stand-in-server", "FRP_E2E_SERVER_IP": "192.0.2.8", "FRP_E2E_PUBLIC_HOSTNAME": "192.0.2.8",
                    "FRP_E2E_CLOUDFLARED_PATH": str(bin_dir / "cloudflared"), "FRP_E2E_CLOUDFLARED_SHA256": digest}
        # Another run on the same Server at the same time, with a name that begins like ours.
        self.other = Path(self.own + "-other")
        self.other.mkdir()
        self.neighbour = subprocess.Popen(["bash", "-c", "exec -a '%s/cloudflared' sleep 600" % self.other])
        self.addCleanup(self.neighbour.wait)
        self.addCleanup(self.neighbour.kill)
        self.addCleanup(lambda: [os.kill(p, signal.SIGKILL) for p in processes(self.own + "/")])

    def start(self, **env):
        return subprocess.Popen(["bash", str(RUNNER)], env={**self.env, **env}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, start_new_session=True)

    def finish(self, process, timeout=90):
        text = process.communicate(timeout=timeout)[0]
        self.assertEqual(processes(self.own + "/"), [], "a process of this run is left\n" + text)
        self.assertFalse(Path(self.own).exists(), text)
        self.assertIsNone(self.neighbour.poll(), "the other run was stopped")
        self.assertTrue(self.other.exists())
        self.assertNotIn("SHORT_URL_REAL_E2E=PASS", text)
        return process.returncode, text

    def wait_until(self, check, seconds=30):
        until = time.monotonic() + seconds
        while not check():
            self.assertLess(time.monotonic(), until, "it did not come to this step")
            time.sleep(0.1)

    def both_running(self):
        return len(processes(self.own + "/")) >= 3      # the proxy and cloudflared, each below its time limit


class EveryWayOut(Base):
    def test_a_name_that_is_not_published_is_blocked_and_not_a_result_about_the_product(self):
        code, text = self.finish(self.start(EDGE="nowhere"))
        self.assertEqual(code, 3, text)
        self.assertIn("BLOCKED external service", text)
        self.assertIn("Could not resolve host", text)
        self.assertIn("SHORT_URL_REAL_E2E=BLOCKED", text)
        self.assertIn("SHORT_URL_CLEANUP=PASS", text)
        for word in ("PASS PUBLIC_PROXY_TUNNEL", "PASS STOCK_OS_TRUST", "FAIL "):
            self.assertNotIn(word, text)

    def test_a_request_that_arrives_and_gets_a_wrong_answer_is_a_failure_of_the_product(self):
        code, text = self.finish(self.start(EDGE="arrives"))        # nothing listens behind the proxy
        self.assertEqual(code, 1, text)
        self.assertIn("FAIL a request arrived", text)
        self.assertIn("SHORT_URL_CLEANUP=PASS", text)

    def test_no_address_from_cloudflare_is_blocked(self):
        code, text = self.finish(self.start(NO_ADDRESS="1", SHORT_URL_HOSTNAME_ATTEMPTS="2"))
        self.assertEqual(code, 3, text)
        self.assertIn("BLOCKED test fixture: Cloudflare gave no temporary address", text)

    def test_an_interrupt_and_a_timeout_close_it_too(self):
        for sent, expected in ((signal.SIGINT, 130), (signal.SIGTERM, 143), (signal.SIGHUP, 129)):
            with self.subTest(sent):
                process = self.start(EDGE="nowhere", SHORT_URL_EDGE_ATTEMPTS="500")
                self.wait_until(self.both_running)
                os.killpg(process.pid, sent)
                code, text = self.finish(process)
                self.assertEqual(code, expected, text)
                self.assertIn("SHORT_URL_CLEANUP=PASS", text)
        process = subprocess.run(["timeout", "8", "bash", str(RUNNER)], capture_output=True, text=True,
                                 env={**self.env, "EDGE": "nowhere", "SHORT_URL_EDGE_ATTEMPTS": "500"})
        self.assertEqual(process.returncode, 124)
        self.wait_until(lambda: not processes(self.own + "/"), 15)
        self.assertIsNone(self.neighbour.poll())

    def test_a_runner_that_is_killed_leaves_nothing_for_long(self):
        process = self.start(EDGE="nowhere", SHORT_URL_EDGE_ATTEMPTS="500", SHORT_URL_MAX_SECONDS="6")
        self.wait_until(self.both_running)
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        self.wait_until(lambda: not processes(self.own + "/"), 20)
        self.assertIsNone(self.neighbour.poll())

    def test_a_port_that_somebody_uses_is_blocked_and_left_alone(self):
        with socket.socket() as used:
            used.bind(("127.0.0.1", self.port))
            used.listen()
            code, text = self.finish(self.start(EDGE="arrives"))
            self.assertEqual(code, 3, text)
            self.assertIn("in use", text)


class Success(Base):
    """The library alone: the steps after the public address need a real Server."""

    def test_a_request_that_arrived_and_the_clean_up_after_success(self):
        script = r'''
set -euo pipefail
source "$LIB"; ssh_server() { bash -c "$*"; }
short_url_begin "$FRP_E2E_RUN_ID"; short_url_cleanup
short_url_start_proxy "$SHORT_URL_PROXY_PORT" <<'PY'
import http.server, os
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *a): print(fmt % a, flush=True)
    def do_GET(self):
        self.send_response(200); self.end_headers()
http.server.ThreadingHTTPServer(("127.0.0.1", int(os.environ["PORT"])), H).serve_forever()
PY
short_url_start_tunnel "$SHORT_URL_PROXY_PORT"; sleep 1
[[ "$(short_url_hostname)" == stand-in-name.trycloudflare.com ]]
short_url_wait_public_edge stand-in-name.trycloudflare.com && echo ARRIVED
short_url_cleanup && echo CLEAN
short_url_cleanup && echo AGAIN
'''
        done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60,
                              env={**self.env, "EDGE": "arrives", "LIB": str(ROOT / "tests/lib/short-url-tunnel.sh")})
        self.assertEqual(done.stdout.split(), ["ARRIVED", "CLEAN", "AGAIN"], done.stderr)
        self.assertEqual(processes(self.own + "/"), [])
        self.assertIsNone(self.neighbour.poll())


class Source(unittest.TestCase):
    def test_every_variable_of_the_runner_is_defined(self):
        text = RUNNER.read_text()
        self.assertNotRegex(text, r"\$\{?SERVER_IP\b")
        found = subprocess.run(["shellcheck", "-S", "warning", "-i", "SC2154", "-x", "-P", str(ROOT / "tests"), str(RUNNER)],
                               capture_output=True, text=True) if subprocess.run(["which", "shellcheck"], capture_output=True).returncode == 0 else None
        if found is not None:
            self.assertEqual(found.stdout.strip(), "")

    def test_no_process_is_looked_for_by_its_name(self):
        for path in (RUNNER, ROOT / "tests/lib/short-url-tunnel.sh"):
            self.assertNotRegex(path.read_text(), r"pkill|killall|pgrep")


if __name__ == "__main__":
    unittest.main()

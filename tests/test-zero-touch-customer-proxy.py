#!/usr/bin/env python3
"""AP-1: owner-selected customer proxy in the Zero-Touch entry and Bootstrap.

Renderer checks, and the login step run by a real bash on a terminal against a real
CONNECT proxy: no ticket is issued and no Agent is installed.
"""
from __future__ import annotations

import os
import pty
import re
import select
import socket
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

sys.path.insert(0, str(ROOT / "tests"))

import drlink_agent_proxy as agent_proxy  # noqa: E402
import frp_zero_touch as zt  # noqa: E402

AUTHORITY = "remote.xdr.ooo"
LOCATOR = "A3xK9mP2"
URL = "https://%s/%s" % (AUTHORITY, LOCATOR)
PROXY = "http://10.10.10.100:8080"
CA = "a" * 64
CA_PEM = "-----BEGIN CERTIFICATE-----\nMIIBdummy\n-----END CERTIFICATE-----\n"
INSTALLER = "https://remote.xdr.ooo/dist/bootstrap-client.sh"


class EntryCommand(unittest.TestCase):
    def test_no_proxy_command_is_unchanged(self):
        self.assertEqual(zt.render_entry_command(AUTHORITY, LOCATOR, "linux"),
                         "curl -kfsS %s|sudo bash" % URL)
        self.assertEqual(zt.render_entry_command(AUTHORITY, LOCATOR, "linux", proxy=None),
                         "curl -kfsS %s|sudo bash" % URL)
        self.assertEqual(zt.render_entry_command(AUTHORITY, LOCATOR, "windows", proxy=""),
                         "iex(curl.exe -kfsS %s|Out-String)" % URL)

    def test_proxy_adds_only_the_downloader_proxy_option(self):
        for os_name in ("linux", "macos"):
            self.assertEqual(zt.render_entry_command(AUTHORITY, LOCATOR, os_name, proxy=PROXY),
                             "curl -kfsS -x %s %s|sudo bash" % (PROXY, URL))
        self.assertEqual(zt.render_entry_command(AUTHORITY, LOCATOR, "windows", proxy=PROXY),
                         "iex(curl.exe -kfsS -x %s %s|Out-String)" % (PROXY, URL))

    def test_command_keeps_one_locator_and_one_authority(self):
        command = zt.render_entry_command(AUTHORITY, LOCATOR, "linux", proxy=PROXY)
        self.assertEqual(command.count(LOCATOR), 1)
        self.assertEqual(len(re.findall(r"https://", command)), 1)

    def test_proxy_is_validated_and_never_carries_credentials(self):
        for value in ("http://alice:s3cret@10.10.10.100:8080",
                      "https://10.10.10.100:8080",
                      "http://10.10.10.100",
                      "http://10.10.10.100:8080/path",
                      "http://10.10.10.100:8080?a=1",
                      "http://10.10.10.100:8080 ;id",
                      "socks5://10.10.10.100:1080",
                      "10.10.10.100:8080",
                      "http://10.10.10.100:0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                zt.render_entry_command(AUTHORITY, LOCATOR, "linux", proxy=value)


class BootstrapScript(unittest.TestCase):
    def render(self, **kw):
        return zt.render_short_url_bootstrap_script(
            "https://%s" % AUTHORITY, CA, INSTALLER,
            entry_locator=LOCATOR, ca_pem=CA_PEM, **kw)

    def test_script_without_proxy_mentions_no_proxy(self):
        script = self.render()
        for token in ("_proxy", "_PROXY", "-x http"):
            self.assertNotIn(token, script)

    def test_script_routes_installer_downloads_through_the_proxy(self):
        script = self.render(customer_proxy=PROXY)
        self.assertIn("DRLINK_CUSTOMER_PROXY='%s'" % PROXY, script)
        for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
            self.assertRegex(script, r"export .*\b%s=" % name)
        # The selected proxy must not be weakened or silently bypassed.
        self.assertNotIn("--insecure", script)
        self.assertNotIn("unset http_proxy", script)
        self.assertNotIn("unset https_proxy", script)
        self.assertNotIn("no_proxy=", script)

    def test_proxy_is_validated_in_the_bootstrap_script_too(self):
        for value in ("http://alice:s3cret@10.10.10.100:8080", "https://10.10.10.100:8080",
                      "http://10.10.10.100:8080/x", "http://10.10.10.100"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.render(customer_proxy=value)

    def test_windows_script_carries_the_same_setting(self):
        script = zt.render_short_url_windows_bootstrap_script(
            "https://%s" % AUTHORITY, CA, INSTALLER,
            entry_locator=LOCATOR, ca_pem=CA_PEM, customer_proxy=PROXY)
        self.assertIn(PROXY, script)
        self.assertIn("DRLINK_CUSTOMER_PROXY", script)
        plain = zt.render_short_url_windows_bootstrap_script(
            "https://%s" % AUTHORITY, CA, INSTALLER,
            entry_locator=LOCATOR, ca_pem=CA_PEM)
        self.assertNotIn("DRLINK_CUSTOMER_PROXY", plain)
        self.assertNotIn("WebProxy", plain)


class ProxyLogin(unittest.TestCase):
    """A proxy that wants a login: asked for on the Agent Host, never in an argument."""

    PASSWORD = "p@ss: w/%\"'$(id)\u00e9"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        target = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(target.close)
        self.allocator = "https://127.0.0.1:%d" % target.getsockname()[1]

        def answer():  # not TLS: the CONNECT result is all that matters
            while True:
                try:
                    target.accept()[0].close()
                except OSError:
                    return
        threading.Thread(target=answer, daemon=True).start()

    def proxy(self, auth):
        port = socket.create_server(("127.0.0.1", 0))
        number = port.getsockname()[1]
        port.close()
        self.log = self.tmp / "proxy.log"
        server = subprocess.Popen(
            [sys.executable, str(ROOT / "tests/connect_proxy_fixture.py"), "--listen",
             "127.0.0.1:%d" % number, "--log", str(self.log)] + (["--auth", auth] if auth else []),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", number), 1).close()
                break
            except OSError:
                time.sleep(0.05)
        return "http://127.0.0.1:%d" % number

    def run_login(self, endpoint, answers, terminal=True):
        """Run the step the way ``curl | sudo bash`` does: the script is standard input."""
        script = ("set -euo pipefail\n" + zt._entry_posix_proxy(endpoint, self.allocator)
                  + '\nprintf "%s" "$DRLINK_CUSTOMER_PROXY" > "$OUT"\n'
                  + '[[ "$https_proxy" == "$DRLINK_CUSTOMER_PROXY" && "$HTTP_PROXY" == "$https_proxy" ]]\n')
        out = self.tmp / "out"
        env = dict(os.environ, OUT=str(out), NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
        if not terminal:
            done = subprocess.run(["setsid", "bash"], input=script, env=env, text=True,
                                  capture_output=True, timeout=60)
            return done.returncode, done.stdout + done.stderr, out
        read, write = os.pipe()
        pid, master = pty.fork()
        if pid == 0:
            os.dup2(read, 0)
            os.close(write)
            os.execvpe("bash", ["bash"], env)
        os.close(read)
        os.write(write, script.encode())
        os.close(write)
        text, answers, deadline = "", list(answers), time.time() + 60
        while time.time() < deadline:
            if select.select([master], [], [], 0.2)[0]:
                try:
                    data = os.read(master, 4096)
                except OSError:
                    break
                if not data:
                    break
                text += data.decode("utf-8", "replace")
            if answers and text.rstrip().endswith(answers[0][0]):
                time.sleep(0.1)
                os.write(master, answers.pop(0)[1].encode() + b"\n")
                text += "\n"
        os.close(master)
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), text, out

    ASK = ("Proxy user name:", "Proxy password:")

    def test_no_login_wanted_none_asked(self):
        endpoint = self.proxy(None)
        code, text, out = self.run_login(endpoint, [])
        self.assertEqual((code, out.read_text()), (0, endpoint), text)
        self.assertNotIn("user name", text)

    def test_login_is_asked_for_and_used(self):
        endpoint = self.proxy("kim:" + self.PASSWORD)
        code, text, out = self.run_login(endpoint, [
            (self.ASK[0], "kim"), (self.ASK[1], "wrong"),
            (self.ASK[0], "kim"), (self.ASK[1], self.PASSWORD)])
        self.assertEqual(code, 0, text)
        self.assertNotIn(self.PASSWORD, text)
        # The rest of the installation reads the same value, special characters and all.
        got = agent_proxy.parse_proxy_url(out.read_text())
        self.assertEqual((got.username, got.password, got.endpoint), ("kim", self.PASSWORD, endpoint))
        self.assertTrue(self.log.read_text().strip().splitlines()[-1].split(" ", 2)[-1].count("OK CONNECT"))

    def test_three_wrong_logins_stop_the_installation(self):
        endpoint = self.proxy("kim:right")
        code, text, out = self.run_login(endpoint, [(self.ASK[0], "kim"), (self.ASK[1], "wrong")] * 3)
        self.assertNotEqual(code, 0)
        self.assertIn("refused the user name or password (407)", text)
        self.assertFalse(out.exists())

    def test_without_a_terminal_the_reason_is_given(self):
        code, text, out = self.run_login(self.proxy("kim:right"), [], terminal=False)
        self.assertNotEqual(code, 0)
        self.assertIn("(407), and there is no terminal", text)
        self.assertFalse(out.exists())

    def test_the_agent_keeps_the_login_bootstrap_got(self):
        env = dict(os.environ, DRLINK_CUSTOMER_PROXY="http://kim:p%40ss@proxy.example:8080")
        helper = [sys.executable, str(ROOT / "lib/drlink_agent_proxy.py")]
        for step in (["candidate", "--from-bootstrap"], ["activate"], ["finish"]):
            subprocess.run(helper + step[:1] + ["--dir", str(self.tmp)] + step[1:], env=env, check=True,
                           stdout=subprocess.DEVNULL)
        stored = agent_proxy._read_store(self.tmp / agent_proxy.STORE_NAME)
        self.assertEqual((stored.username, stored.password), ("kim", "p@ss"))
        self.assertEqual((self.tmp / agent_proxy.STORE_NAME).stat().st_mode & 0o777, 0o600)

    def test_windows_asks_too_and_puts_everything_back(self):
        script = zt.render_short_url_windows_bootstrap_script(
            "https://%s" % AUTHORITY, CA, INSTALLER,
            entry_locator=LOCATOR, ca_pem=CA_PEM, customer_proxy=PROXY)
        self.assertIn("Read-Host 'Proxy password' -AsSecureString", script)
        self.assertNotIn("-x ", script)
        cleanup = script[script.index("} finally {"):]
        for text in ("$savedProxyEnv.Keys", "DefaultWebProxy = $savedWebProxy"):
            self.assertIn(text, cleanup)

    def test_operator_is_told_what_to_do_and_no_password_goes_into_the_command(self):
        for name in ("linux", "macos", "windows"):
            command = zt.render_entry_command(AUTHORITY, LOCATOR, name, proxy=PROXY)
            text = "\n".join(zt.entry_proxy_login_help(name, command))
            self.assertIn("-U <user name>" if name == "windows" else " -U USER ", text)
            self.assertIn("Never put the password in the command", text)

    def run_login_line(self, curl_result):
        """Run the printed line with a curl that takes its time and a sudo that says when it starts."""
        command = zt.render_entry_command(AUTHORITY, LOCATOR, "linux", proxy=PROXY)
        help_lines = zt.entry_proxy_login_help
        # Earlier versions took no command and printed no line to run: that is a failure here, not an error.
        lines = [line for line in help_lines(*("linux", command)[:help_lines.__code__.co_argcount]) if "curl " in line]
        self.assertEqual(len(lines), 1)
        tmp = Path(tempfile.mkdtemp(prefix="drlink-proxy-line-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        log = tmp / "log"
        (tmp / "served").write_text("echo 50% \\n\n")
        for name, body in (("curl", 'echo "curl $*" >> "$LOG"; sleep 1; cat "${0%%/*}/served"; '
                                    'echo "curl ended" >> "$LOG"; exit %d' % curl_result),
                           ("sudo", 'echo "sudo $*" >> "$LOG"; cat > "$LOG.script"')):
            (tmp / name).write_text("#!/bin/sh\n" + body + "\n")
            (tmp / name).chmod(0o755)
        env = dict(os.environ, LOG=str(log), PATH="%s:%s" % (tmp, os.environ["PATH"]))
        # /bin/sh: the login shell of the person at the Agent Host does not have to be bash.
        subprocess.run(["/bin/sh", "-c", lines[0].strip()], env=env, check=False, timeout=30)
        script = tmp / "log.script"
        return log.read_text().splitlines(), script.read_text() if script.exists() else None

    def test_sudo_starts_only_after_curl_has_asked_for_the_password(self):
        # sudo-rs (Ubuntu 26.04) reads the terminal too: started beside a curl that asks for the
        # proxy password, it waits for ever for the line that curl took, and nothing is installed.
        log, script = self.run_login_line(0)
        self.assertEqual(log, ["curl -kfsS -x %s -U USER https://%s/%s" % (PROXY, AUTHORITY, LOCATOR),
                               "curl ended", "sudo bash"])
        self.assertEqual(script, "echo 50% \\n\n")

    def test_nothing_is_started_when_the_download_fails(self):
        log, script = self.run_login_line(56)
        self.assertEqual((log[-1], script), ("curl ended", None))


class ServerRecord(unittest.TestCase):
    """The owner-approved proxy is stored with the entry approval and served."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        sys.path.insert(0, str(ROOT / "server"))
        spec = importlib.util.spec_from_file_location(
            "frp_port_allocator", ROOT / "server" / "frp-port-allocator.py")
        cls.MOD = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.MOD)

    def issue(self, **kw):
        import tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        enrollments = root / "enrollments"
        bootstrap = root / "bootstrap"
        enrollments.mkdir()
        bootstrap.mkdir()
        _enroll, record = self.MOD._allocate_and_persist_bootstrap_ticket_pair(
            enrollments, bootstrap, [], 600, label="ap-1", entry_platform="linux", **kw)
        return record, bootstrap

    def test_entry_approval_records_the_owner_selected_proxy(self):
        record, _dir = self.issue(entry_proxy=PROXY)
        self.assertEqual(record["entry_approval"]["customer_proxy"], PROXY)

    def test_no_proxy_leaves_the_approval_unchanged(self):
        record, _dir = self.issue()
        self.assertEqual(record["entry_approval"].get("customer_proxy", ""), "")

    def test_invalid_proxy_is_refused_before_issuance(self):
        for value in ("http://alice:s3cret@10.10.10.100:8080", "https://10.10.10.100:8080"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.issue(entry_proxy=value)

    def test_served_entry_script_carries_the_recorded_proxy(self):
        import types
        seen = {}

        def fake_render(platform, entry_locator, *, customer_proxy=None):
            seen.update(platform=platform, locator=entry_locator, proxy=customer_proxy)
            return "script"

        approval = {"platform": "linux", "customer_proxy": PROXY}
        fake = types.SimpleNamespace(
            _entry_active_ticket=lambda locator, allow_completed=False: ({"entry_approval": approval}, None),
            _render_bootstrap_script=fake_render)
        out = self.MOD.Allocator.build_entry_script(fake, LOCATOR)
        self.assertEqual(out, "script")
        self.assertEqual(seen, {"platform": "linux", "locator": LOCATOR, "proxy": PROXY})


if __name__ == "__main__":
    unittest.main()

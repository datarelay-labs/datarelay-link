#!/usr/bin/env python3
"""The Deployment mode screen of a new Server, and the ports that another service already uses."""
import os
import pty
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = r'''
export FRP_SERVER_SOURCED=1 FRP_SERVER_TEST_ROOT="$1"
. "%s/install-server.sh"
export FRP_PUBLIC_IP=203.0.113.10 FRP_INTERNAL_IP=192.0.2.50 FRP_SERVER_CONFIG="$1/config.json"
load_existing_server_config
resolve_server_settings
echo "RESULT mode=$FRP_DEPLOYMENT_MODE control=$FRP_CONTROL_PUBLIC_PORT/$FRP_CONTROL_LISTEN_PORT management=$FRP_ALLOCATOR_PUBLIC_PORT/$FRP_ALLOCATOR_LISTEN_PORT"
''' % ROOT


class DeploymentMode(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def environment(self, busy, **more):
        keep = {k: v for k, v in os.environ.items() if not k.startswith(("FRP_", "EXISTING_", "DRLINK_"))}
        return {**keep, "TERM": "dumb", "FRP_INSTALL_HOOK_PORT_USERS": busy, **more}

    def terminal(self, *answers, busy=""):
        """Every prompt gets the next answer; Enter when there is none left."""
        child, terminal = pty.fork()
        if child == 0:
            os.execvpe("bash", ["bash", "-c", SCRIPT, "bash", str(self.root)], self.environment(busy))
        text, answers, seen = "", list(answers), 0
        while True:
            try:
                data = os.read(terminal, 4096)
            except OSError:
                break
            if not data:
                break
            text += data.decode("utf-8", "replace")
            asked = re.search(r"[^\n]*(\]|hostname|URL|optional\)?): ?$", text[seen:])
            if asked:
                seen = len(text)
                prompt = asked.group(0)
                mine = answers and re.search(answers[0][0], prompt)
                os.write(terminal, ((answers.pop(0)[1] if mine else "") + "\n").encode())
        code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
        return code, text.replace("\r", "")

    def silent(self, busy="", **more):
        done = subprocess.run(["bash", "-c", SCRIPT, "bash", str(self.root)], env=self.environment(busy, **more), text=True,
                              capture_output=True, stdin=subprocess.DEVNULL, start_new_session=True, timeout=60)
        return done.returncode, done.stdout, done.stderr

    def result(self, text):
        return re.search(r"^RESULT .*", text, re.M).group(0)

    def test_the_screen_explains_by_network_and_purpose(self):
        code, text = self.terminal()
        self.assertEqual(code, 0, text)
        for words in ("more than one TCP Port", "go out only by HTTPS on TCP/443", "ChatGPT or Claude",
                      "share one\n     HTTPS Port", "SSH or RDP is something else", "The mode can be changed later", "docs/DEPLOYMENT_MODES.md"):
            self.assertIn(words, text)
        self.assertEqual(self.result(text), "RESULT mode=direct control=443/443 management=6099/6099")
        code, text = self.terminal(("Select 1 or 2", "2"))
        self.assertEqual(self.result(text), "RESULT mode=single443 control=443/7000 management=443/6099")

    def test_single_443_is_not_taken_from_the_service_that_uses_it(self):
        code, text = self.terminal(("Select 1 or 2", "2"), ("Select 1 or 2", "1"), busy="443:apache2")
        self.assertEqual(code, 0, text)
        self.assertIn("TCP/443 is used by apache2 on this machine, and Enterprise single-443 needs it for itself", text)
        self.assertIn("that service keeps running", text)
        self.assertIn("Link Control takes another Port", text)
        self.assertEqual(self.result(text), "RESULT mode=direct control=8443/8443 management=6099/6099")

    def test_a_port_that_is_used_is_asked_for_again_with_a_free_one(self):
        code, text = self.terminal(("Public control port", "443"), busy="443:apache2 6099:java 8443:java")
        self.assertEqual(code, 0, text)
        self.assertIn("TCP/443 is used by apache2 on this machine. It keeps running; choose another Port, for example 7443.", text)
        self.assertIn("TCP/6099 is used by java", text)
        self.assertEqual(self.result(text), "RESULT mode=direct control=443/7443 management=6099/6109")

    def test_without_a_terminal_the_installation_stops_before_it_changes_anything(self):
        code, out, err = self.silent(busy="443:apache2 6102:squid")
        self.assertNotEqual(code, 0)
        self.assertIn("ERROR: Link Control needs TCP/443, which is used by apache2", err)
        self.assertIn("FRP_CONTROL_LISTEN_PORT=<free port>", err)
        self.assertIn("ERROR: Internet Access needs TCP/6102, which is used by squid", err)
        self.assertIn("ERROR: nothing was installed or changed.", err)
        self.assertNotIn("RESULT", out)
        code, out, err = self.silent(busy="443:apache2", FRP_DEPLOYMENT_MODE="single443")
        self.assertNotEqual(code, 0)
        self.assertIn("choose Direct, which works with another Port", err)
        code, out, err = self.silent(busy="443:apache2", FRP_CONTROL_PORT="8443")
        self.assertEqual((code, self.result(out)), (0, "RESULT mode=direct control=8443/8443 management=6099/6099"), err)

    def test_an_existing_server_keeps_its_own_ports(self):
        (self.root / "config.json").write_text('{"public_host": "203.0.113.10", "deployment_mode": "direct"}')
        code, out, err = self.silent(busy="443:frps 6099:python3")
        self.assertIn("RESULT mode=direct", out, err)


if __name__ == "__main__":
    unittest.main(verbosity=2)

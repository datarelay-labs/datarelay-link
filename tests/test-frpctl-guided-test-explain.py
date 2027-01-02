#!/usr/bin/env python3
"""Test / Explain in the guided menu: the real menu at a terminal, the real prompts and the real evaluation.

An earlier version of this file replaced the prompt function, and so it passed while a cancelled prompt ended with
an error, the Server was called by a name that no Rule knows, and a file permission was tested without a path.
"""
from __future__ import annotations

import io
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "tests")]

import drlink_control_cli as cli  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import product_fixtures  # noqa: E402,F401
from drlink_control_plane import ControlPlane  # noqa: E402

WAITS = re.compile(rb"(?:Select(?: \[[^\]\n]*\])?|Path[^\n]*|> ?|:) ?$")


class GuidedTestExplain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="drlink-explain-")
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        for folder in ("etc/drlink", "etc/frp", "var/lib/drlink/enrollments", "var/lib/drlink/bootstrap", "home"):
            Path(cls.tmp, folder).mkdir(parents=True)
        registry = Path(cls.tmp, "var/lib/drlink/registry.json")
        registry.write_text('{"schema_version": 2, "reserved": [], "groups": {}, "clients": {}}')
        Path(cls.tmp, "etc/drlink/config.json").write_text(
            '{"role": "server", "public_host": "203.0.113.10", "public_ip": "203.0.113.10", "port_start": 6000, "port_end": 6098, '
            '"enrollments_dir": "/var/lib/drlink/enrollments", "registry_file": "/var/lib/drlink/registry.json"}')
        Path(cls.tmp, "etc/drlink/version").write_text("PROJECT_VERSION=2.4.0\nFRP_VERSION=0.72.1\n")
        with mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": cls.tmp, "DRLINK_CONFIRM": "yes", "DRLINK_SKIP_ACTIVATION": "1"}):
            plane = ControlPlane(cls.tmp)
            v24.ensure_v2_schema(plane.conn)
            machine = "a" * 32
            plane.upsert_client(machine, label="test01", hostname="drlink-ubuntu22", connected=True)
            plane.refresh_agent_lifecycle(machine)
            plane.set_ai_principal("bot", enabled=True)
            plane.conn.execute("UPDATE ai_principals SET credential_status='active' WHERE name='bot'")
            plane.conn.commit()
            for words in ("set network-object office type ip value 203.0.113.7", "set network-object branch type ip value 203.0.113.8",
                          "set network-group offices members office,branch", "set network-object site type fqdn value example.org",
                          "set service-object ssh type tcp port 22", "set service-object https type tcp port 443",
                          "set service-group admin members ssh,https",
                          "set remote-access r1 mode whitelist source offices destination test01 service admin enabled",
                          "set network-object mirror type ip value 93.184.216.34",
                          "set internet-access i1 mode whitelist source office destination mirror service https enabled",
                          "set permission-object files permissions file-read", "set permission-object run permissions command-exec",
                          "set permission-group both members files,run",
                          "set ai-access a1 source bot destination test01 permission files paths /srv/** enabled",
                          "set ai-access a2 source bot destination server:self permission run enabled"):
                with redirect_stdout(io.StringIO()) as out:
                    code = cli.dispatch(words.split(), root=cls.tmp, plane=plane)
                assert code in (0, None), (words, code, out.getvalue())
            plane.close()
        cls.env = {"PATH": os.environ["PATH"], "HOME": str(Path(cls.tmp, "home")), "TERM": "dumb", "LANG": "C.UTF-8", "PYTHONUNBUFFERED": "1",
                   "FRP_CTL_TEST_ROOT": cls.tmp, "FRP_DEPLOY_TEST_ROOT": cls.tmp, "FRP_CTL_FORCE_DRLINK": "1", "FRP_CTL_CMD_NAME": "drlink",
                   "FRP_CTL_BIN_DIR": str(ROOT / "tools"), "FRP_SKIP_SYSTEMD": "1", "DRLINK_SKIP_ACTIVATION": "1"}

    def terminal(self, argv, answers, env=None):
        """Run at a terminal and type one answer at each prompt. Returns the exit code and what the screen showed."""
        pid, master = pty.fork()
        if pid == 0:
            os.execvpe(argv[0], argv, {**self.env, **(env or {})})
        shown, seen, left, until = b"", 0, list(answers), time.time() + 90
        while time.time() < until:
            ready = select.select([master], [], [], 0.4)[0]
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                shown += chunk
            elif left and WAITS.search(shown[seen:].rstrip(b" ") + b" "):
                seen = len(shown)
                os.write(master, left.pop(0).encode() + b"\n")
        else:
            os.kill(pid, 9)
        os.close(master)
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        text = shown.decode("utf-8", "replace").replace("\r\n", "\n")
        self.assertEqual(left, [], "answers that nothing asked for; shown:\n" + text[-3000:])
        return code, text

    def menu(self, plane, *answers):
        """The action of the menu itself, as ``menu`` dispatches it."""
        return self.terminal(["bash", "-c", '. "$0"; frpctl_nav_dispatch_command "test $1"', str(ROOT / "tools/frpctl"), plane],
                             answers, {"FRP_CTL_SOURCED": "1"})

    def test_the_server_is_tested_by_the_name_that_rules_know(self):
        code, text = self.menu("ai-access", "bot", "This DRLink Server (server:self)", "run")
        self.assertEqual(code, 0, text)
        self.assertRegex(text, r"Destination +: server:self")
        self.assertRegex(text, r"Policy Result: *\n? *ALLOW")
        self.assertNotIn("this-server", text)
        self.assertNotIn("ERROR", text)
        self.assertIn("Live OS execution: NOT TESTED", text)
        self.assertIn("test ai-access source bot destination server:self permission run", text)

    def test_a_file_permission_is_tested_with_a_path(self):
        """Without a path the evaluation always says DENY, so the menu never showed that file access is allowed."""
        for permission, path, result in (("file-read", "/srv/data/report.txt", "ALLOW"), ("files", "/srv/data/report.txt", "ALLOW"),
                                         ("file-read", "/etc/passwd", "DENY"), ("both", "/srv/data/report.txt", "DENY")):
            with self.subTest(permission=permission, path=path):
                code, text = self.menu("ai-access", "bot", "test01", permission, path)
                self.assertEqual(code, 0, text)
                self.assertRegex(text, r"Result *: *\n? *%s" % result)
                self.assertIn("path " + path, text)
                self.assertNotIn("requires path context", text)
        text = self.menu("ai-access", "bot", "test01", "file-read", "data/report.txt", "/srv/**", "")[1]
        self.assertEqual(text.count("Enter the full path of one file or directory"), 2, text)
        self.assertNotIn("Path on", self.menu("ai-access", "bot", "test01", "command-exec")[1])

    def test_what_is_offered_is_what_a_test_accepts(self):
        text = self.menu("ai-access", "0")[1]
        self.assertRegex(text, r"\n1\) bot \u2014 VERIFIED")
        text = self.menu("ai-access", "bot", "0")[1]
        self.assertIn("1) This DRLink Server (server:self)\n2) test01 \u2014 Managed Host; OS hostname: drlink-ubuntu22\n0) Cancel", text)
        self.assertIn("one concrete target", text)
        text = self.menu("ai-access", "bot", "test01", "0")[1]
        for line in ("file-read \u2014 read files", "files \u2014 Permission Object: file-read", "both \u2014 Permission Group: file-read, command-exec"):
            self.assertRegex(text, r"\n\d+\) %s\n" % line)
        code, text = self.menu("remote-access", "offices", "test01", "admin")
        self.assertEqual(code, 0, text)
        self.assertRegex(text, r"\n\d+\) offices \u2014 Network Group, 2 members\n")
        self.assertRegex(text, r"\n\d+\) admin \u2014 Service Group, 2 members: https, ssh\n")
        self.assertRegex(text, r"Result *: *\n? *ALLOW")
        code, text = self.menu("internet-access", "office", "mirror", "https")
        self.assertRegex(text, r"Result *: *\n? *ALLOW", text)
        self.assertIn("test01 \u2014 Managed Host", text.split("\nDestination\n", 1)[0])
        offered = text.split("\nDestination\n", 1)[1].split("\n0) ", 1)[0]
        self.assertNotIn("test01", offered, "a Managed Host is no destination of Internet Access")

    def test_zero_or_nothing_cancels_on_every_step_and_tests_nothing(self):
        for plane, steps in (("remote-access", ["offices", "test01"]), ("internet-access", ["office", "mirror"]),
                             ("ai-access", ["bot", "test01", "file-read"])):
            for done in range(len(steps) + 1):
                for stop in ("0", ""):
                    with self.subTest(plane=plane, done=done, stop=stop):
                        code, text = self.menu(plane, *steps[:done], stop)
                        self.assertEqual(code, 0, text)
                        self.assertIn("Cancelled. Nothing was tested.", text)
                        self.assertNotIn("ERROR", text)
                        self.assertNotRegex(text, r"Result *:")

    def test_an_input_that_is_no_choice_is_asked_again(self):
        text = self.menu("remote-access", "99", "?", "offices", "0")[1]
        self.assertIn("Invalid selection", text)
        self.assertIn("Cancelled. Nothing was tested.", text)

    def test_the_whole_way_from_the_prompt_through_the_menu(self):
        code, text = self.terminal(["bash", str(ROOT / "tools/frpctl")], ["menu", "4", "7", "offices", "test01", "ssh", "0", "9", "exit"])
        self.assertEqual(code, 0, text)
        self.assertRegex(text, r"Result *: *\n? *ALLOW")

    def test_the_short_command_stays_an_error_where_nobody_can_answer(self):
        done = subprocess.run(["bash", str(ROOT / "tools/frpctl"), "test", "ai-access"], env=self.env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("Usage: test ai-access source <AI_IDENTITY>", done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()

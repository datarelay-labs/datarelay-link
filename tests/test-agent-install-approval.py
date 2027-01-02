#!/usr/bin/env python3
"""Installing an Agent asks nothing about AI commands: their accounts are approved on the Server.

Regression: the last step of every Linux installation asked for the account while the installation
still held its lock. In `curl … | sudo bash` the script is the standard input, and sudo-rs (Ubuntu
26.04) then runs the command in the background of the terminal: the first process below it that reads
the terminal is stopped (SIGTTIN) and stays stopped. The enrollment never ended, and the lock refused
every later installation and removal.
"""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_v24_runtime as runtime
import drlink_v24_wizard as wizard
from drlink_control_db import ControlPlaneError

LINUX = sys.platform.startswith("linux")


def in_terminal(argv, env, answer=b"", limit=60):
    """Run argv in a terminal of its own; ``answer`` is typed once QUESTION is on the screen."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execvpe(argv[0], argv, env)
    shown, end = b"", time.time() + limit
    while time.time() < end:
        if select.select([fd], [], [], 0.5)[0]:
            try:
                data = os.read(fd, 65536)
            except OSError:
                break
            if not data:
                break
            shown += data
            if answer and b"QUESTION" in shown:
                os.write(fd, answer)
                answer = b""
    else:
        os.kill(pid, 9)
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    os.close(fd)
    return status, shown.decode("utf-8", "replace").replace("\r\n", "\n")


@unittest.skipUnless(LINUX and shutil.which("flock"), "the Linux installation path")
class AnInstallationEndsWithoutAQuestion(unittest.TestCase):
    """The real end of install-client.sh with its real lock; only the installation itself is a stand-in."""

    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.dir = Path(held.name)
        self.lock = self.dir / "role.lock"
        self.tool = self.dir / "drlink"
        text = (ROOT / "install-client.sh").read_text(encoding="utf-8")
        self.assertIn("frp_client_main() {", text)
        text = text.replace("frp_client_main() {", 'frp_client_main() { . "$STAND_IN"; }\nfrp_client_main_real() {', 1)
        text = text.replace("/usr/local/bin/drlink", str(self.tool))
        (self.dir / "install-client.sh").write_text(text, encoding="utf-8")
        for name in ("lib", "VERSION"):
            if (ROOT / name).exists():
                (self.dir / name).symlink_to(ROOT / name)
        self.tool.write_text('#!/bin/bash\nif flock -n "$DRLINK_HOST_ROLE_LOCK_FILE" true; then echo LOCK_FREE; else echo LOCK_HELD; fi\n'
                             'echo "ASKED $* step=$DRLINK_EXECUTION_STEP held=${_DRLINK_INSTALL_LOCK_HELD:-no}"\n'
                             'printf "QUESTION "; read -r x; echo "ANSWER=[$x]"\nexit "${TOOL_RC:-0}"\n')
        self.tool.chmod(0o755)
        self.stand_in = self.dir / "stand-in.sh"
        self.installs('echo "INSTALLED held=${_DRLINK_INSTALL_LOCK_HELD:-no}"')

    def installs(self, script):
        self.stand_in.write_text(script + "\n")

    def run_installer(self, command, answer=b"", **env):
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("FRP_", "DRLINK_", "_DRLINK_"))}
        return in_terminal(["bash", "-c", command, "x", str(self.dir / "install-client.sh")],
                           {**clean, "DRLINK_HOST_ROLE_LOCK_FILE": str(self.lock), "STAND_IN": str(self.stand_in),
                            "TERM": "xterm", **env}, answer)

    def test_no_enrollment_asks_anything(self):
        """Guided or Zero-Touch, with a terminal or without: the approval of an account is no step of a host."""
        for env in ({}, {"FRP_ZERO_TOUCH": "1"}, {"FRP_BOOTSTRAP_LOCATOR": "abcdefgh"}):
            # The last one is a job in the background of the terminal, as sudo-rs runs a piped command.
            for command in ('bash "$1"', 'true | bash "$1"', 'set -m; true | bash "$1" & wait $!'):
                with self.subTest(env=env, command=command):
                    status, shown = self.run_installer(command, **env)
                    self.assertEqual(status, 0, shown)
                    self.assertIn("INSTALLED held=1", shown)
                    self.assertNotIn("ASKED", shown)

    def test_the_result_of_the_installation_is_kept(self):
        self.installs("echo REFUSED; return 1")
        status, shown = self.run_installer('bash "$1"')
        self.assertEqual((status, "ASKED" in shown), (1, False), shown)

    def test_nothing_in_the_installer_reads_an_answer_about_ai_commands(self):
        text = (ROOT / "install-client.sh").read_text(encoding="utf-8")
        for gone in ("offer_local_execution", "DRLINK_EXECUTION_STEP", "drlink system execution", "Permission denied"):
            self.assertNotIn(gone, text)

    def test_a_question_below_a_job_in_the_background_would_stop_it(self):
        """The other tests can fail: this is what the installation did before."""
        self.installs('echo ASKS; bash -c "read -r x < /dev/tty"; echo ENDED')
        status, shown = in_terminal(["bash", "-c", 'set -m; true | bash -c ". $STAND_IN" & wait $!'],
                                    {**os.environ, "STAND_IN": str(self.stand_in)}, limit=4)
        self.assertIn("ASKS", shown)
        self.assertNotIn("ENDED", shown)

    def test_a_second_installation_is_refused_while_the_first_one_runs(self):
        with open(self.lock, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            status, shown = self.run_installer('bash "$1"')
        self.assertEqual(status, 1, shown)
        self.assertIn("another Agent installation is in progress", shown)
        self.assertNotIn("ASKED", shown)


@unittest.skipUnless(LINUX, "Linux screen")
class TheCompletionScreen(unittest.TestCase):
    """What is installed, whether the Server answers, the addresses, and how to stop or remove the Agent. Nothing else."""
    CONNECTED = "Data Relay Link\nServer          : Connected\n"
    RULES = "  Who may connect to an address is decided by Remote Access on the Server.\n"
    END = ("\nRemote access and AI execution of this host are managed on the Server.\n"
           "Next, on the Server: sudo drlink set managed-host\n\n"
           "Stop the Agent   : sudo drlink system pause     (start it again: sudo drlink system resume)\n"
           "Remove the Agent : sudo drlink system uninstall\n")

    def shown(self, status, services=(), alias="", web=(), before=":", **env):
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp, "drlink")
            tool.write_text('#!/bin/bash\n[ -t 0 ] && echo TERMINAL\ncase "$*" in\n"show status") cat "$0.status";;\nesac\n')
            tool.chmod(0o755)
            Path(tmp, "drlink.status").write_text(status)
            Path(tmp, "services").write_text(json.dumps(list(services)))
            Path(tmp, "meta").write_text(json.dumps({"web_services": list(web)}))
            done = subprocess.run(["bash", "-c", '. ./install-client.sh; frp_client_path() { echo "$TOOL"; }\n' + before + '\n'
                                   'sleep() { SECONDS=$((SECONDS + 10)); }\nprint_complete link.example "$1/services" "$2" "$1/meta"',
                                   "x", tmp, alias], cwd=ROOT, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                                  env={**{k: v for k, v in os.environ.items() if not k.startswith(("FRP_", "_DRLINK_"))},
                                       "FRP_CLIENT_SOURCED": "1", "TOOL": str(tool), **env})
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    SERVICES = ({"name": "ssh", "preset": "ssh", "local_ip": "127.0.0.1", "local_port": 22, "remote_port": 6000},
                {"name": "intranet", "preset": "http", "local_ip": "127.0.0.1", "local_port": 80, "remote_port": 6001},
                {"name": "off", "preset": "http", "remote_port": 6002, "enabled": False})

    def test_the_whole_screen(self):
        expected = ("\nData Relay Link Agent setup complete.\n\nAgent  : Installed\nServer : Connected\n\nRemote Services\n"
                    "  ssh       ssh -p 6000 <username>@link.example\n  intranet  http://link.example:6001\n" + self.RULES + self.END)
        for zero_touch in ("0", "1"):       # the same end for both kinds of enrollment
            self.assertEqual(self.shown(self.CONNECTED, self.SERVICES, FRP_ZERO_TOUCH=zero_touch), expected)

    def test_a_mac_promises_no_ai_execution(self):
        mac = "frp_is_darwin() { return 0; }"
        shown = self.shown(self.CONNECTED, self.SERVICES, before=mac)
        self.assertIn("\nRemote access to this host is managed on the Server. AI execution is not available on macOS in this version.\n"
                      "Next, on the Server: sudo drlink set managed-host\n", shown)
        self.assertNotIn("AI execution of this host are managed", shown)

    def test_a_host_without_services_and_names_of_its_own(self):
        self.assertIn("\nRemote Services\n  none\n" + self.END, self.shown(self.CONNECTED))
        web = [{"name": "web", "scheme": "https", "hostname": "web.link.example"}, {"name": "portal", "error": "no certificate."}]
        shown = self.shown(self.CONNECTED, self.SERVICES[:1], "access.example", web)
        self.assertIn("  ssh     ssh -p 6000 <username>@access.example\n  web     https://web.link.example\n"
                      "  portal  not published: no certificate. Continue on the Server: sudo drlink set managed-host\n"
                      "  The Server is also reached as link.example.\n", shown)

    def test_a_registration_that_is_not_connected_is_not_called_connected(self):
        self.assertIn("Server : Registered, not connected yet (Disconnected). Check it: sudo drlink show status\n",
                      self.shown("Server          : Disconnected\n"))
        self.assertIn("(no answer)", self.shown(""))
        self.assertIn("Server : Connected\n", self.shown("Server          : Management connected; no enabled relay services\n"))


class AnAnswerBelongsToOneEnrollment(unittest.TestCase):
    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.root = Path(held.name)
        self.state = self.root / "state.json"
        self.state.write_text("{}\n")
        self.key = self.root / "client-identity.pub"
        self.key.write_text("first enrollment")
        mock = patch.object(runtime, "_read_protected_execution_state", lambda root: (
            self.state, json.loads(self.state.read_text()), "machine-1"))
        mock.start()
        self.addCleanup(mock.stop)

    def save(self, token, profile={"not": "looked at before the refusal"}):
        with patch.dict(os.environ, {"DRLINK_HOST_ROLE_LOCK_FILE": str(self.root / "role.lock")}), \
                patch("os.geteuid", return_value=0):
            runtime.persist_approved_agent_execution(self.root, profile, expected_generation=None,
                                                     expected_enrollment=token)

    def test_an_answer_for_a_removed_enrollment_is_refused(self):
        before = self.state.read_bytes()
        token = runtime.agent_enrollment_token(self.root)
        self.key.write_text("second enrollment")
        for stale in (token, ""):
            with self.assertRaisesRegex(ControlPlaneError, "enrolled again after the review. Nothing was saved"):
                self.save(stale)
        self.key.unlink()
        with self.assertRaisesRegex(ControlPlaneError, "no enrollment identity"):
            self.save(token)
        self.assertEqual(self.state.read_bytes(), before)

    def test_the_enrollment_is_checked_again_under_the_locks(self):
        before, tokens = self.state.read_bytes(), iter(("same", "other"))
        with patch.object(runtime, "agent_enrollment_token", lambda root: next(tokens)), \
                self.assertRaisesRegex(ControlPlaneError, "enrolled again"):
            self.save("same")
        self.assertEqual(self.state.read_bytes(), before)

    def test_nothing_is_saved_while_an_installation_or_removal_runs(self):
        before = self.state.read_bytes()
        token = runtime.agent_enrollment_token(self.root)
        with open(self.root / "role.lock", "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            started = time.time()
            with self.assertRaisesRegex(ControlPlaneError, "installation, update or removal is running"):
                self.save(token)
            self.assertLess(time.time() - started, 5)
        self.assertEqual(self.state.read_bytes(), before)

    def test_a_withdrawal_needs_no_enrollment_and_no_free_installation_lock(self):
        self.key.unlink()
        with open(self.root / "role.lock", "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.save("", None)
        self.assertIsNone(json.loads(self.state.read_text())["execution_identity"]["profile"])

    def test_a_host_stores_no_approval_of_its_own(self):
        _load, persist, error = wizard._local_execution_store("agent", self.root)
        with self.assertRaisesRegex(error, "approved on the Server: sudo drlink set managed-host"):
            persist(self.root, expected_generation=0, default="root", accounts={"root": {}}, reviewed_profile=None)


if __name__ == "__main__":
    unittest.main(verbosity=2)

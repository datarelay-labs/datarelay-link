#!/usr/bin/env python3
"""Installing an Agent and approving an account for AI commands are two things.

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
class TheQuestionComesAfterTheInstallation(unittest.TestCase):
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
        self.installs('echo "INSTALLED follows=${_DRLINK_EXECUTION_STEP_FOLLOWS:-no}"; _DRLINK_ENROLLED_NOW=1')

    def installs(self, script):
        self.stand_in.write_text(script + "\n")

    def run_installer(self, command, answer=b"", **env):
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("FRP_", "DRLINK_", "_DRLINK_"))}
        return in_terminal(["bash", "-c", command, "x", str(self.dir / "install-client.sh")],
                           {**clean, "DRLINK_HOST_ROLE_LOCK_FILE": str(self.lock), "STAND_IN": str(self.stand_in),
                            "TERM": "xterm", **env}, answer)

    def test_a_person_with_an_enrollment_code_is_asked_after_the_lock_is_free(self):
        status, shown = self.run_installer('bash "$1"', b"3\r")
        self.assertEqual(status, 0, shown)
        self.assertIn("INSTALLED follows=1", shown)
        self.assertIn("LOCK_FREE\nASKED system execution step=install held=no", shown)
        self.assertIn("ANSWER=[3]", shown)

    def test_a_zero_touch_enrollment_never_asks_and_ends(self):
        for name, value in (("FRP_ZERO_TOUCH", "1"), ("FRP_BOOTSTRAP_LOCATOR", "abcdefgh")):
            # The last one is a job in the background of the terminal, as sudo-rs runs a piped command.
            for command in ('bash "$1"', 'true | bash "$1"', 'set -m; true | bash "$1" & wait $!'):
                with self.subTest(env=name, command=command):
                    status, shown = self.run_installer(command, **{name: value})
                    self.assertEqual(status, 0, shown)
                    self.assertIn("INSTALLED follows=no", shown)
                    self.assertNotIn("ASKED", shown)

    def test_a_script_on_standard_input_is_never_asked(self):
        status, shown = self.run_installer('true | bash "$1"')
        self.assertEqual(status, 0, shown)
        self.assertNotIn("ASKED", shown)

    def test_only_a_completed_enrollment_asks(self):
        self.installs("echo REPAIRED")
        status, shown = self.run_installer('bash "$1"')
        self.assertEqual((status, "ASKED" in shown), (0, False), shown)
        self.installs("echo REFUSED; return 1")
        status, shown = self.run_installer('bash "$1"')
        self.assertEqual((status, "ASKED" in shown), (1, False), shown)

    def test_the_installation_itself_holds_no_question_about_the_account(self):
        done = subprocess.run(["bash", "-c", ". ./install-client.sh; declare -f frp_client_main"], cwd=ROOT,
                              capture_output=True, text=True, timeout=60, env={**os.environ, "FRP_CLIENT_SOURCED": "1"})
        self.assertIn("frp_client_existing_install_message", done.stdout, done.stderr)
        self.assertNotIn("offer_local_execution", done.stdout)
        self.assertNotIn("DRLINK_EXECUTION_STEP=install", done.stdout)
        # What the stand-in of the other tests does, the real installation does as its last two steps.
        self.assertRegex(done.stdout, r"print_agent_state;\s+_DRLINK_ENROLLED_NOW=1")

    def test_a_question_below_a_job_in_the_background_would_stop_it(self):
        """The other tests can fail: this is what the installation did before."""
        self.installs('echo ASKS; bash -c "read -r x < /dev/tty"; echo ENDED')
        status, shown = in_terminal(["bash", "-c", 'set -m; true | bash -c ". $STAND_IN" & wait $!'],
                                    {**os.environ, "STAND_IN": str(self.stand_in)}, limit=4)
        self.assertIn("ASKS", shown)
        self.assertNotIn("ENDED", shown)

    def test_variables_of_the_caller_do_not_bring_the_question_back(self):
        old = {"_DRLINK_EXECUTION_STEP_FOLLOWS": "1", "_DRLINK_ENROLLED_NOW": "1"}
        status, shown = self.run_installer('true | bash "$1"', FRP_ZERO_TOUCH="1", **old)
        self.assertEqual((status, "ASKED" in shown), (0, False), shown)
        self.installs("echo REPAIRED")
        status, shown = self.run_installer('bash "$1"', **old)
        self.assertEqual((status, "ASKED" in shown), (0, False), shown)

    def test_an_unfinished_approval_does_not_fail_the_installation(self):
        status, shown = self.run_installer('bash "$1"', b"\r", TOOL_RC="1")
        self.assertEqual(status, 0, shown)
        self.assertIn("The approval for AI commands is not finished. Run: sudo drlink system execution", shown)

    def test_a_second_installation_is_refused_while_the_first_one_runs(self):
        with open(self.lock, "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            status, shown = self.run_installer('bash "$1"')
        self.assertEqual(status, 1, shown)
        self.assertIn("another Agent installation is in progress", shown)
        self.assertNotIn("ASKED", shown)


class TheCompletionScreen(unittest.TestCase):
    GUIDE = "\nTo allow AI commands on this host:\n  sudo drlink system execution\n"

    def shown(self, status, approval, **env):
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp, "drlink")
            tool.write_text('#!/bin/bash\n[ -t 0 ] && echo TERMINAL\ncase "$*" in\n"show status") cat "$0.status";;\n'
                            '"system execution status") cat "$0.approval";;\nesac\n')
            tool.chmod(0o755)
            Path(tmp, "drlink.status").write_text(status)
            Path(tmp, "drlink.approval").write_text(approval)
            done = subprocess.run(["bash", "-c", '. ./install-client.sh; frp_client_path() { echo "$TOOL"; }\n'
                                   'sleep() { SECONDS=$((SECONDS + 10)); }\nprint_agent_state'], cwd=ROOT,
                                  capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                                  env={**{k: v for k, v in os.environ.items() if not k.startswith(("FRP_", "_DRLINK_"))},
                                       "FRP_CLIENT_SOURCED": "1", "TOOL": str(tool), **env})
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    CONNECTED = "Data Relay Link\nServer          : Connected\n"

    @unittest.skipUnless(LINUX, "Linux screen")
    def test_a_new_host(self):
        self.assertEqual(self.shown(self.CONNECTED, "Current approval: not configured\n"),
                         "Agent installation: Complete\nRegistration: Connected\nAI execution: Not approved\n" + self.GUIDE)
        self.assertIn("Registration: Connected\n", self.shown(
            "Server          : Management connected; no enabled relay services\n", "Current approval: not configured\n"))

    @unittest.skipUnless(LINUX, "Linux screen")
    def test_an_existing_approval_is_shown_as_it_is(self):
        shown = self.shown(self.CONNECTED, "Current approval: approved\nDefault: aella; Accounts: aella, ops\n")
        self.assertIn("AI execution: Approved (aella, ops)\n", shown)
        self.assertNotIn("To allow", shown)
        shown = self.shown(self.CONNECTED, "Current approval: approved, but refused now\nDefault: aella; Accounts: aella\n")
        self.assertIn("AI execution: Approved earlier (aella), refused now because the account changed\n" + self.GUIDE, shown)
        self.assertIn("AI execution: Not approved (withdrawn)\n" + self.GUIDE,
                      self.shown(self.CONNECTED, "Current approval: withdrawn\n"))
        self.assertIn("AI execution: Unknown. Check it:", self.shown(self.CONNECTED, ""))

    @unittest.skipUnless(LINUX, "Linux screen")
    def test_a_registration_that_is_not_connected_is_not_called_connected(self):
        shown = self.shown("Server          : Disconnected\n", "Current approval: not configured\n")
        self.assertIn("Registration: Complete, not connected yet (Disconnected). Check it: sudo drlink show status\n", shown)
        self.assertIn("(no answer)", self.shown("", "Current approval: not configured\n"))

    @unittest.skipUnless(LINUX, "Linux screen")
    def test_the_guide_is_left_out_when_the_question_follows(self):
        shown = self.shown(self.CONNECTED, "Current approval: not configured\n", _DRLINK_EXECUTION_STEP_FOLLOWS="1")
        self.assertTrue(shown.endswith("AI execution: Not approved\n"), shown)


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

    def test_the_wizard_binds_its_answer_to_the_enrollment_it_showed(self):
        token = runtime.agent_enrollment_token(self.root)
        with patch.object(runtime, "persist_approved_agent_execution") as saved:
            _load, persist, _error = wizard._local_execution_store("agent", self.root)
            self.key.write_text("second enrollment")
            persist(self.root, expected_generation=0, default=None, accounts=None, reviewed_profile=None)
        self.assertEqual(saved.call_args.kwargs["expected_enrollment"], token)


if __name__ == "__main__":
    unittest.main(verbosity=2)

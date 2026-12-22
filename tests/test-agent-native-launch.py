#!/usr/bin/env python3
"""An approved Managed Host command reaches the shell unchanged on every supported systemd.

Found on Rocky Linux 9 (systemd 252): the launcher used an option that only exists from
systemd 254, so every command failed. Its output descriptors also travelled over D-Bus, which SELinux
refuses there. Newer releases refuse another option pair it used.
"""
import json
import os
import pwd
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_agent_jobs as jobs  # noqa: E402

ME = pwd.getpwuid(os.geteuid())
GROUPS = sorted(set(os.getgroups()) | {os.getegid()})


def account(**environment):
    env = {"PATH": "/usr/bin:/bin", "HOME": ME.pw_dir, "LANG": "C.UTF-8", **environment}
    return types.SimpleNamespace(name=ME.pw_name, uid=os.geteuid(), gid=os.getegid(), environment=lambda: env)


def argv(command, cwd, *, who=None, groups=None, start_deadline=None):
    return jobs.native_launch_argv(
        "drlink-uei-job-x.service", "0" * 32, who or account(), GROUPS if groups is None else groups, cwd, command,
        "/var/lib/drlink/agent-jobs/k",
        runtime_limit=30, start_deadline=time.monotonic() + 30 if start_deadline is None else start_deadline)


def child(line):
    """The part the service manager executes, without the systemd-run options."""
    return line[line.index("/usr/bin/python3"):]


class NativeLaunchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="native-launch-")
        self.addCleanup(tmp.cleanup)
        self.cwd = os.path.realpath(tmp.name)

    def run_child(self, command, **kwargs):
        cwd = kwargs.pop("run_in", self.cwd)
        line = child(argv(command, self.cwd, **kwargs))
        line[0] = sys.executable
        return subprocess.run(line, cwd=cwd, env={"LEAK": "unit"}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)

    def test_only_options_every_supported_systemd_accepts(self):
        line = argv("true", self.cwd)
        options = line[1:line.index("/usr/bin/python3")]
        names = {option.split("=", 1)[0] for option in options}
        self.assertEqual(names, {"--quiet", "--no-ask-password", "--unit", "--description", "--wait",
                                 "--property", "--working-directory"})
        self.assertIn("--property=RemainAfterExit=yes", options)

    def test_service_manager_opens_the_output_files_itself(self):
        line = argv("true", self.cwd)
        self.assertIn("--property=StandardInput=null", line)
        self.assertIn("--property=StandardOutput=file:/var/lib/drlink/agent-jobs/k/stdout", line)
        self.assertIn("--property=StandardError=file:/var/lib/drlink/agent-jobs/k/stderr", line)

    def test_no_argument_offers_the_service_manager_a_variable(self):
        line = argv("echo $HOME ${PATH} $$ $1", self.cwd, who=account(HOME="/srv/$odd"))
        for part in child(line):
            self.assertNotIn("$", part)

    def test_shell_sees_the_exact_command_and_only_the_account_environment(self):
        command = "printf '%s|' \"$HOME\" \"${UNSET:-none}\" '$HOME' \"\u00e9\ud55c\" 100% \"a\nb\"; echo \"$LEAK\""
        result = self.run_child(command)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.decode("utf-8"),
                         "%s|none|$HOME|\u00e9\ud55c|100%%|a\nb|\n" % ME.pw_dir)

    def test_a_long_command_is_split_below_the_kernel_argument_limit(self):
        command = "echo '%s' | wc -c" % ("x" * 100000)
        self.assertLess(max(len(part) for part in argv(command, self.cwd)), 128 * 1024)
        self.assertEqual(self.run_child(command).stdout.strip(), b"100001")

    def test_exit_status_is_kept(self):
        self.assertEqual(self.run_child("exit 7").returncode, 7)

    def test_wrong_identity_directory_or_late_start_runs_nothing(self):
        marker = Path(self.cwd) / "ran"
        command = "touch %s" % marker
        other = account(); other.uid += 1
        for kwargs in ({"who": other}, {"groups": GROUPS + [2 ** 31 - 2]}, {"start_deadline": 0.0}, {"run_in": "/"}):
            with self.subTest(kwargs=sorted(kwargs)):
                self.assertEqual(self.run_child(command, **kwargs).returncode, 125)
                self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()

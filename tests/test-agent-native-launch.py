#!/usr/bin/env python3
"""An approved Managed Host command reaches the shell unchanged on every supported systemd.

Found on Rocky Linux 9 (systemd 252): the launcher used an option that only exists from
systemd 254, so every command failed. SELinux there also refuses standard streams that travel
over D-Bus and named pipes opened by the service manager. Newer releases refuse another option
pair the launcher used. The command therefore collects its streams from the owner itself.
"""
import os
import pwd
import select
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_agent_jobs as jobs  # noqa: E402
import drlink_ai_agent as agent  # noqa: E402

ME = pwd.getpwuid(os.geteuid())
GROUPS = sorted(set(os.getgroups()) | {os.getegid()})
UNIT = "drlink-uei-job-x.service"


def account(**environment):
    env = {"PATH": "/usr/bin:/bin", "HOME": ME.pw_dir, "LANG": "C.UTF-8", **environment}
    return types.SimpleNamespace(name=ME.pw_name, uid=os.geteuid(), gid=os.getegid(), environment=lambda: env)


def argv(command, cwd, *, who=None, groups=None, start_deadline=None, owner_binding=None, streams="none"):
    workload = ("argv", command) if isinstance(command, list) else ("shell", command)
    return jobs.native_launch_argv(
        UNIT, "0" * 32, who or account(), GROUPS if groups is None else groups, cwd, workload, streams,
        owner_binding=owner_binding, runtime_limit=30,
        start_deadline=time.monotonic() + 30 if start_deadline is None else start_deadline)


def child(line):
    """The part the service manager executes, without the systemd-run options."""
    return line[line.index("/usr/bin/python3"):]


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux systemd launcher")
class NativeLaunchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="native-launch-")
        self.addCleanup(tmp.cleanup)
        self.cwd = os.path.realpath(tmp.name)

    def spawn(self, command, *, trusted=True, run_in=None, **kwargs):
        """Start the command as the unit would; hand its streams over in the background."""
        stdio = jobs._NativeStdio(UNIT, os.geteuid())
        if trusted:  # A test process is not inside the transient unit.
            stdio._is_command = lambda peer: True
        line = child(argv(command, self.cwd, streams=stdio.name, **kwargs))
        line[0] = sys.executable
        proc = subprocess.Popen(line, cwd=run_in or self.cwd, env={"LEAK": "unit"}, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        owner = threading.Thread(target=stdio.hand_over, args=(20,))
        owner.start()

        def finish():
            stdio.cancel()
            if proc.poll() is None:
                proc.kill()
            proc.wait(10)
            owner.join(10)
            for stream in (stdio.stdin, stdio.stdout, stdio.stderr):
                stream.close()
        self.addCleanup(finish)
        return stdio, proc

    def run_child(self, command, *, data=b"", **kwargs):
        stdio, proc = self.spawn(command, **kwargs)
        stdio.stdin.write(data)
        stdio.stdin.close()
        returncode = proc.wait(30)
        stdio.cancel()
        return types.SimpleNamespace(returncode=returncode, stdout=stdio.stdout.read(), stderr=stdio.stderr.read())

    def test_only_options_every_supported_systemd_accepts(self):
        line = argv("true", self.cwd)
        options = line[1:line.index("/usr/bin/python3")]
        names = {option.split("=", 1)[0] for option in options}
        self.assertEqual(names, {"--quiet", "--no-ask-password", "--unit", "--description", "--wait",
                                 "--property", "--working-directory"})
        self.assertIn("--property=RemainAfterExit=yes", options)
        # SELinux on Enterprise Linux 9 refuses every stream the service manager would handle.
        for stream in ("Input", "Output", "Error"):
            self.assertIn("--property=Standard%s=null" % stream, options)

    def test_unit_is_bound_to_the_owner_service_only_when_there_is_one(self):
        owner = {"unit": "drlink-ai-agent.service", "pid": os.getpid(), "pid_start": "1"}
        line = argv("true", self.cwd, owner_binding=owner)
        self.assertIn("--property=BindsTo=drlink-ai-agent.service", line)
        self.assertIn("--property=After=drlink-ai-agent.service", line)
        self.assertFalse([part for part in argv("true", self.cwd) if "BindsTo" in part])

    def test_an_owner_that_is_gone_or_replaced_starts_nothing(self):
        started = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19]
        for pid, start, code in ((os.getpid(), started, 0), (os.getpid(), "1", 125), (2 ** 22 + 1, started, 125)):
            with self.subTest(pid=pid, start=start):
                owner = {"unit": "u.service", "pid": pid, "pid_start": start}
                self.assertEqual(self.run_child("true", owner_binding=owner).returncode, code)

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

    def test_literal_arguments_never_reach_a_shell(self):
        result = self.run_child(["printf", "%s|", "$HOME", "a b", "`id`", "\u00e9"])
        self.assertEqual(result.stdout.decode("utf-8"), "$HOME|a b|`id`|\u00e9|")

    def test_a_long_command_is_split_below_the_kernel_argument_limit(self):
        command = "echo '%s' | wc -c" % ("x" * 100000)
        self.assertLess(max(len(part) for part in argv(command, self.cwd)), 128 * 1024)
        self.assertEqual(self.run_child(command).stdout.strip(), b"100001")

    def test_exit_status_and_separate_streams_are_kept(self):
        result = self.run_child("printf out; printf err >&2; exit 7")
        self.assertEqual((result.returncode, result.stdout, result.stderr), (7, b"out", b"err"))

    def test_input_closed_before_the_command_starts_still_arrives_with_its_end(self):
        self.assertEqual(self.run_child("cat", data=b"early").stdout, b"early")

    def test_command_keeps_no_extra_descriptor(self):
        result = self.run_child("ls /proc/self/fd | sort -n | tr '\\n' ' '")
        self.assertEqual(result.stdout, b"0 1 2 3 ")  # 3 is the directory ls reads

    def test_wrong_identity_directory_or_late_start_runs_nothing(self):
        marker = Path(self.cwd) / "ran"
        command = "touch %s" % marker
        other = account(); other.uid += 1
        for kwargs in ({"who": other}, {"groups": GROUPS + [2 ** 31 - 2]}, {"start_deadline": 0.0}, {"run_in": "/"}):
            with self.subTest(kwargs=sorted(kwargs)):
                self.assertEqual(self.run_child(command, **kwargs).returncode, 125)
                self.assertFalse(marker.exists())

    def test_a_process_outside_the_unit_never_gets_the_streams(self):
        marker = Path(self.cwd) / "ran"
        result = self.run_child("touch %s" % marker, trusted=False)
        self.assertEqual(result.returncode, 125)
        self.assertFalse(marker.exists())

    def test_only_the_selected_account_inside_the_exact_unit_is_accepted(self):
        stdio = jobs._NativeStdio(UNIT, os.geteuid())
        self.addCleanup(stdio.abandon)
        ours, theirs = jobs.socket.socketpair()
        self.addCleanup(ours.close)
        self.addCleanup(theirs.close)
        for uid, cgroup, expected in (
                (os.geteuid(), "0::/system.slice/%s\n" % UNIT, True),
                (os.geteuid(), "1:name=systemd:/system.slice/%s\n0::/\n" % UNIT, True),
                (os.geteuid(), "0::/system.slice/other-%s\n" % UNIT, False),
                (os.geteuid(), "0::/system.slice/%s/nested\n" % UNIT, False),
                (os.geteuid() + 1, "0::/system.slice/%s\n" % UNIT, False)):
            stdio._uid = uid
            with self.subTest(uid=uid, cgroup=cgroup), mock.patch.object(Path, "read_text", return_value=cgroup):
                self.assertIs(stdio._is_command(ours), expected)

    def test_output_does_not_end_before_the_command_has_its_streams(self):
        stdio = jobs._NativeStdio(UNIT, os.geteuid())
        self.addCleanup(stdio.abandon)
        self.assertEqual(select.select([stdio.stdout, stdio.stderr], [], [], 0.3)[0], [])
        stdio.cancel()
        stdio.hand_over(5)
        self.assertEqual((stdio.stdout.read(), stdio.stderr.read()), (b"", b""))

    def test_input_the_command_closed_is_reported_instead_of_filling_up(self):
        stdio, _proc = self.spawn("exec </dev/null; printf ready; sleep 30")
        self.assertTrue(select.select([stdio.stdout], [], [], 20)[0], "no output arrived")
        with self.assertRaises(BrokenPipeError):
            stdio.stdin.write(b"late")


class FollowUpDuringLaunchTests(unittest.TestCase):
    """Seen on an installed Agent: a poll right after job_start answered "job not found"."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="native-follow-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "jobs"
        self.root.mkdir()
        # Only the recorded state matters here, not the monitor of a real supervisor.
        self.supervisor = jobs.JobSupervisor.__new__(jobs.JobSupervisor)
        self.supervisor.root = self.root
        self.supervisor._lock = threading.RLock()
        self.loop = agent.AgentLoop.__new__(agent.AgentLoop)
        self.loop.stop_event = threading.Event()
        self.loop._job_supervisor = self.supervisor
        self.loop._renewable_workers = set()

    def record(self, state):
        directory = self.root / "k"
        directory.mkdir(exist_ok=True)
        (directory / "meta.json").write_text('{"job_key": "k", "state": "%s"}' % state)

    def launch(self, *steps):
        def run():
            for delay, state in steps:
                time.sleep(delay)
                self.record(state)
            time.sleep(0.3)
        worker = threading.Thread(target=run, name=agent._renewable_worker_name("k"), daemon=True)
        worker.start()
        self.loop._renewable_workers.add(worker)
        self.addCleanup(worker.join, 5)

    def wait(self, action, job="k"):
        started = time.monotonic()
        self.loop._await_renewable_launch(job, action, started + 30)
        return time.monotonic() - started

    def test_poll_waits_for_the_receipt_and_input_for_the_running_command(self):
        self.launch((0.3, "STARTING"), (0.4, "RUNNING"))
        self.assertGreater(self.wait("job_poll"), 0.2)
        self.assertEqual(self.supervisor.launch_state("k"), "STARTING")
        self.wait("job_stop")
        self.assertEqual(self.supervisor.launch_state("k"), "RUNNING")

    def test_nothing_waits_for_a_job_this_agent_is_not_launching(self):
        self.launch((0.3, "RUNNING"))
        self.assertLess(self.wait("job_poll", "other"), 0.2)
        self.assertIsNone(self.supervisor.launch_state("other"))


if __name__ == "__main__":
    unittest.main()

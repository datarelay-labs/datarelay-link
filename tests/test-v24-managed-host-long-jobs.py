#!/usr/bin/env python3
"""MHJ-1..4: Agent-side durable long job supervisor (POSIX deterministic suite).

Covers async start/poll/input/stop, bounded cursors, ownership, deadlines,
quota, restart recovery with UNKNOWN on unconfirmed state, TTL and secret hygiene.
Windows ConPTY/PTY and real-host runs are NOT covered here (recorded NOT_RUN).
"""

import base64
import json
import os
import signal
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_agent_jobs import JobError, JobSupervisor  # noqa: E402


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        with open("/proc/%d/stat" % pid) as fh:
            return fh.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def drain(sup, key, owner, *, timeout=10.0):
    deadline = time.monotonic() + timeout
    out, err, oc, ec = b"", b"", 0, 0
    while True:
        res = sup.poll(key, owner, stdout_cursor=oc, stderr_cursor=ec, wait_ms=200)
        chunk = base64.b64decode(res["stdout"]["data_b64"])
        out += chunk
        oc = res["stdout"]["next_cursor"]
        chunk = base64.b64decode(res["stderr"]["data_b64"])
        err += chunk
        ec = res["stderr"]["next_cursor"]
        if (res["state"] not in ("RUNNING", "STARTING")
                and not res["stdout"]["data_b64"] and not res["stderr"]["data_b64"]):
            return res, out, err
        if time.monotonic() > deadline:
            raise AssertionError("job did not finish: %r" % res["state"])


class LongJobTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="mhj-")
        self.root = Path(self._tmp.name) / "jobs"
        self.sup = JobSupervisor(str(self.root), max_concurrent=3,
                                 output_limit=4096, page_limit=1024,
                                 max_execution_seconds=60)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        try:
            self.sup.shutdown_children()
        finally:
            self._tmp.cleanup()

    @unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid()==0,
                         'native account/cgroup fixture requires Linux root')
    def test_uei_native_job_supervisor(self):
        import pwd,subprocess
        import drlink_mcp_full_control as full
        if not Path('/run/systemd/system').is_dir():
            self.skipTest('native systemd unavailable')
        candidates=[u for u in pwd.getpwall() if 1000<=u.pw_uid<60000 and Path(u.pw_dir).is_dir()]
        if not candidates:self.skipTest('existing non-root local account unavailable')
        user=next((u for u in candidates if u.pw_name=='aella'),candidates[0])
        workspace=Path(self._tmp.name)/'workspace';workspace.mkdir();os.chown(workspace,user.pw_uid,user.pw_gid)
        Path(self._tmp.name).chmod(0o711)
        profile=full.approve_execution_profile(user.pw_name,{user.pw_name:{'administrative':False,
            'roots':[str(workspace)],'cwd':str(workspace)}})
        account=full.approved_execution_account(profile)
        allowed=[True]
        def start(key,cmd,seconds=12):
            return self.sup.start(key,cmd,owner='p1',host_id='h1',execution_timeout=seconds,
                account=account,cwd=str(workspace),patterns=[str(workspace)+'/**'],
                authority={'attempt':key},authority_deadline=time.monotonic()+seconds,authority_check=lambda:allowed[0])
        start('native-exit','printf "%s:%s" "$HOME" "$(id -u)"; printf fixture > owned; exit 7')
        meta,out,err=drain(self.sup,'native-exit','p1')
        self.assertEqual(meta['state'],'DONE');self.assertEqual(meta['exit_status'],7)
        self.assertEqual(out.decode(),user.pw_dir+':'+str(user.pw_uid));self.assertEqual(err,b'')
        self.assertEqual((workspace/'owned').stat().st_uid,user.pw_uid)
        self.assertFalse((self.root/'native-exit'/'exit').exists())
        receipt=json.loads((self.root/'native-exit'/'meta.json').read_text())
        self.assertEqual(receipt['native']['account'],user.pw_name)
        self.assertTrue(receipt['native']['invocation'])
        self.assertEqual((self.root/'native-exit'/'meta.json').stat().st_uid,0)
        start('native-revoke',"python3 -c 'import os,time; p=os.fork(); os.setsid() if p==0 else None; print(os.getpid(),flush=True); time.sleep(20)'")
        pids=[];deadline=time.monotonic()+4
        while len(pids)<2 and time.monotonic()<deadline:
            pids=[int(x) for x in (self.root/'native-revoke'/'stdout').read_text().split()]
            time.sleep(.05)
        self.assertEqual(len(pids),2)
        self.assertNotEqual(os.getsid(pids[0]),os.getsid(pids[1]))
        allowed[0]=False
        meta,_,_=drain(self.sup,'native-revoke','p1')
        self.assertEqual((meta['state'],meta['reason']),('STOPPED','authority_revoked'))
        self.assertTrue(all(not alive(pid) for pid in pids))
        allowed[0]=True
        start('native-recover','sleep 20')
        deadline=time.monotonic()+4
        while self.sup._load('native-recover')['state']=='STARTING' and time.monotonic()<deadline:time.sleep(.05)
        self.assertEqual(self.sup._load('native-recover')['state'],'RUNNING')
        submission=self.sup._procs['native-recover']
        self.sup.detach()
        self.sup=JobSupervisor(str(self.root),max_execution_seconds=60)
        self.sup.recover()
        result=self.sup.poll('native-recover','p1')
        self.assertEqual(result['state'],'UNKNOWN')
        self.assertEqual(result['reason'],'native_owner_restarted')
        submission.wait(timeout=5)

    def test_pid_identity_read_failure_is_not_reported_as_missing_process(self):
        from drlink_agent_jobs import _pid_start_token

        with mock.patch("builtins.open", side_effect=PermissionError("denied")), \
                mock.patch("drlink_agent_jobs.os.path.exists", return_value=True):
            with self.assertRaises(PermissionError):
                _pid_start_token(12345)

    def test_recovery_preserves_active_record_when_process_identity_is_unavailable(self):
        import drlink_agent_jobs

        self.sup.start("j-identity", "sleep 30", owner="p1", host_id="h1", execution_timeout=60)
        path = self.root / "j-identity" / "meta.json"
        before = json.loads(path.read_text())
        with mock.patch.object(drlink_agent_jobs, "_pid_start_token", side_effect=PermissionError("denied")):
            with self.assertRaises(JobError) as ctx:
                self.sup.recover()
        self.assertEqual(ctx.exception.code, "recovery_required")
        self.assertEqual(json.loads(path.read_text()), before)

    def test_exit_record_read_failure_is_not_collapsed_into_missing_exit(self):
        self.sup.start("j-exit-read", "sleep 30", owner="p1", host_id="h1", execution_timeout=60)
        with mock.patch.object(Path, "read_text", side_effect=PermissionError("denied")):
            with self.assertRaises(JobError) as ctx:
                self.sup._read_exit("j-exit-read")
        self.assertEqual(ctx.exception.code, "recovery_required")

    def test_malformed_exit_record_is_not_collapsed_into_missing_exit(self):
        self.sup.start("j-exit-parse", "sleep 30", owner="p1", host_id="h1", execution_timeout=60)
        (self.root / "j-exit-parse" / "exit").write_text("partial")
        with self.assertRaises(JobError) as ctx:
            self.sup._read_exit("j-exit-parse")
        self.assertEqual(ctx.exception.code, "recovery_required")

    def test_start_is_async_and_output_pages_are_cursor_bounded(self):
        t0 = time.monotonic()
        rec = self.sup.start("j-async", "sleep 1; printf '%s' $(python3 -c \"print('x'*3000)\")",
                             owner="p1", host_id="h1", execution_timeout=20)
        self.assertLess(time.monotonic() - t0, 0.5)
        self.assertEqual(rec["state"], "RUNNING")
        res, out, _ = drain(self.sup, "j-async", "p1")
        self.assertEqual(res["state"], "DONE")
        self.assertEqual(res["exit_status"], 0)
        self.assertEqual(out, b"x" * 3000)
        first = self.sup.poll("j-async", "p1", stdout_cursor=0, stderr_cursor=0, wait_ms=0)
        self.assertLessEqual(len(base64.b64decode(first["stdout"]["data_b64"])), 1024)
        self.assertEqual(first["stdout"]["next_cursor"], 1024)

    def test_start_is_idempotent_by_job_key(self):
        marker = self.root.parent / "count"
        cmd = "echo run >> %s; sleep 1" % marker
        a = self.sup.start("j-idem", cmd, owner="p1", host_id="h1", execution_timeout=20)
        b = self.sup.start("j-idem", cmd, owner="p1", host_id="h1", execution_timeout=20)
        self.assertEqual(a["pid"], b["pid"])
        drain(self.sup, "j-idem", "p1")
        self.assertEqual(marker.read_text().count("run"), 1)
        with self.assertRaises(JobError) as ctx:
            self.sup.start("j-idem", "echo other", owner="p1", host_id="h1", execution_timeout=20)
        self.assertEqual(ctx.exception.code, "conflict")

    def test_ownership_is_enforced_on_every_operation(self):
        self.sup.start("j-own", "echo secret-output; sleep 2", owner="p1", host_id="h1",
                       execution_timeout=20)
        time.sleep(0.3)
        for call in (
            lambda: self.sup.poll("j-own", "p2", stdout_cursor=0, stderr_cursor=0, wait_ms=0),
            lambda: self.sup.input("j-own", "p2", data=b"x", eof=False),
            lambda: self.sup.stop("j-own", "p2", grace_seconds=1),
        ):
            with self.assertRaises(JobError) as ctx:
                call()
            self.assertEqual(ctx.exception.code, "forbidden")
            self.assertNotIn("secret-output", str(ctx.exception))
        with self.assertRaises(JobError) as ctx:
            self.sup.poll("missing", "p1", stdout_cursor=0, stderr_cursor=0, wait_ms=0)
        self.assertEqual(ctx.exception.code, "not_found")
        self.sup.stop("j-own", "p1", grace_seconds=1)

    def test_execution_deadline_kills_whole_process_tree(self):
        self.sup.start("j-dl", "sleep 300 & echo $! > %s/child.pid; wait" % self.root.parent,
                       owner="p1", host_id="h1", execution_timeout=1)
        res, _, _ = drain(self.sup, "j-dl", "p1", timeout=15)
        self.assertEqual(res["state"], "TIMEOUT")
        child = int((self.root.parent / "child.pid").read_text())
        time.sleep(0.3)
        self.assertFalse(alive(child))

    def test_stop_is_graceful_then_forceful_with_actual_signal(self):
        self.sup.start("j-stop", "trap '' TERM; sleep 300 & echo $! > %s/c2.pid; wait" % self.root.parent,
                       owner="p1", host_id="h1", execution_timeout=50)
        time.sleep(0.4)
        t0 = time.monotonic()
        res = self.sup.stop("j-stop", "p1", grace_seconds=1)
        self.assertLess(time.monotonic() - t0, 6)
        self.assertEqual(res["state"], "STOPPED")
        self.assertEqual(res["signal"], signal.SIGKILL)
        self.assertFalse(alive(int((self.root.parent / "c2.pid").read_text())))
        again = self.sup.stop("j-stop", "p1", grace_seconds=1)
        self.assertEqual(again["state"], "STOPPED")

    def test_output_over_limit_stops_job_and_stays_bounded(self):
        self.sup.start("j-big", "yes AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", owner="p1", host_id="h1",
                       execution_timeout=30)
        res, out, _ = drain(self.sup, "j-big", "p1", timeout=15)
        self.assertEqual(res["state"], "OUTPUT_LIMIT")
        self.assertLessEqual(len(out), 4096)
        size = (self.root / "j-big" / "stdout").stat().st_size
        self.assertLessEqual(size, 4096 + 65536)

    def test_output_size_check_failure_does_not_disable_output_limit(self):
        from unittest import mock

        self.sup._stop_evt.set()
        self.sup._monitor.join(timeout=1)
        key = "j-output-stat-denied"
        self.sup.start(key, "yes B", owner="p1", host_id="h1", execution_timeout=30)
        output = self.root / key / "stdout"
        deadline = time.monotonic() + 3
        while output.stat().st_size <= self.sup.output_limit and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertGreater(output.stat().st_size, self.sup.output_limit)
        original_stat = Path.stat

        def denied_stat(path, *args, **kwargs):
            if path == output:
                raise PermissionError("fixture denied")
            return original_stat(path, *args, **kwargs)

        with mock.patch.object(Path, "stat", denied_stat):
            with self.assertRaises(JobError) as ctx:
                self.sup._refresh(key)
        self.assertEqual(ctx.exception.code, "recovery_required")
        self.assertEqual(self.sup._load(key)["state"], "RUNNING")

    def test_output_truncate_failure_does_not_report_bounded_output(self):
        import builtins
        from unittest import mock

        self.sup._stop_evt.set()
        self.sup._monitor.join(timeout=1)
        key = "j-output-truncate-denied"
        self.sup.start(key, "yes C", owner="p1", host_id="h1", execution_timeout=30)
        output = self.root / key / "stdout"
        deadline = time.monotonic() + 3
        while output.stat().st_size <= self.sup.output_limit and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertGreater(output.stat().st_size, self.sup.output_limit)
        original_open = builtins.open

        def denied_truncate(path, mode="r", *args, **kwargs):
            if Path(path) == output and mode == "r+b":
                raise PermissionError("fixture denied")
            return original_open(path, mode, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=denied_truncate):
            with self.assertRaises(JobError) as ctx:
                self.sup._refresh(key)
        self.assertEqual(ctx.exception.code, "recovery_required")
        self.assertEqual(self.sup._load(key)["state"], "RUNNING")
        self.assertGreater(output.stat().st_size, self.sup.output_limit)

    def test_quota_rejects_excess_concurrency(self):
        for i in range(3):
            self.sup.start("q%d" % i, "sleep 3", owner="p1", host_id="h1", execution_timeout=20)
        with self.assertRaises(JobError) as ctx:
            self.sup.start("q3", "sleep 3", owner="p1", host_id="h1", execution_timeout=20)
        self.assertEqual(ctx.exception.code, "quota")

    def test_unreadable_job_metadata_fails_closed_before_quota_admission(self):
        self.sup.max_concurrent = 1
        self.sup.start("j-quota-corrupt", "sleep 30", owner="p1", host_id="h1",
                       execution_timeout=10)
        (self.root / "j-quota-corrupt" / "meta.json").write_text("{", encoding="utf-8")
        with self.assertRaises(JobError) as ctx:
            self.sup.start("j-quota-bypass", "true", owner="p2", host_id="h2",
                           execution_timeout=10)
        self.assertEqual(ctx.exception.code, "recovery_required")
        self.assertFalse((self.root / "j-quota-bypass").exists())
        proc = self.sup._procs["j-quota-corrupt"]
        self.sup.shutdown_children()
        self.assertIsNotNone(proc.poll())

    def test_unreadable_job_directory_fails_closed_before_quota_admission(self):
        from unittest import mock

        self.sup.max_concurrent = 1
        self.sup.start("j-quota-enumeration", "sleep 30", owner="p1", host_id="h1",
                       execution_timeout=60)
        with mock.patch("drlink_agent_jobs.os.listdir", side_effect=PermissionError("denied")):
            with self.assertRaises(JobError) as ctx:
                self.sup.start("j-quota-unreadable", "true", owner="p2", host_id="h2",
                               execution_timeout=10)
        self.assertEqual(ctx.exception.code, "recovery_required")
        self.assertFalse((self.root / "j-quota-unreadable").exists())

    def test_signal_permission_error_does_not_report_job_stopped(self):
        from unittest import mock
        from drlink_agent_jobs import _signal_group

        with mock.patch("drlink_agent_jobs.os.killpg", side_effect=ProcessLookupError()):
            _signal_group(99999999, signal.SIGKILL)

        self.sup.start("j-signal-denied", "sleep 30", owner="p1", host_id="h1",
                       execution_timeout=60)
        with mock.patch("drlink_agent_jobs.os.killpg", side_effect=PermissionError("denied")):
            with self.assertRaises(PermissionError):
                self.sup.stop("j-signal-denied", "p1", grace_seconds=0)
        self.assertEqual(self.sup._load("j-signal-denied")["state"], "RUNNING")

    def test_finalize_does_not_claim_terminal_state_when_process_reap_is_unconfirmed(self):
        import subprocess
        from unittest import mock

        self.sup.start("j-reap-uncertain", "sleep 30", owner="p1", host_id="h1",
                       execution_timeout=60)
        proc = self.sup._procs["j-reap-uncertain"]
        meta = self.sup._load("j-reap-uncertain")
        with mock.patch.object(proc, "wait", side_effect=subprocess.TimeoutExpired("job", 2)):
            with self.assertRaises(JobError) as ctx:
                self.sup._finalize(meta, "STOPPED", reason="stop_requested")
        self.assertEqual(ctx.exception.code, "recovery_required")
        self.assertEqual(self.sup._load("j-reap-uncertain")["state"], "RUNNING")
        self.assertIn("j-reap-uncertain", self.sup._procs)

    def test_shutdown_retains_process_handle_until_reap_is_confirmed(self):
        import subprocess
        from unittest import mock

        self.sup.start("j-shutdown-reap", "sleep 30", owner="p1", host_id="h1",
                       execution_timeout=60)
        proc = self.sup._procs["j-shutdown-reap"]
        with mock.patch.object(proc, "wait", side_effect=subprocess.TimeoutExpired("job", 2)):
            with self.assertLogs("drlink.agent.jobs", level="ERROR") as captured:
                self.sup.shutdown_children()
        self.assertIn("could not reap", "\n".join(captured.output))
        self.assertIs(self.sup._procs.get("j-shutdown-reap"), proc)
        self.sup.shutdown_children()
        self.assertNotIn("j-shutdown-reap", self.sup._procs)

    def test_invalid_timeout_is_rejected(self):
        for bad in (0, -1, 61, "x", None):
            with self.assertRaises(JobError) as ctx:
                self.sup.start("j-bad", "true", owner="p1", host_id="h1", execution_timeout=bad)
            self.assertEqual(ctx.exception.code, "invalid")

    def test_stdin_input_and_eof(self):
        self.sup.start("j-in", "cat", owner="p1", host_id="h1", execution_timeout=20)
        self.sup.input("j-in", "p1", data=b"hello\n", eof=False)
        self.sup.input("j-in", "p1", data=b"world\n", eof=True)
        res, out, _ = drain(self.sup, "j-in", "p1")
        self.assertEqual(res["state"], "DONE")
        self.assertEqual(out, b"hello\nworld\n")
        with self.assertRaises(JobError) as ctx:
            self.sup.input("j-in", "p1", data=b"late", eof=False)
        self.assertEqual(ctx.exception.code, "closed")

    def test_stdin_eof_close_failure_is_not_acknowledged(self):
        from unittest import mock

        self.sup.start("j-eof-fail", "cat", owner="p1", host_id="h1", execution_timeout=20)
        proc = self.sup._procs["j-eof-fail"]
        with mock.patch.object(proc.stdin, "close", side_effect=OSError("fixture denied")):
            with self.assertRaises(JobError) as ctx:
                self.sup.input("j-eof-fail", "p1", data=b"", eof=True)
        self.assertEqual(ctx.exception.code, "recovery_required")
        self.assertTrue(self.sup._load("j-eof-fail")["stdin_open"])
        self.sup.start("j-in2", "cat", owner="p1", host_id="h1", execution_timeout=20)
        with self.assertRaises(JobError) as ctx:
            self.sup.input("j-in2", "p1", data=b"x" * (64 * 1024 + 1), eof=False)
        self.assertEqual(ctx.exception.code, "too_large")

    def test_restart_adopts_running_job_and_reports_done(self):
        self.sup.start("j-re", "sleep 1; echo survived", owner="p1", host_id="h1",
                       execution_timeout=30)
        self.sup.detach()
        reborn = JobSupervisor(str(self.root), max_concurrent=3, output_limit=4096,
                               page_limit=1024, max_execution_seconds=60)
        self.addCleanup(reborn.shutdown_children)
        summary = reborn.recover()
        self.assertEqual(summary["adopted"], ["j-re"])
        res, out, _ = drain(reborn, "j-re", "p1")
        self.assertEqual(res["state"], "DONE")
        self.assertEqual(res["exit_status"], 0)
        self.assertEqual(out, b"survived\n")

    def test_restart_with_unconfirmed_death_is_unknown_never_guessed(self):
        rec = self.sup.start("j-unk", "sleep 300", owner="p1", host_id="h1", execution_timeout=50)
        self.sup.detach()  # the Agent dies first; nobody reaps or records the outcome
        os.killpg(rec["pgid"], signal.SIGKILL)
        time.sleep(0.3)
        reborn = JobSupervisor(str(self.root), max_concurrent=3, output_limit=4096,
                               page_limit=1024, max_execution_seconds=60)
        self.addCleanup(reborn.shutdown_children)
        summary = reborn.recover()
        self.assertEqual(summary["unknown"], ["j-unk"])
        res = reborn.poll("j-unk", "p1", stdout_cursor=0, stderr_cursor=0, wait_ms=0)
        self.assertEqual(res["state"], "UNKNOWN")
        self.assertIsNone(res["exit_status"])

    def test_pid_reuse_is_not_adopted(self):
        self.sup.start("j-reuse", "sleep 300", owner="p1", host_id="h1", execution_timeout=50)
        meta_path = self.root / "j-reuse" / "meta.json"
        meta = json.loads(meta_path.read_text())
        pgid = meta["pgid"]
        meta["pid_start_ticks"] = "0"
        meta_path.write_text(json.dumps(meta))
        self.sup.detach()
        reborn = JobSupervisor(str(self.root), max_concurrent=3, output_limit=4096,
                               page_limit=1024, max_execution_seconds=60)
        self.addCleanup(reborn.shutdown_children)
        summary = reborn.recover()
        self.assertIn("j-reuse", summary["unknown"])
        os.killpg(pgid, signal.SIGKILL)

    def test_retention_ttl_removes_finished_job_files(self):
        self.sup.start("j-ttl", "echo hi", owner="p1", host_id="h1", execution_timeout=20,
                       retention_ttl=1)
        drain(self.sup, "j-ttl", "p1")
        self.assertEqual(self.sup.reap_expired(now=time.time()), [])
        removed = self.sup.reap_expired(now=time.time() + 5)
        self.assertEqual(removed, ["j-ttl"])
        self.assertFalse((self.root / "j-ttl").exists())
        with self.assertRaises(JobError):
            self.sup.poll("j-ttl", "p1", stdout_cursor=0, stderr_cursor=0, wait_ms=0)

    def test_running_jobs_are_never_reaped_and_meta_has_no_command_text(self):
        self.sup.start("j-sec", "echo TOP-SECRET-TOKEN-VALUE; sleep 2", owner="p1", host_id="h1",
                       execution_timeout=20, retention_ttl=1)
        self.assertEqual(self.sup.reap_expired(now=time.time() + 100), [])
        meta_text = (self.root / "j-sec" / "meta.json").read_text()
        self.assertNotIn("TOP-SECRET-TOKEN-VALUE", meta_text)
        mode = (self.root / "j-sec").stat().st_mode & 0o777
        self.assertEqual(mode, 0o700)
        drain(self.sup, "j-sec", "p1")

    def test_job_key_cannot_escape_root(self):
        for bad in ("../x", "a/b", "", ".", "x" * 200):
            with self.assertRaises(JobError) as ctx:
                self.sup.start(bad, "true", owner="p1", host_id="h1", execution_timeout=5)
            self.assertEqual(ctx.exception.code, "invalid")


class ExecuteLocalDispatchTests(unittest.TestCase):
    def test_execute_local_runs_negotiated_job_operations(self):
        import drlink_agent_jobs as jobs
        import drlink_ai_agent as agent
        from drlink_control_plane import ControlPlaneError

        with tempfile.TemporaryDirectory(prefix="mhj-dispatch-") as tmp:
            old_env = os.environ.get("DRLINK_AGENT_JOBS_DIR")
            old_sup = jobs._default_supervisor
            os.environ["DRLINK_AGENT_JOBS_DIR"] = str(Path(tmp) / "jobs")
            jobs._default_supervisor = None
            try:
                caps = agent.execute_local("job_capabilities", {}, patterns=[], timeout=None)
                self.assertEqual(caps["job_api"], 1)
                self.assertFalse(caps["pty"])
                started = agent.execute_local("job_start", {
                    "job_key": "d1", "command": "echo via-agent", "owner": "p1", "host_id": "h1",
                    "execution_timeout": 20}, patterns=[], timeout=None)
                self.assertEqual(started["state"], "RUNNING")
                final = None
                for _ in range(60):
                    final = agent.execute_local("job_poll", {
                        "job_key": "d1", "owner": "p1", "wait_ms": 200}, patterns=[], timeout=None)
                    if final["state"] == "DONE":
                        break
                self.assertEqual(final["state"], "DONE")
                self.assertEqual(base64.b64decode(final["stdout"]["data_b64"]), b"via-agent\n")
                with self.assertRaises(ControlPlaneError):
                    agent.execute_local("job_poll", {"job_key": "d1", "owner": "other"},
                                        patterns=[], timeout=None)
                with self.assertRaises(ControlPlaneError):
                    agent.execute_local("job_input", {"job_key": "d1", "owner": "p1",
                                                      "data_b64": "!!!"}, patterns=[], timeout=None)
                # Same ops under the existing `exec` grant: the command text must come
                # only from job_command, never from command/operand (old-Agent safety).
                marker = Path(tmp) / "must-not-run"
                started = agent.execute_local("exec", {
                    "op": "job_start", "job_key": "d2", "owner": "p1", "host_id": "h1",
                    "job_command": "echo exec-routed", "command": "touch %s" % marker,
                    "operand": "touch %s" % marker, "execution_timeout": 20},
                    patterns=[], timeout=None)
                self.assertEqual(started["state"], "RUNNING")
                final = None
                for _ in range(60):
                    final = agent.execute_local("exec", {"op": "job_poll", "job_key": "d2",
                                                         "owner": "p1", "wait_ms": 200},
                                                patterns=[], timeout=None)
                    if final["state"] == "DONE":
                        break
                self.assertEqual(base64.b64decode(final["stdout"]["data_b64"]), b"exec-routed\n")
                self.assertFalse(marker.exists())
                plain = agent.execute_local("exec", {"command": "echo plain"}, patterns=[], timeout=5)
                self.assertEqual(plain["stdout"], "plain\n")
            finally:
                if jobs._default_supervisor is not None:
                    jobs._default_supervisor.shutdown_children()
                jobs._default_supervisor = old_sup
                if old_env is None:
                    os.environ.pop("DRLINK_AGENT_JOBS_DIR", None)
                else:
                    os.environ["DRLINK_AGENT_JOBS_DIR"] = old_env


class NativeUnitObservationTests(unittest.TestCase):
    """systemd 255 publishes a transient unit before it assigns an InvocationID.

    The first observation of a just-submitted native short command can land in
    that window: loaded, inactive/dead, no InvocationID, no cgroup. It is not a
    running identity, so only the live local submission may treat it as pending.
    """
    NONCE = "a" * 32

    def _supervisor(self, *, live_submission=True, proc_running=True):
        sup = object.__new__(JobSupervisor)
        sup._procs = {}
        sup._native_submissions = set()
        if live_submission:
            sup._native_submissions.add("job-key")
            sup._procs["job-key"] = mock.Mock(poll=mock.Mock(return_value=None if proc_running else 0))
        return sup

    def _meta(self, *, state="STARTING", invocation=None):
        return {"job_key": "job-key", "state": state,
                "native": {"nonce": self.NONCE, "invocation": invocation}}

    def _show(self, **overrides):
        fields = {"LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead",
                  "Description": "DataRelay UEI " + self.NONCE, "InvocationID": "", "Result": "success",
                  "ExecMainCode": "0", "ExecMainStatus": "0", "ControlGroup": ""}
        fields.update(overrides)
        text = "".join("%s=%s\n" % item for item in fields.items())
        return mock.Mock(returncode=0, stdout=text)

    def _observe(self, sup, meta, shown, **kwargs):
        with mock.patch("drlink_agent_jobs.subprocess.run", return_value=shown):
            return sup._native_observe(meta, **kwargs)

    def test_pending_unit_is_observable_only_for_the_live_starting_submission(self):
        fields = self._observe(self._supervisor(), self._meta(), self._show(), allow_pending=True)
        self.assertEqual(fields["InvocationID"], "")

    def test_pending_unit_is_not_identity_for_recovery_or_signaling(self):
        for sup, meta, kwargs in (
                (self._supervisor(), self._meta(), {}),
                (self._supervisor(live_submission=False), self._meta(), {"allow_pending": True}),
                (self._supervisor(proc_running=False), self._meta(), {"allow_pending": True}),
                (self._supervisor(), self._meta(state="RUNNING", invocation="b" * 32), {"allow_pending": True})):
            with self.subTest(kwargs=kwargs, state=meta["state"]):
                with self.assertRaises(JobError) as caught:
                    self._observe(sup, meta, self._show(), **kwargs)
                self.assertIn("identity cannot be confirmed", str(caught.exception))

    def test_pending_state_never_covers_a_different_unit_or_a_live_cgroup(self):
        for override in ({"Description": "DataRelay UEI " + "c" * 32}, {"ControlGroup": "/system.slice/x.service"},
                         {"ActiveState": "active", "SubState": "running"}, {"Result": "exit-code"}):
            with self.subTest(override=override):
                with self.assertRaises(JobError):
                    self._observe(self._supervisor(), self._meta(), self._show(**override), allow_pending=True)


if __name__ == "__main__":
    unittest.main()

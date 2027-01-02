#!/usr/bin/env python3
"""Native full-control runtime acceptance in disposable, unprivileged fixtures.

No public service configuration, real remote repository, system package or
credential is changed. Commands run as the existing test account only.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_mcp_full_control as full
from drlink_control_plane import path_allowed
import product_fixtures  # noqa: E402,F401


class FullControlRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="drlink-full-control-")
        self.root = Path(self.temp.name)
        self.account = pwd.getpwuid(os.geteuid())
        self.flags = patch.dict(os.environ, {
            "DRLINK_MCP_SERVER_SELF_ENABLED": "1",
            "DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED": "1",
            "DRLINK_MCP_SERVER_FULL_CONTROL_ENABLED": "1",
            "DRLINK_MCP_SERVER_EXEC_USER": self.account.pw_name,
            "DRLINK_MCP_SERVER_ALLOWED_ROOTS": str(self.root),
            "DRLINK_MCP_SERVER_DEFAULT_CWD": str(self.root),
            "DRLINK_MCP_SERVER_ADMIN_ENABLED": "1" if os.geteuid() == 0 else "0",
            "DRLINK_TEST_DO_NOT_INHERIT": "fixture-not-a-real-secret",
        })
        self.flags.start()
        self.runtime = full.FullControlRuntime()
        self.owner = "isolated-fixture-identity"
        self.patterns = [str(self.root) + "/**"]

    def tearDown(self):
        self.runtime.close()
        self.flags.stop()
        self.temp.cleanup()

    def run_command(self, argv=None, command=None, **options):
        arguments = {"cwd": str(self.root), "wait_ms": 1000, **options}
        if argv is not None:
            arguments["argv"] = argv
        if command is not None:
            arguments["command"] = command
        return self.runtime.start(self.owner, arguments, self.patterns)

    def completed(self, result):
        deadline = time.monotonic() + 8
        while result["state"] != "completed" and time.monotonic() < deadline:
            result = self.runtime.poll(self.owner, result["job_id"], wait_ms=100)
        self.assertEqual(result["state"], "completed", result)
        return result

    @unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid()==0,
                         'the worker becomes another account only from root')
    def test_file_worker_of_an_account_without_access_to_the_program_directory(self):
        # Installed directories are 0750 on a Server and can be 0700 on an Agent.
        import shutil
        lib=Path(full.__file__).resolve().parent
        closed=self.root/'closed';closed.mkdir(mode=0o700)
        for source in lib.glob('*.py'):
            shutil.copy(source,closed)
        shutil.copytree(lib/'native',closed/'native')
        work=self.root/'account-work';work.mkdir();(work/'in.txt').write_text('fixture\n')
        nobody=pwd.getpwnam('nobody')
        for path in (work,work/'in.txt'):
            os.chown(path,nobody.pw_uid,nobody.pw_gid)
        for parent in self.root.resolve().parents:
            if not parent.stat().st_mode & 0o001:
                self.skipTest('%s is closed to other accounts' % parent)
        self.root.chmod(0o711)
        code="""if True:
            import sys;sys.path.insert(0,sys.argv[1])
            import json,os,pwd;import drlink_mcp_full_control as full
            work=sys.argv[2];entry=pwd.getpwnam('nobody')
            account=full.Account('nobody',entry.pw_uid,entry.pw_gid,'/',(work,'/etc'),work)
            out={}
            def run(name,action,path='',**more):
                try:out[name]=full.execute_account_file_action(account,action,dict(path=path,**more),[work+'/**','/etc/**'])
                except Exception as exc:out[name]='%s: %s' % (type(exc).__name__,exc)
            for kind in ('native','python'):
                binary=full._native_file_worker()
                if kind=='native' and binary is None:continue
                if kind=='python':full._native_file_worker=lambda:None
                run(kind+' read','read_file',work+'/in.txt')
                run(kind+' write','write_file',work+'/'+kind,content='x')
                run(kind+' secret','read_file','/etc/shadow')
                run(kind+' ps','list_processes')
                info=os.stat(work+'/'+kind);out[kind+' owner']=[info.st_uid,info.st_gid]
            print(json.dumps(out))"""
        ran=subprocess.run([sys.executable,'-I','-c',code,str(closed),str(work)],capture_output=True,text=True,timeout=120,
                           env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin'})
        self.assertEqual(ran.returncode,0,ran.stderr[-1500:])
        out=json.loads(ran.stdout)
        kinds=[k for k in ('native','python') if k+' read' in out]
        self.assertIn('python',kinds)
        for kind in kinds:
            self.assertEqual(base64.b64decode(out[kind+' read']['content_b64']),b'fixture\n',out)
            self.assertEqual(out[kind+' owner'],[nobody.pw_uid,nobody.pw_gid],out)
            self.assertIn('Denied',str(out[kind+' secret']),out)
            self.assertIsInstance(out[kind+' ps'],dict,out)

    @unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid()==0,
                         'UEI protected native Agent state requires local root fixture')
    def test_uei_protected_agent_approval_persistence(self):
        import copy
        import drlink_v24_runtime as runtime
        from drlink_control_db import ControlPlaneError
        path=self.root/'etc/frp/client-state.json'
        path.parent.mkdir(parents=True)
        initial={'machine_id':'fixture-machine','services':{'existing':{'value':1}},'schema_version':1}
        path.write_text(json.dumps(initial));path.chmod(0o600)
        self.assertIsNone(runtime.load_approved_agent_execution(str(self.root)))
        spec={'administrative':True,'roots':[str(self.root)],'cwd':str(self.root)}
        profile=full.approve_execution_profile(self.account.pw_name,{self.account.pw_name:spec})
        runtime.persist_approved_agent_execution(str(self.root),profile,expected_generation=None)
        self.assertEqual(runtime.load_approved_agent_execution(str(self.root)),profile)
        self.assertEqual(json.loads(path.read_text())['services'],initial['services'])
        self.assertEqual(path.stat().st_mode & 0o777,0o600)
        with self.assertRaisesRegex(ControlPlaneError,'changed'):
            runtime.persist_approved_agent_execution(str(self.root),None,expected_generation=None)
        changed=copy.deepcopy(profile);changed['accounts'][self.account.pw_name]['roots']=['/']
        with self.assertRaisesRegex(ControlPlaneError,'new generation'):
            runtime.persist_approved_agent_execution(str(self.root),changed,expected_generation=profile['generation'])
        state=json.loads(path.read_text());state['machine_id']='different';path.write_text(json.dumps(state))
        with self.assertRaisesRegex(ControlPlaneError,'different Agent'):
            runtime.load_approved_agent_execution(str(self.root))
        state['machine_id']='fixture-machine';path.write_text(json.dumps(state));path.chmod(0o644)
        with self.assertRaisesRegex(ControlPlaneError,'ownership or mode'):
            runtime.load_approved_agent_execution(str(self.root))
        path.chmod(0o600)
        runtime.persist_approved_agent_execution(str(self.root),None,expected_generation=profile['generation'])
        self.assertIsNone(runtime.load_approved_agent_execution(str(self.root)))
        self.assertIn('execution_identity',json.loads(path.read_text()))
        withdrawn=runtime.load_agent_execution_record(str(self.root))
        self.assertIsNone(withdrawn['profile'])
        self.assertNotEqual(withdrawn['generation'],profile['generation'])
        with self.assertRaisesRegex(ControlPlaneError,'changed'):
            runtime.persist_approved_agent_execution(str(self.root),profile,expected_generation=None)
        self.assertEqual(json.loads(path.read_text())['services'],initial['services'])

    @unittest.skipUnless(sys.platform.startswith('linux'), 'UEI local Linux identity evidence')
    def test_uei_approved_identity_reuses_file_worker_and_fences_drift(self):
        import copy
        name=self.account.pw_name
        spec={'administrative':self.account.pw_uid==0,'roots':[str(self.root)],'cwd':str(self.root)}
        profile=full.approve_execution_profile(name,{name:spec})
        account=full.approved_execution_account(profile)
        self.assertEqual(account.uid,self.account.pw_uid)
        self.assertEqual(account.gid,self.account.pw_gid)
        self.assertEqual(account.home,self.account.pw_dir)
        result=full.execute_account_file_action(account,'write_file',
            {'path':str(self.root/'uei-fixture'),'content':'UEI fixture'},self.patterns)
        self.assertEqual((self.root/'uei-fixture').read_text(),'UEI fixture')
        self.assertEqual((self.root/'uei-fixture').stat().st_uid,account.uid)
        self.assertEqual(result['bytes'],len('UEI fixture'))
        changed=copy.deepcopy(profile)
        changed['accounts'][name]['identity']['source']='f'*64
        with self.assertRaisesRegex(full.FullControlDenied,'identity changed'):
            full.approved_execution_account(changed)
        actual=full._local_account_identity(name)
        actual['groups']=sorted(set(actual['groups'])|{1234567})
        with patch.object(full,'_local_account_identity',return_value=actual):
            with self.assertRaisesRegex(full.FullControlDenied,'identity changed'):
                account.launch_options()
        with self.assertRaises(full.FullControlDenied):
            full.approved_execution_account(profile,'not-approved')
        if self.account.pw_uid==0:
            with self.assertRaisesRegex(full.FullControlDenied,'Administrative'):
                full.approve_execution_profile(name,{name:dict(spec,administrative=False)})

    def test_profile_diagnostics_distinguishes_gates_from_authorization(self):
        unknown = full.execution_profile_status(None)
        self.assertEqual(unknown["readiness"], "Unknown")
        disabled = full.execution_profile_status({"DRLINK_MCP_SERVER_SELF_ENABLED":"1"})
        self.assertEqual(disabled["reason"], "Server-local executor is disabled")
        missing = full.execution_profile_status({"DRLINK_MCP_SERVER_SELF_ENABLED":"1", "DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED":"1"})
        self.assertEqual(missing["readiness"], "Not ready")
        configured = full.execution_profile_status(dict(os.environ))
        self.assertEqual(configured["readiness"], "Configured")
        self.assertNotIn(str(self.root), json.dumps(configured))
        with patch.dict(os.environ, {"DRLINK_MCP_SERVER_EXEC_USER":"root", "DRLINK_MCP_SERVER_ADMIN_ENABLED":"0"}):
            self.assertEqual(full.execution_profile_status(dict(os.environ))["readiness"], "Not ready")

    def test_default_gate_and_account_are_required(self):
        for flag in ("DRLINK_MCP_SERVER_SELF_ENABLED", "DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED",
                     "DRLINK_MCP_SERVER_FULL_CONTROL_ENABLED"):
            with patch.dict(os.environ, {flag: "0"}):
                with self.assertRaises(full.FullControlDenied):
                    self.run_command([sys.executable, "-c", "print('unused')"])
        with patch.dict(os.environ, {"DRLINK_MCP_SERVER_EXEC_USER": ""}):
            with self.assertRaises(full.FullControlDenied):
                full.configured_account()

    def test_root_account_requires_independent_operator_opt_in(self):
        with patch.dict(os.environ, {
            "DRLINK_MCP_SERVER_EXEC_USER": "root",
            "DRLINK_MCP_SERVER_ADMIN_ENABLED": "0",
        }):
            with self.assertRaisesRegex(full.FullControlDenied, "opt-in"):
                full.configured_account()

    def test_general_command_uses_current_account_and_scrubbed_environment(self):
        result = self.completed(self.run_command([
            sys.executable, "-c",
            "import os,json; print(json.dumps({'uid':os.geteuid(),'cwd':os.getcwd(),"
            "'inherited':os.environ.get('DRLINK_TEST_DO_NOT_INHERIT')}))",
        ]))
        self.assertEqual(result["exit_status"], 0, result)
        data = json.loads(result["stdout"]["text"])
        self.assertEqual(data["uid"], os.geteuid())
        self.assertEqual(data["cwd"], str(self.root))
        self.assertIsNone(data["inherited"])
        self.assertEqual(result["execution_user"], self.account.pw_name)

    def test_shell_pipeline_creates_modifies_and_deletes_fixture(self):
        result = self.completed(self.run_command(command=(
            "printf '%s\\n' first > fixture.txt && "
            "printf '%s\\n' second >> fixture.txt && cat fixture.txt && rm fixture.txt"
        )))
        self.assertEqual(result["exit_status"], 0, result)
        self.assertEqual(result["stdout"]["text"], "first\nsecond\n")
        self.assertFalse((self.root / "fixture.txt").exists())

    def test_real_git_add_commit_push_and_clone_local_bare_repository(self):
        def git(*argv, cwd=None):
            result = self.runtime.start(self.owner, {
                "cwd": str(cwd or self.root), "argv": ["git", *argv], "wait_ms": 1000,
            }, self.patterns, git=True)
            result = self.completed(result)
            self.assertEqual(result["exit_status"], 0, result)
            return result
        bare = self.root / "remote.git"
        work = self.root / "work"
        git("init", "--bare", str(bare))
        git("init", "-b", "main", str(work))
        (work / "fixture.txt").write_text("native MCP fixture\n")
        git("add", "fixture.txt", cwd=work)
        git("-c", "user.name=Native Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-m", "isolated runtime fixture", cwd=work)
        git("remote", "add", "origin", str(bare), cwd=work)
        git("push", "-u", "origin", "main", cwd=work)
        clone = self.root / "clone"
        git("clone", "-b", "main", str(bare), str(clone))
        self.assertEqual((clone / "fixture.txt").read_text(), "native MCP fixture\n")

    def test_short_prompt_is_visible_before_process_exit_and_accepts_input(self):
        result = self.run_command([
            sys.executable, "-u", "-c",
            "import sys; sys.stdout.write('READY>'); sys.stdout.flush(); "
            "line=sys.stdin.readline(); print('GOT:'+line.strip())",
        ], wait_ms=0)
        deadline = time.monotonic() + 2
        while "READY>" not in result["stdout"]["text"] and time.monotonic() < deadline:
            result = self.runtime.poll(self.owner, result["job_id"], wait_ms=25)
        self.assertEqual(result["state"], "running", result)
        self.assertIn("READY>", result["stdout"]["text"])
        sent = self.runtime.send(self.owner, result["job_id"], "fixture\n", eof=True)
        self.assertEqual(sent["accepted_bytes"], len(b"fixture\n"))
        self.assertTrue(sent["input_closed"])
        final = self.completed(result)
        self.assertEqual(final["exit_status"], 0, final)
        self.assertIn("GOT:fixture", final["stdout"]["text"])

    def test_job_ownership_and_profile_change_are_enforced(self):
        result = self.run_command([sys.executable, "-c", "import time; time.sleep(10)"], wait_ms=0)
        job_id = result["job_id"]
        for method in (lambda: self.runtime.poll("another-identity", job_id),
                       lambda: self.runtime.send("another-identity", job_id, "x"),
                       lambda: self.runtime.stop("another-identity", job_id)):
            with self.assertRaises(full.FullControlDenied):
                method()
        with patch.dict(os.environ, {"DRLINK_MCP_SERVER_FULL_CONTROL_ENABLED": "0"}):
            with self.assertRaises(full.FullControlDenied):
                self.runtime.poll(self.owner, job_id)
        with self.assertRaises(full.FullControlDenied):
            self.runtime.stop(self.owner, job_id)
        job = self.runtime.jobs[job_id]
        self.assertTrue(job.done.wait(3))
        self.assertNotEqual(job.process.returncode, 0)

    def test_timeout_terminates_job(self):
        result = self.run_command([sys.executable, "-c", "import time; time.sleep(10)"],
                                  timeout_seconds=1, wait_ms=0)
        final = self.completed(result)
        self.assertTrue(final["timed_out"])
        self.assertLess(final["exit_status"], 0)

    DETACH = ("import os,sys,time\n"
              "if os.fork() == 0:\n"
              "    os.setsid()\n"
              "    if os.fork() == 0:\n"
              "        print(os.getpid(), flush=True); os.close(1); os.close(2)\n"
              "        time.sleep(60)\n"
              "    os._exit(0)\n"
              "time.sleep(%s)\n")

    def detached(self, seconds, **options):
        result = self.run_command([sys.executable, "-c", self.DETACH % seconds], **options)
        deadline = time.monotonic() + 8
        while not result["stdout"]["text"].endswith("\n") and time.monotonic() < deadline:
            result = self.runtime.poll(self.owner, result["job_id"], wait_ms=100)
        pid = int(result["stdout"]["text"])
        self.addCleanup(lambda: subprocess.run(["kill", "-9", str(pid)], capture_output=True))
        return result, pid

    @staticmethod
    def alive(pid):
        try:
            return Path("/proc/%d/stat" % pid).read_text().rsplit(") ", 1)[1][0] not in "ZX"
        except (FileNotFoundError, ProcessLookupError):
            return False

    def gone(self, pid):
        deadline = time.monotonic() + 3
        while self.alive(pid) and time.monotonic() < deadline:
            time.sleep(0.02)
        return not self.alive(pid)

    def test_a_process_that_left_the_group_ends_with_a_job_that_is_ended(self):
        result, pid = self.detached(60)
        self.runtime.stop(self.owner, result["job_id"])
        self.assertTrue(self.gone(pid), "a stopped job left a process behind")
        result, pid = self.detached(60, timeout_seconds=1)
        self.assertTrue(self.completed(result)["timed_out"])
        self.assertTrue(self.gone(pid), "a job that ran out of time left a process behind")

    def test_a_service_started_by_a_finished_job_goes_on(self):
        result, pid = self.detached(0)
        result = self.completed(result)
        self.runtime.stop(self.owner, result["job_id"])
        time.sleep(0.2)
        self.assertTrue(self.alive(pid))

    def test_the_kernel_takes_the_command_before_the_bridge(self):
        result = self.completed(self.run_command(command="sleep 0.3; cat /proc/self/oom_score_adj"))
        self.assertGreaterEqual(int(result["stdout"]["text"]), 500)

    def test_file_worker_roundtrip_and_out_of_scope_denial(self):
        file = self.root / "new.txt"
        full.execute_file_action("write_file", {"path": str(file), "content": "first"}, self.patterns)
        full.execute_file_action("write_file", {"path": str(file), "content": "changed"}, self.patterns)
        payload = full.execute_file_action("read_file", {"path": str(file)}, self.patterns)
        self.assertEqual(base64.b64decode(payload["content_b64"]), b"changed")
        full.execute_file_action("delete_file", {"path": str(file)}, self.patterns)
        self.assertFalse(file.exists())
        with self.assertRaises(full.FullControlDenied):
            full.execute_file_action("read_file", {"path": "/etc/passwd"}, self.patterns)

    def test_the_reason_of_a_failed_file_operation_reaches_the_caller(self):
        import struct
        account=mock.Mock(roots=("/",))
        for code,reason in ((-9,"no space is left"),(-10,"read-only"),(-11,"name is too long"),(-1,"cannot be opened safely")):
            answer=b"DRF1"+struct.pack("!i",code)+b"\0"
            with self.subTest(code=code),patch.object(full,"_capture_file_worker",return_value=(answer,False)), \
                    patch.object(full,"allowed_path"),self.assertRaisesRegex(full.FullControlDenied,reason) as refused:
                full._execute_native_file_action(Path("/worker"),"write_file",
                    {"path":str(self.root/"new/file"),"content":"x"},self.patterns,account)
            self.assertNotIn(str(self.root),str(refused.exception))

    def test_native_file_worker_and_process_read_skip_python_interpreter(self):
        binary=full._native_file_worker()
        if binary is None:
            self.skipTest("native file worker unavailable")
        from drlink_mcp_runtime import runtime_metrics_snapshot
        before = runtime_metrics_snapshot()
        target=self.root/"native-file"
        with patch.object(full.subprocess,"Popen",wraps=subprocess.Popen) as launch:
            full.execute_file_action("write_file",{"path":str(target),"content":"abc"},self.patterns)
            result=full.execute_file_action("download_file",{"path":str(target)},self.patterns)
            self.assertEqual(base64.b64decode(result["content_b64"]),b"abc")
            self.assertEqual(target.stat().st_uid,self.account.pw_uid)
            full.execute_file_action("delete_file",{"path":str(target)},self.patterns)
            with self.assertRaises(full.FullControlFileNotFound):
                full.execute_file_action("read_file",{"path":str(target)},self.patterns)
            ps=full.execute_file_action("list_processes",{},self.patterns)
            self.assertGreater(ps["count"],0)
            self.assertLessEqual(ps["count"],200)
        # Root hands the opened program to the account; another user starts its own one by name.
        program="/proc/self/fd/" if os.geteuid()==0 else str(binary)
        started=[c.args[0] for c in launch.call_args_list]
        self.assertTrue(all(argv[0].startswith(program) for argv in started[:4]),started)
        self.assertEqual([argv[1:] for argv in started[:4]]+started[4:],
                         [["--file-worker-v1"]]*4+[["ps","-eo","pid,user,comm"]])
        after = runtime_metrics_snapshot()
        self.assertEqual(after["file_worker_native_binary"] - before["file_worker_native_binary"], 4)
        self.assertEqual(after["file_worker_direct_ps"] - before["file_worker_direct_ps"], 1)

    def test_a_package_without_the_server_binary_uses_the_python_file_worker(self):
        target=self.root/"agent-file"
        with patch.object(full,"LIBRARY",self.root),patch.dict(os.environ,{"DRLINK_TEST_ROOT":""}):
            self.assertIsNone(full._native_file_worker())
            full.execute_file_action("write_file",{"path":str(target),"content":"abc"},self.patterns)
            result=full.execute_file_action("download_file",{"path":str(target)},self.patterns)
            self.assertEqual(base64.b64decode(result["content_b64"]),b"abc")
            self.assertGreater(full.execute_file_action("list_processes",{},self.patterns)["count"],0)
            with self.assertRaises(full.FullControlDenied):
                full.execute_file_action("read_file",{"path":"/etc/hostname"},self.patterns)

    def test_completed_history_does_not_block_subsequent_commands(self):
        with patch.object(full, "MAX_JOBS", 2):
            first = self.completed(self.run_command([sys.executable, "-c", "print('one')"]))
            second = self.completed(self.run_command([sys.executable, "-c", "print('two')"]))
            third = self.completed(self.run_command([sys.executable, "-c", "print('three')"]))
            self.assertEqual(third["exit_status"], 0, third)
            self.assertEqual(len(self.runtime.jobs), 2)
            self.assertNotIn(first["job_id"], self.runtime.jobs)
            self.assertIn(second["job_id"], self.runtime.jobs)

    def test_active_job_limit_stays_enforced(self):
        with patch.object(full, "MAX_JOBS", 1):
            active = self.run_command([sys.executable, "-c", "import time; time.sleep(10)"], wait_ms=0)
            with self.assertRaisesRegex(full.FullControlDenied, "process limit"):
                self.run_command([sys.executable, "-c", "print('not-started')"])
            self.assertIn(active["job_id"], self.runtime.jobs)
            self.runtime.stop(self.owner, active["job_id"])

    def test_output_pagination_is_bounded_and_reports_eviction(self):
        result = self.completed(self.run_command([
            sys.executable, "-c", "import sys; sys.stdout.write('x' * 1200000)",
        ]))
        self.assertEqual(result["exit_status"], 0)
        first = result["stdout"]
        self.assertEqual(first["total_bytes"], 1200000)
        self.assertEqual(first["truncated_before"], 1200000 - full.WINDOW)
        self.assertTrue(first["cursor_was_evicted"])
        self.assertEqual(len(first["text"]), full.PAGE)
        second = self.runtime.poll(self.owner, result["job_id"], stdout_cursor=first["next_cursor"])
        self.assertEqual(second["stdout"]["next_cursor"], first["next_cursor"] + full.PAGE)
        self.assertFalse(second["stdout"]["cursor_was_evicted"])

    def test_output_pages_preserve_exact_utf8_bytes(self):
        data = ("가🙂" * 30000).encode("utf-8")
        result = self.completed(self.run_command([
            sys.executable, "-c", "import sys; sys.stdout.write('가🙂' * 30000)",
        ]))
        recovered = bytearray()
        page = result["stdout"]
        while True:
            recovered.extend(base64.b64decode(page["data_b64"]))
            if page["next_cursor"] == page["total_bytes"]:
                break
            page = self.runtime.poll(self.owner, result["job_id"],
                                     stdout_cursor=page["next_cursor"])["stdout"]
        self.assertEqual(bytes(recovered), data)
        self.assertTrue(result["output_complete"])

    def test_history_reclamation_preserves_active_job_and_recent_output(self):
        with patch.object(full, "MAX_JOBS", 3):
            active = self.run_command([sys.executable, "-c", "import time; time.sleep(10)"], wait_ms=0)
            oldest = self.completed(self.run_command(["printf", "old"]))
            recent = self.completed(self.run_command(["printf", "recent"]))
            newest = self.completed(self.run_command(["printf", "new"]))
            self.assertEqual(len(self.runtime.jobs), 3)
            self.assertNotIn(oldest["job_id"], self.runtime.jobs)
            self.assertIn(newest["job_id"], self.runtime.jobs)
            self.assertEqual(self.runtime.poll(self.owner, active["job_id"])["state"], "running")
            self.assertEqual(self.runtime.poll(self.owner, recent["job_id"])["stdout"]["text"], "recent")
            self.runtime.stop(self.owner, active["job_id"])

    def test_concurrent_history_reclamation_preserves_execution_receipt(self):
        import threading
        paused, release, replied = threading.Event(), threading.Event(), threading.Event()
        outcome = {}
        original_poll = self.runtime.poll

        def guarded_poll(*args, **kwargs):
            if threading.current_thread().name == "first-native-client":
                paused.set()
                release.wait(5)
            return original_poll(*args, **kwargs)

        def first_client():
            try:
                outcome["result"] = self.run_command(command="printf 'first\\n' >> effects")
            except Exception as exc:
                outcome["error"] = exc
            finally:
                replied.set()

        worker = threading.Thread(target=first_client, name="first-native-client")
        with patch.object(full, "MAX_JOBS", 1), patch.object(self.runtime, "poll", guarded_poll):
            try:
                worker.start()
                deadline = time.monotonic() + 3
                while not (paused.is_set() or replied.is_set()) and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(paused.is_set() or replied.is_set())
                first_job = next(iter(self.runtime.jobs.values()))
                self.assertTrue(first_job.done.wait(3))
                second = self.completed(self.run_command(command="printf 'second\\n' >> effects"))
                release.set()
                worker.join(3)
                self.assertFalse(worker.is_alive())
                self.assertNotIn("error", outcome)
                self.assertEqual(outcome["result"]["exit_status"], 0)
                self.assertEqual(second["exit_status"], 0)
                self.assertEqual((self.root / "effects").read_text(), "first\nsecond\n")
            finally:
                release.set()
                worker.join(5)

    def test_exited_leader_cleans_up_same_group_child(self):
        import signal
        child_pid = None
        try:
            result = self.completed(self.run_command([
                sys.executable, "-u", "-c",
                "import subprocess,sys; p=subprocess.Popen([sys.executable,'-c',"
                "'import time; time.sleep(30)']); print(p.pid,flush=True)",
            ]))
            child_pid = int(result["stdout"]["text"].strip())
            state = Path("/proc") / str(child_pid) / "stat"
            # A killed process is briefly still "R" while the kernel ends it.
            settled = time.monotonic() + 2
            while True:
                try:
                    text = state.read_text()
                except (FileNotFoundError, ProcessLookupError):
                    # procfs can return ENOENT at open or ESRCH at read when init
                    # reaps the terminated child concurrently. Both mean the
                    # process is gone; any readable live process still fails.
                    text = None
                if (text is None or text.split(") ", 1)[1][0] in ("Z", "X", "x")
                        or time.monotonic() > settled):
                    break
                time.sleep(0.02)
            if text is not None:
                self.assertIn(text.split(") ", 1)[1][0], ("Z", "X", "x"),
                              "child still runs after its job completed")
            with patch.object(full.os, "killpg", wraps=full.os.killpg) as kill:
                self.runtime.stop(self.owner, result["job_id"])
                kill.assert_not_called()
        finally:
            if child_pid is not None:
                try:
                    os.kill(child_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_final_native_drain_failure_is_incomplete_and_visible(self):
        with patch.object(self.runtime, "native_process_io", True), \
                patch.object(full, "drain_process", side_effect=[9, 1]), \
                patch.object(full, "free_process_watch") as free_watch:
            result = self.completed(self.run_command([
                sys.executable, "-c", "import time; time.sleep(30)",
            ], wait_ms=0, timeout_seconds=5))

        self.assertFalse(result["output_complete"])
        self.assertEqual(result["error"], "child process lifecycle did not complete")
        self.assertIsNotNone(result["exit_status"])
        free_watch.assert_called_once()

    def test_partial_input_preserves_utf8_character_boundaries(self):
        import hashlib
        data = ("가🙂" * 8000).encode("utf-8")
        gate = self.root / "read-input"
        result = self.run_command([
            sys.executable, "-u", "-c",
            "import sys,time,pathlib,hashlib; p=pathlib.Path(sys.argv[1]); "
            "exec('while not p.exists(): time.sleep(0.01)'); "
            "data=sys.stdin.buffer.read(); print(hashlib.sha256(data).hexdigest())",
            str(gate),
        ], wait_ms=0)
        import fcntl
        fcntl.fcntl(self.runtime.jobs[result["job_id"]].process.stdin.fileno(),
                    getattr(fcntl, "F_SETPIPE_SZ", 1031), 4096)
        remaining = data
        try:
            first = self.runtime.send(self.owner, result["job_id"], remaining.decode(), eof=True)
            remaining = remaining[first["accepted_bytes"]:]
            remaining.decode("utf-8")
            gate.touch()
            deadline = time.monotonic() + 5
            while remaining and time.monotonic() < deadline:
                sent = self.runtime.send(self.owner, result["job_id"], remaining.decode(), eof=True)
                remaining = remaining[sent["accepted_bytes"]:]
                remaining.decode("utf-8")
                if not sent["accepted_bytes"]:
                    time.sleep(0.01)
            self.assertFalse(remaining, "process stdin did not drain")
            final = self.completed(result)
            self.assertEqual(final["stdout"]["text"].strip(), hashlib.sha256(data).hexdigest())
        finally:
            gate.touch()

    def test_full_filesystem_command_cwd_alias_only(self):
        target = self.root / "actual"
        target.mkdir()
        alias = self.root / "current"
        alias.symlink_to(target, target_is_directory=True)
        account = full.configured_account()
        with self.assertRaisesRegex(full.FullControlDenied, "symbolic link"):
            full.allowed_cwd(str(alias), self.patterns, account)
        with self.assertRaises(full.FullControlDenied):
            full.allowed_cwd(str(alias), ["/**"], account)
        with patch.dict(os.environ, {"DRLINK_MCP_SERVER_ALLOWED_ROOTS": "/"}):
            account = full.configured_account()
            with self.assertRaises(full.FullControlDenied):
                full.allowed_cwd(str(alias), self.patterns, account)
            with self.assertRaises(full.FullControlDenied):
                full.allowed_cwd(str(alias), [], account)
            with self.assertRaises(full.FullControlDenied):
                full.allowed_path(str(alias), ["/**"], account)
            self.assertEqual(full.allowed_cwd(str(alias), ["/**"], account), str(target.resolve()))
            result = self.completed(self.runtime.start(self.owner, {
                "cwd": str(alias), "argv": [sys.executable, "-c", "import os; print(os.getcwd())"],
                "wait_ms": 1000,
            }, ["/**"]))
            self.assertEqual(result["exit_status"], 0, result)
            self.assertEqual(result["cwd"], str(target.resolve()))
            self.assertEqual(result["stdout"]["text"].strip(), str(target.resolve()))
            broken = self.root / "broken"
            broken.symlink_to(self.root / "missing")
            loop = self.root / "loop"
            loop.symlink_to(loop)
            for invalid in (broken, loop, alias / ".."):
                with self.assertRaises(full.FullControlDenied):
                    full.allowed_cwd(str(invalid), ["/**"], account)

    def test_initial_directory_scope_and_request_shape(self):
        with self.assertRaises(full.FullControlDenied):
            self.runtime.start(self.owner, {"cwd": "/", "argv": ["true"]}, self.patterns)
        with self.assertRaises(full.FullControlDenied):
            self.run_command(argv=["true"], command="true")
        with self.assertRaises(full.FullControlDenied):
            self.run_command(argv=["true"], timeout_seconds=True)
        with self.assertRaises(full.FullControlDenied):
            self.runtime.start("", {"cwd": str(self.root), "argv": ["true"]}, self.patterns)
        self.assertTrue(path_allowed(str(self.root / "fixture.txt"), ["/**"]))
        self.assertFalse(path_allowed(str(self.root / "fixture.txt"), []))


class FullControlBridgeAuthorizationTests(unittest.TestCase):
    """Exercise public Bridge dispatch against an isolated real policy DB.

    These fixtures complement the public HTTP suite and do not replace
    installed-server acceptance through the genuine MCP connection.
    """
    def setUp(self):
        import contextlib
        import io
        from drlink_control_cli import dispatch
        from drlink_control_plane import ControlPlane
        from drlink_mcp_bridge import MCPBridge
        self.contextlib, self.io, self.dispatch = contextlib, io, dispatch
        self.temp = tempfile.TemporaryDirectory(prefix="drlink-full-policy-")
        self.root = Path(self.temp.name)
        account = pwd.getpwuid(os.geteuid())
        self.environment = patch.dict(os.environ, {
            "DRLINK_TEST_ROOT": str(self.root), "DRLINK_CONFIRM": "yes",
            "DRLINK_MCP_SERVER_SELF_ENABLED": "1",
            "DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED": "1",
            "DRLINK_MCP_SERVER_FULL_CONTROL_ENABLED": "1",
            "DRLINK_MCP_SERVER_EXEC_USER": account.pw_name,
            "DRLINK_MCP_SERVER_ALLOWED_ROOTS": str(self.root),
            "DRLINK_MCP_SERVER_DEFAULT_CWD": str(self.root),
            "DRLINK_MCP_SERVER_ADMIN_ENABLED": "1" if os.geteuid() == 0 else "0",
        })
        self.environment.start()
        self.plane = ControlPlane(str(self.root))
        self.bridge = MCPBridge(root=str(self.root), plane=self.plane)
        self.principal = {"name": "native-full-fixture", "id": "fixture-identity"}
        self.plane.set_ai_principal(self.principal["name"], enabled=True)
        self.cli("set", "ai-identity", self.principal["name"], "rotate")
        self.principal = dict(self.plane.get_principal(self.principal["name"]))

    def tearDown(self):
        self.bridge.close()
        self.plane.close()
        self.environment.stop()
        self.temp.cleanup()

    def cli(self, *args):
        out, err = self.io.StringIO(), self.io.StringIO()
        with self.contextlib.redirect_stdout(out), self.contextlib.redirect_stderr(err):
            result = self.dispatch(list(args), root=str(self.root))
        self.assertEqual(result, 0, out.getvalue() + err.getvalue())

    def authorize(self):
        self.cli("set", "permission-object", "fixture-all", "permissions",
                 "host-info,process-read,file-read,file-write,file-upload,file-download,command-exec")
        self.cli("set", "ai-access", "fixture-server", "source",
                 self.principal["name"], "destination", "server:self", "permission",
                 "fixture-all", "paths", str(self.root) + "/**", "enabled")

    def test_unauthorized_call_has_no_side_effect(self):
        dest = self.root / "must-not-exist"
        result = self.bridge.call_tool(self.principal, "server_run", {
            "cwd": str(self.root), "argv": ["touch", str(dest)],
        })
        self.assertTrue(result.get("isError"), result)
        self.assertFalse(dest.exists())

    def test_authorized_general_argv_and_existing_exec_alias(self):
        self.authorize()
        result = self.bridge.call_tool(self.principal, "server_run", {
            "cwd": str(self.root), "argv": [sys.executable, "-c", "print('GENERAL_ARGV_OK')"],
        })
        self.assertFalse(result.get("isError"), result)
        self.assertIn("GENERAL_ARGV_OK", result["structuredContent"]["stdout"]["text"])
        shell = self.bridge.call_tool(self.principal, "exec", {
            "endpoint": "server:self", "command": "printf SHELL_ALIAS_OK",
        })
        self.assertFalse(shell.get("isError"), shell)
        self.assertEqual(shell["structuredContent"]["stdout"]["text"], "SHELL_ALIAS_OK")

    def test_a_lost_answer_leads_back_to_the_same_server_job(self):
        self.authorize()
        seen = self.root / "runs"
        request = {"cwd": str(self.root), "command": "echo run >> runs; read line; echo got $line",
                   "request_id": "request-0001", "wait_ms": 0}
        first = self.bridge.call_tool(self.principal, "server_exec", request)["structuredContent"]
        self.assertNotIn("repeated_request", first)
        self.bridge.call_tool(self.principal, "server_job_input", {"job_id": first["job_id"], "data": "x\n"})
        again = self.bridge.call_tool(self.principal, "server_exec", dict(request, wait_ms=3000))["structuredContent"]
        self.assertEqual((again["job_id"], again["repeated_request"], again["state"]), (first["job_id"], True, "completed"))
        self.assertEqual((again["stdout"]["text"], again["stdin_accepted_bytes"]), ("got x\n", 2))
        self.assertEqual(seen.read_text(), "run\n")
        changed = self.bridge.call_tool(self.principal, "server_exec", dict(request, command="true"))
        self.assertTrue(changed.get("isError"))
        self.assertIn("already used", changed["content"][0]["text"])
        # The Bridge was started again since: the job is gone, but not that it was asked for.
        self.bridge._full_control_runtime(full).jobs.clear()
        gone = self.bridge.call_tool(self.principal, "server_exec", request)
        self.assertTrue(gone.get("isError"))
        self.assertIn("was not started again", gone["content"][0]["text"])
        self.assertEqual(seen.read_text(), "run\n")

    def test_a_request_that_was_refused_before_its_start_can_be_repeated(self):
        self.authorize()
        request = {"cwd": str(self.root), "command": "echo run >> runs", "request_id": "request-0002", "wait_ms": 2000}
        with mock.patch.object(full, "MAX_JOBS", 0):
            refused = self.bridge.call_tool(self.principal, "server_exec", request)
        self.assertIn("limit reached", refused["content"][0]["text"])
        started = self.bridge.call_tool(self.principal, "server_exec", request)
        self.assertFalse(started.get("isError"), started["content"][0]["text"])
        self.assertEqual((self.root / "runs").read_text(), "run\n")

    def test_the_limit_of_the_native_supervisor_is_known_as_not_started(self):
        from drlink_agent_jobs import JobError
        runtime = full.NativeServerRuntime.__new__(full.NativeServerRuntime)
        for code, not_started in (("quota", True), ("recovery_required", False)):
            runtime.supervisor = mock.Mock()
            runtime.supervisor.start.side_effect = JobError(code, "refused")
            with self.assertRaises(full.FullControlDenied) as raised:
                runtime._supervisor_call("start")
            self.assertEqual(getattr(raised.exception, "not_started", None), not_started, code)

    def test_authorized_file_roundtrip_and_process_read(self):
        self.authorize()
        path = str(self.root / "bridge-fixture.txt")
        written = self.bridge.call_tool(self.principal, "server_write_file", {
            "path": path, "content": "bridge fixture",
        })
        self.assertFalse(written.get("isError"), written)
        read = self.bridge.call_tool(self.principal, "server_read_file", {"path": path})
        self.assertEqual(base64.b64decode(read["structuredContent"]["content_b64"]), b"bridge fixture")
        removed = self.bridge.call_tool(self.principal, "server_delete_file", {"path": path})
        self.assertFalse(removed.get("isError"), removed)
        self.assertFalse(Path(path).exists())
        process = self.bridge.call_tool(self.principal, "list_processes", {"endpoint": "server:self"})
        self.assertFalse(process.get("isError"), process)
        self.assertGreater(process["structuredContent"]["count"], 0)

    def test_each_public_job_operation_rechecks_current_path_authorization(self):
        import ai_rule_fixtures
        self.authorize()
        response = self.bridge.call_tool(self.principal, "server_run", {
            "cwd": str(self.root), "argv": [sys.executable, "-c", "import time; time.sleep(10)"],
            "wait_ms": 0,
        })
        self.assertFalse(response.get("isError"), response)
        job = response["structuredContent"]["job_id"]
        ai_rule_fixtures.set_ai_policy_path_scopes(self.plane, "fixture-server", [])
        for name in ("server_job_poll", "server_job_input", "server_job_stop"):
            arguments = {"job_id": job}
            if name == "server_job_input":
                arguments["data"] = ""
            result = self.bridge.call_tool(self.principal, name, arguments)
            self.assertTrue(result.get("isError"), (name, result))
            self.assertIn("AI Access", result["content"][0]["text"])

    def test_a_job_that_removed_its_own_start_folder_can_still_be_read(self):
        self.authorize()
        folder = self.root / "job-start"
        folder.mkdir()
        response = self.bridge.call_tool(self.principal, "server_run", {
            "cwd": str(folder), "argv": [sys.executable, "-c",
                "import os, time; os.rmdir(os.getcwd()); time.sleep(1.5); print('GONE')"],
            "wait_ms": 0,
        })
        self.assertFalse(response.get("isError"), response)
        job = response["structuredContent"]["job_id"]
        # The folder is gone before the job is asked for, and stays gone while the grants of running jobs are checked.
        end = time.monotonic() + 10
        while folder.exists() and time.monotonic() < end:
            time.sleep(0.01)
        self.assertFalse(folder.exists())
        result = self.bridge.call_tool(self.principal, "server_job_poll", {"job_id": job, "wait_ms": 5000})
        self.assertFalse(result.get("isError"), result)
        self.assertIn("GONE", result["structuredContent"]["stdout"]["text"])

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid()==0,
                         "native Server owner fixture requires Linux root")
    def test_uei_common_native_server_bridge(self):
        import uuid
        from drlink_agent_jobs import JobSupervisor,SystemdOwnerWatchdog
        from drlink_mcp_bridge import MCPBridge
        if not Path("/run/systemd/system").is_dir():
            self.skipTest("native systemd unavailable")
        unit=os.environ.get("DRLINK_UEI_SERVER_FIXTURE_UNIT")
        if not unit:
            unit="drlink-uei-server-fixture-"+uuid.uuid4().hex+".service"
            # A file, not --pipe: SELinux on Enterprise Linux 9 refuses descriptors over D-Bus.
            handle,log=tempfile.mkstemp(prefix="drlink-uei-server-fixture-")
            os.close(handle)
            self.addCleanup(os.unlink,log)
            try:
                result=subprocess.run(["/usr/bin/systemd-run","--quiet","--wait","--collect",
                    "--unit="+unit,"--property=StandardOutput=file:"+log,"--property=StandardError=file:"+log,"--property=Type=notify","--property=NotifyAccess=main",
                    "--property=WatchdogSec=6s","--property=TimeoutStartSec=30s",
                    "--property=TimeoutStopSec=2s","--property=LimitCORE=0","--property=Restart=no",
                    "--setenv=DRLINK_UEI_SERVER_FIXTURE_UNIT="+unit,sys.executable,"-B",__file__,
                    "FullControlBridgeAuthorizationTests.test_uei_common_native_server_bridge"],
                    capture_output=True,text=True,timeout=60)
                output=Path(log).read_text(encoding="utf-8",errors="replace")
                self.assertEqual(result.returncode,0,output+result.stderr)
                print(output+result.stderr,flush=True)
            finally:
                subprocess.run(["/usr/bin/systemctl","stop",unit],capture_output=True,timeout=5)
            return
        candidates=[u for u in pwd.getpwall() if 1000<=u.pw_uid<60000 and Path(u.pw_dir).is_dir()]
        if not candidates:self.skipTest("existing non-root account unavailable")
        user=next((u for u in candidates if u.pw_name=="aella"),candidates[0])
        work=tempfile.TemporaryDirectory(prefix="uei-server-workspace-")
        self.addCleanup(work.cleanup)
        workspace=Path(work.name)
        os.chown(workspace,user.pw_uid,user.pw_gid)
        profile=full.approve_execution_profile(user.pw_name,{user.pw_name:{"administrative":False,
            "roots":[str(workspace)],"cwd":str(workspace)}})
        sup=JobSupervisor(str(self.root/"native-server-jobs"))
        sup.recover()
        sup.attach_owner_watchdog(SystemdOwnerWatchdog(unit))
        self.bridge.close()
        self.bridge=MCPBridge(root=str(self.root),plane=self.plane,
            native_server_runtime=full.NativeServerRuntime(supervisor=sup,profile_reader=lambda:profile,
                policy_root=str(self.root)))
        self.cli("set","permission-object","fixture-all","permissions",
            "host-info,process-read,file-read,file-write,file-upload,file-download,command-exec")
        self.cli("set","ai-access","fixture-server","source",self.principal["name"],"destination",
            "server:self","permission","fixture-all","paths",str(workspace)+"/**","enabled")
        def call(name,args):
            result=self.bridge.call_tool(self.principal,name,args)
            self.assertFalse(result.get("isError"),result)
            return result["structuredContent"]
        def finish(job):
            end=time.monotonic()+8
            output=bytearray()
            cursor=0
            while True:
                result=call("server_job_poll",{"job_id":job,"stdout_cursor":cursor,"wait_ms":200})
                output.extend(base64.b64decode(result["stdout"]["data_b64"]))
                cursor=result["stdout"]["next_cursor"]
                if result["state"]=="completed":return result,bytes(output)
                self.assertLess(time.monotonic(),end,result)
        # No legacy singleton fallback after explicit native selection.
        args={"cwd":str(workspace),"argv":["/usr/bin/printf","%s","literal $HOME ; *"],"wait_ms":0}
        self.assertTrue(self.bridge.call_tool(self.principal,"server_run",args).get("isError"))
        self.plane.conn.execute("UPDATE ai_policy_rules SET execution_json=?,row_version=row_version+1 WHERE name=?",
            (json.dumps({"mode":"host-default"}),"fixture-server"))
        self.plane.conn.commit()
        ctx=call("get_server",{})["execution_context"]
        self.assertEqual(ctx["default_account"],user.pw_name)
        started=call("server_run",args)
        job=started["job_id"]
        result,out=finish(job)
        self.assertEqual((result["exit_status"],out,result["execution_user"]),(0,b"literal $HOME ; *",user.pw_name))
        self.assertTrue(result["output_complete"])
        meta=json.loads((sup.root/job/"meta.json").read_text())
        self.assertEqual(meta["native"]["authority"]["kind"],"server-self")
        self.assertEqual(meta["native"]["owner_binding"]["unit"],unit)
        self.assertEqual(meta["native"]["identity"],full.approved_execution_account(profile).approved_identity)
        path=str(workspace/"owned.txt")
        call("server_write_file",{"path":path,"content":"native shared file"})
        self.assertEqual(Path(path).stat().st_uid,user.pw_uid)
        self.assertEqual(base64.b64decode(call("server_read_file",{"path":path})["content_b64"]),b"native shared file")
        call("server_delete_file",{"path":path})
        self.assertFalse(Path(path).exists())
        active=call("server_run",{"cwd":str(workspace),"argv":["/usr/bin/cat"],"wait_ms":0,
                                  "timeout_seconds":20})["job_id"]
        deadline=time.monotonic()+4
        while sup._load(active)["state"]=="STARTING" and time.monotonic()<deadline:time.sleep(.05)
        self.assertEqual(sup._load(active)["state"],"RUNNING")
        sent=call("server_job_input",{"job_id":active,"data":"hello \u03b1","eof":True})
        self.assertEqual(sent["accepted_bytes"],len("hello \u03b1".encode("utf-8")))
        self.assertTrue(sent["input_closed"])
        result,out=finish(active)
        self.assertEqual((result["exit_status"],out),(0,"hello \u03b1".encode("utf-8")))
        stopped=call("server_exec",{"cwd":str(workspace),"command":"sleep 20","wait_ms":0,
                                  "timeout_seconds":30})["job_id"]
        deadline=time.monotonic()+4
        while sup._load(stopped)["state"]=="STARTING" and time.monotonic()<deadline:time.sleep(.05)
        self.assertEqual(sup._load(stopped)["state"],"RUNNING")
        self.assertEqual(call("server_job_stop",{"job_id":stopped})["state"],"completed")
        self.assertEqual(sup._load(stopped)["state"],"STOPPED")
        with self.assertRaises(full.FullControlDenied):
            self.bridge._native_full.grant_context("other-identity",job)
        # Reopen the same durable root; a terminal receipt retains its owner
        # and original grant. A changed profile is not a legacy fallback.
        self.bridge.close()
        sup=JobSupervisor(str(self.root/"native-server-jobs"))
        sup.recover()
        sup.attach_owner_watchdog(SystemdOwnerWatchdog(unit))
        self.bridge=MCPBridge(root=str(self.root),plane=self.plane,
            native_server_runtime=full.NativeServerRuntime(supervisor=sup,profile_reader=lambda:profile,
                policy_root=str(self.root)))
        result,out=finish(job)
        self.assertEqual((result["exit_status"],out),(0,b"literal $HOME ; *"))
        longjob=call("server_exec",{"cwd":str(workspace),"command":"sleep 20","wait_ms":0,
                                  "timeout_seconds":30})["job_id"]
        self.plane.conn.execute("UPDATE ai_policy_rules SET row_version=row_version+1 WHERE name=?",("fixture-server",))
        self.plane.conn.commit()
        self.assertTrue(self.bridge.call_tool(self.principal,"server_job_poll",{"job_id":longjob}).get("isError"))
        deadline=time.monotonic()+5
        while sup._load(longjob)["state"] in ("STARTING","RUNNING") and time.monotonic()<deadline:time.sleep(.05)
        self.assertNotIn(sup._load(longjob)["state"],("STARTING","RUNNING"))
        self.bridge._native_full.profile_reader=lambda:None
        self.assertTrue(self.bridge.call_tool(self.principal,"server_run",args).get("isError"))
        print("UEI Server-self: public Bridge, selected UID, literal argv, file operations, durable reopen, stdin/EOF, stop, owner/rule/profile denial PASS",flush=True)

    def test_a_file_operation_ends_when_its_approval_is_withdrawn(self):
        runtime=full.NativeServerRuntime(supervisor=mock.Mock(),profile_reader=lambda:{},policy_root=str(self.root))
        seen={}
        with patch.object(runtime,"_binding",return_value=("account",{"patterns":["/**"]})), \
                patch.object(runtime,"_current",return_value=True) as current, \
                patch.object(full,"execute_account_file_action",side_effect=lambda *_args,**kwargs:seen.update(kwargs)):
            runtime.file_action("owner","write_file",{"path":"/x","content":""},["/**"],
                                account_name="a",grant_rule="r",grant_evidence={})
            self.assertTrue(seen["authority_check"]())
            current.return_value=False
            self.assertFalse(seen["authority_check"]())

    def test_a_command_may_remove_the_directory_it_started_in(self):
        import drlink_v24 as v24
        from types import SimpleNamespace
        started=self.root/"work"/"job"
        started.mkdir(parents=True)
        account=SimpleNamespace(name="ops",uid=1000,approved_identity="id",roots=(str(self.root/"work"),))
        runtime=full.NativeServerRuntime(supervisor=mock.Mock(),profile_reader=lambda:{},policy_root=str(self.root))
        runtime.profile_snapshot=lambda:({},{"ops":account})
        patterns=[[str(self.root)+"/work/**"]]
        def grant(_plane,**request):
            allowed=request["validate_operand"]("ops",patterns[0],request["operand"])
            return {"action":"ALLOW" if allowed else "DENY","winner":{"id":"rule","row_version":1},
                    "patterns":patterns[0],"execution_identity":None}
        with mock.patch.object(v24,"resolve_ai_execution_grant",side_effect=grant):
            owner=self.principal["id"]
            evidence=dict(rule_id="rule",rule_version=1,patterns=patterns[0],execution_identity=None)
            binding={"version":1,"kind":"server-self","account":"ops","uid":1000,"identity":"id",
                     "profile_digest":full.identity_digest({}),"capability":"exec","operand":str(started),**evidence}
            self.assertTrue(runtime._current(owner,binding))
            started.rmdir()
            self.assertFalse(runtime._current(owner,binding),"a new command needs its directory")
            self.assertTrue(runtime._current(owner,binding,launched=True))
            self.assertFalse(runtime._current(owner,dict(binding,operand="/elsewhere"),launched=True))
            patterns[0]=["/elsewhere/**"]
            self.assertFalse(runtime._current(owner,dict(binding,patterns=patterns[0]),launched=True))
            patterns[0]=evidence["patterns"];account.roots=("/elsewhere",)
            self.assertFalse(runtime._current(owner,binding,launched=True))

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid()==0,
                         "protected Server approval fixture requires Linux root")
    def test_uei_server_approval_transaction_and_legacy_fence(self):
        from frp_server_config import (persist_server_execution_approval,load_server_execution_record,
            server_execution_migration_required,ConfigError)
        from drlink_mcp_control import _reject_legacy_server_after_approval,ControlError
        candidates=[u for u in pwd.getpwall() if 1000<=u.pw_uid<60000 and Path(u.pw_dir).is_dir()]
        if not candidates:self.skipTest("nonroot account unavailable")
        user=next((u for u in candidates if u.pw_name=="aella"),candidates[0])
        config=self.root/"etc/drlink/config.json";config.parent.mkdir(parents=True)
        config.write_text(json.dumps({"public_ip":"192.0.2.1","unrelated":{"preserve":True}}))
        config.chmod(0o600)
        work=tempfile.TemporaryDirectory(prefix="uei-approval-")
        self.addCleanup(work.cleanup)
        workspace=Path(work.name);os.chown(workspace,user.pw_uid,user.pw_gid)
        settings={user.pw_name:{"administrative":False,"roots":[str(workspace)],"cwd":str(workspace)}}
        self.assertIsNone(load_server_execution_record(self.root))
        self.assertFalse(server_execution_migration_required(self.root))
        _reject_legacy_server_after_approval(self.root)
        self.authorize()
        started=self.bridge.call_tool(self.principal,"server_run",{"cwd":str(self.root),
            "argv":["/bin/sleep","20"],"wait_ms":0})
        self.assertFalse(started.get("isError"),started)
        identifier=started["structuredContent"]["job_id"]
        job=self.bridge._native_full.jobs[identifier]
        first=persist_server_execution_approval(self.root,expected_generation=None,
            default=user.pw_name,accounts=settings)
        self.assertEqual(load_server_execution_record(self.root),first)
        self.assertEqual(first["profile"]["generation"],first["generation"])
        self.assertTrue(server_execution_migration_required(self.root))
        self.assertEqual(json.loads(config.read_text())["unrelated"],{"preserve":True})
        from frp_server_config import atomic_write_config
        with self.assertRaises(ConfigError):
            atomic_write_config(config,{"public_ip":"192.0.2.1"})
        self.assertEqual(load_server_execution_record(self.root),first)
        with self.assertRaises(ControlError):_reject_legacy_server_after_approval(self.root)
        self.assertTrue(self.bridge.call_tool(self.principal,"server_run",{"cwd":str(self.root),
            "argv":["/bin/true"]}).get("isError"))
        self.assertTrue(job.done.wait(5),"legacy running job not revoked")
        self.assertTrue(job.revoked)
        with self.assertRaises(ConfigError):
            persist_server_execution_approval(self.root,expected_generation=None)
        self.assertEqual(load_server_execution_record(self.root),first)
        withdrawn=persist_server_execution_approval(self.root,expected_generation=first["generation"])
        self.assertIsNone(withdrawn["profile"])
        self.assertNotEqual(withdrawn["generation"],first["generation"])
        self.assertTrue(server_execution_migration_required(self.root))
        with self.assertRaises(ControlError):_reject_legacy_server_after_approval(self.root)
        with self.assertRaises(ConfigError):
            persist_server_execution_approval(self.root,expected_generation=first["generation"],
                default=user.pw_name,accounts=settings)
        second=persist_server_execution_approval(self.root,expected_generation=withdrawn["generation"],
            default=user.pw_name,accounts=settings)
        self.assertNotIn(second["generation"],(first["generation"],withdrawn["generation"]))
        self.assertEqual(load_server_execution_record(self.root),second)
        # Reject a foreign approval, mismatched generation and unsafe inode.
        original=json.loads(config.read_text())
        for field,value in (("machine_id","0"*32),("generation","0"*64)):
            tampered=json.loads(json.dumps(original))
            tampered["server_execution_identity"][field]=value
            config.write_text(json.dumps(tampered))
            with self.assertRaises(ConfigError):load_server_execution_record(self.root)
        config.write_text(json.dumps(original));config.chmod(0o666)
        try:
            with self.assertRaises(ConfigError):load_server_execution_record(self.root)
        finally:config.chmod(0o600)
        self.assertEqual(load_server_execution_record(self.root),second)

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid()==0,
                         "protected approval wizard fixture requires Linux root")
    def test_uei_shared_local_operator_workflow(self):
        from drlink_v24_wizard import ScriptedIO,_local_execution_review,WizardCancelled,run_local_execution_setup
        from frp_server_config import load_server_execution_record
        from drlink_control_db import ControlPlaneError
        from frp_ctl_grammar import match
        candidates=[u for u in pwd.getpwall() if 1000<=u.pw_uid<60000 and Path(u.pw_dir).is_dir()]
        if not candidates:self.skipTest("nonroot account unavailable")
        user=next((u for u in candidates if u.pw_name=="aella"),candidates[0])
        config=self.root/"etc/drlink/config.json";config.parent.mkdir(parents=True)
        config.write_text("{}");config.chmod(0o600)
        work=tempfile.TemporaryDirectory(prefix="uei-operator-")
        self.addCleanup(work.cleanup)
        workspace=Path(work.name);os.chown(workspace,user.pw_uid,user.pw_gid)
        advanced="Advanced (several accounts, an administrator such as root, other directories)"
        answers=[advanced,user.pw_name,"n",str(workspace),str(workspace)]
        with self.assertRaises(WizardCancelled):
            _local_execution_review(self.plane,ScriptedIO([*answers,"3"]),"configure")
        self.assertIsNone(load_server_execution_record(self.root))
        with self.assertRaises(ControlPlaneError):
            run_local_execution_setup(self.plane,"configure",ScriptedIO([*answers,"1"]))
        self.assertIsNone(load_server_execution_record(self.root))
        self.assertEqual(_local_execution_review(self.plane,ScriptedIO([*answers,"1"]),"configure"),0)
        approved=load_server_execution_record(self.root)
        self.assertEqual(approved["profile"]["default"],user.pw_name)
        self.assertEqual(self.plane.native_mcp_local_accounts(),[user.pw_name])
        self.assertEqual(self.plane.native_mcp_runtime_status()["readiness"],"Unknown")
        status=ScriptedIO([])
        self.assertEqual(run_local_execution_setup(self.plane,"status",status),0)
        self.assertIn("NOT TESTED","".join(status.out))
        self.assertEqual(_local_execution_review(self.plane,ScriptedIO(["y"]),"withdraw"),0)
        self.assertIsNone(load_server_execution_record(self.root)["profile"])
        self.assertEqual(self.plane.native_mcp_local_accounts(),[])
        for role in ("server","client"):
            parsed=match(["system","execution","status"],role)
            self.assertEqual(parsed["status"],"ok",parsed)
            self.assertEqual(parsed["action"],"control_plane",parsed)
        # On an Agent nothing is approved at its terminal: it only stops AI commands and ends the stop.
        import drlink_v24_runtime as runtime
        from drlink_control_plane import ControlPlane
        with tempfile.TemporaryDirectory(prefix="uei-agent-operator-") as agent:
            path=Path(agent)/"etc/frp/client-state.json";path.parent.mkdir(parents=True)
            path.write_text(json.dumps({"machine_id":"fixture-local-agent","services":{}}));path.chmod(0o600)
            path.with_name("client-identity.pub").write_text("fixture enrollment")
            plane=ControlPlane(agent)
            try:
                import drlink_mcp_full_control as full
                show=ScriptedIO([])
                self.assertEqual(_local_execution_review(plane,show,"configure"),0)
                self.assertIn("Approve an account on the Server","".join(show.out))
                self.assertIsNone(runtime.load_agent_execution_record(agent))
                profile=full.approve_execution_profile(user.pw_name,{user.pw_name:{
                    "administrative":False,"roots":[str(workspace)],"cwd":str(workspace)}})
                runtime.persist_approved_agent_execution(agent,profile,expected_generation=None)
                self.assertEqual(runtime.load_approved_agent_execution(agent),profile)
                self.assertEqual(_local_execution_review(plane,ScriptedIO(["y"]),"withdraw"),0)
                withdrawn=runtime.load_agent_execution_record(agent)
                self.assertIsNone(withdrawn["profile"])
                self.assertNotEqual(profile["generation"],withdrawn["generation"])
                self.assertTrue(runtime.execution_blocked(agent))
                self.assertEqual(_local_execution_review(plane,ScriptedIO(["y"]),"configure"),0)
                self.assertFalse(runtime.execution_blocked(agent))
                self.assertIsNone(runtime.load_agent_execution_record(agent)["profile"])
            finally:plane.close()

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid()==0,
                         "protected lifecycle floor fixture requires local root")
    def test_uei_software_and_restore_floor(self):
        import shutil,importlib.util
        from importlib.machinery import SourceFileLoader
        from frp_server_config import (ConfigError,persist_server_execution_approval,
            server_execution_floor_required,assert_server_execution_payload_compatible)
        from drlink_control_db import has_uei_execution_state,retain_uei_security_floor,ControlPlaneError
        from drlink_v24_runtime import assert_agent_execution_payload_compatible
        from frp_install_txn import restore as restore_software
        from drlink_control_plane import ControlPlane
        repo=Path(__file__).resolve().parents[1]
        config=self.root/"etc/drlink/config.json";config.parent.mkdir(parents=True)
        config.write_text("{}");config.chmod(0o600)
        self.assertFalse(server_execution_floor_required(self.root))
        with tempfile.TemporaryDirectory(prefix="uei-lifecycle-floor-") as d:
            scratch=Path(d)
            old=scratch/"old";old.mkdir()
            new=scratch/"new";new.mkdir()
            lib=new/"usr/local/lib/drlink";lib.mkdir(parents=True)
            for name in ("drlink_control_db.py","drlink_mcp_control.py","drlink_v24_runtime.py","drlink_ai_agent.py"):
                shutil.copy2(repo/"lib"/name,lib/name)
            unit=new/"etc/systemd/system/drlink-mcp-bridge.service"
            unit.parent.mkdir(parents=True)
            shutil.copy2(repo/"server/drlink-mcp-bridge.service",unit)
            assert_server_execution_payload_compatible(self.root,old)
            # Floor survives withdrawal and cannot be removed through a
            # compatible-looking old software rollback.
            record=persist_server_execution_approval(self.root,expected_generation=None)
            self.assertIsNone(record["profile"])
            self.assertTrue(server_execution_floor_required(self.root))
            with self.assertRaisesRegex(ConfigError,"UEI_SECURITY_FLOOR"):
                assert_server_execution_payload_compatible(self.root,old)
            assert_server_execution_payload_compatible(self.root,new)
            text=unit.read_text();unit.write_text(text.replace("NotifyAccess=main","NotifyAccess=all"))
            with self.assertRaisesRegex(ConfigError,"UEI_SECURITY_FLOOR"):
                assert_server_execution_payload_compatible(self.root,new)
            unit.write_text(text)
            snapshot=scratch/"snapshot";(snapshot/"files").mkdir(parents=True)
            (snapshot/"metadata.json").write_text(json.dumps({"present":[],"absent":[]}))
            before=config.read_bytes()
            with self.assertRaisesRegex(ConfigError,"UEI_SECURITY_FLOOR"):
                restore_software(self.root,snapshot)
            self.assertEqual(config.read_bytes(),before)
            # A compatible binary snapshot still cannot resurrect an older
            # local account generation. The check precedes all file changes.
            shutil.copytree(new,snapshot/"files",dirs_exist_ok=True)
            saved=snapshot/"files/etc/drlink/config.json";saved.parent.mkdir(parents=True,exist_ok=True)
            stale=json.loads(before);stale["server_execution_identity"]["generation"]="a"*64
            saved.write_text(json.dumps(stale))
            (snapshot/"metadata.json").write_text(json.dumps({"present":[
                {"path":"etc/drlink/config.json","mode":384}],"absent":[]}))
            with self.assertRaisesRegex(ConfigError,"cannot replace local execution approval"):
                restore_software(self.root,snapshot)
            self.assertEqual(config.read_bytes(),before)
            saved.write_bytes(before)
            self.assertIsNotNone(restore_software(self.root,snapshot))
            self.assertEqual(config.read_bytes(),before)
            agent=scratch/"agent-state.json";agent.write_text(json.dumps({"machine_id":"fixture"}))
            assert_agent_execution_payload_compatible(agent,old)
            agent.write_text(json.dumps({"machine_id":"fixture","execution_identity":None}))
            with self.assertRaisesRegex(ControlPlaneError,"UEI_SECURITY_FLOOR"):
                assert_agent_execution_payload_compatible(agent,old)
            assert_agent_execution_payload_compatible(agent,new)
            # Existing DB-only restore must refuse before replacing authority.
            archive=scratch/"control-backup.tar"
            self.plane.backup(str(archive))
            with self.assertRaisesRegex(ControlPlaneError,"UEI_SECURITY_FLOOR"):
                self.plane.restore(str(archive))
            self.assertEqual(config.read_bytes(),before)
            # Full DR preflight checks both live and incoming floor, even if
            # no currently active job or approval exists.
            candidate=scratch/"extracted"
            payload=candidate/"payload"
            (payload/"etc/drlink").mkdir(parents=True)
            (payload/"etc/drlink/config.json").write_text("{}")
            (payload/"var/lib/drlink").mkdir(parents=True)
            candidate_plane=ControlPlane(str(payload))
            try:
                self.assertFalse(has_uei_execution_state(candidate_plane.conn))
                loader=SourceFileLoader("uei_restore_floor_fixture",str(repo/"tools/frp-restore"))
                spec=importlib.util.spec_from_loader(loader.name,loader)
                restore=importlib.util.module_from_spec(spec)
                sys.modules[spec.name]=restore
                loader.exec_module(restore)
                with self.assertRaisesRegex(restore.RestoreError,"UEI_SECURITY_FLOOR"):
                    restore.assert_execution_restore_floor(self.root,candidate)
                # A negotiated floor remains even after the last host/Rule
                # disappears. A backup is not a source of fresh local approval.
                with candidate_plane.batch():retain_uei_security_floor(candidate_plane.conn)
                self.assertTrue(has_uei_execution_state(candidate_plane.conn))
                self.assertTrue(server_execution_floor_required(payload))
                with self.assertRaisesRegex(restore.RestoreError,"backup contains negotiated"):
                    restore.assert_execution_restore_floor(self.root,candidate)
                journal=self.root/"var/lib/drlink/server-update-pending.json"
                journal.write_text(json.dumps({"operation":"restore","phase":"commit",
                    "execution_recovery_epoch":"b"*64}))
                evidence=journal.read_bytes()
                with self.assertRaisesRegex(restore.RestoreError,"interrupted UEI restore"):
                    restore.assert_execution_restore_floor(self.root,candidate)
                self.assertTrue(restore.assert_execution_restore_floor(self.root,candidate,withdraw=True))
                result=subprocess.run(["bash",str(repo/"tools/frp-project-update"),
                    "--source",str(repo),"--check"],env=dict(os.environ,
                    FRP_SERVER_TEST_ROOT=str(self.root),FRP_RELEASE_CHANNEL="development"),
                    capture_output=True,text=True,timeout=15)
                self.assertNotEqual(result.returncode,0)
                self.assertIn("RECOVERY_REQUIRED",result.stderr)
                self.assertEqual(journal.read_bytes(),evidence)
                journal.unlink()
                # Completely missing or corrupt installed execution history
                # must not be interpreted as a fresh pre-UEI installation.
                lost=scratch/"lost";installed=lost/"usr/local/lib/drlink"
                installed.mkdir(parents=True)
                shutil.copy2(repo/"lib/drlink_control_db.py",installed)
                with self.assertRaisesRegex(restore.RestoreError,"current UEI execution history is missing"):
                    restore.assert_execution_restore_floor(lost,candidate)
                self.assertTrue(restore.assert_execution_restore_floor(lost,candidate,withdraw=True))
                broken=lost/"var/lib/drlink/drlink.db";broken.parent.mkdir(parents=True)
                broken.write_bytes(b"not sqlite")
                with self.assertRaisesRegex(restore.RestoreError,"missing or unreadable"):
                    restore.assert_execution_restore_floor(lost,candidate)
                self.assertTrue(restore.assert_execution_restore_floor(lost,candidate,withdraw=True))
                self.assertEqual(broken.read_bytes(),b"not sqlite")
            finally:candidate_plane.close()

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid()==0,
                         "protected cutover fixture requires local root")
    def test_uei_bootstrap_prelaunch_and_global_cutover(self):
        import base64,shutil
        from drlink_control_db import (activate_uei_global_cutover,uei_legacy_disabled,
            ControlPlaneError,assert_execution_candidate_contract)
        from frp_server_config import (assert_server_execution_candidate_compatible,
            server_legacy_execution_disabled,server_execution_floor_required)
        from drlink_v24_runtime import assert_agent_execution_candidate_compatible
        from drlink_control_plane import ControlPlane
        repo=Path(__file__).resolve().parents[1]
        self.authorize()
        self.plane.upsert_client("c"*32,label="old-agent",hostname="old-agent")
        with self.plane.batch():
            job=self.plane.enqueue_ai_job(principal_id=self.principal["id"],endpoint_object_id="fixture",
                client_id="c"*32,capability="exec",arguments={"command":"true"},patterns=[],timeout=30)
            # A job without account whose host is not enrolled any more belongs to nobody.
            orphan=self.plane.enqueue_ai_job(principal_id=self.principal["id"],endpoint_object_id="fixture",
                client_id="c"*32,capability="exec",arguments={"command":"true"},patterns=[],timeout=30)
            self.plane.conn.execute("UPDATE ai_jobs SET client_id=? WHERE id=?",("d"*32,orphan))
        self.assertFalse(uei_legacy_disabled(self.plane.conn))
        with self.plane.batch():
            activate_uei_global_cutover(self.plane.conn)
        self.assertEqual(self.plane.conn.execute("SELECT group_concat(DISTINCT status) FROM ai_jobs WHERE id IN (?,?)",(job,orphan)).fetchone()[0],"expired")
        with self.assertRaisesRegex(ControlPlaneError,"Compatible account-bound"):
            self.plane.assert_legacy_ai_claim_allowed("c"*32)  # enrolled before: no approval either
        self.plane.upsert_client("e"*32,label="new-agent",hostname="new-agent")
        self.assertTrue(uei_legacy_disabled(self.plane.conn))
        self.assertTrue(server_legacy_execution_disabled(self.root))
        self.assertTrue(server_execution_floor_required(self.root))
        self.assertIsNotNone(self.plane.get_client("c"*32))
        with self.assertRaisesRegex(ControlPlaneError,"Compatible account-bound"):
            self.plane.assert_legacy_ai_claim_allowed("e"*32)
        with self.assertRaisesRegex(ControlPlaneError,"no execution approval"):
            self.plane.enqueue_ai_job(principal_id=self.principal["id"],endpoint_object_id="fixture",
                client_id="e"*32,capability="exec",arguments={"command":"true"},patterns=[],timeout=30)
        self.assertTrue(self.bridge.call_tool(self.principal,"server_run",{"cwd":str(self.root),
            "argv":["/bin/true"]}).get("isError"))
        reopened=ControlPlane(str(self.root))
        try:self.assertTrue(uei_legacy_disabled(reopened.conn))
        finally:reopened.close()
        with tempfile.TemporaryDirectory(prefix="uei-bootstrap-") as d:
            scratch=Path(d);old=scratch/"old";old.mkdir()
            sentinel=scratch/"executed"
            script=old/"install-server.sh"
            script.write_text("#!/bin/bash\ntouch "+str(sentinel)+"\n")
            with self.assertRaisesRegex(ControlPlaneError,"before bootstrap"):
                assert_server_execution_candidate_compatible(self.root,old)
            assert_server_execution_candidate_compatible(self.root,repo)
            # Real supported source updater, isolated root, never invokes
            # the incompatible candidate even for a check-only operation.
            env=dict(os.environ,FRP_SERVER_TEST_ROOT=str(self.root),FRP_RELEASE_CHANNEL="development")
            for extra in ([],["--check"]):
                result=subprocess.run(["bash",str(repo/"tools/frp-project-update"),"--source",str(old),*extra],
                    env=env,capture_output=True,text=True,timeout=15)
                self.assertNotEqual(result.returncode,0)
                self.assertIn("UEI_SECURITY_FLOOR",result.stderr)
                self.assertFalse(sentinel.exists())
            agent=scratch/"state.json";agent.write_text(json.dumps({"execution_identity":None}))
            with self.assertRaisesRegex(ControlPlaneError,"before bootstrap"):
                assert_agent_execution_candidate_compatible(agent,old)
            assert_agent_execution_candidate_compatible(agent,repo)
            for role,names,prefix in (
                ("server",("lib/drlink_control_db.py","lib/drlink_mcp_control.py",
                    "server/drlink-mcp-bridge.service"),"base64 -d"),
                ("agent",("lib/drlink_v24_runtime.py","lib/drlink_ai_agent.py"),"_frp_b64d")):
                bundle=scratch/(role+".sh")
                parts=["#!/bin/bash","touch "+str(sentinel)]
                for name in names:
                    content=base64.b64encode((repo/name).read_bytes()).decode()
                    parts.extend([prefix+' >"$TMP/'+name+'" <<'+chr(39)+"B64"+chr(39),
                        *[content[i:i+76] for i in range(0,len(content),76)],"B64"])
                bundle.write_text("\n".join(parts)+"\n")
                check=(lambda:assert_server_execution_candidate_compatible(self.root,bundle,bundle=True)) if role=="server" else (
                    lambda:assert_agent_execution_candidate_compatible(agent,bundle,bundle=True))
                check()
                self.assertFalse(sentinel.exists(),"inspection executed candidate")
                older=[]
                for name in names:
                    content=base64.b64encode((repo/name).read_bytes().replace(
                        b"UEI_SECURITY_FLOOR = 2",b"UEI_SECURITY_FLOOR = 1")).decode()
                    older.extend([prefix+' >"$TMP/'+name+'" <<'+chr(39)+"B64"+chr(39),
                        *[content[i:i+76] for i in range(0,len(content),76)],"B64"])
                bundle.write_text("\n".join(parts[:2]+older)+"\n")
                with self.assertRaisesRegex(ControlPlaneError,"before bootstrap"):check()
                bundle.write_text("\n".join(parts[:2])+"\n")
                with self.assertRaisesRegex(ControlPlaneError,"before bootstrap"):check()
                self.assertFalse(sentinel.exists())
        # Idempotent startup does not recreate authority.
        with self.plane.batch():activate_uei_global_cutover(self.plane.conn)
        self.assertTrue(uei_legacy_disabled(self.plane.conn))

    def test_disabling_identity_denies_new_commands(self):
        self.authorize()
        self.plane.set_ai_principal(self.principal["name"], enabled=False)
        response = self.bridge.call_tool(self.principal, "server_run", {
            "cwd": str(self.root), "argv": ["touch", str(self.root / "no-create")],
        })
        self.assertTrue(response.get("isError"), response)
        self.assertFalse((self.root / "no-create").exists())


if __name__ == "__main__":
    unittest.main()

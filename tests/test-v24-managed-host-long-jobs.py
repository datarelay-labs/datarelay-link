#!/usr/bin/env python3
"""MHJ-1..4: Agent-side durable long job supervisor (POSIX deterministic suite).

Covers async start/poll/input/stop, bounded cursors, ownership, deadlines,
quota, restart recovery with UNKNOWN on unconfirmed state, TTL and secret hygiene.
Windows ConPTY/PTY and real-host runs are NOT covered here (recorded NOT_RUN).
"""

import base64
import errno
import json
import os
import shutil
import signal
import sys
import tempfile
import threading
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
                         'native authority check requires Linux root')
    def test_uei_renewable_authority_has_time_for_start_and_stop(self):
        from types import SimpleNamespace
        from drlink_control_plane import UEI_JOB_OVERHEAD_SECONDS
        account=SimpleNamespace(name='a',approved_identity='i',launch_options=lambda:{})
        def start(key,extra):
            now=time.monotonic()
            return self.sup.start(key,'true',owner='o',host_id='h',execution_timeout=1,account=account,cwd='/',
                patterns=['/**'],authority={},authority_deadline=now+1+extra,authority_check=lambda:True,
                launch_deadline=now+1,renewable=True)
        with mock.patch.object(self.sup,'owner_watchdog_ready',return_value=True), \
                mock.patch.object(self.sup,'_assert_native_root'), \
                mock.patch.object(self.sup,'_owner_watchdog',mock.Mock()), \
                mock.patch.object(self.sup,'_spawn_native',return_value='started'), \
                mock.patch('drlink_mcp_full_control.allowed_cwd',return_value='/'):
            self.assertEqual(start('short-job',UEI_JOB_OVERHEAD_SECONDS),'started')
            with self.assertRaisesRegex(JobError,'bounded native execution'):
                start('long-job',UEI_JOB_OVERHEAD_SECONDS+5)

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
        literal=['/usr/bin/printf','%s','a; $(echo expanded) $HOME * "quoted"']
        self.sup.start('native-argv',None,native_argv=literal,owner='p1',host_id='h1',
            execution_timeout=12,account=account,cwd=str(workspace),
            patterns=[str(workspace)+'/**'],authority={'attempt':'native-argv'},
            authority_deadline=time.monotonic()+12,authority_check=lambda:allowed[0])
        meta,out,err=drain(self.sup,'native-argv','p1')
        self.assertEqual((meta['state'],meta['exit_status']),('DONE',0))
        self.assertEqual(out.decode(),literal[2]);self.assertEqual(err,b'')
        with self.assertRaises(JobError):
            self.sup.start('invalid-argv','true',native_argv=literal,owner='p1',host_id='h1',
                execution_timeout=12,account=account,cwd=str(workspace),
                patterns=[str(workspace)+'/**'],authority={'attempt':'invalid-argv'},
                authority_deadline=time.monotonic()+12,authority_check=lambda:True)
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

    @unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid()==0,
                         'native output containment requires Linux root')
    def test_uei_native_output_hard_cap_during_supervisor_stall(self):
        import pwd,shlex
        import drlink_mcp_full_control as full
        if not Path('/run/systemd/system').is_dir():self.skipTest('native systemd unavailable')
        users=[u for u in pwd.getpwall() if 1000<=u.pw_uid<60000 and Path(u.pw_dir).is_dir()]
        if not users:self.skipTest('existing non-root local account unavailable')
        user=next((u for u in users if u.pw_name=='aella'),users[0])
        workspace=Path(self._tmp.name)/'workspace';workspace.mkdir()
        os.chown(workspace,user.pw_uid,user.pw_gid);Path(self._tmp.name).chmod(0o711)
        profile=full.approve_execution_profile(user.pw_name,{user.pw_name:{
            'administrative':False,'roots':[str(workspace)],'cwd':str(workspace)}})
        account=full.approved_execution_account(profile)
        def start(key,code):
            return self.sup.start(key,'python3 -c '+shlex.quote(code),owner='p1',host_id='h1',
                execution_timeout=20,account=account,cwd=str(workspace),patterns=[str(workspace)+'/**'],
                authority={'attempt':key},authority_deadline=time.monotonic()+20,authority_check=lambda:True)
        cap=self.sup.output_limit
        start('exact','import os; os.write(1,b"A"*'+str(cap)+'); os.write(2,b"B"*'+str(cap)+')')
        receipt,out,err=drain(self.sup,'exact','p1')
        self.assertEqual(receipt['state'],'DONE')
        self.assertEqual((out,err),(b'A'*cap,b'B'*cap))
        code='import os,time\nfrom pathlib import Path\nwhile not Path("go").exists(): time.sleep(.01)\nfor fd,byte in ((1,b"A"),(2,b"B")):\n    for _ in range(64):\n        data=memoryview(byte*65536)\n        while data: data=data[os.write(fd,data):]\nPath("burst-finished").write_text("yes")\ntime.sleep(15)\n'
        start('overflow',code)
        until=time.monotonic()+4
        while self.sup._load('overflow')['state']=='STARTING' and time.monotonic()<until:time.sleep(.05)
        self.assertEqual(self.sup._load('overflow')['state'],'RUNNING')
        # The monitor cannot observe the burst or terminate the workload
        # while this lock is held. The spool itself must bound both files.
        with self.sup._lock:
            (workspace/'go').touch()
            until=time.monotonic()+5
            while not (workspace/'burst-finished').exists() and time.monotonic()<until:
                for stream in ('stdout','stderr'):
                    self.assertLessEqual((self.root/'overflow'/stream).stat().st_size,cap)
                time.sleep(.01)
            self.assertTrue((workspace/'burst-finished').exists())
            self.assertTrue(self.sup._native_output['overflow'].overflow.is_set())
            self.assertEqual(self.sup._load('overflow')['state'],'RUNNING')
            self.assertEqual([(self.root/'overflow'/s).stat().st_size for s in ('stdout','stderr')],[cap,cap])
            print('UEI bounded pipe: 8 MiB burst retained %d bytes per stream with supervisor locked'%cap,flush=True)
        receipt,out,err=drain(self.sup,'overflow','p1')
        self.assertEqual((receipt['state'],receipt['reason']),('OUTPUT_LIMIT','output_limit'))
        self.assertEqual((out,err),(b'A'*cap,b'B'*cap))

    @unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid()==0,
                         'native stdin lease fixture requires Linux root')
    def test_uei_native_input_expiry_accounts_partial_and_closes(self):
        import pwd
        import drlink_mcp_full_control as full
        if not Path('/run/systemd/system').is_dir():self.skipTest('native systemd unavailable')
        users=[u for u in pwd.getpwall() if 1000<=u.pw_uid<60000 and Path(u.pw_dir).is_dir()]
        if not users:self.skipTest('existing non-root local account unavailable')
        user=next((u for u in users if u.pw_name=='aella'),users[0])
        workspace=Path(self._tmp.name)/'workspace';workspace.mkdir()
        os.chown(workspace,user.pw_uid,user.pw_gid);Path(self._tmp.name).chmod(0o711)
        profile=full.approve_execution_profile(user.pw_name,{user.pw_name:{
            'administrative':False,'roots':[str(workspace)],'cwd':str(workspace)}})
        account=full.approved_execution_account(profile)
        lease=[time.monotonic()+10]
        self.sup.start('stdin-expiry','sleep 15',owner='p1',host_id='h1',
            execution_timeout=20,account=account,cwd=str(workspace),patterns=[str(workspace)+'/**'],
            authority={'attempt':'stdin-expiry'},authority_deadline=time.monotonic()+20,
            authority_check=lambda:time.monotonic()<lease[0],lease_deadline=lambda:lease[0])
        until=time.monotonic()+4
        while self.sup._load('stdin-expiry')['state']=='STARTING' and time.monotonic()<until:time.sleep(.05)
        self.assertEqual(self.sup._load('stdin-expiry')['state'],'RUNNING')
        writes=[]
        real_write=os.write
        fd=self.sup._procs['stdin-expiry'].stdin.fileno()
        def expire_after_write(target,data):
            n=real_write(target,data)
            if target==fd:
                writes.append(n);lease[0]=time.monotonic()-1
            return n
        with self.sup._lock,mock.patch('drlink_agent_jobs.os.write',side_effect=expire_after_write):
            with self.assertRaisesRegex(JobError,'authority expired or revoked'):
                self.sup.input('stdin-expiry','p1',data=b'x'*65536,eof=True)
            meta=self.sup._load('stdin-expiry')
            self.assertEqual(len(writes),1)
            self.assertGreater(writes[0],0)
            self.assertEqual(meta['input_total'],writes[0])
            self.assertFalse(meta['stdin_open'])
            self.assertFalse(self.sup._pending_receipt('stdin-expiry').exists())
        receipt,_,_=drain(self.sup,'stdin-expiry','p1')
        self.assertEqual((receipt['state'],receipt['reason']),('STOPPED','authority_revoked'))

    @unittest.skipUnless(sys.platform.startswith('linux'), 'native durable receipt recovery')
    def test_uei_dirty_receipt_and_retirement_survive_restart(self):
        from frp_control_locks import durable_replace
        key='dirty-restart'
        meta={'job_key':key,'owner':'p1','host_id':'h1','state':'DONE',
            'finished_at':time.time()-30,'retention_ttl':1,'exit_status':0,
            'native':{'nonce':'1'*32,'invocation':'2'*32,
                'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                'submission_phase':'submitting','output_mode':'bounded-pipe-v1'}}
        with self.sup._lock:
            (self.root/key).mkdir()
            for name in ('stdout','stderr'):(self.root/key/name).write_bytes(b'partial')
            def failed_sync(tmp,path):
                durable_replace(tmp,path)
                return False
            with mock.patch('frp_control_locks.durable_replace',side_effect=failed_sync):
                with self.assertRaisesRegex(JobError,'durability unconfirmed'):self.sup._save(meta)
            self.assertTrue(self.sup._pending_receipt(key).exists())
        self.sup.detach()
        self.sup=JobSupervisor(str(self.root))
        with self.sup._lock,mock.patch.object(self.sup,'_native_observe',return_value=None):
            with self.assertRaisesRegex(JobError,'receipt durability unconfirmed'):self.sup.poll(key,'p1')
            self.assertEqual(self.sup.recover()['unknown'],[key])
            self.assertEqual(self.sup.poll(key,'p1')['state'],'UNKNOWN')
            self.assertFalse(self.sup._pending_receipt(key).exists())
            # Simulate interruption after durable tombstone but before the
            # old payload can be removed.
            with mock.patch.object(self.sup,'_remove_retired_payload',side_effect=OSError('fixture crash')):
                with self.assertRaisesRegex(JobError,'retention deletion unconfirmed'):
                    self.sup.reap_expired(now=time.time()+30)
            self.assertTrue(self.sup._retired_key(key))
            self.assertTrue((self.root/key).exists())
        self.sup.detach()
        self.sup=JobSupervisor(str(self.root))
        with self.sup._lock:
            self.sup.recover()
            self.assertFalse((self.root/key).exists())
            self.assertTrue(self.sup._retired_key(key))
            with self.assertRaisesRegex(JobError,'cannot be replayed'):
                self.sup.start(key,'true',owner='p1',host_id='h1',execution_timeout=10)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux native recovery contract')
    def test_uei_prepared_recovery_never_replays_or_fabricates_uncertain_output(self):
        import shutil
        def create(key,phase):
            meta={'job_key':key,'owner':'p1','host_id':'h1','state':'STARTING',
                  'retention_ttl':60,'native':{'nonce':'1'*32,'invocation':None,
                  'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                  'submission_phase':phase}}
            (self.root/key).mkdir()
            self.sup._save(meta)
            return meta
        with self.sup._lock,mock.patch.object(self.sup,'_native_observe',return_value=None):
            create('prepared','prepared')
            self.assertEqual(self.sup.recover()['unknown'],['prepared'])
            result=self.sup.poll('prepared','p1')
            self.assertEqual(result['state'],'UNKNOWN')
            self.assertEqual((self.root/'prepared'/'stdout').read_bytes(),b'')
            self.assertEqual((self.root/'prepared'/'stderr').read_bytes(),b'')
            self.assertNotIn('prepared',self.sup._procs)
            create('uncertain','submitting')
            try:
                with self.assertRaisesRegex(JobError,'output durability unconfirmed'):
                    self.sup.recover()
                self.assertFalse((self.root/'uncertain'/'stdout').exists())
                self.assertEqual(self.sup._load('uncertain')['state'],'STARTING')
                self.assertTrue(self.sup._native_storage_fault)
            finally:
                shutil.rmtree(self.root/'uncertain')

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux systemd observation contract')
    def test_uei_retention_requires_verified_unit_absence(self):
        import subprocess
        key='native-retention'
        meta={'job_key':key,'owner':'p1','state':'DONE','finished_at':time.time()-30,
              'retention_ttl':1,'native':{'nonce':'2'*32,'invocation':'3'*32,
              'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip()}}
        absence={'LoadState':'not-found','ActiveState':'inactive','SubState':'dead',
                 'InvocationID':'','ControlGroup':''}
        def result(fields,rc=0):
            return subprocess.CompletedProcess([],rc,''.join(k+'='+v+'\n' for k,v in fields.items()),'')
        with self.sup._lock:
            (self.root/key).mkdir();self.sup._save(meta)
            for fields,rc in [(absence,1),(dict(absence,ControlGroup='/unexpected'),0),
                              (dict(absence,ActiveState='active'),0),({'LoadState':'not-found'},0)]:
                with mock.patch('drlink_agent_jobs.subprocess.run',return_value=result(fields,rc)):
                    self.assertEqual(self.sup.reap_expired(),[])
                    self.assertTrue((self.root/key/'meta.json').exists())
            active={'LoadState':'loaded','Description':'DataRelay UEI '+meta['native']['nonce'],
                    'ActiveState':'active','SubState':'running','InvocationID':'3'*32,
                    'ControlGroup':'/active'}
            with mock.patch('drlink_agent_jobs.subprocess.run',return_value=result(active)) as run:
                self.assertEqual(self.sup.reap_expired(),[])
                self.assertEqual(run.call_count,1)
                self.assertTrue((self.root/key/'meta.json').exists())
            failed=dict(active,ActiveState='failed',SubState='failed',ControlGroup='')
            with mock.patch('drlink_agent_jobs.subprocess.run',
                            side_effect=[result(failed),result({}),result(failed)]):
                self.assertEqual(self.sup.reap_expired(),[])
            self.assertTrue((self.root/key/'meta.json').exists())
            with mock.patch('drlink_agent_jobs.subprocess.run',return_value=result(absence)):
                self.assertEqual(self.sup.reap_expired(),[key])
                self.assertFalse((self.root/key).exists())

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux systemd observation contract')
    def test_uei_pending_submission_is_not_a_running_identity(self):
        import subprocess
        key='pending-observation';nonce='a'*32
        meta={'job_key':key,'state':'STARTING','native':{'nonce':nonce,'invocation':None,
            'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip()}}
        pending={'LoadState':'loaded','Description':'DataRelay UEI '+nonce,'ActiveState':'inactive',
            'SubState':'dead','InvocationID':'','ControlGroup':'','Result':'success',
            'ExecMainCode':'0','ExecMainStatus':'0'}
        proc=mock.Mock();proc.poll.return_value=None
        self.sup._procs[key]=proc;self.sup._native_submissions.add(key)
        def observation(fields):
            return subprocess.CompletedProcess([],0,''.join(k+'='+v+'\n' for k,v in fields.items()),'')
        try:
            with mock.patch('drlink_agent_jobs.subprocess.run',return_value=observation(pending)):
                # Exact observed native transition: unit exists before it
                # receives an invocation. Never record RUNNING or signal it.
                self.assertEqual(self.sup._refresh_native(meta)['state'],'STARTING')
                self.assertIsNone(meta['native']['invocation'])
                with self.assertRaisesRegex(JobError,'identity cannot be confirmed'):
                    self.sup._native_observe(meta)
            for changed in ({'Description':'other owner'},{'ActiveState':'active'},
                            {'ControlGroup':'/system.slice/foreign.service'}, {'ExecMainCode':'1'}):
                with mock.patch('drlink_agent_jobs.subprocess.run',return_value=observation(dict(pending,**changed))):
                    with self.assertRaisesRegex(JobError,'identity cannot be confirmed'):
                        self.sup._refresh_native(meta)
            with mock.patch('drlink_agent_jobs.subprocess.run',return_value=observation(pending)):
                meta['native']['invocation']='b'*32
                with self.assertRaisesRegex(JobError,'identity cannot be confirmed'):
                    self.sup._refresh_native(meta)
                meta['native']['invocation']=None
                proc.poll.return_value=1
                with self.assertRaisesRegex(JobError,'identity cannot be confirmed'):
                    self.sup._refresh_native(meta)
                proc.poll.return_value=None
                self.sup._native_submissions.discard(key)
                with self.assertRaisesRegex(JobError,'identity cannot be confirmed'):
                    self.sup._refresh_native(meta)
        finally:
            self.sup._procs.pop(key,None);self.sup._native_submissions.discard(key)

    def test_uei_native_receipt_durability_failure_fences_admission(self):
        from frp_control_locks import durable_replace
        import shutil
        key='durability-fixture'
        # Hold the supervisor lock while installing a disposable record; the
        # monitor must not observe a half-created test fixture.
        with self.sup._lock:
            (self.root/key).mkdir()
            meta={'job_key':key,'owner':'p1','native':{'nonce':'0'*32},'state':'DONE',
                'finished_at':time.time()-30,'retention_ttl':1,'exit_status':0}
            self.sup._native_authorities[key]=(time.monotonic()+30,lambda:True)
            def failed_sync(tmp,path):
                durable_replace(tmp,path)
                return False
            try:
                with mock.patch('frp_control_locks.durable_replace',side_effect=failed_sync):
                    with self.assertRaisesRegex(JobError,'durability unconfirmed'):
                        self.sup._save(meta)
                self.assertTrue(self.sup._native_storage_fault)
                self.assertNotIn(key,self.sup._native_authorities)
                self.assertFalse(self.sup.native_short_ready())
                # The renamed file exists and claims DONE; it must not become
                # a successful public receipt or be reaped after a fault.
                self.assertEqual(self.sup._load(key)['state'],'DONE')
                with self.assertRaisesRegex(JobError,'receipt durability unconfirmed'):
                    self.sup.poll(key,'p1')
                self.assertEqual(self.sup.reap_expired(),[])
                self.assertTrue((self.root/key).exists())
                with mock.patch('drlink_agent_jobs.os.fsync',side_effect=OSError('fixture file fsync failure')):
                    with self.assertRaisesRegex(JobError,'durability unconfirmed'):
                        self.sup._save(meta)
                self.assertIn(key,self.sup._native_unconfirmed_receipts)
            finally:
                shutil.rmtree(self.root/key)

    @unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid()==0,
                         'native account/cgroup fixture requires Linux root')
    def test_uei_pre_exec_lease_bounds_delayed_native_submission(self):
        import pwd,subprocess
        import drlink_mcp_full_control as full
        if not Path('/run/systemd/system').is_dir():self.skipTest('native systemd unavailable')
        users=[u for u in pwd.getpwall() if 1000<=u.pw_uid<60000 and Path(u.pw_dir).is_dir()]
        if not users:self.skipTest('existing non-root local account unavailable')
        user=next((u for u in users if u.pw_name=='aella'),users[0])
        workspace=Path(self._tmp.name)/'workspace';workspace.mkdir();os.chown(workspace,user.pw_uid,user.pw_gid)
        Path(self._tmp.name).chmod(0o711)
        profile=full.approve_execution_profile(user.pw_name,{user.pw_name:{'administrative':False,
            'roots':[str(workspace)],'cwd':str(workspace)}})
        account=full.approved_execution_account(profile)
        hard=time.monotonic()+15;launch=time.monotonic()+3
        original=subprocess.Popen;submitted=[]
        def delayed(argv,*args,**kwargs):
            if isinstance(argv,list) and argv[0]=='/usr/bin/systemd-run':
                submitted.append(True)
                time.sleep(max(0,launch-time.monotonic())+.1)
            return original(argv,*args,**kwargs)
        with mock.patch('drlink_agent_jobs.subprocess.Popen',side_effect=delayed):
            self.sup.start('native-late-launch','printf unexpected > late-launch',owner='p1',host_id='h1',
                execution_timeout=15,account=account,cwd=str(workspace),patterns=[str(workspace)+'/**'],
                authority={'attempt':'late'},authority_deadline=hard,authority_check=lambda:True,
                launch_deadline=launch)
        self.assertEqual(submitted,[True])
        meta,_,_=drain(self.sup,'native-late-launch','p1')
        self.assertEqual(meta['state'],'UNKNOWN')
        self.assertEqual(meta['exit_status'],125)
        self.assertFalse((workspace/'late-launch').exists())

    def test_uei_watchdog_feeds_only_recent_completed_sweeps(self):
        from drlink_agent_jobs import SystemdOwnerWatchdog
        watchdog=SystemdOwnerWatchdog.__new__(SystemdOwnerWatchdog)
        watchdog.ready=True;watchdog.last=100
        watchdog._notify=mock.Mock()
        with mock.patch('drlink_agent_jobs.time.monotonic',return_value=102):
            watchdog.completed_sweep(99)
            watchdog._notify.assert_not_called()
            watchdog.completed_sweep(101)
            watchdog._notify.assert_called_once_with(b'WATCHDOG=1')
        watchdog._notify.reset_mock()
        with mock.patch('drlink_agent_jobs.time.monotonic',return_value=107):
            watchdog.completed_sweep(106)
            watchdog._notify.assert_not_called()

    @unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid()==0,
                         'native systemd watchdog fixture requires Linux root')
    def test_uei_watchdog_and_offline_expiry_contain_detached_descendants(self):
        import pwd,subprocess,uuid,shlex
        if not Path('/run/systemd/system').is_dir():
            self.skipTest('native systemd unavailable')
        users=[u for u in pwd.getpwall() if 1000<=u.pw_uid<60000 and Path(u.pw_dir).is_dir()]
        if not users:self.skipTest('existing non-root local account unavailable')
        user=next((u for u in users if u.pw_name=='aella'),users[0])
        base=Path(self._tmp.name)
        base.chmod(0o711)
        # Isolated native owner process with the production Watchdog class
        # and JobSupervisor. Never start/stop an installed product unit.
        script="""import sys,time,os,shlex,json
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from drlink_agent_jobs import JobSupervisor,SystemdOwnerWatchdog
from drlink_mcp_full_control import approve_execution_profile,approved_execution_account
base=Path(sys.argv[2]);unit,user,mode=sys.argv[3:]
workspace=base/'workspace'
sup=JobSupervisor(str(base/'jobs'))
sup.recover()
sup.attach_owner_watchdog(SystemdOwnerWatchdog(unit))
profile=approve_execution_profile(user,{user:{'administrative':False,'roots':[str(workspace)],'cwd':str(workspace)}})
account=approved_execution_account(profile)
duration=45 if mode=='renewable' else 26
code='import os,time; p=os.fork(); os.setsid() if p==0 else None; open("pid-"+str(os.getpid()),"w").write(str(os.getpid())); time.sleep('+str(40 if mode=='renewable' else 18)+'); open("unexpected-"+str(os.getpid()),"w").write("bad")'
cmd='python3 -c '+shlex.quote(code)
lease=time.monotonic()+8
sup.start('fixture-job',cmd,owner='fixture',host_id='fixture',execution_timeout=duration,
  account=account,cwd=str(workspace),patterns=[str(workspace)+'/**'],
  authority={'attempt':mode},authority_deadline=time.monotonic()+duration,
  authority_check=lambda:time.monotonic()<lease,launch_deadline=lease,
  renewable=mode=='renewable')
until=time.monotonic()+4
while len(list(workspace.glob('pid-*')))<2 and time.monotonic()<until:time.sleep(.05)
assert len(list(workspace.glob('pid-*')))==2
(base/'started').write_text(str(time.monotonic()))
if mode=='hang':
  with sup._lock: time.sleep(20)
else:
  if mode=='renewable':
    started=time.monotonic()
    while time.monotonic()-started<31:
      assert time.monotonic()<lease
      lease=time.monotonic()+8
      receipt=sup.poll('fixture-job','fixture',wait_ms=100)
      assert receipt['state']=='RUNNING'
      time.sleep(.3)
    (base/'renewed').write_text(str(time.monotonic()))
    lease=time.monotonic()-1
  while True:
    receipt=sup.poll('fixture-job','fixture',wait_ms=100)
    if receipt['state'] not in ('STARTING','RUNNING'):break
  (base/'receipt').write_text(json.dumps(receipt))
  time.sleep(12)
"""
        def observe(unit):
            res=subprocess.run(['/usr/bin/systemctl','show',unit,'--no-pager',
                '-p','LoadState,ActiveState,Result,MainPID,ControlGroup,BindsTo,After,RuntimeMaxUSec'],
                capture_output=True,text=True,timeout=3,check=True)
            return dict(line.split('=',1) for line in res.stdout.splitlines() if '=' in line)
        def wait_until(predicate,seconds,detail):
            deadline=time.monotonic()+seconds
            while time.monotonic()<deadline:
                if predicate():return
                time.sleep(.05)
            self.fail(detail)
        for mode in ('offline','hang','renewable'):
            with self.subTest(mode=mode):
                fixture=base/mode;fixture.mkdir(mode=0o711)
                workspace=fixture/'workspace';workspace.mkdir()
                os.chown(workspace,user.pw_uid,user.pw_gid)
                owner='drlink-uei-watchdog-fixture-'+uuid.uuid4().hex+'.service'
                child=None
                try:
                    subprocess.run(['/usr/bin/systemd-run','--quiet','--no-block','--unit='+owner,
                        '--property=Type=notify','--property=NotifyAccess=main','--property=WatchdogSec=6s',
                        '--property=TimeoutStartSec=30s','--property=TimeoutStopSec=2s','--property=LimitCORE=0',
                        '--property=Restart=no',sys.executable,'-c',script,str(ROOT/'lib'),str(fixture),owner,user.pw_name,mode],
                        check=True,capture_output=True,timeout=5)
                    wait_until(lambda:(fixture/'started').is_file(),12,'fixture did not start: '+owner)
                    meta=json.loads((fixture/'jobs'/'fixture-job'/'meta.json').read_text())
                    child='drlink-uei-job-'+meta['native']['nonce']+'.service'
                    owner_binding=meta['native']['owner_binding']
                    self.assertEqual(owner_binding['unit'],owner)
                    self.assertIn(owner,observe(child)['BindsTo'].split())
                    self.assertIn(owner,observe(child)['After'].split())
                    pids=[int(path.read_text()) for path in workspace.glob('pid-*')]
                    self.assertEqual(len(pids),2)
                    self.assertNotEqual(os.getsid(pids[0]),os.getsid(pids[1]))
                    started=float((fixture/'started').read_text())
                    if mode=='renewable':
                        runtime=observe(child)['RuntimeMaxUSec']
                        self.assertTrue(runtime and runtime!='infinity')
                        wait_until(lambda:(fixture/'renewed').is_file(),36,'renewable job did not survive 30s')
                        self.assertGreaterEqual(float((fixture/'renewed').read_text())-started,30)
                        self.assertTrue(meta['native']['renewable'])
                        # The immutable hard cap is recorded, never extended
                        # by the local renewable authority predicate.
                        self.assertLessEqual(meta['deadline_at']-meta['started_at'],45)
                    wait_until(lambda:all(not alive(pid) for pid in pids),12,'descendants did not stop: '+mode)
                    elapsed=time.monotonic()-started
                    self.assertFalse(list(workspace.glob('unexpected-*')))
                    self.assertLess(elapsed,39 if mode=='renewable' else 12)
                    if mode in ('offline','renewable'):
                        wait_until(lambda:(fixture/'receipt').is_file(),4,'missing local revoke receipt')
                        receipt=json.loads((fixture/'receipt').read_text())
                        self.assertEqual((receipt['state'],receipt['reason']),('STOPPED','authority_revoked'))
                        self.assertEqual(observe(owner)['ActiveState'],'active')
                    else:
                        wait_until(lambda:observe(owner)['Result']=='watchdog',5,'owner did not fail by watchdog')
                        self.assertNotEqual(observe(owner)['ActiveState'],'active')
                    print('UEI native owner %s: both descendants stopped in %.3fs'%(mode,elapsed),flush=True)
                finally:
                    # Only unique disposable fixture units created in this test.
                    for unit in (child,owner):
                        if unit:
                            subprocess.run(['/usr/bin/systemctl','stop',unit],capture_output=True,timeout=5)
                            subprocess.run(['/usr/bin/systemctl','reset-failed',unit],capture_output=True,timeout=5)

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


    def test_long_poll_waits_on_shared_job_notification(self):
        import threading
        import queue
        self.sup.start("j-notify", "read line; printf '%s' \"$line\"; sleep 2",
                       owner="p1", host_id="h1", execution_timeout=20)
        outcomes = queue.Queue()
        def poll():
            try:
                outcomes.put(self.sup.poll("j-notify", "p1", wait_ms=3000))
            except BaseException as exc:
                outcomes.put(exc)
        threads = [threading.Thread(target=poll) for _ in range(2)]
        with mock.patch.object(self.sup, "_page", wraps=self.sup._page) as pages:
            for thread in threads:
                thread.start()
            try:
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    with self.sup._lock:
                        waiter = self.sup._poll_waiters.get("j-notify")
                        if waiter is not None and waiter["count"] == 2:
                            break
                    time.sleep(0.01)
                else:
                    self.fail("long polls did not register")
                time.sleep(0.25)
                self.assertEqual(pages.call_count, 4)
                self.sup.input("j-notify", "p1", data=b"hello\n")
                for _ in threads:
                    response = outcomes.get(timeout=2)
                    if isinstance(response, BaseException):
                        raise response
                    self.assertEqual(base64.b64decode(response["stdout"]["data_b64"]), b"hello")
            finally:
                for thread in threads:
                    thread.join(timeout=4)
            self.assertFalse(any(thread.is_alive() for thread in threads))
            self.assertNotIn("j-notify", self.sup._poll_waiters)

    def test_long_poll_timeout_releases_waiter(self):
        self.sup.start("j-poll-timeout", "sleep 3", owner="p1", host_id="h1",
                       execution_timeout=20)
        start = time.monotonic()
        response = self.sup.poll("j-poll-timeout", "p1", wait_ms=180)
        self.assertEqual(response["state"], "RUNNING")
        self.assertGreaterEqual(time.monotonic() - start, 0.16)
        self.assertNotIn("j-poll-timeout", self.sup._poll_waiters)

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

    def test_python_input_retries_only_would_block_and_accounts_bytes(self):
        import errno
        import drlink_agent_jobs
        self.sup.start("j-backpressure","cat",owner="p1",host_id="h1",execution_timeout=20)
        original_write = os.write
        input_fd = self.sup._procs["j-backpressure"].stdin.fileno()
        attempted = []
        def write(fd,data):
            if fd == input_fd:
                attempted.append(bytes(data))
                if len(attempted) == 1:
                    raise BlockingIOError(errno.EAGAIN,"fixture pipe backpressure")
            return original_write(fd,data)
        with mock.patch.object(drlink_agent_jobs.os,"write",side_effect=write):
            self.sup.input("j-backpressure","p1",data=b"hello",eof=True)
        self.assertEqual(attempted,[b"hello",b"hello"])
        self.assertEqual(self.sup._load("j-backpressure")["input_total"],5)
        res,out,_=drain(self.sup,"j-backpressure","p1")
        self.assertEqual(res["state"],"DONE")
        self.assertEqual(out,b"hello")

    def test_input_nobody_reads_does_not_hold_up_the_others(self):
        import drlink_agent_jobs
        self.sup.start("j-deaf","sleep 30",owner="p1",host_id="h1",execution_timeout=40)
        results = []
        def feed():
            try:
                for _ in range(3):
                    self.sup.input("j-deaf","p1",data=b"x"*65536)
            except JobError as exc:
                results.append(exc.code)
        with mock.patch.object(drlink_agent_jobs,"INPUT_SECONDS",4.0):
            feeder = threading.Thread(target=feed)
            feeder.start()
            end = time.monotonic()+2
            while not self.sup._input_active and time.monotonic()<end:
                time.sleep(.01)
            time.sleep(.2)  # the pipe is full now
            self.assertTrue(self.sup._input_active)
            started = time.monotonic()
            self.sup.start("j-other","printf ok",owner="p1",host_id="h1",execution_timeout=10)
            self.assertEqual(drain(self.sup,"j-other","p1")[1],b"ok")
            self.assertEqual(self.sup.stop("j-deaf","p1",grace_seconds=.1)["state"],"STOPPED")
            self.assertLess(time.monotonic()-started,2)
            feeder.join(5)
        self.assertEqual(results,["closed"])
        self.assertFalse(self.sup._input_active)

    def test_native_input_that_waits_is_not_a_storage_failure(self):
        # The intent of an input lies on the disk while the command does not read.
        import drlink_agent_jobs
        self.sup.start("j-slow","sleep 30",owner="p1",host_id="h1",execution_timeout=40)
        invocation = "2"*32
        seen = {"InvocationID":invocation,"ActiveState":"active","SubState":"running"}
        sweeps = []
        dog = mock.Mock(completed_sweep=sweeps.append)
        with mock.patch.object(self.sup,"_native_observe",return_value=seen), \
                mock.patch.object(self.sup,"_native_stop"), mock.patch.object(self.sup,"_cleanup_native_unit"), \
                mock.patch.object(drlink_agent_jobs,"INPUT_SECONDS",1.5):
            with self.sup._lock:
                meta = self.sup._load("j-slow")
                meta["native"] = {"nonce":"1"*32,"invocation":invocation,"submission_phase":"submitted",
                                  "boot":Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
                meta["state"] = "RUNNING"
                self.sup._native_authorities["j-slow"] = (time.monotonic()+30,lambda: True)
                self.sup._save(meta)
                self.sup._owner_watchdog = dog
            results = []
            def feed():
                try:
                    for _ in range(3):
                        self.sup.input("j-slow","p1",data=b"x"*65536)
                except JobError as exc:
                    results.append(exc.code)
            feeder = threading.Thread(target=feed)
            feeder.start()
            end = time.monotonic()+1
            while not self.sup._input_active and time.monotonic()<end:
                time.sleep(.01)
            time.sleep(.3)
            self.assertTrue(self.sup._input_active)
            before = len(sweeps)
            self.assertEqual(self.sup.poll("j-slow","p1")["state"],"RUNNING")
            with self.sup._lock:
                self.sup._save(self.sup._load("j-slow"))  # another change of the record does not end the intent
            self.assertTrue(self.sup._pending_receipt("j-slow").exists())
            time.sleep(.5)
            self.assertGreater(len(sweeps),before)
            feeder.join(5)
            self.assertEqual(results,["timeout"])
            self.assertFalse(self.sup._native_storage_fault)
            self.assertFalse(self.sup._pending_receipt("j-slow").exists())
            os.killpg(self.sup._procs["j-slow"].pid,signal.SIGKILL)
            self.assertEqual(self.sup.stop("j-slow","p1")["state"],"STOPPED")

    def test_a_start_that_cannot_be_recorded_leaves_nothing_running(self):
        started = self.root.parent/"pid"
        def full(_meta):
            end = time.monotonic()+5
            while not (started.exists() and started.read_text().strip()) and time.monotonic()<end:
                time.sleep(.01)
            raise OSError(errno.ENOSPC,"no space")
        with mock.patch.object(self.sup,"_save",side_effect=full), self.assertRaises(OSError):
            self.sup.start("j-full","echo $$ > %s; exec sleep 30"%started,owner="p1",host_id="h1",execution_timeout=3)
        pid = int(started.read_text())
        end = time.monotonic()+2
        while alive(pid) and time.monotonic()<end:
            time.sleep(.01)
        self.assertFalse(alive(pid))
        self.assertFalse((self.root/"j-full").exists())
        self.assertNotIn("j-full",self.sup._procs)

    def test_a_folder_without_a_record_does_not_stop_the_service(self):
        self.sup.shutdown_children()
        for name, files in (("j-empty",()),("j-begun",("receipt.pending","meta.tmp"))):
            (self.root/name).mkdir(mode=0o700)
            for item in files:
                (self.root/name/item).write_text("")
        (self.root/"j-output").mkdir(mode=0o700)
        (self.root/"j-output"/"stdout").write_text("this one may have run")
        again = JobSupervisor(str(self.root))
        self.addCleanup(again.shutdown_children)
        with self.assertRaisesRegex(JobError,"j-output"):
            again.recover()
        shutil.rmtree(self.root/"j-output")
        self.assertEqual(again.recover(),{"adopted":[],"unknown":[],"completed":[]})
        again.start("j-empty","printf again",owner="p1",host_id="h1",execution_timeout=10)
        self.assertEqual(drain(again,"j-empty","p1")[1],b"again")

    def test_finished_jobs_are_removed_after_their_time_without_being_asked(self):
        for index in range(3):
            self.sup.start("j-%d"%index,"true",owner="p1",host_id="h1",execution_timeout=10,retention_ttl=1)
            drain(self.sup,"j-%d"%index,"p1")
        end = time.monotonic()+5
        while any(self.root.glob("j-*")) and time.monotonic()<end:
            time.sleep(.05)
        self.assertEqual(list(self.root.glob("j-*")),[])

    def test_recovery_asks_the_service_manager_once_for_all_finished_jobs(self):
        import drlink_agent_jobs
        self.sup.shutdown_children()
        for index in range(20):
            folder = self.root/("j-%d"%index)
            folder.mkdir(mode=0o700)
            (folder/"meta.json").write_text(json.dumps({"job_key":folder.name,"state":"DONE","finished_at":time.time(),
                "retention_ttl":600,"native":{"nonce":"%032x"%index,"invocation":"0"*32,"boot":"x"}}))
        asked = []
        def systemctl(argv,**_):
            asked.append(argv)
            return mock.Mock(returncode=0,stdout="")
        with mock.patch.object(drlink_agent_jobs.subprocess,"run",side_effect=systemctl):
            again = JobSupervisor(str(self.root),monitor_interval=60)
            self.addCleanup(again.detach)
            again.recover()
        self.assertEqual(len(asked),1,asked[:3])

    def test_the_latest_output_is_kept_instead_of_ending_the_job(self):
        import drlink_agent_jobs
        limit, produced = 4096, bytes(i*7%251 for i in range(3*4096+517))
        sup = JobSupervisor(str(self.root.parent/"latest"),output_limit=limit,page_limit=1000,keep_latest_output=True)
        self.addCleanup(sup.detach)
        folder = sup._dir("j-latest")
        folder.mkdir()
        fds = [os.open(str(folder/name),os.O_RDWR|os.O_CREAT,0o600) for name in ("stdout","stderr")]
        spool = drlink_agent_jobs._NativeOutputSpool(None,*fds,limit,5,keep_latest=True)
        sup._native_output["j-latest"] = spool
        def read(cursor):
            data = b""
            while True:
                page = sup._page("j-latest","stdout",cursor)
                cursor = page["next_cursor"]
                if not page["data_b64"]:
                    return data, page
                data += base64.b64decode(page["data_b64"])
        self.assertEqual(read(0)[0],b"")
        sent = 0
        for size in (100,3000,996,1,limit,limit+20,2*limit):
            spool._append(0,produced[sent:sent+size])
            sent = min(len(produced),sent+size)
            data, page = read(0)
            self.assertEqual((page["size"],page["truncated_before"]),(sent,max(0,sent-limit)))
            self.assertEqual(data,produced[max(0,sent-limit):sent])
            self.assertEqual(read(sent-50)[0],produced[sent-50:sent])
        self.assertEqual(sent,len(produced))
        self.assertFalse(spool.overflow.is_set())
        self.assertEqual((folder/"stdout").stat().st_size,limit+8)
        self.assertEqual(sup._page("j-latest","stderr",0)["size"],0)
        for fd in fds:
            os.close(fd)

    def test_partial_native_input_is_accounted_and_never_replayed(self):
        import drlink_agent_jobs
        self.sup.start("j-partial","cat",owner="p1",host_id="h1",execution_timeout=20)
        original_write = os.write
        input_fd = self.sup._procs["j-partial"].stdin.fileno()
        written = []
        def partial(fd,data):
            if fd != input_fd:
                return original_write(fd,data)
            if written:
                raise BlockingIOError(errno.EAGAIN,"the command does not read")
            written.append(original_write(fd,bytes(data[:3])))
            return 3
        with mock.patch.object(drlink_agent_jobs.os,"write",side_effect=partial), \
                mock.patch.object(drlink_agent_jobs,"INPUT_SECONDS",.2):
            with self.assertRaises(JobError) as ctx:
                self.sup.input("j-partial","p1",data=b"abcdef")
        self.assertEqual(ctx.exception.code,"timeout")
        meta = self.sup._load("j-partial")
        self.assertEqual(meta["input_total"],3)
        self.assertFalse(meta["stdin_open"])
        with self.assertRaises(JobError) as ctx:
            self.sup.input("j-partial","p1",data=b"abcdef")
        self.assertEqual(ctx.exception.code,"closed")
        res,out,_=drain(self.sup,"j-partial","p1")
        self.assertEqual(res["state"],"DONE")
        self.assertEqual(out,b"abc")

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
        original = self.sup._procs["j-re"]
        self.addCleanup(original.wait, timeout=5)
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
        original = self.sup._procs["j-unk"]
        self.addCleanup(original.wait, timeout=5)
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
        original = self.sup._procs["j-reuse"]
        self.addCleanup(original.wait, timeout=5)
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

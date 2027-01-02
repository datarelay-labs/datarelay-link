#!/usr/bin/env python3
"""P0: Real Managed Host AI executor — Server must not impersonate endpoints."""
from __future__ import annotations

import base64
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_ai_agent import AgentLoop  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
from drlink_mcp_bridge import MCPBridge  # noqa: E402
import drlink_mgmt_sync as mgmt  # noqa: E402
import product_fixtures  # noqa: E402,F401
import ai_rule_fixtures  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import frp_mgmt_auth as MGMT  # noqa: E402

MACHINE_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
MACHINE_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
HOST_A = "agent-a"
HOST_B = "agent-b"


def _verify(plane: ControlPlane, name: str) -> None:
    plane.conn.execute(
        "UPDATE ai_principals SET credential_status = 'active', enabled = 1 WHERE name = ?",
        (name,),
    )
    plane.commit_if_autonomous()


def _enroll_agent(agent_root: str, machine_id: str, hostname: str, *, replace_keys: bool = False):
    Path(agent_root, "etc/frp").mkdir(parents=True, exist_ok=True)
    Path(agent_root, "etc/frp/client-state.json").write_text(
        json.dumps({"machine_id": machine_id, "hostname": hostname, "label": hostname}),
        encoding="utf-8",
    )
    key = Path(agent_root, "etc/frp/client-identity.key")
    pub = Path(agent_root, "etc/frp/client-identity.pub")
    if replace_keys:
        for path in (key, pub):
            if path.exists():
                path.unlink()
    if not key.exists():
        MGMT.generate_keypair(key, pub)
        os.chmod(key, 0o600)
    mac = MGMT.new_mac_key()
    mac_path = Path(agent_root, "etc/frp/client-identity.mac")
    mac_path.write_text(mac, encoding="utf-8")
    os.chmod(mac_path, 0o600)
    return pub.read_text(encoding="utf-8"), mac


class RealManagedHostExecutorTests(unittest.TestCase):
    def setUp(self):
        self.server_tmp = tempfile.mkdtemp(prefix="drlink-p5-srv-")
        self.agent_a_tmp = tempfile.mkdtemp(prefix="drlink-p5-a-")
        self.agent_b_tmp = tempfile.mkdtemp(prefix="drlink-p5-b-")
        os.environ["DRLINK_TEST_ROOT"] = self.server_tmp
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.server_tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        for key in ("DRLINK_AI_TEST_LOCAL_EXEC", "DRLINK_AI_TEST_LOCAL_AGENTS", "DRLINK_AI_LOCAL_EXEC"):
            os.environ.pop(key, None)
        Path(self.server_tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.server_tmp, "etc/drlink/config.json").write_text(
            '{"role":"server"}\n', encoding="utf-8"
        )
        self.server_marker = Path(self.server_tmp) / "var" / "lib" / "drlink" / "SERVER_MARKER"
        self.server_marker.parent.mkdir(parents=True, exist_ok=True)
        self.server_marker.write_text("SERVER_ONLY\n", encoding="utf-8")
        self.agent_a_root = Path(self.agent_a_tmp) / "workspace"
        self.agent_b_root = Path(self.agent_b_tmp) / "workspace"
        self.agent_a_root.mkdir(parents=True)
        self.agent_b_root.mkdir(parents=True)
        (self.agent_a_root / "AGENT_MARKER").write_text("AGENT_A\n", encoding="utf-8")
        (self.agent_b_root / "AGENT_MARKER").write_text("AGENT_B\n", encoding="utf-8")
        (self.agent_a_root / "hostname").write_text("host-A\n", encoding="utf-8")
        pub_a, mac_a = _enroll_agent(self.agent_a_tmp, MACHINE_A, HOST_A)
        pub_b, mac_b = _enroll_agent(self.agent_b_tmp, MACHINE_B, HOST_B)
        self.plane = ControlPlane(self.server_tmp)
        v24.ensure_v2_schema(self.plane.conn)
        self.plane.upsert_client(MACHINE_A, label=HOST_A, hostname=HOST_A)
        self.plane.upsert_client(MACHINE_B, label=HOST_B, hostname=HOST_B)
        self.plane.set_ai_principal("ops", enabled=True)
        _verify(self.plane, "ops")
        self.principal = self.plane.get_principal("ops")
        v24.set_permission_object(
            self.plane,
            "full",
            permissions=[
                "host-info",
                "process-read",
                "file-read",
                "file-write",
                "file-upload",
                "file-download",
                "command-exec",
            ],
            oneshot=True,
        )
        for dest in (HOST_A, HOST_B):
            v24.set_ai_access_rule(
                self.plane,
                "ops-%s" % dest,
                mode="whitelist",
                source="ops",
                destination=dest,
                permission="full",
                enabled=True,
                oneshot=True,
            )
        for rule in ("ops-%s" % HOST_A, "ops-%s" % HOST_B):
            ai_rule_fixtures.set_ai_policy_path_scopes(
                self.plane,
                rule,
                [str(self.agent_a_root) + "/**", str(self.agent_b_root) + "/**"],
            )
        self.bridge = MCPBridge(root=self.server_tmp, plane=self.plane, auto_agents=False)
        self.verifier = mgmt.InMemoryMgmtVerifier()
        self.verifier.enroll(MACHINE_A, pub_a, mac_key=mac_a, hostname=HOST_A)
        self.verifier.enroll(MACHINE_B, pub_b, mac_key=mac_b, hostname=HOST_B)
        self.mgmt_httpd, self.mgmt_url, _ = mgmt.start_mgmt_server(
            self.plane, verifier=self.verifier
        )
        os.environ["DRLINK_MGMT_URL"] = self.mgmt_url
        for agent_root in (self.agent_a_tmp, self.agent_b_tmp):
            Path(agent_root, "etc/frp/server-endpoint.json").write_text(
                json.dumps({"mgmt_url": self.mgmt_url}),
                encoding="utf-8",
            )
        self._stops = []
        self._threads = []

    def tearDown(self):
        for stop in self._stops:
            stop.set()
        # Allow the 15 s signed completion request to finish before cleanup.
        for thread in self._threads:
            thread.join(timeout=20)
        live_workers = [thread for thread in self._threads if thread.is_alive()]
        try:
            self.bridge.close()
        except Exception:
            pass
        try:
            mgmt.stop_mgmt_server(self.mgmt_httpd)
        except Exception:
            pass
        try:
            self.plane.close()
        except Exception:
            pass
        for key in (
            "DRLINK_TEST_ROOT",
            "FRP_DEPLOY_TEST_ROOT",
            "DRLINK_CONFIRM",
            "DRLINK_MGMT_URL",
            "DRLINK_AI_TEST_LOCAL_EXEC",
            "DRLINK_AI_TEST_LOCAL_AGENTS",
            "DRLINK_AI_LOCAL_EXEC",
        ):
            os.environ.pop(key, None)
        shutil.rmtree(self.server_tmp, ignore_errors=True)
        shutil.rmtree(self.agent_a_tmp, ignore_errors=True)
        shutil.rmtree(self.agent_b_tmp, ignore_errors=True)
        self.assertFalse(live_workers, "signed AgentLoop workers did not stop")

    def _start_mgmt_worker(self, agent_root: str, *, job_supervisor=None):
        stop = threading.Event()
        loop = AgentLoop(agent_root=agent_root, stop_event=stop, wait_ms=0,job_supervisor=job_supervisor)
        thread = threading.Thread(target=loop.run, daemon=True)
        thread.start()
        self._stops.append(stop)
        self._threads.append(thread)
        time.sleep(0.15)
        return stop

    def _text(self, result: dict) -> str:
        content = (result.get("content") or [{}])[0]
        return str(content.get("text") or "")

    def _call(self, capability: str, endpoint: str = HOST_A, **arguments) -> dict:
        args = dict(arguments)
        if capability != "list_hosts":
            args.setdefault("endpoint", endpoint)
        return self.bridge.call_tool(self.principal, capability, args)

    def test_production_bridge_does_not_start_local_agents(self):
        self.assertFalse(self.bridge.auto_agents)
        self.assertEqual(self.bridge._agents, {})
        with self.assertRaises(RuntimeError):
            self.bridge.auto_agents = True
            self.bridge.refresh_local_agents("http://127.0.0.1:9")

    def test_no_worker_means_timeout_without_server_side_effect(self):
        # Path is in-scope for policy; without a Managed Host worker the bridge
        # must TIMEOUT and must not create the file via Server-local execute_local.
        target = self.agent_a_root / "server-must-not-create.txt"
        if target.exists():
            target.unlink()
        text = self._text(
            self._call("write_file", path=str(target), content="LEAK")
        )
        self.assertIn("TIMEOUT", text)
        self.assertFalse(target.exists())
        self.assertEqual(self.server_marker.read_text(encoding="utf-8"), "SERVER_ONLY\n")

    def test_mgmt_worker_get_system_info_delivers(self):
        self._start_mgmt_worker(self.agent_a_tmp)
        text = self._text(self._call("get_system_info"))
        self.assertNotIn("endpoint unavailable", text)
        self.assertNotIn("TIMEOUT", text)
        self.assertIn("sysname", text)
        self.assertIn(os.uname().sysname, text)

    def test_mgmt_worker_reads_agent_marker_not_server(self):
        self._start_mgmt_worker(self.agent_a_tmp)
        text = self._text(
            self._call("read_file", path=str(self.agent_a_root / "AGENT_MARKER"))
        )
        data = json.loads(text)
        content = base64.b64decode(data["content_b64"]).decode("utf-8")
        self.assertEqual(content, "AGENT_A\n")
        self.assertNotIn("SERVER_ONLY", content)

    def test_mgmt_worker_writes_only_on_agent(self):
        self._start_mgmt_worker(self.agent_a_tmp)
        dest = self.agent_a_root / "written-by-ai.txt"
        server_shadow = Path(self.server_tmp) / "workspace" / "written-by-ai.txt"
        text = self._text(self._call("write_file", path=str(dest), content="from-mcp"))
        self.assertIn(str(dest), text)
        self.assertNotIn("TIMEOUT", text)
        self.assertNotIn("DENY", text)
        self.assertTrue(dest.is_file())
        self.assertEqual(dest.read_text(encoding="utf-8"), "from-mcp")
        self.assertFalse(server_shadow.exists())

    def test_uei_signed_report_fences_legacy_claims_without_affecting_other_hosts(self):
        import hashlib
        from unittest.mock import patch
        import drlink_v24_runtime as runtime
        job = self.plane.enqueue_ai_job(principal_id=None,endpoint_object_id='ep-a',client_id=MACHINE_A,
            capability='exec',arguments={'command':'fixture-only'},patterns=[],timeout=30)
        other = self.plane.enqueue_ai_job(principal_id=None,endpoint_object_id='ep-b',client_id=MACHINE_B,
            capability='read_file',arguments={'path':str(self.agent_b_root/'AGENT_MARKER')},patterns=[],timeout=30)
        self.plane.commit_if_autonomous()
        # Real enrolled P-256 request, nonce-bound response HMAC and SQLite.
        report={'version':1,'profile':None}
        response=mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)
        self.assertEqual(response,{'execution':{'version':1,'state':'not_ready'},'jobs':[]})
        row=self.plane.conn.execute('SELECT * FROM clients WHERE id=?',(MACHINE_A,)).fetchone()
        self.assertEqual(row['ai_execution_version'],1)
        self.assertIsNone(row['ai_execution_profile_json'])
        public=Path(self.agent_a_tmp,'etc/frp/client-identity.pub').read_text()
        self.assertEqual(row['ai_execution_enrollment'],hashlib.sha256(public.encode()).hexdigest())
        self.assertFalse(self.plane.ai_executor_ready(row))
        # A signed AI claim is not a heartbeat: only the lifecycle operation says that a host is connected.
        self.assertEqual(self.plane.managed_host_connectivity(row),'registered')
        import copy,pwd
        import drlink_mcp_full_control as full
        name=pwd.getpwuid(os.geteuid()).pw_name
        profile=full.approve_execution_profile(name,{name:{'administrative':os.geteuid()==0,
            'roots':[str(self.agent_a_root)],'cwd':str(self.agent_a_root)}})
        self.assertEqual(mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,
            execution={'version':1,'profile':profile}),response)
        stored=self.plane.conn.execute('SELECT ai_execution_profile_json FROM clients WHERE id=?',(MACHINE_A,)).fetchone()[0]
        self.assertEqual(json.loads(stored),profile)
        changed=copy.deepcopy(profile);changed['accounts'][name]['roots']=['/']
        with self.assertRaisesRegex(Exception,'new generation'):
            mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution={'version':1,'profile':changed})
        self.assertEqual(self.plane.conn.execute('SELECT ai_execution_profile_json FROM clients WHERE id=?',(MACHINE_A,)).fetchone()[0],stored)
        from contextlib import closing
        with closing(ControlPlane(self.server_tmp,read_only=True)) as reopened:
            persisted=reopened.conn.execute('SELECT ai_execution_version,ai_execution_profile_json FROM clients WHERE id=?',(MACHINE_A,)).fetchone()
            self.assertEqual((persisted[0],persisted[1]),(1,stored))
        self.assertEqual(mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report),response)
        self.assertIsNone(self.plane.conn.execute('SELECT ai_execution_profile_json FROM clients WHERE id=?',(MACHINE_A,)).fetchone()[0])
        with self.assertRaises(Exception):
            mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp)
        with self.assertRaisesRegex(Exception,'account-bound execution'):
            self.plane.claim_ai_jobs(MACHINE_A)
        with self.assertRaisesRegex(Exception,'account-bound execution'):
            self.plane.claim_ai_jobs_held(MACHINE_A,wait_ms=10)
        self.assertEqual(self.plane.get_ai_job(job)['status'],'queued')
        self.assertEqual([j['id'] for j in mgmt.claim_ai_jobs_on_server(root=self.agent_b_tmp)['jobs']],[other])
        # Missing/restored local approval must not undo a negotiated floor.
        self.plane.upsert_client(MACHINE_A,label=HOST_A,hostname=HOST_A,connected=True)
        self.assertEqual(self.plane.conn.execute('SELECT ai_execution_version FROM clients WHERE id=?',(MACHINE_A,)).fetchone()[0],1)
        with self.assertRaises(Exception):
            mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp)
        loop=AgentLoop(agent_root=self.agent_a_tmp)
        with patch.object(runtime,'load_client_state',return_value={'execution_identity':None}), \
             patch.object(runtime,'load_approved_agent_execution',return_value=None), \
             patch.object(mgmt,'server_claim_ai_jobs',return_value={'jobs':[{'id':job,'capability':'exec'}]}), \
             patch('drlink_ai_agent.execute_local') as execute:
            with self.assertRaisesRegex(Exception,'compatible account-bound claim receipt'):
                loop.run_once()
            execute.assert_not_called()
        with patch.object(runtime,'load_client_state',return_value={}), \
             patch.object(runtime,'load_approved_agent_execution',return_value=None):
            self.assertEqual(loop.run_once(),0)
        self.assertTrue(loop._account_bound_execution)

    def test_uei_signed_running_renewal(self):
        import pwd,copy
        import drlink_mcp_full_control as full
        from drlink_ai_agent import _RunningExecutionLease
        from unittest.mock import patch
        user=pwd.getpwuid(os.geteuid())
        profile=full.approve_execution_profile(user.pw_name,{user.pw_name:{
            'administrative':True,'roots':[str(self.agent_a_root)],'cwd':str(self.agent_a_root)}})
        # Explicit binding in isolated DB; no actual account configuration.
        rule=self.plane.conn.execute('SELECT id FROM ai_policy_rules WHERE name=?',('ops-'+HOST_A,)).fetchone()[0]
        self.plane.conn.execute('UPDATE ai_policy_rules SET execution_json=?,row_version=row_version+1 WHERE id=?',
            (json.dumps({'default':user.pw_name,'accounts':[user.pw_name]}),rule));self.plane.commit_if_autonomous()
        report={'version':1,'profile':profile,'worker':'native-short-v1'}
        mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)
        def claim():
            key=self.plane.enqueue_uei_job(principal_id=self.principal['id'],endpoint_object_id=self.plane.get_object(HOST_A)['id'],
                client_id=MACHINE_A,capability='exec',arguments={'command':'true'})
            job=mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)['jobs'][0]
            self.assertEqual(job['id'],key)
            return job
        job=claim();lease=_RunningExecutionLease(self.agent_a_tmp,job,job['execution'],profile)
        lease.renew();self.assertTrue(lease.valid());self.assertEqual(lease.request['sequence'],1)
        # The Agent whose answer was lost asks again with the same number.
        self.assertEqual(mgmt.renew_uei_running_job_on_server(root=self.agent_a_tmp,request=lease.request)['state'],'active')
        with self.assertRaisesRegex(Exception,'digest or sequence'):
            mgmt.renew_uei_running_job_on_server(root=self.agent_a_tmp,request=dict(lease.request,sequence=3))
        with self.assertRaisesRegex(Exception,'attempt unavailable'):
            mgmt.renew_uei_running_job_on_server(root=self.agent_b_tmp,request=dict(lease.request,sequence=2))
        with self.assertRaisesRegex(Exception,'digest or sequence'):
            mgmt.renew_uei_running_job_on_server(root=self.agent_a_tmp,request=dict(lease.request,sequence=2,grant_digest='0'*64))
        lease.renew();self.assertEqual(lease.request['sequence'],2)
        with self.assertRaisesRegex(Exception,'digest or sequence'):
            mgmt.renew_uei_running_job_on_server(root=self.agent_a_tmp,request=dict(lease.request,sequence=1))
        self.plane.conn.execute('UPDATE ai_policy_rules SET row_version=row_version+1 WHERE id=?',(rule,));self.plane.commit_if_autonomous()
        with self.assertRaisesRegex(Exception,'revoked or expired'):lease.renew()
        self.assertFalse(lease.valid())
        self.assertEqual(self.plane.conn.execute('SELECT uei_lease_revoked FROM ai_jobs WHERE id=?',(job['id'],)).fetchone()[0],1)
        # Even restoring the old Rule version cannot resurrect a revoked attempt.
        self.plane.conn.execute('UPDATE ai_policy_rules SET row_version=row_version-1 WHERE id=?',(rule,));self.plane.commit_if_autonomous()
        receipt=mgmt.renew_uei_running_job_on_server(root=self.agent_a_tmp,request=dict(lease.request,sequence=3))
        self.assertEqual(receipt['state'],'revoked')
        # New attempt, different nonce. Delayed delivery cannot reset local TTL.
        other=claim();late=_RunningExecutionLease(self.agent_a_tmp,other,other['execution'],profile)
        with patch('drlink_ai_agent.time.monotonic',side_effect=[100.,109.]), \
             patch.object(mgmt,'renew_uei_running_job_on_server',return_value={'state':'active','ttl_ms':8000}):
            with self.assertRaisesRegex(Exception,'revoked or expired'):late.renew()
        self.assertFalse(late.valid())
        with self.assertRaisesRegex(Exception,'expired'):late.renew()

    def test_uei_one_second_job_has_time_to_start(self):
        import pwd
        import drlink_mcp_full_control as full
        user=pwd.getpwuid(os.geteuid())
        profile=full.approve_execution_profile(user.pw_name,{user.pw_name:{
            'administrative':True,'roots':[str(self.agent_a_root)],'cwd':str(self.agent_a_root)}})
        self._approve(profile)
        rule=self.plane.conn.execute('SELECT id FROM ai_policy_rules WHERE name=?',('ops-'+HOST_A,)).fetchone()[0]
        self.plane.conn.execute('UPDATE ai_policy_rules SET execution_json=?,row_version=row_version+1 WHERE id=?',
            (json.dumps({'default':user.pw_name,'accounts':[user.pw_name]}),rule));self.plane.commit_if_autonomous()
        report={'version':1,'profile':profile,'worker':'native-job-v1'}
        mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)
        self.plane.enqueue_uei_job(principal_id=self.principal['id'],endpoint_object_id=self.plane.get_object(HOST_A)['id'],
            client_id=MACHINE_A,capability='exec',arguments={'command':'true','execution_timeout':1})
        job=mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)['jobs'][0]
        seen={}
        class Supervisor:
            max_execution_seconds=86400
            native_short_ready=owner_watchdog_ready=lambda self:True
            def start(self,*args,**kwargs):
                seen.update(kwargs,left=kwargs['launch_deadline']-time.monotonic());raise RuntimeError('seen')
        # The claim time has whole seconds: up to one of them is gone at once.
        with self.assertRaisesRegex(RuntimeError,'seen'):
            AgentLoop(agent_root=self.agent_a_tmp,job_supervisor=Supervisor())._execute_account_bound_operation(job)
        self.assertEqual(seen['execution_timeout'],1)
        # The supervisor keeps 2 seconds for the stop, on the time of the Agent and on that of the Server.
        self.assertGreater(seen['authority_deadline']-time.monotonic(),2)
        self.assertGreater(seen['left'],2)

    def test_uei_another_clock_on_this_host_refuses_nothing_and_adds_no_time(self):
        """A host one second behind the Server refused every operation as "Execution authority expired"."""
        import datetime as clock
        import drlink_ai_agent as agent
        import drlink_mcp_full_control as full
        from unittest.mock import patch
        self._file_jobs()
        loop=AgentLoop(agent_root=self.agent_a_tmp,require_account_bound=True)
        left,answers=[],[]
        def run(_account,_capability,_arguments,_patterns,**kwargs):
            left.append(kwargs['authority_deadline']-time.monotonic())
            return {'done':True}
        def attempt(offset,change=lambda job:None):
            class Wall(clock.datetime):
                @classmethod
                def now(cls,tz=None):return clock.datetime.now(tz)+clock.timedelta(seconds=offset)
            self.plane.enqueue_uei_job(principal_id=self.principal['id'],endpoint_object_id=self.plane.get_object(HOST_A)['id'],
                client_id=MACHINE_A,capability='read_file',arguments={'path':str(self.agent_a_root/'hostname')})
            left.clear();answers.clear()
            with patch.object(agent,'datetime',Wall),patch.object(full,'execute_account_file_action',run), \
                    patch.object(loop,'_complete',lambda _id,result,**_binding:answers.append(result)):
                job,=loop._claim()
                change(job)
                loop._execute_claim(job)
            return answers[0]
        for offset in (0,-1,-2,-250,5,45,250):
            with self.subTest(offset=offset):
                self.assertEqual(attempt(offset),{'done':True})
                self.assertGreater(left[0],20)
                self.assertLessEqual(left[0],30)
        # The time that the exchange took counts as used, whatever the clock says.
        def slow(job):job['claim_time'].sent-=31
        for offset in (0,-60,60):
            self.assertIn('authority expired',attempt(offset,slow)['error'])
            self.assertEqual(left,[])
        # Nothing runs with a difference that the signed exchange would not accept either.
        for offset,word in ((-400,'behind'),(400,'ahead of')):
            answer=attempt(offset)
            self.assertEqual(answer['result'],'DENY')
            self.assertIn('clock of this Managed Host is 6 minutes '+word,answer['error'])
            self.assertEqual(left,[])

    def test_uei_a_command_without_an_ordinary_end_says_why(self):
        profile,_jobs=self._file_jobs()
        report={'version':1,'profile':profile,'worker':'native-job-v1'}
        mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)
        self.plane.enqueue_uei_job(principal_id=self.principal['id'],endpoint_object_id=self.plane.get_object(HOST_A)['id'],
            client_id=MACHINE_A,capability='exec',arguments={'command':'true'})
        job,=mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)['jobs']
        empty={'data_b64':'','next_cursor':0}
        class Supervisor:
            max_execution_seconds=86400
            native_short_ready=owner_watchdog_ready=lambda self:True
            input=lambda self,*_args,**_kwargs:None
            def start(self,*_args,**_kwargs):return {'state':'RUNNING'}
            def poll(self,*_args,**_kwargs):
                return dict(self.end,signal=None,started_at=1,finished_at=2,stdout=empty,stderr=empty)
        supervisor=Supervisor()
        for state,reason,code,result,text in (
                ('DONE',None,3,'ALLOW',None),
                ('DONE','output_incomplete',0,'ALLOW','still held its output'),
                ('OUTPUT_LIMIT','output_limit',None,'ERROR','more than 1 MiB'),
                ('STOPPED','authority_revoked',None,'DENY','permission or approval'),
                ('TIMEOUT','authority_expired',None,'TIMEOUT','job_start'),
                ('UNKNOWN','native_owner_restarted',None,'ERROR','could not be confirmed')):
            supervisor.end={'state':state,'reason':reason,'exit_status':code}
            with self.subTest(state=state,reason=reason):
                answer=AgentLoop(agent_root=self.agent_a_tmp,job_supervisor=supervisor)._execute_account_bound_operation(job)
                self.assertEqual((answer['result'],answer['state'],answer['exit_status']),(result,state,code))
                said=answer.get('error' if state!='DONE' else 'notice')
                self.assertEqual(said,None) if text is None else self.assertIn(text,said)

    def test_uei_a_job_refused_by_the_host_says_why_and_every_refusal_is_on_record(self):
        profile,_jobs=self._file_jobs()
        report={'version':1,'profile':profile,'worker':'native-job-v1'}
        claim=lambda:mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)['jobs']
        claim()
        def call(tool,principal=None,**arguments):
            answer=self.bridge.call_tool(principal or self.principal,tool,arguments)
            return bool(answer.get('isError')),self._text(answer)
        def start(**extra):
            return call('job_start',endpoint=HOST_A,command='echo marker',**extra)
        def last():
            return dict(self.plane.conn.execute('SELECT * FROM ai_activity ORDER BY rowid DESC').fetchone())
        def refused_on_host(answer):
            failed,text=start(execution_timeout=30)
            self.assertFalse(failed,text)
            job_id=json.loads(text)['job_id'];job,=claim()
            mgmt.complete_ai_job_on_server(root=self.agent_a_tmp,job_id=job['id'],result=answer,
                claim_token=job['claim_token'],attempt_id=job['attempt_id'])
            return job_id
        cause='execution_timeout 30 exceeds the limit of this Managed Host (10 seconds)'
        job_id=refused_on_host({'result':'DENY','error':cause})
        for tool,extra in (('job_poll',{}),('job_input',{'eof':True}),('job_stop',{})):
            with self.subTest(tool=tool):
                failed,text=call(tool,job_id=job_id,**extra)
                self.assertTrue(failed)
                self.assertEqual((json.loads(text)['state'],json.loads(text)['error']),('REJECTED',cause))
                self.assertEqual((last()['result'],last()['execution_state']),('DENY','rejected'))
        self.assertEqual(self.plane.conn.execute('SELECT terminal_state FROM managed_job_reservations WHERE job_id=?',
                                                 (job_id,)).fetchone()[0],'REJECTED')
        # An error leaves open whether it started. Only the host knows, by its record.
        job_id=refused_on_host({'result':'ERROR','error':'no process could be started'})
        with unittest.mock.patch.object(self.bridge,'_dispatch_endpoint',return_value=('x',{'result':'ERROR','error':'job not found'})):
            failed,text=call('job_poll',job_id=job_id)
        self.assertEqual((failed,json.loads(text)['state'],json.loads(text)['error']),(True,'REJECTED','no process could be started'))
        # Refusals on the Server itself.
        def refused(outcome,text,operand):
            self.assertTrue(outcome[0]);self.assertIn(text,outcome[1])
            row=last()
            self.assertEqual((row['result'],row['endpoint_name'],row['capability']),('DENY',HOST_A,'exec'))
            self.assertIn(operand,row['operand_summary']);self.assertIn(text,row['operand_summary'])
        with unittest.mock.patch.object(self.bridge,'_server_job_timeout_cap',return_value=10):
            refused(start(execution_timeout=30),'execution_timeout 30 exceeds effective cap 10 seconds (source: server)','echo marker')
        refused(start(shell='sh'),'invalid job_start arguments','echo marker')
        refused(start(run_as=''),'invalid execution account','echo marker')
        refused(start(run_as='nobody'),'No complete account-bound AI Access grant','echo marker')
        failed,text=start(execution_timeout=30);waiting=json.loads(text)['job_id']
        refused(call('job_input',job_id=waiting,eof=True),'Job has not started','job_input')
        refused(call('job_poll',job_id=waiting,wait_ms=-1),'wait_ms must be a non-negative integer','job_poll')
        self.plane.set_ai_principal('stranger',enabled=True)
        _verify(self.plane,'stranger')
        stranger=self.plane.get_principal('stranger')
        refused(call('job_start',stranger,endpoint=HOST_A,command='echo marker'),'No complete account-bound AI Access grant','echo marker')
        self.assertEqual(last()['principal_name'],'stranger')

    def test_the_audit_tells_permission_and_end_of_a_command_apart(self):
        self._file_jobs()
        for answer,expected in (
                ({'result':'ALLOW','state':'DONE','exit_status':42,'fingerprint':'x'},('ALLOW','finished',42)),
                ({'result':'ALLOW','exit_status':0,'fingerprint':'x'},('ALLOW','finished',0)),
                ({'result':'TIMEOUT','state':'TIMEOUT','exit_status':None,'fingerprint':'x'},('TIMEOUT','timed_out',None)),
                ({'result':'ERROR','state':'OUTPUT_LIMIT','exit_status':None,'fingerprint':'x'},('ERROR','output_limit',None)),
                ({'result':'DENY','error':'refused'},('DENY','rejected',None)),
                ({'result':'TIMEOUT','error':'agent did not complete the job'},('TIMEOUT','unknown',None))):
            with self.subTest(answer=answer),unittest.mock.patch.object(self.bridge,'_dispatch_endpoint',return_value=('x',answer)):
                self._call('exec',command='true')
                row=self.plane.conn.execute('SELECT result,execution_state,exit_code FROM ai_activity ORDER BY rowid DESC').fetchone()
                self.assertEqual(tuple(row),expected)
        import drlink_mcp_bridge as bridge
        for answer,expected in (
                ({'state':'running','exit_status':None},('running',None)),
                ({'state':'completed','exit_status':1,'timed_out':False,'error':None,'reason':None},('finished',1)),
                ({'state':'completed','exit_status':0,'error':'output_incomplete','reason':'output_incomplete'},('finished',0)),
                ({'state':'completed','exit_status':-15,'reason':'stop_requested'},('stopped',-15)),
                ({'state':'completed','exit_status':-9,'timed_out':True,'reason':'authority_expired'},('timed_out',-9)),
                ({'state':'completed','exit_status':None,'error':'native_owner_restarted'},('unknown',None)),
                ({'job_id':'sj','accepted_bytes':3,'input_closed':False},(None,None)),
                ({'path':'/x','bytes':3},('finished',None))):
            with self.subTest(server=answer):
                self.assertEqual(tuple(bridge._execution(answer).values()),expected)

    def test_uei_jobs_start_and_their_audit_names_the_approved_account(self):
        # The grant names the account by a digest. The audit asked it for a UID that it never had, so
        # job_start always failed and every other operation failed after it had been carried out.
        import pwd
        user=pwd.getpwuid(os.geteuid())
        self._file_jobs()
        who='account=%s uid=%d'%(user.pw_name,user.pw_uid)
        profile=json.loads(self.plane.conn.execute('SELECT ai_execution_profile_json FROM clients WHERE id=?',(MACHINE_A,)).fetchone()[0])
        mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution={'version':1,'profile':profile,'worker':'native-job-v1'})
        def audited(capability):
            return str(dict(self.plane.conn.execute(
                'SELECT * FROM ai_activity WHERE capability=? ORDER BY rowid DESC',(capability,)).fetchone()))
        started=self.bridge.call_tool(self.principal,'job_start',{'endpoint':HOST_A,'command':'true','execution_timeout':30})
        self.assertFalse(started.get('isError'),started)
        self.assertEqual(json.loads(self._text(started))['state'],'STARTING')
        self.assertIn(who,audited('exec'))
        path=str(self.agent_a_root/'audited')
        def answer(**kwargs):
            job=self.plane.enqueue_uei_job(principal_id=kwargs['principal']['id'],endpoint_object_id=kwargs['endpoint_object_id'],
                client_id=kwargs['client_id'],capability=kwargs['capability'],arguments=kwargs['arguments'])
            return job,{'result':'ALLOW','bytes':1}
        with unittest.mock.patch.object(self.bridge,'_dispatch_endpoint',side_effect=answer):
            written=self.bridge.call_tool(self.principal,'write_file',{'endpoint':HOST_A,'path':path,'content':'1'})
        self.assertFalse(written.get('isError'),written)
        self.assertIn(who,audited('write_file'))
        # Another approval has another account: a UID that may be wrong is not written.
        grant=self.plane.ai_job_execution(self.plane.conn.execute(
            'SELECT id FROM ai_jobs WHERE capability=? ORDER BY rowid DESC',('write_file',)).fetchone()[0])
        self.assertEqual(self.bridge._granted_uid(grant),user.pw_uid)
        self.assertIsNone(self.bridge._granted_uid({**grant,'identity':{**grant['identity'],'generation':'0'*64}}))

    def _store_approval(self,profile):
        """What the local operator confirms as root, under the lock that the setup takes."""
        from frp_control_locks import ExclusiveFileLock
        path=Path(self.agent_a_tmp,'etc/frp/client-state.json')
        with ExclusiveFileLock(path.with_name('client-synchronize.lock'),timeout=2):
            state=json.loads(path.read_text())
            state['execution_identity']={'machine_id':MACHINE_A,'profile':profile,
                'generation':profile['generation'] if profile else 'f'*64}
            path.write_text(json.dumps(state));path.chmod(0o600)

    def _approve(self,profile):
        """Store the first approval, and read this state although it does not belong to root."""
        import drlink_v24_runtime as runtime
        from unittest.mock import patch
        path=Path(self.agent_a_tmp,'etc/frp/client-state.json')
        reader=patch.object(runtime,'_read_protected_execution_state',
            lambda _root=None:(path,json.loads(path.read_text()),MACHINE_A))
        reader.start();self.addCleanup(reader.stop)
        self._store_approval(profile)

    def _file_jobs(self,*calls):
        """An approved account of this user, and one claimed attempt for each (capability, arguments)."""
        import pwd
        import drlink_mcp_full_control as full
        user=pwd.getpwuid(os.geteuid())
        profile=full.approve_execution_profile(user.pw_name,{user.pw_name:{
            'administrative':True,'roots':[str(self.agent_a_root)],'cwd':str(self.agent_a_root)}})
        self._approve(profile)
        rule=self.plane.conn.execute('SELECT id FROM ai_policy_rules WHERE name=?',('ops-'+HOST_A,)).fetchone()[0]
        self.plane.conn.execute('UPDATE ai_policy_rules SET execution_json=?,row_version=row_version+1 WHERE id=?',
            (json.dumps({'default':user.pw_name,'accounts':[user.pw_name]}),rule));self.plane.commit_if_autonomous()
        report={'version':1,'profile':profile,'worker':'file-v1'}
        mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)
        jobs=[]
        for capability,arguments in calls:
            self.plane.enqueue_uei_job(principal_id=self.principal['id'],endpoint_object_id=self.plane.get_object(HOST_A)['id'],
                client_id=MACHINE_A,capability=capability,arguments=arguments)
            jobs+=mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)['jobs']
        self.assertEqual(len(jobs),len(calls))
        return profile,jobs

    def test_uei_a_slow_file_operation_does_not_hold_up_others_or_a_withdrawal(self):
        import drlink_mcp_full_control as full
        from concurrent.futures import ThreadPoolExecutor
        from unittest.mock import patch
        slow,quick=str(self.agent_a_root/'slow'),str(self.agent_a_root/'hostname')
        _profile,(first,other,same)=self._file_jobs(('write_file',{'path':slow,'content':'1'}),
            ('read_file',{'path':quick}),('write_file',{'path':slow,'content':'2'}))
        started,go,order=threading.Event(),threading.Event(),[]
        def run(_account,_capability,arguments,_patterns,**kwargs):
            if arguments.get('content')=='1':
                started.set();go.wait(20)
                order.append(('1',kwargs['authority_check']()))
            else:order.append(arguments.get('content') or 'read')
            return {'path':arguments['path']}
        loop=AgentLoop(agent_root=self.agent_a_tmp)
        with patch.object(full,'execute_account_file_action',run),ThreadPoolExecutor(3) as pool:
            try:
                one=pool.submit(loop._execute_account_bound_operation,first)
                self.assertTrue(started.wait(10))
                two=pool.submit(loop._execute_account_bound_operation,same)
                self.assertEqual(pool.submit(loop._execute_account_bound_operation,other).result(10),{'path':quick})
                # A second change of the same file waits for the first one.
                time.sleep(.3)
                self.assertFalse(two.done())
                # The withdrawal takes the setup lock at once, and the running operation sees it.
                self._store_approval(None)
            finally:go.set()
            one.result(10);two.result(10)
        self.assertEqual(order,['read',('1',False),'2'])
        self.assertEqual(loop._changing_files,{})

    def test_uei_a_file_operation_that_waited_long_is_not_done_with_the_permission_of_then(self):
        """The Server decided when the attempt was claimed; since then the Rule may have been withdrawn."""
        import drlink_ai_agent as agent
        import drlink_mcp_full_control as full
        from drlink_control_plane import ControlPlaneError
        from unittest.mock import patch
        path=str(self.agent_a_root/'waited')
        _profile,jobs=self._file_jobs(('delete_file',{'path':path}),('write_file',{'path':path,'content':'x'}),
            ('read_file',{'path':path}),('write_file',{'path':path,'content':'y'}))
        done=[]
        loop=AgentLoop(agent_root=self.agent_a_tmp)
        with patch.object(full,'execute_account_file_action',lambda _a,capability,*_r,**_k:done.append(capability) or {}):
            for job in jobs[:3]:
                job['claim_time']=agent._ClaimTime(sent=time.monotonic()-9)
                job['claim_time'].received-=9
                try:loop._execute_account_bound_operation(job)
                except ControlPlaneError as exc:self.assertIn('Nothing was done',str(exc))
            self.assertEqual(done,[],'done 9 seconds after the decision')
            # An idle host asks first and gets its answer when there is work: that wait is no age of the decision.
            jobs[3]['claim_time']=agent._ClaimTime(sent=time.monotonic()-9)
            try:loop._execute_account_bound_operation(jobs[3])
            except ControlPlaneError as exc:self.fail('refused on an idle host: %s' % exc)
        self.assertEqual(done,['write_file'])

    def test_uei_a_withdrawn_approval_ends_a_running_file_worker(self):
        import drlink_mcp_full_control as full
        from unittest.mock import patch
        profile,_jobs=self._file_jobs()
        account=full.approved_execution_account(profile)
        worker=self.agent_a_root/'worker'
        worker.write_text('#!/bin/sh\nexec sleep 20\n');worker.chmod(0o755)
        until=time.monotonic()+1
        began=time.monotonic()
        with patch.object(full,'_native_file_worker',return_value=worker), \
                self.assertRaisesRegex(full.FullControlDenied,'denied|withdrawn'):
            full.execute_account_file_action(account,'read_file',{'path':str(self.agent_a_root/'hostname')},
                [str(self.agent_a_root)+'/**'],timeout=15,authority_check=lambda:time.monotonic()<until)
        self.assertLess(time.monotonic()-began,6)

    def test_uei_claim_is_held_and_ends_when_the_agent_reports_another_approval(self):
        """Installed Agents asked every 2-3 s, so each command waited for the next request."""
        import pwd
        import drlink_mcp_full_control as full
        from types import SimpleNamespace
        from unittest.mock import patch
        user=pwd.getpwuid(os.geteuid())
        settings={user.pw_name:{'administrative':True,'roots':[str(self.agent_a_root)],'cwd':str(self.agent_a_root)}}
        profile=full.approve_execution_profile(user.pw_name,settings)
        rule=self.plane.conn.execute('SELECT id FROM ai_policy_rules WHERE name=?',('ops-'+HOST_A,)).fetchone()[0]
        self.plane.conn.execute('UPDATE ai_policy_rules SET execution_json=?,row_version=row_version+1 WHERE id=?',
            (json.dumps({'default':user.pw_name,'accounts':[user.pw_name]}),rule));self.plane.commit_if_autonomous()
        public=Path(self.agent_a_tmp,'etc/frp/client-identity.pub').read_text(encoding='utf-8')
        auth=SimpleNamespace(machine_id=MACHINE_A,client={'mgmt_pubkey':public})
        report={'version':1,'profile':profile,'worker':'native-short-v1'}
        parked=[]
        def defer(plane,auth,limit,hold,execution=None):
            self.assertFalse(plane.conn.in_transaction)
            parked.append((limit,hold,execution));return True
        def enqueue():
            return self.plane.enqueue_uei_job(principal_id=self.principal['id'],
                endpoint_object_id=self.plane.get_object(HOST_A)['id'],client_id=MACHINE_A,
                capability='exec',arguments={'command':'true'})
        with patch.object(mgmt,'_require_response_key'), \
             patch.object(mgmt,'_with_response_mac',side_effect=lambda payload,auth:payload):
            claim=lambda **body:mgmt.server_claim_ai_jobs(self.plane,auth,dict(body,limit=1),defer_claim=defer)
            ready={'version':1,'state':'native_short_ready'}
            self.assertEqual(claim(execution=report),{'execution':ready,'jobs':[]})
            self.assertEqual(parked,[])
            self.assertIs(claim(execution=report,wait_ms=10000),mgmt.DEFERRED_CLAIM)
            limit,hold,execution=parked.pop()
            self.assertEqual((limit,hold),(1,10.0))
            resume=lambda expired=False:mgmt.resume_deferred_ai_claim(
                self.plane,auth,limit,expired,execution=execution)
            self.assertIsNone(resume())
            self.assertEqual(resume(True),(200,{'jobs':[],'execution':ready}))
            job=enqueue()
            code,payload=resume()
            self.assertEqual((code,payload['execution'],[row['id'] for row in payload['jobs']]),(200,ready,[job]))
            self.assertIn('execution',payload['jobs'][0])
            # A job that is already waiting is answered without parking.
            waiting=enqueue()
            self.assertEqual(claim(execution=report,wait_ms=10000)['jobs'][0]['id'],waiting)
            self.assertEqual(parked,[])
            # The older parked claim takes nothing once the approval changed or ended.
            for current in ({'version':1,'profile':full.approve_execution_profile(user.pw_name,settings),
                             'worker':'native-short-v1'},{'version':1,'profile':None}):
                claim(execution=report)
                queued=enqueue()
                self.plane.record_uei_executor(MACHINE_A,enrollment=execution['enrollment'],
                    profile=current['profile'],worker=current.get('worker'))
                self.assertEqual(resume(),(200,{'jobs':[],'execution':ready}))
                self.assertNotEqual(self.plane.get_ai_job(queued)['status'],'running')

    def test_uei_refusal_names_the_owner_steps_only_to_an_identity_of_this_host(self):
        """After an upgrade every command answered only "Account-bound execution not ready"."""
        import pwd
        import drlink_mcp_full_control as full
        host="'sudo drlink set managed-host %s' on the Server and approve an account for AI commands"%HOST_A
        rule="'sudo drlink set ai-access ops-%s execution host-default' on the Server"%HOST_A
        report=lambda profile:mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,
            execution={'version':1,'profile':profile,**({'worker':'native-job-v1'} if profile else {})})
        def refused(tool='exec',principal=None):
            result=self.bridge.call_tool(principal or self.principal,tool,
                dict(endpoint=HOST_A,command='true') if tool!='read_file' else dict(endpoint=HOST_A,path='/etc/hostname'))
            self.assertTrue(result['isError'])
            return self._text(result)
        report(None)
        for tool in ('exec','job_start','read_file'):
            with self.subTest(tool=tool):
                text=refused(tool)
                self.assertIn('Account-bound execution not ready',text)
                self.assertIn(host,text)
        self.assertIn(rule,refused())
        user=pwd.getpwuid(os.geteuid())
        report(full.approve_execution_profile(user.pw_name,{user.pw_name:{
            'administrative':True,'roots':[str(self.agent_a_root)],'cwd':str(self.agent_a_root)}}))
        text=refused()
        self.assertIn(rule,text)
        self.assertNotIn(host,text)
        self.plane.set_ai_principal('stranger',enabled=True)
        _verify(self.plane,'stranger')
        report(None)
        text=refused(principal=self.plane.get_principal('stranger'))
        self.assertNotIn('sudo',text)

    @unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid()==0,
                         'protected Agent state and native account drop require root fixture')
    def test_uei_real_file_dispatch_and_queued_authority_fence(self):
        import copy,pwd,hashlib
        import drlink_v24_runtime as runtime
        import drlink_mcp_full_control as full
        from unittest.mock import patch
        # Only disposable test directories are prepared for the selected UID.
        candidates=[u for u in pwd.getpwall() if 1000<=u.pw_uid<60000 and Path(u.pw_dir).is_dir()]
        if not candidates:
            self.skipTest('No existing nonprivileged local account with HOME')
        account=next((u for u in candidates if u.pw_name=='aella'),candidates[0])
        self.assertNotEqual(account.pw_uid,0)
        Path(self.agent_a_tmp).chmod(0o711)
        os.chown(self.agent_a_root,account.pw_uid,account.pw_gid)
        state=Path(self.agent_a_tmp,'etc/frp/client-state.json');state.chmod(0o600)
        profile=full.approve_execution_profile(account.pw_name,{account.pw_name:{
            'administrative':False,'roots':[str(self.agent_a_root)],'cwd':str(self.agent_a_root)}})
        runtime.persist_approved_agent_execution(self.agent_a_tmp,profile,expected_generation=None)
        # Public rule writer still has legacy schema; use the reviewed future
        # binding in this isolated DB, not an installed configuration.
        rule=self.plane.conn.execute('SELECT id FROM ai_policy_rules WHERE name=?',('ops-'+HOST_A,)).fetchone()[0]
        self.plane.conn.execute('UPDATE ai_policy_rules SET execution_json=?,row_version=row_version+1 WHERE id=?',
            (json.dumps({'mode':'host-default'}),rule));self.plane.commit_if_autonomous()
        endpoint=self.plane.get_object(HOST_A)['id']
        report={'version':1,'profile':profile,'worker':'file-v1'}
        self.assertEqual(mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report),
            {'execution':{'version':1,'state':'file_ready'},'jobs':[]})
        def queued(path):
            return self.plane.enqueue_uei_job(principal_id=self.principal['id'],endpoint_object_id=endpoint,
                client_id=MACHINE_A,capability='write_file',arguments={'path':str(path),'content':'fixture'})
        stale=queued(self.agent_a_root/'stale')
        mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution={'version':1,'profile':None})
        self.assertEqual(mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)['jobs'],[])
        self.assertEqual(self.plane.get_ai_job(stale)['status'],'expired')
        self.assertFalse((self.agent_a_root/'stale').exists())
        path=self.agent_a_root/'uei-owned'
        job_id=queued(path)
        claim=mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)['jobs'][0]
        self.assertEqual(claim['id'],job_id)
        self.assertEqual(claim['execution']['account'],account.pw_name)
        self.assertEqual(mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)['jobs'],[])
        with self.assertRaisesRegex(Exception,'exact enrolled attempt'):
            self.plane.complete_ai_job(job_id,MACHINE_A,{},claim_token=claim['claim_token'],attempt_id=claim['attempt_id'])
        with self.assertRaisesRegex(Exception,'exact enrolled attempt'):
            mgmt.complete_ai_job_on_server(root=self.agent_a_tmp,job_id=job_id,result={},claim_token=claim['claim_token'])
        loop=AgentLoop(agent_root=self.agent_a_tmp)
        forged=copy.deepcopy(claim);forged['arguments']['path']=str(self.agent_a_root/'forged')
        with self.assertRaisesRegex(Exception,'argument binding'):
            loop._execute_account_bound_operation(forged)
        self.assertFalse((self.agent_a_root/'forged').exists())
        result=loop._execute_account_bound_operation(claim)
        self.assertEqual(result['bytes'],7)
        self.assertEqual(path.stat().st_uid,account.pw_uid)
        mgmt.complete_ai_job_on_server(root=self.agent_a_tmp,job_id=job_id,result=result,
            claim_token=claim['claim_token'],attempt_id=claim['attempt_id'])
        self.assertEqual(self.plane.get_ai_job(job_id)['status'],'done')
        self.assertEqual(path.read_text(),'fixture')
        revoked_path=self.agent_a_root/'revoked-after-claim'
        revoked=queued(revoked_path)
        late=mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)['jobs'][0]
        self.assertEqual(late['id'],revoked)
        runtime.persist_approved_agent_execution(self.agent_a_tmp,None,expected_generation=profile['generation'])
        with self.assertRaisesRegex(Exception,'target or approval changed'):
            loop._execute_account_bound_operation(late)
        self.assertFalse(revoked_path.exists())
        mgmt.complete_ai_job_on_server(root=self.agent_a_tmp,job_id=revoked,result={'result':'DENY'},
            claim_token=late['claim_token'],attempt_id=late['attempt_id'])
        profile=full.approve_execution_profile(account.pw_name,{account.pw_name:{
            'administrative':False,'roots':[str(self.agent_a_root)],'cwd':str(self.agent_a_root)}})
        runtime.persist_approved_agent_execution(self.agent_a_tmp,profile,expected_generation=runtime.load_agent_execution_record(self.agent_a_tmp)["generation"])
        report={'version':1,'profile':profile,'worker':'file-v1'}
        mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)
        changed_rule=queued(self.agent_a_root/'changed-rule')
        self.plane.conn.execute('UPDATE ai_policy_rules SET row_version=row_version+1 WHERE id=?',(rule,))
        self.plane.commit_if_autonomous()
        self.assertEqual(mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)['jobs'],[])
        self.assertEqual(self.plane.get_ai_job(changed_rule)['status'],'expired')
        self.assertFalse((self.agent_a_root/'changed-rule').exists())
        with self.assertRaisesRegex(Exception,'authority expired'):
            full.execute_account_file_action(full.approved_execution_account(profile),'write_file',
                {'path':str(self.agent_a_root/'expired-launch'),'content':'never'},
                [str(self.agent_a_root)+'/**'],authority_deadline=time.monotonic()-1)
        self.assertFalse((self.agent_a_root/'expired-launch').exists())
        # Exercise the real MCP Bridge -> signed AgentLoop -> same queue ->
        # selected-account worker -> result spool route. No local exec seam.
        stop=self._start_mgmt_worker(self.agent_a_tmp)
        with patch('drlink_ai_agent.execute_local',side_effect=AssertionError('legacy path')) as legacy:
            # The Python File worker invokes its own selected-account process.
            # A patch of the parent cannot replace it or confer UID authority.
            result=self._call('read_file',path=str(path))
            self.assertFalse(result.get('isError'),result)
            result=self._call('write_file',path=str(self.agent_a_root/'bridge-owned'),content='from-bridge')
            self.assertFalse(result.get('isError'),result)
            self.assertEqual((self.agent_a_root/'bridge-owned').stat().st_uid,account.pw_uid)
            self.assertFalse(self._call('list_processes').get('isError'))
            self.assertFalse(self._call('download_file',path=str(path)).get('isError'))
            info=self._call('get_system_info')
            self.assertFalse(info.get('isError'),info)
            self.assertIn(os.uname().nodename,self._text(info))
            host=self._call('get_host')
            self.assertFalse(host.get('isError'),host)
            self.assertIn(account.pw_name,self._text(host))
            # An Agent package holds no drlink-mcp-server binary.
            with patch.object(full,'LIBRARY',Path(self.agent_b_tmp)):
                read=self._call('read_file',path=str(path))
                self.assertFalse(read.get('isError'),read)
                self.assertIn(base64.b64encode(path.read_bytes()).decode(),self._text(read))
                self.assertFalse(self._call('list_processes').get('isError'))
                self.assertTrue(self._call('read_file',path='/etc/hostname').get('isError'))
            self.assertFalse(self._call('upload_file',path=str(self.agent_a_root/'uploaded'),content='upload').get('isError'))
            self.assertFalse(self._call('delete_file',path=str(self.agent_a_root/'uploaded')).get('isError'))
            self.assertFalse((self.agent_a_root/'uploaded').exists())
            self.assertTrue(self._call('exec',command='true').get('isError'))
            self.assertTrue(self._call('write_file',path=str(self.agent_b_root/'denied'),content='no').get('isError'))
            legacy.assert_not_called()
        self.assertFalse((self.agent_b_root/'denied').exists())
        if not Path('/run/systemd/system').is_dir():
            self.skipTest('native systemd command qualification unavailable')
        stop.set();self._threads[-1].join(timeout=10)
        self.assertFalse(self._threads[-1].is_alive())
        from drlink_agent_jobs import JobSupervisor
        supervisor=JobSupervisor(str(Path(self.agent_a_tmp)/'uei-jobs'))
        worker_stop=None
        try:
            self.assertTrue(supervisor.native_short_ready())
            ready=mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution={
                'version':1,'profile':profile,'worker':'native-short-v1'})
            self.assertEqual(ready,{'execution':{'version':1,'state':'native_short_ready'},'jobs':[]})
            worker_stop=self._start_mgmt_worker(self.agent_a_tmp,job_supervisor=supervisor)
            with patch('drlink_ai_agent.execute_local',side_effect=AssertionError('legacy path')) as legacy:
                command='printf "%s:%s" "$HOME" "$(id -u)"; git init -q fixture-repo && printf fixture > command-owned; exit 7'
                result=self._call('exec',command=command)
                self.assertFalse(result.get('isError'),result)
                payload=json.loads(self._text(result))
                self.assertEqual(payload['exit_status'],7)
                self.assertEqual(payload['stdout'],account.pw_dir+':'+str(account.pw_uid))
                self.assertEqual((self.agent_a_root/'command-owned').stat().st_uid,account.pw_uid)
                self.assertEqual((self.agent_a_root/'fixture-repo'/'.git').stat().st_uid,account.pw_uid)
                self.assertTrue(self._call('exec',command='true',cwd=str(self.agent_b_root)).get('isError'))
                self.assertTrue(self._call('exec',command='true',run_as='root').get('isError'))
                self.assertTrue(self._call('job_start',command='true').get('isError'))
                errors=[]
                def change_server_rule():
                    try:
                        until=time.monotonic()+12
                        while not (self.agent_a_root/'remote-revoke-started').exists() and time.monotonic()<until:time.sleep(.05)
                        if not (self.agent_a_root/'remote-revoke-started').exists():raise AssertionError('command never started')
                        self.plane.conn.execute('UPDATE ai_policy_rules SET row_version=row_version+1 WHERE id=?',(rule,))
                        self.plane.commit_if_autonomous()
                    except Exception as exc:errors.append(exc)
                remote_revoker=threading.Thread(target=change_server_rule);remote_revoker.start()
                try:
                    result=self._call('exec',command='printf started > remote-revoke-started; sleep 20; printf unexpected > remote-after-revoke')
                finally:remote_revoker.join(timeout=15)
                self.assertFalse(remote_revoker.is_alive());self.assertEqual(errors,[])
                self.assertTrue(result.get('isError'),result)
                self.assertEqual(json.loads(self._text(result))['result'],'DENY')
                self.assertFalse((self.agent_a_root/'remote-after-revoke').exists())
                self.assertTrue(any(row[0] for row in self.plane.conn.execute('SELECT uei_lease_revoked FROM ai_jobs WHERE capability=?',('exec',))))
                errors=[]
                command_returned=threading.Event()
                started_at=time.monotonic()
                observed_start=[]
                def withdraw():
                    try:
                        # Wait for real execution, not an arbitrary queue/setup
                        # latency target. The original 30s job deadline stays
                        # unchanged; a denial without execution must still fail.
                        until=started_at+30
                        marker=self.agent_a_root/'command-started'
                        while not marker.exists():
                            if time.monotonic()>=until or command_returned.wait(.05):
                                if not marker.exists():raise AssertionError('command never started')
                        observed_start.append(time.monotonic()-started_at)
                        runtime.persist_approved_agent_execution(self.agent_a_tmp,None,expected_generation=profile['generation'])
                    except Exception as exc:errors.append(exc)
                revoker=threading.Thread(target=withdraw);revoker.start()
                try:
                    result=self._call('exec',command='printf started > command-started; sleep 20; printf unexpected > after-revoke')
                finally:
                    command_returned.set();revoker.join(timeout=6)
                self.assertFalse(revoker.is_alive())
                self.assertEqual(errors,[],{'response':result,'elapsed':time.monotonic()-started_at,
                    'jobs':[dict(row) for row in self.plane.conn.execute('SELECT status, claimed_at, deadline_at, uei_lease_sequence, uei_lease_revoked FROM ai_jobs WHERE capability=?',('exec',))],
                    'native':[(m['state'],m.get('reason')) for m in supervisor._all_meta()]})
                self.assertTrue(observed_start)
                print('UEI local withdrawal: marker observed after %.3fs'%observed_start[0],flush=True)
                self.assertTrue(result.get('isError'),result)
                self.assertEqual(json.loads(self._text(result))['result'],'DENY')
                self.assertFalse((self.agent_a_root/'after-revoke').exists())
                legacy.assert_not_called()
        finally:
            if worker_stop is not None:
                worker_stop.set();self._threads[-1].join(timeout=10)
            supervisor.shutdown_children()

    @unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid()==0,
                         'native signed transport fixture requires Linux root')
    def test_uei_actual_management_disconnect_and_reconnect_no_replay(self):
        import pwd
        import drlink_v24_runtime as runtime
        import drlink_mcp_full_control as full
        from drlink_agent_jobs import JobSupervisor
        if not Path('/run/systemd/system').is_dir():
            self.skipTest('native systemd unavailable')
        users=[u for u in pwd.getpwall() if 1000<=u.pw_uid<60000 and Path(u.pw_dir).is_dir()]
        if not users:self.skipTest('existing non-root local account unavailable')
        user=next((u for u in users if u.pw_name=='aella'),users[0])
        Path(self.agent_a_tmp).chmod(0o711)
        os.chown(self.agent_a_root,user.pw_uid,user.pw_gid)
        Path(self.agent_a_tmp,'etc/frp/client-state.json').chmod(0o600)
        profile=full.approve_execution_profile(user.pw_name,{user.pw_name:{
            'administrative':False,'roots':[str(self.agent_a_root)],'cwd':str(self.agent_a_root)}})
        runtime.persist_approved_agent_execution(self.agent_a_tmp,profile,expected_generation=None)
        rule=self.plane.conn.execute('SELECT id FROM ai_policy_rules WHERE name=?',('ops-'+HOST_A,)).fetchone()[0]
        self.plane.conn.execute('UPDATE ai_policy_rules SET execution_json=?,row_version=row_version+1 WHERE id=?',
            (json.dumps({'mode':'host-default'}),rule));self.plane.commit_if_autonomous()
        report={'version':1,'profile':profile,'worker':'native-short-v1'}
        self.assertEqual(mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report),
            {'execution':{'version':1,'state':'native_short_ready'},'jobs':[]})
        supervisor=JobSupervisor(str(Path(self.agent_a_tmp)/'transport-jobs'))
        stop=None
        def wait_for(predicate,seconds,message):
            until=time.monotonic()+seconds
            while time.monotonic()<until:
                if predicate():return
                time.sleep(.05)
            self.fail(message)
        try:
            job_id=self.plane.enqueue_uei_job(principal_id=self.principal['id'],
                endpoint_object_id=self.plane.get_object(HOST_A)['id'],client_id=MACHINE_A,
                capability='exec',arguments={'command':'printf run >> transport-started; sleep 20; printf unexpected > transport-after'})
            stop=self._start_mgmt_worker(self.agent_a_tmp,job_supervisor=supervisor)
            marker=self.agent_a_root/'transport-started'
            wait_for(marker.exists,15,'native command did not actually start')
            row=self.plane.conn.execute('SELECT attempt_id,uei_lease_sequence FROM ai_jobs WHERE id=?',(job_id,)).fetchone()
            self.assertTrue(row['attempt_id']);self.assertGreaterEqual(row['uei_lease_sequence'],1)
            attempt=row['attempt_id']
            disconnected=time.monotonic()
            # Close the actual disposable TCP listener, not the renewal method.
            # Signed HTTP transport will fail; no mocked success/denial receipt.
            mgmt.stop_mgmt_server(self.mgmt_httpd)
            def stopped():
                try:return supervisor._load(job_id)['state'] not in ('STARTING','RUNNING')
                except Exception:return False
            wait_for(stopped,10,'native workload survived management connection loss')
            elapsed=time.monotonic()-disconnected
            receipt=supervisor.poll(job_id,self.principal['id'])
            self.assertEqual((receipt['state'],receipt['reason']),('STOPPED','authority_revoked'))
            self.assertFalse((self.agent_a_root/'transport-after').exists())
            self.assertEqual(marker.read_text(),'run')
            self.assertLess(elapsed,10)
            # Reopen management transport on a new disposable listener. A
            # reconnect may recover delivery, never renew or replay this attempt.
            self.mgmt_httpd,self.mgmt_url,_=mgmt.start_mgmt_server(self.plane,verifier=self.verifier)
            os.environ['DRLINK_MGMT_URL']=self.mgmt_url
            self.assertEqual(mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=report)['jobs'],[])
            time.sleep(2.2)
            self.assertEqual(marker.read_text(),'run')
            self.assertEqual(supervisor._load(job_id)['state'],'STOPPED')
            row=self.plane.conn.execute('SELECT attempt_id,status FROM ai_jobs WHERE id=?',(job_id,)).fetchone()
            self.assertEqual(row['attempt_id'],attempt)
            self.assertNotEqual(row['status'],'queued')
            print('UEI actual TCP disconnect: stopped in %.3fs; reconnect did not replay'%elapsed,flush=True)
        finally:
            if stop is not None:
                stop.set();self._threads[-1].join(timeout=20)
            supervisor.shutdown_children()

    @unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid()==0,
                         'native renewable signed fixture requires Linux root')
    def test_uei_signed_renewable_attempt_survives_short_ceiling(self):
        import pwd,subprocess,uuid
        import drlink_v24_runtime as runtime
        import drlink_mcp_full_control as full
        if not Path('/run/systemd/system').is_dir():
            self.skipTest('native systemd unavailable')
        users=[u for u in pwd.getpwall() if 1000<=u.pw_uid<60000 and Path(u.pw_dir).is_dir()]
        if not users:self.skipTest('existing non-root local account unavailable')
        user=next((u for u in users if u.pw_name=='aella'),users[0])
        Path(self.agent_a_tmp).chmod(0o711)
        os.chown(self.agent_a_root,user.pw_uid,user.pw_gid)
        Path(self.agent_a_tmp,'etc/frp/client-state.json').chmod(0o600)
        profile=full.approve_execution_profile(user.pw_name,{user.pw_name:{
            'administrative':False,'roots':[str(self.agent_a_root)],'cwd':str(self.agent_a_root)}})
        runtime.persist_approved_agent_execution(self.agent_a_tmp,profile,expected_generation=None)
        rule=self.plane.conn.execute('SELECT id FROM ai_policy_rules WHERE name=?',('ops-'+HOST_A,)).fetchone()[0]
        self.plane.conn.execute('UPDATE ai_policy_rules SET execution_json=?,row_version=row_version+1 WHERE id=?',
            (json.dumps({'mode':'host-default'}),rule));self.plane.commit_if_autonomous()
        endpoint=self.plane.get_object(HOST_A)['id']
        def enqueue(args):
            return self.plane.enqueue_uei_job(principal_id=self.principal['id'],
                endpoint_object_id=endpoint,client_id=MACHINE_A,capability='exec',arguments=args)
        short={'version':1,'profile':profile,'worker':'native-short-v1'}
        mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp,execution=short)
        with self.assertRaisesRegex(Exception,'not ready'):
            enqueue({'command':'true','execution_timeout':50})
        owner='drlink-uei-signed-fixture-'+uuid.uuid4().hex+'.service'
        root=Path(self.agent_a_tmp)/'signed-jobs'
        script="""import sys
sys.path.insert(0,sys.argv[1])
from drlink_agent_jobs import JobSupervisor,SystemdOwnerWatchdog
from drlink_ai_agent import AgentLoop
from pathlib import Path
import os
base,owner,server,root=sys.argv[2:]
os.environ['DRLINK_MGMT_URL']=server
sup=JobSupervisor(root)
sup.recover()
sup.attach_owner_watchdog(SystemdOwnerWatchdog(owner))
AgentLoop(agent_root=base,job_supervisor=sup,wait_ms=0).run()
"""
        child=None
        def wait_for(predicate,seconds,message):
            until=time.monotonic()+seconds
            while time.monotonic()<until:
                if predicate():return
                time.sleep(.1)
            self.fail(message)
        try:
            subprocess.run(['/usr/bin/systemd-run','--quiet','--no-block','--unit='+owner,
                '--property=Type=notify','--property=NotifyAccess=main','--property=WatchdogSec=6s',
                '--property=TimeoutStartSec=30s','--property=TimeoutStopSec=2s','--property=LimitCORE=0',
                '--property=Restart=no',sys.executable,'-c',script,str(ROOT/'lib'),self.agent_a_tmp,
                owner,self.mgmt_url,str(root)],check=True,capture_output=True,timeout=5)
            wait_for(lambda:self.plane.conn.execute('SELECT ai_execution_worker FROM clients WHERE id=?',
                (MACHINE_A,)).fetchone()[0]=='native-job-v1',12,'verified owner did not negotiate renewable worker')
            # Ordinary exec cannot select an internal long-job duration or
            # forge the signed continuation arguments.
            self.assertTrue(self._call('exec',command='true',execution_timeout=50).get('isError'))
            self.assertTrue(self._call('exec',job_action='job_stop',parent_job_id='forged').get('isError'))
            def call(name,**args):
                result=self.bridge.call_tool(self.principal,name,args)
                self.assertFalse(result.get('isError'),result)
                return json.loads(self._text(result))
            public_job=call('job_start',endpoint=HOST_A,
                command='printf ready; IFS= read -r line; printf "%s" "$line" > received; printf "|%s" "$line"; sleep 25; printf unexpected > after-stop',
                execution_timeout=45)
            self.assertEqual(public_job['state'],'STARTING')
            public_id=public_job['job_id']
            original=self.bridge._owned_managed_job(self.principal,public_id)
            self.assertIsNotNone(original)
            def live_ready():
                path=root/original['id']/'meta.json'
                if not path.exists():return False
                meta=json.loads(path.read_text())
                return meta['state']=='RUNNING' and self.plane.get_ai_job(original['id'])['uei_lease_sequence']>0
            wait_for(live_ready,12,'public job did not start')
            first=call('job_poll',job_id=public_id,wait_ms=1000)
            self.assertEqual(first['state'],'RUNNING')
            self.assertEqual(base64.b64decode(first['stdout']['data_b64']),b'ready')
            self.assertTrue(self.bridge.call_tool(self.principal,'job_input',{
                'job_id':public_id,'data_b64':'!','eof':False}).get('isError'))
            self.assertTrue(self.bridge.call_tool(self.principal,'job_poll',{
                'job_id':public_id,'run_as':'root'}).get('isError'))
            sent=call('job_input',job_id=public_id,data_b64=base64.b64encode(b'hello\n').decode(),eof=True)
            self.assertFalse(sent['stdin_open'])
            wait_for(lambda:(self.agent_a_root/'received').exists(),6,'stdin was not delivered')
            self.assertEqual((self.agent_a_root/'received').read_text(),'hello')
            second=call('job_poll',job_id=public_id,stdout_cursor=first['stdout']['next_cursor'],wait_ms=1000)
            self.assertEqual(base64.b64decode(second['stdout']['data_b64']),b'|hello')
            stopped=call('job_stop',job_id=public_id)
            self.assertEqual(stopped['state'],'STOPPED')
            wait_for(lambda:self.plane.get_ai_job(original['id'])['status']=='done',8,'parent completion unavailable')
            final_receipt=call('job_poll',job_id=public_id)
            self.assertEqual(final_receipt['state'],'STOPPED')
            self.assertFalse((self.agent_a_root/'after-stop').exists())
            self.assertTrue(self.bridge.call_tool(self.principal,'job_input',{
                'job_id':public_id,'data_b64':'','eof':True}).get('isError'))
            print('UEI public async start/poll/input/stop: original attempt and cursor PASS',flush=True)
            job_id=enqueue({'command':'printf run >> signed-long-start; sleep 38; printf unexpected > signed-long-after',
                            'execution_timeout':50})
            marker=self.agent_a_root/'signed-long-start'
            wait_for(marker.exists,12,'signed renewable command never started')
            started=time.monotonic()
            meta=json.loads((root/job_id/'meta.json').read_text())
            child='drlink-uei-job-'+meta['native']['nonce']+'.service'
            def unit_properties():
                result=subprocess.run(['/usr/bin/systemctl','show',child,'--no-pager',
                    '-p','RuntimeMaxUSec,InvocationID,ActiveState'],check=True,capture_output=True,text=True,timeout=3)
                return dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
            initial=unit_properties()
            self.assertEqual(initial['ActiveState'],'active')
            self.assertTrue(meta['native']['renewable'])
            self.assertTrue(initial['RuntimeMaxUSec']!='infinity')
            other=enqueue({'command':'printf concurrent'})
            wait_for(lambda:self.plane.get_ai_job(other)['status']=='done',12,'second claim stalled behind long attempt')
            self.assertEqual(self.plane.get_ai_job(other)['result']['stdout'],'concurrent')
            remaining=31-(time.monotonic()-started)
            if remaining>0:time.sleep(remaining)
            final=unit_properties()
            self.assertEqual(final,initial)
            row=self.plane.get_ai_job(job_id)
            self.assertEqual(row['status'],'running')
            self.assertGreater(row['uei_lease_sequence'],10)
            self.assertEqual(marker.read_text(),'run')
            self.plane.conn.execute('UPDATE ai_policy_rules SET row_version=row_version+1 WHERE id=?',(rule,))
            self.plane.commit_if_autonomous()
            wait_for(lambda:self.plane.get_ai_job(job_id)['status']=='done',10,'renewable attempt did not stop')
            row=self.plane.get_ai_job(job_id)
            self.assertEqual(row['result']['result'],'DENY')
            self.assertEqual(row['uei_lease_revoked'],1)
            self.assertFalse((self.agent_a_root/'signed-long-after').exists())
            self.assertEqual(marker.read_text(),'run')
            print('UEI signed long attempt: %.3fs; sequence=%d; unchanged fixed cap %s; concurrent claim PASS'
                %(time.monotonic()-started,row['uei_lease_sequence'],initial['RuntimeMaxUSec']),flush=True)
        finally:
            # Only the unique disposable fixture and its recorded child.
            for unit in (child,owner):
                if unit:
                    subprocess.run(['/usr/bin/systemctl','stop',unit],capture_output=True,timeout=5)
                    subprocess.run(['/usr/bin/systemctl','reset-failed',unit],capture_output=True,timeout=5)

    def test_host_isolation_claim(self):
        job_id = self.plane.enqueue_ai_job(
            principal_id=None,
            endpoint_object_id="ep-a",
            client_id=MACHINE_A,
            capability="read_file",
            arguments={"path": str(self.agent_a_root / "AGENT_MARKER")},
            patterns=[str(self.agent_a_root) + "/**"],
            timeout=5,
        )
        claimed_b = mgmt.claim_ai_jobs_on_server(root=self.agent_b_tmp, limit=4)
        self.assertEqual(claimed_b.get("jobs"), [])
        claimed_a = mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp, limit=4)
        ids = [j["id"] for j in claimed_a.get("jobs") or []]
        self.assertIn(job_id, ids)

    def test_worker_restart_resumes_on_same_identity(self):
        stop = self._start_mgmt_worker(self.agent_a_tmp)
        stop.set()
        time.sleep(0.2)
        self._start_mgmt_worker(self.agent_a_tmp)
        text = self._text(
            self._call("read_file", path=str(self.agent_a_root / "AGENT_MARKER"))
        )
        content = base64.b64decode(json.loads(text)["content_b64"]).decode("utf-8")
        self.assertEqual(content, "AGENT_A\n")

    def test_bridge_does_not_create_local_agent_loops(self):
        self._start_mgmt_worker(self.agent_a_tmp)
        self.assertEqual(self.bridge._agents, {})
        again = MCPBridge(root=self.server_tmp, plane=self.plane, auto_agents=False)
        self.assertEqual(again._agents, {})
        self.assertFalse(again.auto_agents)
        again.close()

    def test_revoked_host_cannot_claim(self):
        self.plane.remove_client(MACHINE_A, revoke_only=True)
        with self.assertRaises(Exception):
            mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp, limit=1)

    def test_same_name_replacement_cannot_claim_old_jobs(self):
        job_id = self.plane.enqueue_ai_job(
            principal_id=None,
            endpoint_object_id="ep-a",
            client_id=MACHINE_A,
            capability="get_system_info",
            arguments={},
            patterns=[],
            timeout=5,
        )
        self.plane.remove_client(MACHINE_A)
        replacement = "cccccccccccccccccccccccccccccccc"
        pub, mac = _enroll_agent(
            self.agent_a_tmp, replacement, HOST_A, replace_keys=True
        )
        self.plane.upsert_client(replacement, label=HOST_A, hostname=HOST_A)
        self.verifier.enroll(replacement, pub, mac_key=mac, hostname=HOST_A)
        claimed = mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp, limit=8)
        ids = [j["id"] for j in claimed.get("jobs") or []]
        self.assertNotIn(job_id, ids)

    def test_path_scope_enforced_on_agent(self):
        self._start_mgmt_worker(self.agent_a_tmp)
        outside = Path(self.agent_a_tmp) / "outside-scope.txt"
        outside.write_text("secret\n", encoding="utf-8")
        text = self._text(self._call("read_file", path=str(outside)))
        self.assertIn("DENY", text)
        self.assertNotIn("secret", text)

    def test_the_agent_itself_refuses_a_path_outside_its_scope(self):
        """The Server refuses first, so only a direct call shows that the second check is there."""
        import drlink_ai_agent as agent
        from unittest.mock import patch
        outside = Path(self.agent_a_tmp) / "outside-scope.txt"
        outside.write_text("secret\n", encoding="utf-8")
        patterns = [str(self.agent_a_root) + "/**"]
        variants = {"python": None}
        if agent.open_native_file_ops() is not None:
            variants["native"] = agent.open_native_file_ops()
        for name, operations in variants.items():
            with patch.object(agent, "open_native_file_ops", return_value=operations):
                for capability in ("read_file", "download_file", "write_file", "upload_file", "delete_file"):
                    arguments = {"path": str(outside), "content": "changed"}
                    with self.subTest(variant=name, capability=capability), self.assertRaises(agent.ControlPlaneError):
                        agent.execute_local(capability, arguments, patterns=patterns, timeout=None)
                    self.assertEqual(outside.read_text(encoding="utf-8"), "secret\n")
                inside = agent.execute_local("read_file", {"path": str(self.agent_a_root / "hostname")},
                                             patterns=patterns, timeout=None)
                self.assertGreater(inside["bytes"], 0)

    def test_command_execution_reports_agent_marker(self):
        self._start_mgmt_worker(self.agent_a_tmp)
        text = self._text(
            self._call(
                "exec",
                command="cat %s" % (self.agent_a_root / "hostname"),
            )
        )
        self.assertIn("host-A", text)
        self.assertNotIn("SERVER_ONLY", text)

    def test_signed_mgmt_ai_exec_large_result_delivers_bounded_output(self):
        # F014: unlike bearer /agent/v1 unit tests, this exercises the
        # production AgentLoop's signed /v1/ai-jobs/claim and /complete API.
        # Still isolated from nginx/public AWS reachability.
        from drlink_ai_agent import MAX_STDOUT_BYTES

        self._start_mgmt_worker(self.agent_a_tmp)
        for count in (65536, 1048576):
            with self.subTest(output_bytes=count):
                text = self._text(self._call(
                    "exec",
                    command="python3 -c 'import sys; sys.stdout.write(chr(89)*%s)'" % count,
                ))
                payload = json.loads(text)
                self.assertEqual(payload.get("result"), "ALLOW", text[:500])
                self.assertEqual(
                    payload.get("stdout_truncated"),
                    count > MAX_STDOUT_BYTES,
                )
                self.assertEqual(
                    len(str(payload.get("stdout") or "").encode("utf-8")),
                    min(count, MAX_STDOUT_BYTES),
                )

    def test_linux_service_unit_ships_with_product(self):
        unit = ROOT / "client" / "drlink-ai-agent.service"
        self.assertTrue(unit.is_file())
        text = unit.read_text(encoding="utf-8")
        self.assertIn("ExecStart=/usr/bin/python3 /usr/local/lib/drlink/drlink_ai_agent.py", text)
        self.assertIn("Restart=always", text)
        self.assertIn("Type=notify", text)
        self.assertIn("NotifyAccess=main", text)
        self.assertIn("WatchdogSec=6s", text)
        self.assertNotIn("Environment=", text)
        install = (ROOT / "install-client.sh").read_text(encoding="utf-8")
        self.assertIn("drlink-ai-agent.service", install)
        uninstall = (ROOT / "uninstall-client.sh").read_text(encoding="utf-8")
        self.assertIn("drlink-ai-agent.service", uninstall)
        # macOS has no durable AI executor in v2.4, but it does ship the
        # independent lifecycle worker required for Agent connectivity truth.
        self.assertIn("macOS intentionally has no durable AI executor in v2.4", install)
        self.assertIn("frp_macos_lifecycle_install", install)


if __name__ == "__main__":
    unittest.main()

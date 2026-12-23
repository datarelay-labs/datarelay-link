#!/usr/bin/env python3
"""Installed FQDN web publication: defects found on a real Server and Agent.

Local sockets, temporary files and mocks only. The installed journeys
themselves are qualified on test hosts, not here.
"""
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"lib"))
import drlink_mcp_tls as tls
import frp_ctl_grammar as grammar
import frp_frontend as frontend


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ProbeAmongVisitors(unittest.TestCase):
    """A published name is public, so real clients arrive during the proof."""

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.listeners={}
        for name in ("one","two"):
            path=os.path.join(self.tmp.name,name)
            listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            listener.bind(path)
            listener.listen(8)
            self.addCleanup(listener.close)
            self.listeners[name]=(listener,path,None)
        self.probe=object.__new__(tls.NativeWebRouteProof)
        self.probe.peer=SimpleNamespace(listeners=self.listeners,uid=os.geteuid(),
            directory=self.tmp.name,_route_listener_current=lambda *a:True)
        config=Path(self.tmp.name)/"frontend.conf"
        config.write_bytes(b"generation")
        import hashlib
        from drlink_frpc_supervisor import process_start
        self.workers={(os.getpid(),process_start(os.getpid()))}
        self.probe.generation=SimpleNamespace(base=Path(self.tmp.name),path=config,
            _admission_workers=lambda:self.workers)
        self.expected={"web_review":{"server_epoch":"e"},
                       "config_sha256":hashlib.sha256(b"generation").hexdigest()}

    def connect(self,name,data):
        conn=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.addCleanup(conn.close)
        conn.connect(self.listeners[name][1])
        conn.sendall(data)
        return conn

    def accept(self,name,mark):
        with mock.patch.object(frontend,"native_ingress_socket_path",
                               side_effect=lambda d,r,**k:os.path.join(d,r["publication_id"])):
            conn=self.probe._accept({"publication_id":name},self.workers,self.expected,mark)
        self.addCleanup(conn.close)
        return conn

    def test_visitors_are_set_aside_unread_and_the_probe_is_found(self):
        self.connect("two",b"GET /other HTTP/1.1\r\nHost: x\r\n\r\n")
        self.connect("one",b"GET /visitor HTTP/1.1\r\nHost: x\r\n\r\n")
        self.connect("one",b"GET /probe/1 HTTP/1.1\r\nHost: x\r\n\r\n")
        conn=self.accept("one",b"/probe/1")
        self.assertTrue(conn.recv(100).startswith(b"GET /probe/1 "))
        kept={rid:c.recv(100).split(b" ")[1] for rid,c in self.probe.visitors}
        self.assertEqual(kept,{"two":b"/other","one":b"/visitor"})
        for _,held in self.probe.visitors:
            held.close()

    def test_passthrough_probe_is_told_apart_by_its_own_client_hello(self):
        hello,other=b"\x16\x03\x01"+b"a"*200,b"\x16\x03\x01"+b"b"*200
        self.connect("one",b"PROXY TCP4 192.0.2.1 192.0.2.2 1 443\r\n"+other)
        self.connect("one",b"PROXY TCP4 192.0.2.1 192.0.2.2 2 443\r\n"+hello)
        conn=self.accept("one",hello)
        self.assertIn(b" 2 443\r\n",conn.recv(60))
        self.assertEqual(len(self.probe.visitors),1)
        self.probe.visitors[0][1].close()

    def test_probe_at_another_listener_or_nowhere_is_refused(self):
        self.connect("two",b"GET /probe/2 HTTP/1.1\r\n\r\n")
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            self.accept("one",b"/probe/2")
        self.connect("one",b"GET /visitor HTTP/1.1\r\n\r\n")
        with mock.patch.object(self.probe,"_budget",return_value=0.3), \
             self.assertRaisesRegex(ValueError,"missing"):
            self.accept("one",b"/probe/3")
        self.probe.visitors[0][1].close()

    def test_only_the_refused_payload_counts_as_a_leak(self):
        self.connect("one",b"GET /visitor HTTP/1.1\r\n\r\n")
        self.assertFalse(self.probe._leaked(b"/refused/1"))
        self.assertEqual(len(self.probe.visitors),1)
        self.connect("two",b"GET /refused/1 HTTP/1.1\r\n\r\n")
        self.assertTrue(self.probe._leaked(b"/refused/1"))
        self.probe.visitors[0][1].close()

    def test_visitors_are_bounded_and_closed_when_the_proof_fails(self):
        clients=[self.connect("one",b"GET /v HTTP/1.1\r\n\r\n") for _ in range(3)]
        self.probe.VISITORS=2
        def observe(expected,*,deadline):
            self.assertFalse(self.probe._leaked(b"/refused"))
            self.assertEqual(len(self.probe.visitors),2)
            return False
        with mock.patch.object(self.probe,"_observe",side_effect=observe):
            self.assertFalse(self.probe.observe({}))
        for client in clients:
            client.settimeout(2)
            with self.subTest(client=client.fileno()):
                try:
                    self.assertEqual(client.recv(1),b"")
                except ConnectionResetError:
                    self.assertIsNone(client.gettimeout() and None)
        with mock.patch.object(self.probe,"_observe",return_value=True):
            self.assertTrue(self.probe.observe({}))
        self.assertEqual(self.probe.peer.visitors,[])


class SchedulerServesVisitors(unittest.TestCase):
    def test_waiting_connections_pass_the_same_check_before_new_ones(self):
        plugin=load("drlink_installed_publication_plugin","server/frp-access-plugin.py")
        with tempfile.TemporaryDirectory() as tmp:
            path=os.path.join(tmp,"scheduler.sock")
            supervisor=object.__new__(plugin.PrivateWebRelaySupervisor)
            supervisor._plane=mock.Mock(root=tmp)
            supervisor._ingress=None
            supervisor._direct_ingress={}
            route={"publication_id":"pub","proxy_name":"proxy"}
            peer=mock.Mock(spec=frontend.NativeWebIngressFrontendPeer)
            peer.generation=mock.Mock(base=Path(tmp).resolve())
            peer.current.return_value=True
            peer._route_listener_current.return_value=True
            served=threading.Event()
            def relay(*args,**kwargs):
                conn,receipt=kwargs["accepted"]
                self.assertEqual(receipt,("checked",))
                conn.sendall(b"served")
                served.set()
            supervisor.relay_frontend_ingress=mock.Mock(side_effect=relay)
            good,held=socket.socketpair()
            foreign,refused=socket.socketpair()
            unknown,orphan=socket.socketpair()
            peer.receipt.side_effect=lambda conn,r:(("checked",) if conn is held else self.refuse())
            peer.visitors=[("pub",held),("pub",refused),("gone",orphan)]
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener, good, foreign, unknown:
                listener.bind(path)
                listener.listen(4)
                peer.listeners={"pub":(listener,path,(1,2,3,4))}
                scheduler=plugin.SharedRelayIngressScheduler(supervisor,peer,
                    {"pub":{"lease_id":"lease","route":route,"mode":"HTTP"}},capacity=2)
                scheduler.start()
                try:
                    self.assertTrue(served.wait(5))
                    for client,answer in ((good,b"served"),(foreign,b""),(unknown,b"")):
                        client.settimeout(5)
                        self.assertEqual(client.recv(16),answer)
                    self.assertEqual(supervisor.relay_frontend_ingress.call_count,1)
                    self.assertEqual(peer.visitors,())
                finally:
                    scheduler.retire()
                    scheduler._thread.join(5)

    @staticmethod
    def refuse():
        raise ValueError("not a worker of this generation")


class WorkerRelease(unittest.TestCase):
    def test_kernel_reports_both_ends_of_a_unix_connection(self):
        with tempfile.TemporaryDirectory() as tmp, \
             socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener, \
             socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
            path=os.path.join(tmp,"web-a.sock")
            listener.bind(path)
            listener.listen(1)
            client.connect(path)
            server,_=listener.accept()
            with server:
                peers=tls._unix_socket_peers()
                mine=os.fstat(client.fileno()).st_ino
                self.assertEqual(peers[peers[mine][1]],(path,mine))

    def test_only_a_draining_worker_without_published_connection_is_released(self):
        pid=os.getpid()
        from drlink_frpc_supervisor import process_start
        worker=(pid,process_start(pid))
        real=Path.read_bytes
        def title(text):
            return lambda self:(text if str(self)=="/proc/%d/cmdline"%pid else real(self))
        self.addCleanup(tls._RELEASED_WORKERS.discard,worker)
        serving=b"nginx: worker process\0"
        draining=b"nginx: worker process is shutting down\0"
        with mock.patch.object(Path,"read_bytes",title(serving)):
            self.assertTrue(tls.frontend_worker_live(worker))
        for carries in (dict(return_value=True),dict(side_effect=OSError())):
            with mock.patch.object(Path,"read_bytes",title(draining)), \
                 mock.patch.object(tls,"_worker_carries_web",**carries):
                self.assertTrue(tls.frontend_worker_live(worker))
        with mock.patch.object(Path,"read_bytes",title(draining)), \
             mock.patch.object(tls,"_worker_carries_web",return_value=False):
            self.assertFalse(tls.frontend_worker_live(worker))
        # The decision is permanent for this exact process.
        with mock.patch.object(Path,"read_bytes",title(serving)):
            self.assertFalse(tls.frontend_worker_live(worker))
        self.assertFalse(tls.frontend_worker_live((pid,"another start")))


class Reasons(unittest.TestCase):
    def test_reason_names_own_checks_and_never_operands(self):
        def failure(exc,cause=None):
            try:
                raise exc from cause
            except Exception as raised:
                return tls.relay_failure_reason(raised)
        self.assertRegex(failure(ValueError("listener changed")),r"^listener changed at test-hsi-installed")
        self.assertRegex(failure(OSError("/etc/secret")),r"^OSError at ")
        self.assertRegex(failure(ValueError('leak "quoted" {body}')),r"^ValueError at ")
        inner=ValueError("original check")
        self.assertRegex(failure(tls.McpTlsError("wrapper"),inner),r"^original check$")

    def test_nginx_refusal_is_reported_without_the_candidate_path(self):
        text=tls._nginx_refusal(b"nginx: [emerg] 12#12: could not build map_hash in /etc/x/cand:9\n","/etc/x/cand")
        self.assertEqual(text,": could not build map_hash in frontend:9")
        self.assertEqual(tls._nginx_refusal(b"nginx: test ok","x"),"")


class RenderedGeneration(unittest.TestCase):
    def test_terminating_route_leaves_upload_size_to_the_application(self):
        route=dict(id="p",hostname="portal.example.com",public_scheme="http",tls_mode=None,
                   application="http",origin_host="portal.example.com")
        _,blocks,_=frontend._render_web_ingress_fragments([route],
            relay_bindings={"p":{"port":18001}},certificate_files={},origin_trust_files={},
            http_port=18080,internal_listen="127.0.0.1:18443",tls_socket=None,tls_internal_port=None,
            native_socket_dir=None,http_v6="",idle=60)
        self.assertIn("client_max_body_size 0;",blocks[0])
        source=(ROOT/"lib/frp_frontend.py").read_text(encoding="utf-8")
        # A Host that is not reviewed must never see nginx's default site.
        self.assertEqual(source.count("ssl_reject_handshake on;"),source.count("return 421;\\n    }\\n'%listen")+1)
        self.assertIn("ssl_reject_handshake on;\n        return 421;\n",source)


class ReleasedPort(unittest.TestCase):
    def test_time_wait_is_free_but_listener_and_connection_are_not(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            port=listener.getsockname()[1]
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            listener.listen(1)
            self.assertFalse(frontend._web_relay_port_unoccupied(port))
            client=socket.create_connection(("127.0.0.1",port))
            server,_=listener.accept()
        with client:
            # The listener is gone, one accepted connection still lives.
            self.assertFalse(frontend._web_relay_port_unoccupied(port))
            server.close()
            self.assertEqual(client.recv(1),b"")
        deadline=time.monotonic()+5
        while not frontend._web_relay_port_unoccupied(port) and time.monotonic()<deadline:
            time.sleep(0.05)
        self.assertTrue(frontend._web_relay_port_only_time_wait(port))
        self.assertFalse(frontend._web_relay_port_binds(port,reuse=False))
        self.assertTrue(frontend._web_relay_port_unoccupied(port))


class MetaPlane:
    """system_meta and operate(), all that the cohort bookkeeping uses."""

    def __init__(self):
        import sqlite3
        self.conn=sqlite3.connect(":memory:",isolation_level=None)
        self.conn.execute("CREATE TABLE system_meta(key TEXT PRIMARY KEY,value TEXT)")
        self.operations=[]

    def operate(self,command,summary,writer):
        self.operations.append(command)
        return writer()


class CohortOfAgents(unittest.TestCase):
    """One Agent that cannot publish must not stop the others."""

    @staticmethod
    def route(name,owner,**changes):
        return {"id":name,"owner_id":owner,"hostname":name+".example.com","generation":1,
                "state":"REVIEWED_INTENT","blockers":[],**changes}

    def plan(self,*routes,**changes):
        value={"schema_version":1,"server_epoch":"e","revision":1,"activation":"NOT_ACTIVE",
               "transport":"LOOPBACK_QUALIFICATION_ONLY","topology":{},"routes":list(routes),**changes}
        value["digest"]=frontend._web_ingress_digest(value)
        return value

    def test_a_route_that_cannot_be_published_does_not_change_the_plan_of_the_others(self):
        good=self.route("a","one")
        base=self.plan(good)
        for other in (self.route("b","two",state="OWNER_ABSENT"),
                      self.route("b","two",state="DESIRED_DISABLED"),
                      self.route("b","one",state="PENDING_INGRESS",blockers=["certificate missing"])):
            with self.subTest(other["state"]):
                self.assertEqual(self.plan(good,other)["digest"],base["digest"])
                self.assertTrue(frontend.same_web_plan(self.plan(good,other),base))
        self.assertNotEqual(self.plan(good,self.route("b","two"))["digest"],base["digest"])
        self.assertFalse(frontend.same_web_plan({**base,"routes":[]},base))

    def test_an_absent_agent_is_left_out_and_returns_ever_more_slowly(self):
        plane=MetaPlane()
        with mock.patch.object(time,"time",return_value=1000) as now:
            self.assertEqual(frontend.withheld_web_owners(plane),set())
            self.assertFalse(frontend.readmit_web_owner(plane,"two"))
            frontend.withhold_web_owners(plane,{"two"})
            self.assertEqual(frontend.withheld_web_owners(plane),{"two"})
            # The first return is immediate, for example after a reboot.
            self.assertTrue(frontend.readmit_web_owner(plane,"two"))
            self.assertEqual(frontend.withheld_web_owners(plane),set())
            for count,wait in ((2,60),(3,120),(4,240)):
                frontend.withhold_web_owners(plane,{"two"})
                now.return_value+=wait-1
                self.assertFalse(frontend.readmit_web_owner(plane,"two"),count)
                now.return_value+=1
                self.assertTrue(frontend.readmit_web_owner(plane,"two"),count)
            # A day without trouble is a clean slate.
            now.return_value+=frontend._WITHHELD_WEB_OWNER_MEMORY
            frontend.withhold_web_owners(plane,{"three"})
            self.assertEqual(set(frontend._web_owner_absences(plane)),{"three"})
        plane.conn.execute("UPDATE system_meta SET value='broken'")
        self.assertEqual(frontend.withheld_web_owners(plane),set())

    def test_ready_relays_wait_only_a_bounded_time_for_missing_ones(self):
        plugin=load("drlink_cohort_plugin","server/frp-access-plugin.py")
        owner=plugin.SharedRelayFrontendOwner.__new__(plugin.SharedRelayFrontendOwner)
        plane=MetaPlane()
        owner.supervisor=SimpleNamespace(_plane=plane)
        with mock.patch.object(plugin.time,"monotonic",return_value=50.0) as clock:
            self.assertIsNone(owner._await_web_owners("d1",{"two"},False))
            clock.return_value+=1000
            self.assertIsNone(owner._await_web_owners("d1",{"two"},True))
            clock.return_value+=owner.COHORT_SECONDS-1
            self.assertIsNone(owner._await_web_owners("d1",{"two"},True))
            # Another plan starts another wait.
            self.assertIsNone(owner._await_web_owners("d2",{"two"},True))
            clock.return_value+=owner.COHORT_SECONDS
            with self.assertLogs(level="WARNING"):
                self.assertEqual(owner._await_web_owners("d2",{"two"},True)["state"],"OWNERS_WITHHELD")
        self.assertEqual(frontend.withheld_web_owners(plane),{"two"})

    def test_published_routes_are_believed_only_of_the_running_allocator(self):
        plane=MetaPlane()
        self.assertEqual(frontend.published_web_routes(plane,invocation="x"),set())
        frontend.record_published_web_routes(plane,[{"publication_id":"a","generation":3}],invocation="x")
        self.assertEqual(frontend.published_web_routes(plane,invocation="x"),{("a",3)})
        self.assertEqual(frontend.published_web_routes(plane,invocation="y"),set())
        self.assertEqual(frontend.published_web_routes(plane,invocation=""),set())


class KilledFrontend(unittest.TestCase):
    def test_only_listeners_without_a_process_are_removed(self):
        directory=Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree,directory)
        tls_name="web-tls-%s.sock"%("a"*24)
        held=[]
        for name in ("management.sock","relay.sock",tls_name,"web-%s.sock"%("b"*24)):
            listener=socket.socket(socket.AF_UNIX)
            listener.bind(str(directory/name))
            listener.listen(1)
            held.append(listener)
        self.addCleanup(lambda:[s.close() for s in held])
        with mock.patch.object(frontend.InstalledNativeSourceTopology,"DIRECTORY",directory):
            remove=frontend.InstalledNativeSourceTopology.remove_ended_sockets
            self.assertEqual(remove(),[])
            for listener in (held[0],held[2],held[3]):
                listener.close()
            self.assertEqual(remove(),["management.sock",tls_name])
        self.assertEqual({p.name for p in directory.iterdir()},{"relay.sock","web-%s.sock"%("b"*24)})


class AgentPromptness(unittest.TestCase):
    def test_a_lane_that_ended_is_asked_for_sooner_for_a_while(self):
        import drlink_agent_lifecycle as lifecycle
        clock=[1000.0]
        with mock.patch.object(lifecycle.time,"monotonic",side_effect=lambda:clock[0]):
            relay=lifecycle.ManagedPrivateRelayLifecycle("/nonexistent",mock.Mock())
            self.assertEqual(relay._review_delay(),relay.PROMPT_RETRY_SECONDS)
            clock[0]+=relay.PROMPT_SECONDS
            self.assertEqual(relay._review_delay(),30)
            relay._reviewed_routes=2
            self.assertEqual(relay._review_delay(),5)
            self.assertEqual(relay._review_delay(ended=True),relay.PROMPT_RETRY_SECONDS)


class InterruptedAgentAttempt(unittest.TestCase):
    """A killed worker or a power loss must not end web publishing for good."""

    LEASE="c"*32

    def setUp(self):
        import drlink_agent_lifecycle as lifecycle
        self.lifecycle=lifecycle
        self.base=Path(tempfile.mkdtemp())
        os.chmod(self.base,0o700)
        self.base=self.base.resolve()
        self.addCleanup(__import__("shutil").rmtree,self.base)

    def attempt(self,number,*,receipt=True,reserve=True,material=True,retired=None):
        name="%032x"%number
        path=self.base/("attempt-"+name)
        path.mkdir(mode=0o700)
        store=self.lifecycle._store_relay_receipt
        store(path,{"state":"ATTEMPT","server_epoch":"e","plan_digest":"a"*64,
                    "managed_attempt":{"attempt_id":name,"sequence":number}},marker="managed-attempt.json")
        if reserve:
            store(path,{"state":"REVIEWED_INTENT"},initial=True)
        if receipt:
            store(path,{"lease_id":self.LEASE,"server_epoch":"e"})
        if material:
            directory=frontend.PrivateRelayMaterialDirectory(path)
            directory.write_file("token",b"x")
            directory.write_file("frpc.toml",b"y")
        if retired is not None:
            store(path,{"state":"RETIRED","lease_id":None},marker="relay-retired.json")
            os.utime(path/"relay-retired.json",(retired,retired))
        return path

    def stopped(self,path):
        return json.loads((path/"relay-local-stopped.json").read_text())

    def test_the_stop_is_completed_once_no_process_uses_the_attempt(self):
        path=self.attempt(1)
        with self.assertRaisesRegex(ValueError,"still uses"):
            self.lifecycle.adopt_ended_relay_attempts(self.base,processes=lambda paths:[7])
        self.assertFalse((path/"relay-local-stopped.json").exists())
        self.assertTrue(any(p.is_dir() for p in path.iterdir()))
        with self.assertLogs(level="WARNING"):
            self.assertTrue(self.lifecycle.adopt_ended_relay_attempts(self.base,processes=lambda paths:[]))
        self.assertEqual(self.stopped(path),{"state":"LOCAL_STOPPED","reserve_started":True,"lease_id":self.LEASE})
        self.lifecycle._assert_managed_relay_material_absent(path)
        self.assertFalse(self.lifecycle.adopt_ended_relay_attempts(self.base,processes=lambda paths:[]))

    def test_what_was_not_received_is_not_invented(self):
        early=self.attempt(1,receipt=False,reserve=False,material=False)
        with self.assertLogs(level="WARNING"):
            self.lifecycle.adopt_ended_relay_attempts(self.base,processes=lambda paths:[])
        self.assertEqual(self.stopped(early),{"state":"LOCAL_STOPPED","reserve_started":False,"lease_id":None})
        lost=self.attempt(2,receipt=False)
        (lost/"relay-receipt.json").touch(mode=0o600)
        with self.assertLogs(level="WARNING"):
            self.lifecycle.adopt_ended_relay_attempts(self.base,processes=lambda paths:[])
        self.assertEqual(self.stopped(lost),{"state":"LOCAL_STOPPED","reserve_started":True,"lease_id":None})
        self.assertFalse((lost/"relay-receipt.json").exists())

    def test_unknown_content_is_left_alone(self):
        path=self.attempt(1)
        material=next(p for p in path.iterdir() if p.is_dir())
        (material/"foreign").write_text("x")
        with self.assertRaisesRegex(ValueError,"unknown entry"):
            self.lifecycle.adopt_ended_relay_attempts(self.base,processes=lambda paths:[])
        self.assertEqual({p.name for p in material.iterdir()},{"token","frpc.toml","foreign"})

    def test_a_running_child_is_found_by_argument_or_directory(self):
        path=self.attempt(1)
        code="import sys,time; print(1,flush=True); time.sleep(30)"
        # Root reads every process in production; a test only its own.
        proc=Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree,proc)
        (proc/str(os.getpid())).symlink_to("/proc/%d"%os.getpid())
        for options in ({"args":[sys.executable,"-c",code,str(path/"relay-x"/"frpc.toml")]},
                        {"args":[sys.executable,"-c",code],"cwd":str(path)}):
            child=subprocess.Popen(stdout=subprocess.PIPE,**options)
            try:
                child.stdout.readline()
                (proc/str(child.pid)).symlink_to("/proc/%d"%child.pid)
                self.assertEqual(self.lifecycle._relay_attempt_processes([path],proc=proc),[child.pid])
            finally:
                child.kill()
                child.wait()
                child.stdout.close()
        self.assertEqual(self.lifecycle._relay_attempt_processes([path],proc=proc),[])
        with self.assertRaisesRegex(ValueError,"inventory unavailable"):
            self.lifecycle._relay_attempt_processes([path],proc=path)

    def test_history_is_bounded_and_open_attempts_stay(self):
        waiting=self.attempt(1)
        kept=[self.attempt(n,receipt=False,reserve=False,material=False,retired=1000+n) for n in range(2,7)]
        with mock.patch.object(self.lifecycle,"RELAY_HISTORY_KEPT",2):
            self.lifecycle.prune_managed_relay_history(self.base)
        self.assertEqual({p.name for p in self.base.iterdir()},{waiting.name,kept[-1].name,kept[-2].name})


class AllocatorRecovery(unittest.TestCase):
    """A fenced relay owner recovers without an operator, never in a tight loop."""

    @classmethod
    def setUpClass(cls):
        cls.module=load("drlink_installed_publication_allocator","server/frp-port-allocator.py")

    def server(self,factory):
        captured={}
        def stop(cls_,*args,**kwargs):
            captured["class"]=cls_
            raise RuntimeError("captured")
        root=tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree,root)
        allocator=mock.Mock(cfg={"root":root})
        with mock.patch.object(self.module.HTTPServer,"__init__",stop), \
             mock.patch.object(self.module.RP,"root_from_cfg",return_value=root), \
             mock.patch.object(self.module,"make_handler",return_value=mock.Mock()):
            with self.assertRaisesRegex(RuntimeError,"captured"):
                self.module.make_allocator_server(allocator,"127.0.0.1",0,mock.Mock())
        cls_=type(captured["class"])
        for name in ("_recover_native_relay_owner","_close_native_relay_owner"):
            function=getattr(cls_,name)
            for variable,cell in zip(function.__code__.co_freevars,function.__closure__ or ()):
                if variable=="installed_factory":
                    cell.cell_contents=factory
        server=object.__new__(cls_)
        server._relay_state_lock=threading.Lock()
        server._relay_recovery_required=True
        server._relay_start_attempted=True
        return server

    def test_attempts_are_spaced_ever_further_apart(self):
        server=self.server(mock.Mock())
        clock=[0.0]
        with mock.patch.object(self.module.time,"monotonic",side_effect=lambda:clock[0]):
            waits=[]
            for _ in range(5):
                start=clock[0]
                while server._relay_recovery_waiting():
                    clock[0]+=1
                waits.append(clock[0]-start)
                with mock.patch.object(server,"_relay_lanes_claimed",return_value=False):
                    server._recover_native_relay_owner()
                self.assertFalse(server._relay_recovery_required)
                server._relay_recovery_required=True
            self.assertEqual(waits,[5,60,300,900,900])
            clock[0]+=server.RELAY_RECOVERY_SETTLED
            server._relay_recovery_waiting()
            self.assertEqual(server._relay_recovery_due-clock[0],5)

    def test_previous_owner_is_released_before_the_factory_runs_again(self):
        order=[]
        factory=mock.Mock()
        factory.release.side_effect=lambda owner:order.append("release")
        factory.renew.side_effect=lambda:order.append("renew")
        server=self.server(factory)
        owner=mock.Mock()
        owner.fence_service_shutdown.side_effect=lambda:order.append("fence")
        server.native_relay_owner=owner
        with mock.patch.object(server,"_relay_lanes_claimed",return_value=False):
            server._recover_native_relay_owner()
        self.assertEqual(order,["fence","release","renew"])
        self.assertIsNone(server.native_relay_owner)
        self.assertFalse(server._relay_start_attempted)

    def test_claimed_lanes_restart_the_service_ever_less_often(self):
        server=self.server(mock.Mock())
        plane=MetaPlane()
        plane.close=lambda:None
        clock=[100000.0]
        waits=[]
        with mock.patch.object(self.module.time,"monotonic",side_effect=lambda:clock[0]), \
             mock.patch.object(self.module.time,"time",side_effect=lambda:clock[0]), \
             mock.patch.object(self.module.RP,"open_plane",return_value=plane), \
             mock.patch.object(server,"_relay_lanes_claimed",return_value=True), \
             mock.patch.object(self.module.signal,"raise_signal") as restart:
            for _ in range(6):
                since=clock[0]
                restart.reset_mock()
                server._recover_native_relay_owner()
                if not restart.called:
                    self.assertTrue(server._relay_recovery_waiting())
                    clock[0]=server._relay_recovery_due
                    self.assertFalse(server._relay_recovery_waiting())
                    server._recover_native_relay_owner()
                restart.assert_called_once_with(self.module.signal.SIGTERM)
                self.assertTrue(server._relay_recovery_required)
                waits.append(clock[0]-since)
            self.assertEqual(waits,[0,30,60,120,240,480])
            clock[0]+=server.RELAY_RECOVERY_SETTLED
            self.assertEqual(server._self_restart_wait(),0)
            server._recover_native_relay_owner()
            self.assertEqual(server._self_restart_wait(),30)
            # A publication that lasted ends the series as well, noted once.
            plane.operations.clear()
            for published in (True,False,True,True):
                server._relay_settled(published)
                clock[0]+=server.RELAY_STABLE_SECONDS-1
            self.assertEqual(plane.operations,[])
            for _ in range(3):
                server._relay_settled(True)
            self.assertEqual(plane.operations,["web-relay-self-restart"])
            self.assertEqual(server._self_restart_wait(),0)

    def test_factory_runs_again_only_after_release(self):
        factory=object.__new__(self.module._InstalledRelayRecoveryFactory)
        factory._given_contract=None
        factory.contract=mock.Mock()
        factory._attempted=True
        factory._resources=(mock.Mock(),)
        with self.assertRaisesRegex(ValueError,"not been released"):
            factory.renew()
        factory._resources=None
        factory.renew()
        self.assertFalse(factory._attempted)
        self.assertIsNone(factory.contract)


class WebPublishingSwitch(unittest.TestCase):
    BASE={"deployment_mode":"single443","frp_control_public_port":443,"frontend_listen_port":443,
          "port_start":6000,"port_end":6098}

    def test_grammar_and_completion(self):
        for value in ("enabled","disabled"):
            command=["set","server","web-publishing",value]
            self.assertEqual(grammar.match(command,"server"),
                {"status":"ok","action":"set_server_web_publishing","value":value})
            self.assertEqual(grammar.match(command+["review"],"server")["action"],"review_server_web_publishing")
            self.assertNotEqual(grammar.match(command,"agent")["status"],"ok")
        for bad in ([],["on"],["enabled","now"],["enabled","review","x"]):
            self.assertNotEqual(grammar.match(["set","server","web-publishing",*bad],"server")["status"],"ok")
        self.assertIn("web-publishing",grammar.completion_candidates("set server ","server",[],[],[]))
        self.assertEqual(sorted(grammar.completion_candidates("set server web-publishing ","server",[],[],[])),
                         ["disabled","enabled"])

    def test_enabling_selects_the_first_free_pool_and_keeps_a_configured_one(self):
        def accepts(cfg):
            if cfg["web_relay_port_start"]<18200:
                raise ValueError("reserved")
        proposed=frontend.propose_web_publishing(self.BASE,True,accepts=accepts)
        self.assertEqual((proposed["web_relay_port_start"],proposed["web_relay_port_end"]),(19000,19999))
        def narrow(cfg):
            if cfg["web_relay_port_start"]<18200 or cfg["web_relay_port_end"]-cfg["web_relay_port_start"]>99:
                raise ValueError("reserved")
        proposed=frontend.propose_web_publishing(self.BASE,True,accepts=narrow)
        self.assertEqual((proposed["web_relay_port_start"],proposed["web_relay_port_end"]),(18200,18299))
        self.assertIs(proposed["web_relay_public_ingress"],True)
        own={**self.BASE,"web_relay_port_start":20000,"web_relay_port_end":20009}
        kept=frontend.propose_web_publishing(own,True,accepts=lambda cfg:None)
        self.assertEqual(kept,{**own,"web_relay_public_ingress":True})
        self.assertEqual(frontend.propose_web_publishing(kept,False,accepts=lambda cfg:None),own)

    def test_enabling_is_refused_outside_the_supported_topology(self):
        for change in ({"deployment_mode":"direct"},{"web_relay_qualification_http_port":18080}):
            with self.assertRaises(ValueError):
                frontend.propose_web_publishing({**self.BASE,**change},True,accepts=lambda cfg:None)
        with self.assertRaisesRegex(ValueError,"no free private Relay port interval"):
            frontend.propose_web_publishing(self.BASE,True,accepts=mock.Mock(side_effect=ValueError("taken")))

    def test_prerequisites_name_what_is_missing(self):
        with mock.patch.object(frontend,"find_stream_module_path",return_value=""), \
             self.assertRaisesRegex(ValueError,"libnginx-mod-stream"):
            frontend.assert_web_publishing_prerequisites()
        with mock.patch.object(frontend,"find_stream_module_path",return_value="x"), \
             mock.patch.object(frontend,"_foreign_http_listener",return_value="apache2"), \
             self.assertRaisesRegex(ValueError,"TCP/80 is in use by apache2"):
            frontend.assert_web_publishing_prerequisites()

    def test_foreign_listener_is_told_apart_from_this_frontend(self):
        line=b'LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=%d,fd=6))\n'%os.getpid()
        for output,expected in ((b"",None),(line,"nginx"),(b"LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n","an unknown program")):
            with mock.patch.object(subprocess,"run",return_value=SimpleNamespace(returncode=0,stdout=output)):
                self.assertEqual(frontend._foreign_http_listener(),expected)
        real=Path.read_text
        def ours(self,*args,**kwargs):
            if str(self).endswith("/cgroup"):
                return "0::/system.slice/drlink-frontend.service\n"
            return real(self,*args,**kwargs)
        with mock.patch.object(subprocess,"run",return_value=SimpleNamespace(returncode=0,stdout=line)), \
             mock.patch.object(Path,"read_text",ours):
            self.assertIsNone(frontend._foreign_http_listener())

    def test_tool_reviews_applies_and_reverts_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"etc/drlink/config.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(self.BASE))
            env={**os.environ,"FRP_DEPLOY_TEST_ROOT":tmp}
            from drlink_control_db import open_control_db
            open_control_db(tmp).close()
            def run(*args):
                return subprocess.run([sys.executable,str(ROOT/"tools/frp-server-set"),"web-publishing",*args],
                    env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=60)
            review=run("enabled","--review")
            self.assertEqual(review.returncode,0,review.stderr)
            self.assertEqual(json.loads(review.stdout)["private_relay_pool"],[18000,18999])
            self.assertEqual(json.loads(path.read_text()),self.BASE)
            applied=run("enabled")
            self.assertEqual(applied.returncode,0,applied.stderr)
            self.assertIn("Web publishing enabled.",applied.stdout)
            self.assertIs(json.loads(path.read_text())["web_relay_public_ingress"],True)
            self.assertIn("already",run("enabled").stdout)
            self.assertEqual(run("disabled").returncode,0)
            self.assertNotIn("web_relay_public_ingress",json.loads(path.read_text()))
            self.assertEqual(run("maybe").returncode,2)


if __name__=="__main__":
    unittest.main()

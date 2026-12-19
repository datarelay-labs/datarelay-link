#!/usr/bin/env python3
"""Process-level regression: unrelated proxy edits preserve live children."""
import os
import json
import time
from unittest.mock import patch
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from drlink_frpc_supervisor import Supervisor, split_config, live_status, private_write

HEADER='serverAddr = "localhost"\nauth.token = "test-only"\n'
def proxy(name, port):
    return '\n[[proxies]]\nname = "%s"\ntype = "tcp"\nlocalPort = 1\nremotePort = %d\n' % (name, port)

class Isolation(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.config=self.root/'frpc.toml'
        # A genuine long-lived child, not a mocked restart counter.
        self.binary=self.root/'child'
        self.binary.write_text('#!/usr/bin/env python3\nimport time\nprint("login to server success",flush=True)\ntime.sleep(60)\n')
        self.binary.chmod(0o700)
        self.s=Supervisor(self.config, self.root/'runtime', str(self.binary));self.addCleanup(self.s.close)
    def apply(self, text):
        self.config.write_text(text);self.s.reconcile()
    def test_detached_rollback_child_is_one_shot_and_preserves_sibling(self):
        from drlink_frpc_supervisor import OneShotRollbackChild
        self.apply(HEADER+proxy("ordinary",6000))
        sibling=self.s.children["ordinary"].process
        launch={"grant_digest":"a"*64,"stage_digest":"b"*64,"boot_id":"fixture",
            "invocation":"c"*32,"expires_at":time.time()+30}
        context={"proxy_name":"candidate","wire":HEADER+proxy("candidate",6001)}
        candidate=OneShotRollbackChild(launch,context,self.s.directory,str(self.binary))
        self.s._rollback_child=candidate
        self.s.selector.register(candidate.child.process.stdout,1,candidate)
        proc=candidate.child.process
        self.assertTrue(candidate.current())
        proof=candidate.observation()
        self.assertEqual(proof["pid"],proc.pid)
        self.assertEqual(proof["activation"],"NOT_ACTIVE")
        self.assertEqual(set(self.s.snapshot()["children"]),{"ordinary"})
        with self.assertRaises(FileExistsError):
            OneShotRollbackChild(launch,context,self.s.directory,str(self.binary))
        candidate.consume(b"login to server success, get run id [fixture-run]\n[candidate] start proxy success\n")
        self.assertTrue(candidate.observation()["local_ready"])
        candidate.consume(b"session clo")
        candidate.consume(b"sed\n")
        self.assertFalse(candidate.current())
        self.s._tick_rollback()
        self.assertIsNotNone(proc.poll())
        self.assertIsNone(self.s._rollback_child)
        self.assertIsNone(sibling.poll())
        self.assertEqual(set(self.s.children),{"ordinary"})

    def test_rollback_child_adoption_preserves_pid_and_never_revives(self):
        from drlink_frpc_supervisor import OneShotRollbackChild
        from frp_frontend import _rollback_child_identity,_web_ingress_digest
        from unittest import mock
        now=int(time.time())
        launch={"grant_digest":"a"*64,"stage_digest":"b"*64,"boot_id":"fixture",
            "invocation":"c"*32,"expires_at":now+10}
        candidate=OneShotRollbackChild(launch,{"proxy_name":"candidate","wire":HEADER+proxy("candidate",6001)},
            self.s.directory,str(self.binary))
        self.s._rollback_child=candidate
        self.s.selector.register(candidate.child.process.stdout,1,candidate)
        candidate.consume(b"login to server success, get run id [fixture-run]\n[candidate] start proxy success\n")
        before=candidate.observation()
        lease={"grant_digest":launch["grant_digest"],"stage_digest":launch["stage_digest"],"sequence":1,
            "previous_digest":None,"digest":"d"*64,"child_identity":_web_ingress_digest(_rollback_child_identity(before)),
            "effect_digest":"e"*64,"native_identity":"f"*64,"issued_at":now,"expires_at":now+30}
        with self.assertRaisesRegex(ValueError,"authority changed"):
            candidate.adopt({**lease,"child_identity":"0"*64})
        candidate.adopt(lease)
        self.assertEqual(candidate.observation()["pid"],before["pid"])
        with mock.patch("time.time",return_value=now+11):
            self.assertTrue(candidate.current())
            self.assertEqual(candidate.observation()["adoption_digest"],lease["digest"])
            renewed={**lease,"sequence":2,"previous_digest":lease["digest"],"digest":"1"*64,
                "issued_at":now+11,"expires_at":now+50}
            candidate.adopt(renewed)
            self.assertEqual(candidate.observation()["run_id"],before["run_id"])
            with self.assertRaisesRegex(ValueError,"authority changed"):
                candidate.adopt(lease)
        candidate.deadline=time.monotonic()-1
        with self.assertRaisesRegex(ValueError,"cannot be revived"):
            candidate.adopt({**renewed,"sequence":3,"previous_digest":renewed["digest"],"expires_at":now+60})
        self.s._tick_rollback()
        self.assertIsNone(self.s._rollback_child)

    @unittest.skipUnless(sys.platform=="linux","native Linux FRP fixture")
    def test_native_rollback_candidate_tls_registration_and_listener(self):
        """Pinned stock FRP over loopback only: no installed units or real identities."""
        import hashlib,platform,tarfile,socket,threading,subprocess,selectors,ipaddress
        from datetime import datetime,timedelta,timezone
        from http.server import BaseHTTPRequestHandler,HTTPServer
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from drlink_frpc_supervisor import OneShotRollbackChild,process_start
        from frp_frontend import _main_frps_candidate_listener,_main_frps_registration_event
        from types import SimpleNamespace
        arch={"x86_64":"amd64","aarch64":"arm64"}.get(platform.machine())
        if arch is None:
            self.skipTest("no qualified native fixture for architecture")
        package=Path(__file__).resolve().parents[1]/"third_party/frp/v0.71.0"
        archive=package/("binaries/frp_0.71.0_linux_"+arch+".tar.gz")
        qualification=json.loads((package/"QUALIFICATION.json").read_text())
        expected=next(v["sha256"] for v in qualification["supported_platforms"] if v["filename"]==archive.name)
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(),expected)
        with tarfile.open(archive) as tar:
            for name in ("frpc","frps"):
                member=next(m for m in tar.getmembers() if m.name.endswith("/"+name) and m.isfile())
                path=self.root/name
                path.write_bytes(tar.extractfile(member).read())
                path.chmod(0o700)
        key=ec.generate_private_key(ec.SECP256R1())
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"fixture")])
        now=datetime.now(timezone.utc)
        cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(
            x509.random_serial_number()).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1)).add_extension(
            x509.BasicConstraints(ca=True,path_length=None),critical=True).add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),critical=False).sign(key,hashes.SHA256())
        ca=self.root/"ca.pem";private=self.root/"key.pem"
        ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        private.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        private.chmod(0o600)
        events=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass
            def do_POST(self):
                request=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                events.append((request,self.headers.get("X-Frp-Reqid")))
                body=json.dumps({"reject":request["op"]=="NewUserConn","unchange":True}).encode()
                self.send_response(200);self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
        http=HTTPServer(("127.0.0.1",0),Handler)
        thread=threading.Thread(target=http.serve_forever,daemon=True);thread.start()
        def close_http():
            http.shutdown();http.server_close();thread.join(timeout=3)
        self.addCleanup(close_http)
        def port():
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0))
                return sock.getsockname()[1]
        control=port();remote=port()
        while remote==control:
            remote=port()
        cfg=self.root/"server.toml"
        cfg.write_text('bindAddr = "127.0.0.1"\nbindPort = %d\nproxyBindAddr = "127.0.0.1"\n'
            'auth.method = "token"\nauth.token = "fixture-only"\ntransport.tls.force = true\n'
            'transport.tls.certFile = %s\ntransport.tls.keyFile = %s\n'
            '[[httpPlugins]]\nname = "fixture"\naddr = "127.0.0.1:%d"\npath = "/callback"\n'
            'ops = ["NewProxy", "CloseProxy", "NewUserConn"]\n'%
            (control,json.dumps(str(ca)),json.dumps(str(private)),http.server_port))
        server=subprocess.Popen([str(self.root/"frps"),"-c",str(cfg)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def close_server():
            if server.poll() is None:
                server.terminate();server.wait(timeout=5)
        self.addCleanup(close_server)
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            try:
                with socket.create_connection(("127.0.0.1",control),timeout=.1):
                    break
            except OSError:
                time.sleep(.05)
        self.assertIsNone(server.poll())
        candidate_name="fixture-rs-rb-"+("a"*26)
        wire=('serverAddr = "127.0.0.1"\nserverPort = %d\nauth.method = "token"\nauth.token = "fixture-only"\n'
            'transport.tls.enable = true\ntransport.tls.trustedCaFile = %s\n'
            'metadatas.drlinkRollbackStage = "fixture-stage"\nmetadatas.drlinkRollbackExecution = "fixture-proof"\n'%
            (control,json.dumps(str(ca))))+proxy(candidate_name,remote)
        launch={"grant_digest":"e"*64,"stage_digest":"b"*64,"boot_id":"fixture","invocation":"c"*32,
            "expires_at":time.time()+20}
        child=OneShotRollbackChild(launch,{"proxy_name":candidate_name,"wire":wire},
            self.s.directory,str(self.root/"frpc"))
        self.s._rollback_child=child
        self.s.selector.register(child.child.process.stdout,selectors.EVENT_READ,child)
        deadline=time.monotonic()+8
        while time.monotonic()<deadline and child.current() and not child.child.ready:
            for key,_ in self.s.selector.select(.1):
                if key.data is child:
                    data=os.read(key.fileobj.fileno(),65536)
                    if data:
                        child.consume(data)
                    else:
                        child.failed=True
        self.assertTrue(child.current())
        self.assertTrue(child.child.ready)
        self.assertTrue(child.observation()["local_ready"])
        new=[(request,rid) for request,rid in events if request["op"]=="NewProxy"]
        self.assertEqual(len(new),1)
        content=new[0][0]["content"]
        self.assertEqual(content["user"]["metas"],{"drlinkRollbackStage":"fixture-stage",
            "drlinkRollbackExecution":"fixture-proof"})
        event=_main_frps_registration_event("NewProxy",content,new[0][1])
        self.assertEqual(event["name"],candidate_name)
        self.assertEqual(event["port"],remote)
        self.assertEqual(child.observation()["run_id"],event["run_id"])
        start=process_start(server.pid)
        original_server=server
        identity=SimpleNamespace(pid=original_server.pid,current=lambda:
            original_server.poll() is None and process_start(original_server.pid)==start)
        listener=_main_frps_candidate_listener(identity,remote,expected_uid=os.getuid(),expected_bind="127.0.0.1")
        self.assertGreater(listener["inode"],0)
        with socket.create_connection(("127.0.0.1",remote),timeout=1):
            deadline=time.monotonic()+3
            while time.monotonic()<deadline and not any(r["op"]=="NewUserConn" for r,_ in events):
                time.sleep(.02)
        admission=[r["content"] for r,_ in events if r["op"]=="NewUserConn"]
        self.assertEqual(len(admission),1)
        self.assertEqual(admission[0]["proxy_name"],candidate_name)
        self.assertEqual(admission[0]["proxy_type"],"tcp")
        self.assertEqual(admission[0]["user"]["run_id"],event["run_id"])
        self.assertTrue(admission[0]["remote_addr"].startswith("127.0.0.1:"))
        self.assertEqual(_main_frps_candidate_listener(identity,remote,expected_uid=os.getuid(),
            expected_bind="127.0.0.1",allow_connected=True),listener)
        with self.assertRaisesRegex(ValueError,"bind address"):
            _main_frps_candidate_listener(identity,remote,expected_uid=os.getuid(),expected_bind="*",allow_connected=True)
        # Keep the actual pinned FRPC/FRPS pair running; exercise an adopted
        # deadline using the same PID, RunID, listener inode and native session.
        from unittest import mock
        from frp_frontend import _rollback_child_identity,_web_ingress_digest
        obs=child.observation()
        lease={"grant_digest":launch["grant_digest"],"stage_digest":launch["stage_digest"],
            "sequence":1,"previous_digest":None,"digest":"d"*64,
            "child_identity":_web_ingress_digest(_rollback_child_identity(obs)),
            "effect_digest":"e"*64,"native_identity":"f"*64,"issued_at":int(time.time()),
            "expires_at":int(launch["expires_at"])+30}
        child.adopt(lease)
        with mock.patch("time.time",return_value=launch["expires_at"]+1):
            self.assertTrue(child.current())
            self.assertEqual(child.observation()["pid"],obs["pid"])
            self.assertEqual(child.observation()["run_id"],event["run_id"])
            self.assertEqual(_main_frps_candidate_listener(identity,remote,expected_uid=os.getuid(),
                expected_bind="127.0.0.1",allow_connected=True),listener)
            self.assertEqual(len([r for r,_ in events if r["op"]=="NewProxy"]),1)
        self.s._stop_rollback_child()
        deadline=time.monotonic()+5
        while time.monotonic()<deadline and not any(r["op"]=="CloseProxy" for r,_ in events):
            time.sleep(.05)
        self.assertTrue(any(r["op"]=="CloseProxy" for r,_ in events))
        with self.assertRaises(ValueError):
            _main_frps_candidate_listener(identity,remote,expected_uid=os.getuid(),expected_bind="127.0.0.1")

        # Restart the stock native server itself, retaining the numeric Port
        # but never the old child, RunID, or registration attempt. This is
        # isolated transport evidence, not the installed restart dispatcher.
        prior_event=event
        prior_identity=identity
        prior_pid=server.pid
        close_server()
        self.assertIsNotNone(server.poll())
        server=subprocess.Popen([str(self.root/"frps"),"-c",str(cfg)],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            try:
                with socket.create_connection(("127.0.0.1",control),timeout=.1):
                    break
            except OSError:
                time.sleep(.05)
        self.assertIsNone(server.poll())
        fresh_launch={**launch,"grant_digest":"f"*64,"stage_digest":"d"*64,
            "invocation":"e"*32,"expires_at":time.time()+20}
        fresh_wire=wire.replace("fixture-stage","fresh-fixture-stage").replace(
            "fixture-proof","fresh-fixture-proof")
        fresh_child=OneShotRollbackChild(fresh_launch,
            {"proxy_name":candidate_name,"wire":fresh_wire},self.s.directory,str(self.root/"frpc"))
        self.s._rollback_child=fresh_child
        self.s.selector.register(fresh_child.child.process.stdout,selectors.EVENT_READ,fresh_child)
        deadline=time.monotonic()+8
        while time.monotonic()<deadline and fresh_child.current() and not fresh_child.child.ready:
            for key,_ in self.s.selector.select(.1):
                if key.data is fresh_child:
                    data=os.read(key.fileobj.fileno(),65536)
                    if data:
                        fresh_child.consume(data)
                    else:
                        fresh_child.failed=True
        self.assertTrue(fresh_child.current())
        self.assertTrue(fresh_child.observation()["local_ready"])
        permits=[(request,rid) for request,rid in events if request["op"]=="NewProxy"]
        self.assertEqual(len(permits),2)
        request,rid=permits[-1]
        self.assertEqual(request["content"]["user"]["metas"],
            {"drlinkRollbackStage":"fresh-fixture-stage",
             "drlinkRollbackExecution":"fresh-fixture-proof"})
        fresh_event=_main_frps_registration_event("NewProxy",request["content"],rid)
        self.assertEqual((fresh_event["name"],fresh_event["port"]),(candidate_name,remote))
        self.assertEqual(fresh_event["run_id"],fresh_child.observation()["run_id"])
        self.assertNotEqual(fresh_event["run_id"],prior_event["run_id"])
        self.assertNotEqual(server.pid,prior_pid)
        fresh_start=process_start(server.pid)
        fresh_identity=SimpleNamespace(pid=server.pid,current=lambda:
            server.poll() is None and process_start(server.pid)==fresh_start)
        # Do not allow the old process observation to vouch for the new
        # endpoint. The retained numeric Port alone proves no continuity.
        with self.assertRaises((ValueError,OSError)):
            _main_frps_candidate_listener(prior_identity,remote,
                expected_uid=os.getuid(),expected_bind="127.0.0.1")
        self.assertGreater(_main_frps_candidate_listener(fresh_identity,remote,
            expected_uid=os.getuid(),expected_bind="127.0.0.1",allow_connected=True)["inode"],0)
        with self.assertRaisesRegex(ValueError,"bind address"):
            _main_frps_candidate_listener(fresh_identity,remote,
                expected_uid=os.getuid(),expected_bind="*",allow_connected=True)
        self.s._stop_rollback_child()

    def test_detached_rollback_child_stops_at_monotonic_deadline(self):
        from drlink_frpc_supervisor import OneShotRollbackChild
        launch={"grant_digest":"d"*64,"stage_digest":"b"*64,"boot_id":"fixture",
            "invocation":"c"*32,"expires_at":time.time()+30}
        candidate=OneShotRollbackChild(launch,{"proxy_name":"candidate","wire":HEADER+proxy("candidate",6001)},
            self.s.directory,str(self.binary))
        self.s._rollback_child=candidate
        self.s.selector.register(candidate.child.process.stdout,1,candidate)
        proc=candidate.child.process
        candidate.deadline=time.monotonic()-1
        self.s._tick_rollback()
        self.assertIsNotNone(proc.poll())
        self.assertIsNone(self.s._rollback_child)

    def test_unrelated_create_disable_enable_delete_keeps_original_pid(self):
        base=HEADER+proxy('original',6000); self.apply(base)
        pid=self.s.children['original'].process.pid
        for text in (base+proxy('second',6001),base,base+proxy('second',6001),base):
            self.apply(text)
            self.assertEqual(self.s.children['original'].process.pid,pid)
            self.assertIsNone(self.s.children['original'].process.poll())
    def test_retirement_guard_stops_exact_child_and_blocks_stale_config_replay(self):
        import drlink_frpc_supervisor as supervisor
        name="one-aaaaaaaa-rs-portal"
        sibling="one-aaaaaaaa-rs-other"
        base=HEADER+proxy(name,6000).replace("localPort = 1",'localIP = "127.0.0.1"\nlocalPort = 1')
        base+=proxy(sibling,6001).replace("localPort = 1",'localIP = "127.0.0.1"\nlocalPort = 1')
        self.apply(base)
        old=self.s.children[name].process
        keep=self.s.children[sibling].process
        intent={"name":"portal","proxy_name":name,"target_host":"127.0.0.1","target_port":1,"port":6000}
        records={"portal":{"intent":intent}}
        with patch.object(supervisor,"installed_port_retirement_records",return_value=records):
            # DB guard is observed even when the old TOML remains on disk.
            self.s.reconcile()
            self.assertIsNotNone(old.poll())
            self.assertEqual(set(self.s.children),{sibling})
            self.assertIs(self.s.children[sibling].process,keep)
            self.assertFalse(self.s.config_hash)
            # Stale configuration replay cannot start the retired child.
            self.apply(base)
            self.assertEqual(set(self.s.children),{sibling})
            self.assertIs(self.s.children[sibling].process,keep)
            clean=supervisor.suppress_retired_proxy_config(base,records)
            self.apply(clean)
            self.assertTrue(self.s.config_hash)
            self.assertIs(self.s.children[sibling].process,keep)
            with self.assertRaisesRegex(ValueError,"conflicts"):
                supervisor.suppress_retired_proxy_config(base.replace(name,"foreign"),records)
            with self.assertRaisesRegex(ValueError,"conflicts"):
                supervisor.suppress_retired_proxy_config(base.replace("localPort = 1","localPort = 2",1),records)
            # A fresh supervisor process cannot resurrect the old child either.
            self.s.close()
            self.s=Supervisor(self.config,self.root/"fresh-runtime",str(self.binary))
            self.addCleanup(self.s.close)
            self.apply(base)
            self.assertEqual(set(self.s.children),{sibling})

    def test_edit_restarts_only_edited_proxy_and_rollback_preserves_other(self):
        base=HEADER+proxy('a',6000)+proxy('b',6001);self.apply(base)
        a=self.s.children['a'].process.pid;b=self.s.children['b'].process.pid
        self.apply(HEADER+proxy('a',6000)+proxy('b',6002))
        self.assertEqual(self.s.children['a'].process.pid,a)
        self.assertNotEqual(self.s.children['b'].process.pid,b)
        self.apply(base);self.assertEqual(self.s.children['a'].process.pid,a)
    def test_common_change_replaces_all(self):
        self.apply(HEADER+proxy('a',6000));old=self.s.children['a'].process.pid
        self.apply(HEADER.replace('localhost','127.0.0.1')+proxy('a',6000))
        self.assertNotEqual(self.s.children['a'].process.pid,old)
    def test_invalid_duplicate_preserves_generation(self):
        self.apply(HEADER+proxy('a',6000));pid=self.s.children['a'].process.pid
        self.config.write_text(HEADER+proxy('a',6000)+proxy('a',6001))
        with self.assertRaises(ValueError):self.s.reconcile()
        self.assertEqual(self.s.children['a'].process.pid,pid)
    def test_private_configs_and_dead_child_not_ready(self):
        self.apply(HEADER+proxy('a',6000))
        self.assertEqual(self.s.directory.stat().st_mode&0o777,0o700)
        for p in self.s.directory.glob('*.toml'):self.assertEqual(p.stat().st_mode&0o777,0o600)
        c=self.s.children['a'];c.connected=True;c.ready=True
        c.process.terminate();c.process.wait(timeout=3)
        self.assertFalse(self.s.snapshot()['children']['a']['ready'])

    def test_connection_epochs_are_independent_and_fail_closed(self):
        self.apply(HEADER+proxy('a',6000)+proxy('b',6001))
        a=self.s.children['a'];b=self.s.children['b']
        a.consume(b'login to server success\n[a] start proxy success\n')
        b.consume(b'login to server success\n[b] start proxy success\n')
        self.assertTrue(a.ready and b.ready)
        b.consume(b'session closed\n')
        self.assertTrue(a.ready);self.assertFalse(b.ready)
        b.consume(b'[b] start proxy success\n')
        self.assertFalse(b.ready)
    def test_live_proof_rejects_stale_wrong_config_dead_and_wrong_parent(self):
        # Test the actual /proc binding, not a fake active-service bit.
        self.s.directory=self.root/'runtime-proxies';self.s.directory.mkdir(mode=0o700)
        self.apply(HEADER+proxy('a',6000))
        c=self.s.children['a'];c.connected=True;c.ready=True
        with patch.dict(os.environ,{'INVOCATION_ID':'a'*32}):snap=self.s.snapshot()
        status=self.s.directory/'status.json'
        private_write(status,json.dumps(snap));self.assertIsNotNone(live_status(self.config,'a'*32))
        for key,value in [('updated',time.time()-5),('config_hash','wrong'),('start','wrong')]:
            bad=dict(snap);bad[key]=value;private_write(status,json.dumps(bad))
            self.assertIsNone(live_status(self.config,'a'*32))
        private_write(status,json.dumps(snap));status.chmod(0o644)
        self.assertIsNone(live_status(self.config,'a'*32));status.chmod(0o600)
        c.process.terminate();c.process.wait(timeout=3)
        self.assertIsNone(live_status(self.config,'a'*32))

    def test_atomic_config_event_and_unchanged_generation_not_reparsed(self):
        self.apply(HEADER+proxy('a',6000))
        if self.s._watch.fd is None:
            self.skipTest("inotify unavailable")
        self.s._tick()
        # Drain the initial config write / child log before measuring idle.
        self.s._wait()
        self.s._tick()
        with patch.object(self.s, 'reconcile', wraps=self.s.reconcile) as reconcile:
            for _ in range(5):
                self.s._tick()
            self.assertEqual(reconcile.call_count,0)
            tmp=self.config.with_suffix('.new')
            tmp.write_text(HEADER+proxy('a',6000)+proxy('b',6001))
            os.replace(tmp,self.config)
            deadline=time.monotonic()+2
            while 'b' not in self.s.children and time.monotonic()<deadline:
                self.s._wait()
                self.s._tick()
            self.assertIn('b',self.s.children)
            self.assertGreaterEqual(reconcile.call_count,1)

    def test_heartbeat_reduces_status_writes_and_keeps_readiness_fresh(self):
        self.apply(HEADER+proxy('a',6000))
        c=self.s.children['a']
        c.connected=c.ready=True
        with patch.dict(os.environ,{'INVOCATION_ID':'a'*32}):
            with patch('drlink_frpc_supervisor.private_write',wraps=private_write) as write:
                self.s._publish()
                for _ in range(20):
                    self.s._publish()
                self.assertEqual(write.call_count,1)
                c.ready=False
                self.s._publish()
                self.assertEqual(write.call_count,2)
                self.s._next_status=0
                self.s._publish()
                self.assertEqual(write.call_count,3)

    def test_lost_watch_fallback_and_invalid_config_fail_closed(self):
        self.apply(HEADER+proxy('a',6000))
        original=self.s.children['a'].process.pid
        if self.s._watch.fd is not None:
            self.s._unregister(self.s._watch.fd)
            self.s._watch.close()
        self.config.write_text(HEADER+proxy('a',6000)+proxy('a',6001))
        self.s._next_check=0
        snap=self.s._tick()
        self.assertEqual(snap['config_hash'],'')
        self.assertEqual(self.s.children['a'].process.pid,original)
        self.config.write_text(HEADER+proxy('a',6000)+proxy('b',6001))
        self.s._next_check=0
        self.s._tick()
        self.assertIn('b',self.s.children)
        self.assertEqual(self.s.children['a'].process.pid,original)

    def test_dead_child_restarts_only_after_backoff(self):
        self.apply(HEADER+proxy('a',6000)+proxy('b',6001))
        a=self.s.children['a'].process.pid
        b=self.s.children['b'].process.pid
        self.s.children['b'].process.terminate()
        self.s.children['b'].process.wait(timeout=3)
        self.s._next_check=0
        self.s._tick()
        self.assertNotIn('b',self.s.children)
        self.assertEqual(self.s.config_hash,'')
        self.s._tick()
        self.assertNotIn('b',self.s.children)
        self.s.retry_after['b']=time.monotonic()-1
        self.s._tick()
        self.assertNotEqual(self.s.children['b'].process.pid,b)
        self.assertEqual(self.s.children['a'].process.pid,a)

if __name__=='__main__':unittest.main()

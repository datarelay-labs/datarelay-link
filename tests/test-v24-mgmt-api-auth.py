#!/usr/bin/env python3
"""v2.4 management API ECDSA authentication, replay, ownership, and TLS tests."""
from __future__ import annotations

import io
import json
import os
import ssl
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane, ControlPlaneError
import drlink_mgmt_sync as mgmt
import drlink_v24 as v24
import frp_mgmt_auth as MGMT
import frp_pki


MACHINE_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
MACHINE_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def _write_identity(root: Path, machine_id: str, hostname: str):
    frp = root / "etc/frp"
    frp.mkdir(parents=True, exist_ok=True)
    (frp / "client-state.json").write_text(
        json.dumps(
            {"machine_id": machine_id, "hostname": hostname, "label": hostname},
            separators=(",", ":"),
        )
        + "\n",
        encoding="utf-8",
    )
    (frp / "frpc.toml").write_text("[common]\n", encoding="utf-8")
    key = frp / "client-identity.key"
    pub = frp / "client-identity.pub"
    MGMT.generate_keypair(key, pub)
    os.chmod(key, 0o600)
    mac = MGMT.new_mac_key()
    mac_path = frp / "client-identity.mac"
    mac_path.write_text(mac, encoding="utf-8")
    os.chmod(mac_path, 0o600)
    return key, pub.read_text(encoding="utf-8"), mac


def _signed_headers(key, machine_id, body, op, method, path, ts=None, nonce=None):
    ts = int(ts if ts is not None else time.time())
    nonce = nonce or MGMT.new_nonce()
    message = MGMT.signed_message(
        machine_id, body, ts, nonce, op=op, method=method, path=path
    )
    signature = MGMT.sign_message(key, message)
    return {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-Machine-Id": machine_id,
        "X-Timestamp": str(ts),
        "X-Mgmt-Nonce": nonce,
        "X-Mgmt-Signature": signature,
        "X-Mgmt-Auth": "1",
    }, ts, nonce, signature


class AllocatorAiClaimAdmissionTests(unittest.TestCase):
    """Allocator AI admission shares its nonce transaction with the registry lock."""

    def setUp(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "allocator_job_pool_test", ROOT / "server/frp-port-allocator.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.tmp = tempfile.TemporaryDirectory(prefix="allocator-job-pool-")
        root = Path(self.tmp.name)
        self.cfg = {
            "control_plane_root": str(root),
            "registry_file": str(root / "registry.json"),
            "enrollments_dir": str(root / "enrollments"),
            "token_file": str(root / "test-token"),
        }
        path = root / "config.json"
        path.write_text(json.dumps(self.cfg))
        self.allocator = self.mod.Allocator(str(path))
        self.seed = ControlPlane(str(root))
        self.seed.upsert_client(MACHINE_A, label="agent-a")

    def tearDown(self):
        for plane, _identity, _cookie in getattr(self.allocator, "_ai_job_planes", []):
            plane.close()
        self.seed.close()
        self.tmp.cleanup()

    def test_ai_init_admission_bounds_opens_without_sharing_connections(self):
        from concurrent.futures import ThreadPoolExecutor
        import threading
        from unittest import mock
        entered = threading.Barrier(3)
        release = threading.Event()
        lock = threading.Lock()
        opened = []
        calls = 0
        original = self.mod._open_control_plane

        def gated(*args, **kwargs):
            nonlocal calls
            with lock:
                calls += 1
                number = calls
            if number <= 2:
                entered.wait(timeout=5)
                if not release.wait(5):
                    raise RuntimeError("test gate timeout")
            return original(*args, **kwargs)

        with mock.patch.object(self.mod,"_open_control_plane",side_effect=gated):
            with ThreadPoolExecutor(max_workers=4) as pool:
                futures = [pool.submit(self.allocator.open_ai_request_plane) for _ in range(4)]
                try:
                    entered.wait(timeout=5)
                    with lock:
                        self.assertEqual(calls,2)
                    self.assertFalse(self.allocator._ai_init_gate.acquire(blocking=False))
                finally:
                    release.set()
                for f in futures:
                    opened.append(f.result(timeout=10))
        try:
            self.assertTrue(all(plane is not None for plane in opened))
            self.assertEqual(len({id(p.conn) for p in opened}),4)
            self.assertTrue(all(not p.conn.in_transaction for p in opened))
        finally:
            for p in opened:
                if p is not None:
                    p.close()
        with mock.patch.object(self.mod,"_open_control_plane",side_effect=RuntimeError("fixture")):
            with self.assertRaisesRegex(RuntimeError,"fixture"):
                self.allocator.open_ai_request_plane()
        self.assertTrue(self.allocator._ai_init_gate.acquire(blocking=False))
        self.allocator._ai_init_gate.release()

    def test_complete_db_check_runs_per_interval_and_change_not_per_request(self):
        """Every Agent request read the whole database: 0.7 s of CPU each on a 200 MB one."""
        import shutil
        from unittest import mock
        import drlink_control_db as db
        schedule = self.allocator._request_spool_maintenance
        opened = []

        def request():
            plane = self.allocator.open_ai_request_plane()
            self.assertIsNotNone(plane)
            opened.append(plane)
            return plane

        try:
            with mock.patch.object(db, "integrity_check", wraps=db.integrity_check) as check:
                first, second = request(), request()
                self.assertEqual(check.call_count, 1)
                self.assertIsNot(first.conn, second.conn)
                self.assertEqual(second.conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
                self.assertEqual(second.conn.execute("PRAGMA synchronous").fetchone()[0], 2)
                path, receipt, started = schedule._checked
                schedule._checked = path, receipt, started - schedule.INTERVAL_SECONDS - 1
                request()
                self.assertEqual(check.call_count, 2)
                self.seed.conn.execute("CREATE TABLE fixture_change(id INTEGER)")
                self.seed.conn.execute("DROP TABLE fixture_change")
                request()
                self.assertEqual(check.call_count, 3)
                # A restored database is another file at the same path.
                self.seed.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                while opened:
                    opened.pop().close()
                copy = self.seed.db_file.with_name("restored.db")
                shutil.copy2(self.seed.db_file, copy)
                os.replace(copy, self.seed.db_file)
                request()
                self.assertEqual(check.call_count, 4)
                # A complete check that fails still refuses the request.
                schedule._checked = None
                check.side_effect = db.DatabaseCorruptError("fixture")
                self.assertIsNone(self.allocator.open_ai_request_plane())
                self.assertIsNone(schedule._checked)
        finally:
            for plane in opened:
                plane.close()

    def test_request_spool_schedule_does_not_share_db_connections(self):
        from unittest import mock
        from drlink_control_plane import ControlPlane

        schedule = self.allocator._request_spool_maintenance
        opened = []
        try:
            with mock.patch.object(ControlPlane, "_recover_ai_spool_startup", autospec=True) as startup, \
                 mock.patch.object(ControlPlane, "_run_ai_spool_periodic", autospec=True) as periodic:
                def open_request():
                    plane = self.mod._open_control_plane(
                        self.allocator.cfg, spool_maintenance=schedule)
                    self.assertIsNotNone(plane)
                    opened.append(plane)
                    return plane
                first = open_request()
                second = open_request()
                self.assertIsNot(first.conn, second.conn)
                self.assertEqual(startup.call_count, 1)
                self.assertEqual(periodic.call_count, 0)
                second._maybe_sweep_ai_job_result_spools()
                self.assertEqual(periodic.call_count, 0)
                schedule._last -= schedule.INTERVAL_SECONDS + 1
                third = open_request()
                self.assertIsNot(second.conn, third.conn)
                self.assertEqual(periodic.call_count, 1)
                # A distinct DB identity forces startup recovery instead of
                # inheriting the earlier database's maintenance receipt.
                with tempfile.TemporaryDirectory(prefix="allocator-other-db-") as root:
                    other = ControlPlane(root, spool_maintenance=schedule)
                    try:
                        self.assertEqual(startup.call_count, 2)
                    finally:
                        other.close()
                open_request()
                self.assertEqual(startup.call_count, 3)
        finally:
            for plane in reversed(opened):
                plane.close()

    def test_native_relay_allocator_attachment_requires_verified_owner_and_uses_tls_dispatch(self):
        import http.client
        import threading
        from unittest import mock
        import drlink_mcp_tls as tls
        root=Path(self.tmp.name).resolve()
        self.mod.atomic_write_json(self.cfg["registry_file"],self.mod.empty_registry())
        pki=frp_pki.ensure_pki(str(root/"pki"),"127.0.0.1")
        context=self.mod.allocator_ssl_context({"tls_server_cert":pki["server_crt"],
                                                "tls_server_key":pki["server_key"]})
        trust=ssl.create_default_context(cafile=pki["ca_crt"])
        observer=tls.NativeManagementSourceObserver(root)
        observers=mock.Mock(spec=tls.NativeManagementSourceObservers)
        observers.allocator=observer
        contract=mock.Mock(spec=tls.NativeRelayManagementContract)
        contract.source_observer=observers
        proof=mock.Mock(spec=tls.NativeRelayRouteProof)
        proof.management_contract=contract
        generation=mock.Mock(spec=tls.NativeRelayFrontendGeneration)
        generation.base=root
        generation.verify_routes=proof
        generation.reload_pending=False
        generation.verified_generation=None
        generation.path=root/"frontend.conf"
        generation.path.write_bytes(b"fixture frontend")
        generation._master_current.return_value=True
        generation._workers.return_value={(123,456)}
        owner=mock.Mock()
        owner.supervisor._lock=threading.RLock()
        owner.generation=generation
        owner.supervisor._allocator=self.allocator
        owner.supervisor._plane.root=str(root)
        owner.blocked=False
        owner._web_stage=None
        owner.sha256=self.mod.hashlib.sha256(generation.path.read_bytes()).hexdigest()
        owner.reconcile_lifecycle.return_value={"state":"RECONCILED"}
        def dispatch(method,path,headers,body,**kwargs):
            self.assertEqual((method,body),("POST",b"{}"))
            self.assertIn(path,("/v1/web-relay/status","/v1/web-relay/review"))
            if path.endswith("/review"):
                self.assertTrue(owner.blocked)
            self.assertTrue(kwargs["transport_check"]())
            self.assertIs(kwargs["verifier"].allocator,self.allocator)
            self.assertIs(kwargs["shared_frontend"],owner)
            return 200,{"state":"fixture","activation":"NOT_ACTIVE"}
        owner.supervisor.handle_private_management.side_effect=dispatch
        # Direct fixture attachment and automatic owner startup share the
        # exact same current-generation fence.
        manual=self.mod.make_allocator_server(self.allocator,"127.0.0.1",0,context,
            native_source_observer=observer)
        try:
            with self.assertRaisesRegex(ValueError,"verified isolated"):
                manual.attach_native_relay_owner(owner)
            generation.verified_generation=(owner.sha256,frozenset({(123,456)}))
            generation._workers.return_value={(123,999)}
            with self.assertRaisesRegex(ValueError,"verified isolated"):
                manual.attach_native_relay_owner(owner)
            generation._workers.return_value={(123,456)}
        finally:
            manual.server_close()
        entered=threading.Event()
        release=threading.Event()
        def start_owner():
            entered.set()
            if not release.wait(5):
                raise ValueError("fixture startup deadline")
            return owner
        factory=mock.Mock(side_effect=start_owner)
        server=self.mod.make_allocator_server(self.allocator,"127.0.0.1",0,context,
            native_source_observer=observer,native_relay_owner_factory=factory)
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.02})
        thread.start()
        def request(path="/v1/web-relay/status"):
            conn=http.client.HTTPSConnection("127.0.0.1",server.server_address[1],
                                             context=trust,timeout=5)
            try:
                conn.request("POST",path,body=b"{}",
                             headers={"Content-Type":"application/json"})
                response=conn.getresponse()
                return response.status,json.loads(response.read())
            finally:
                conn.close()
        try:
            self.assertTrue(entered.wait(5))
            self.assertEqual(request()[0],404)
            self.assertEqual(request("/v1/web-relay/renew")[0],404)
            owner.supervisor.handle_private_management.assert_not_called()
            # Once a factory is selected, no second attachment actor can
            # race its recovery/proof and publish another owner.
            with self.assertRaisesRegex(ValueError,"verified isolated"):
                server.attach_native_relay_owner(owner)
            release.set()
            deadline=time.monotonic()+5
            while server.native_relay_owner is None and time.monotonic()<deadline:
                time.sleep(.01)
            self.assertIs(server.native_relay_owner,owner)
            factory.assert_called_once_with()
            self.assertEqual(request(),(200,{"state":"fixture","activation":"NOT_ACTIVE"}))
            owner.supervisor.handle_private_management.assert_called_once()
            # Recovery refuses reserve/material but retains signed review,
            # status and revoke so an owner can locate its retained lease.
            owner.reconcile_lifecycle.return_value={"state":"RECOVERY_REQUIRED"}
            server._reconcile_native_relay()
            self.assertEqual(request("/v1/web-relay/renew")[0],503)
            self.assertTrue(server._relay_recovery_required)
            self.assertTrue(owner.blocked)
            for path in ("session","material"):
                self.assertEqual(request("/v1/web-relay/"+path)[0],503)
            owner.supervisor.handle_private_management.assert_called_once()
            self.assertEqual(request("/v1/web-relay/review")[0],200)
            self.assertEqual(request()[0],200)
            owner.supervisor.handle_private_management.reset_mock()
            with owner.supervisor._lock:
                server.native_relay_closing=True
            self.assertEqual(request()[0],503)
            owner.supervisor.handle_private_management.assert_not_called()
            with self.assertRaisesRegex(ValueError,"verified isolated"):
                server.attach_native_relay_owner(owner)
        finally:
            release.set()
            server.shutdown()
            thread.join(5)
            server.server_close()
        owner.fence_service_shutdown.assert_called_once_with()
        generation.close.assert_called_once_with()

    def test_installed_observer_cannot_select_unqualified_relay_owner_factory(self):
        from unittest import mock
        import drlink_mcp_tls as tls
        factory=mock.Mock()
        with mock.patch.object(self.mod.RP,'root_from_cfg',return_value='/'), \
                mock.patch.object(tls,'_require_installed_source_service'), \
                mock.patch.object(self.mod,'make_handler') as handler:
            observer=tls.NativeManagementSourceObserver('/',installed_service='drlink-allocator.service')
            with self.assertRaisesRegex(ValueError,'explicit isolated source observer'):
                self.mod.make_allocator_server(self.allocator,'127.0.0.1',0,None,
                    native_source_observer=observer,native_relay_owner_factory=factory)
            factory.assert_not_called()
            handler.assert_not_called()

    def test_installed_recovery_waits_for_dependencies_without_attempting_recovery(self):
        from unittest import mock
        import drlink_mcp_tls as tls
        import frp_frontend as frontend
        observer=object.__new__(tls.NativeManagementSourceObserver)
        observer.root=Path('/')
        observer.installed_service='drlink-allocator.service'
        allocator=mock.Mock()
        allocator.config_path='/etc/drlink/config.json'
        allocator.cfg={}
        with mock.patch.object(self.mod.RP,'root_from_cfg',return_value='/'), \
                mock.patch.object(tls,'_require_installed_source_service'), \
                mock.patch.object(tls.NativeSystemdFrontendIdentity,'_unit',side_effect=[
                    ValueError('not running'),(123,'fixture','fixture'),(123,'fixture','fixture')]), \
                mock.patch.object(frontend,'InstalledNativeSourceTopology'), \
                mock.patch.object(tls,'NativeMcpSourceObserverClient',
                    side_effect=[FileNotFoundError('not ready'),mock.Mock()]), \
                mock.patch.object(tls,'installed_relay_management_contract') as build:
            factory=self.mod._InstalledRelayRecoveryFactory(allocator,observer)
            self.assertFalse(factory.ready())
            self.assertFalse(factory.ready())
            self.assertTrue(factory.ready())
            self.assertFalse(factory._attempted)
            build.assert_not_called()

    def test_allocator_main_selects_recovery_only_with_explicit_mode(self):
        from unittest import mock
        import drlink_mcp_tls as tls
        allocator=mock.Mock()
        allocator.config_path='/etc/drlink/config.json'
        allocator.cfg={'listen_host':'127.0.0.1'}
        for explicit in (False,True):
            args=['frp-port-allocator.py','--config',allocator.config_path]
            if explicit:
                args.append('--native-relay-recovery')
            with self.subTest(explicit=explicit), \
                    mock.patch.object(sys,'argv',args), \
                    mock.patch.object(self.mod,'Allocator',return_value=allocator), \
                    mock.patch.object(self.mod.RP,'root_from_cfg',return_value='/'), \
                    mock.patch('frp_infrastructure_ports.web_relay_port_pool',return_value={18000,18001,18002,18003}), \
                    mock.patch.object(tls,'NativeManagementSourceObserver') as observer, \
                    mock.patch.object(self.mod,'_InstalledRelayRecoveryFactory') as factory, \
                    mock.patch('drlink_upgrade_reconcile.reconcile_from_allocator',return_value={'ok':True}), \
                    mock.patch.object(self.mod,'cfg_allocator_listen_port',return_value=6099), \
                    mock.patch.object(self.mod,'allocator_ssl_context') as ssl_context, \
                    mock.patch.object(self.mod,'make_allocator_server') as make:
                self.mod.main()
                expected_observer=observer.return_value if explicit else None
                expected_factory=factory.return_value if explicit else None
                make.assert_called_once_with(allocator,'127.0.0.1',6099,ssl_context.return_value,
                    native_source_observer=expected_observer,native_relay_owner_factory=expected_factory)
                make.return_value.serve_forever.assert_called_once()
                make.return_value.server_close.assert_called_once()
                if explicit:
                    factory.assert_called_once_with(allocator,expected_observer)
                else:
                    observer.assert_not_called()
                    factory.assert_not_called()

    def test_installed_recovery_factory_defers_canonical_contract_and_never_replays_failure(self):
        from unittest import mock
        import drlink_mcp_tls as tls
        observer=object.__new__(tls.NativeManagementSourceObserver)
        observer.root=Path('/')
        observer.installed_service='drlink-allocator.service'
        allocator=mock.Mock()
        allocator.config_path='/etc/drlink/config.json'
        allocator.cfg={}
        with mock.patch.object(self.mod.RP,'root_from_cfg',return_value='/'), \
                mock.patch.object(tls,'_require_installed_source_service'), \
                mock.patch.object(tls,'installed_relay_management_contract',
                                  side_effect=ValueError('no assigned source')) as build:
            factory=self.mod._InstalledRelayRecoveryFactory(allocator,observer)
            build.assert_not_called()
            with self.assertRaisesRegex(ValueError,'no assigned source'):
                factory()
            build.assert_called_once_with(observer)
            with self.assertRaisesRegex(ValueError,'cannot be replayed'):
                factory()
            build.assert_called_once_with(observer)

    def test_installed_recovery_factory_binds_exact_observer_and_releases_resources(self):
        from unittest import mock
        import drlink_mcp_tls as tls
        factory_type=self.mod._InstalledRelayRecoveryFactory
        observer=object.__new__(tls.NativeManagementSourceObserver)
        observer.root=Path('/')
        observer.installed_service='drlink-allocator.service'
        observers=object.__new__(tls.NativeManagementSourceObservers)
        observers.root=Path('/')
        observers.allocator=observer
        contract=object.__new__(tls.NativeRelayManagementContract)
        contract.source_observer=observers
        allocator=mock.Mock()
        allocator.config_path='/etc/drlink/config.json'
        allocator.cfg={}
        with mock.patch.object(self.mod.RP,'root_from_cfg',return_value='/'), \
                mock.patch.object(tls,'_require_installed_source_service') as require:
            factory=factory_type(allocator,observer,contract)
            require.assert_called_once_with('drlink-allocator.service')
            other=object.__new__(tls.NativeManagementSourceObserver)
            other.root=Path('/')
            other.installed_service='drlink-allocator.service'
            with self.assertRaisesRegex(ValueError,'canonical allocator observation'):
                factory_type(allocator,other,contract)
            with mock.patch.object(self.mod,'make_handler') as handler:
                with self.assertRaisesRegex(ValueError,'installed recovery owner'):
                    self.mod.make_allocator_server(allocator,'127.0.0.1',0,None,
                        native_source_observer=other,native_relay_owner_factory=factory)
                handler.assert_not_called()
            allocator.config_path='/tmp/config.json'
            with self.assertRaisesRegex(ValueError,'canonical allocator observation'):
                factory.assert_current()
        owner,plane,cache=mock.Mock(),mock.Mock(),mock.Mock()
        factory._resources=(owner,plane,cache)
        with self.assertRaisesRegex(ValueError,'ownership mismatch'):
            factory.release(mock.Mock())
        plane.close.assert_not_called()
        cache._drop_idle.side_effect=RuntimeError('cleanup failed')
        with self.assertRaisesRegex(RuntimeError,'cleanup failed'):
            factory.release(owner)
        plane.close.assert_called_once_with()
        self.assertIsNone(factory._resources)

    def test_native_relay_failed_start_is_not_replayed(self):
        from unittest import mock
        import drlink_mcp_tls as tls
        root=Path(self.tmp.name).resolve()
        pki=frp_pki.ensure_pki(str(root/"pki"),"127.0.0.1")
        context=self.mod.allocator_ssl_context({"tls_server_cert":pki["server_crt"],
                                                "tls_server_key":pki["server_key"]})
        observer=tls.NativeManagementSourceObserver(root)
        factory=mock.Mock(side_effect=ValueError("ambiguous recovery"))
        server=self.mod.make_allocator_server(self.allocator,"127.0.0.1",0,context,
            native_source_observer=observer,native_relay_owner_factory=factory)
        try:
            server.service_actions()
            server._relay_job.join(5)
            self.assertFalse(server._relay_job.is_alive())
            self.assertTrue(server._relay_recovery_required)
            self.assertIsNone(server.native_relay_owner)
            server.service_actions()
            factory.assert_called_once_with()
        finally:
            server.server_close()

    def test_native_deferred_signed_tls_claim_releases_slot_and_keeps_mac(self):
        import http.client
        import threading
        from unittest import mock
        from drlink_db_watch import get_watcher
        from drlink_mcp_runtime import open_native_deadline_queue
        queue = open_native_deadline_queue(1)
        if queue is None:
            self.skipTest("new native deadline queue unavailable")
        queue.stop()
        queue.close()
        root = Path(self.tmp.name)
        key, pub, mac = _write_identity(root / "agent", MACHINE_A, "agent-a")
        state = self.mod.empty_registry()
        state["clients"][MACHINE_A] = {
            "hostname": "agent-a", "services": {}, "mgmt_status": "enrolled",
            "mgmt_pubkey": pub, "mgmt_mac_key": mac,
        }
        self.mod.atomic_write_json(self.cfg["registry_file"], state)
        pki = frp_pki.ensure_pki(str(root / "pki"), "127.0.0.1")
        ctx = self.mod.allocator_ssl_context({"tls_server_cert":pki["server_crt"],
                                             "tls_server_key":pki["server_key"]})
        trust = ssl.create_default_context(cafile=pki["ca_crt"])
        with mock.patch.object(self.mod,"ALLOCATOR_MAX_CONCURRENT",2):
            server = self.mod.make_allocator_server(self.allocator,"127.0.0.1",0,ctx)
        server.max_parked = 2
        server.enable_native_ingress()
        self.assertIsNotNone(server.native_accept)
        server.enable_native_deferred()
        thread = threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01})
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join,2)
        self.addCleanup(server.shutdown)
        watcher=get_watcher(self.seed.db_file)
        self.addCleanup(watcher.stop)
        port=server.server_address[1]
        path="/v1/ai-jobs/claim"
        body=b'{"limit":1,"wait_ms":6000}'
        headers,_,nonce,_=_signed_headers(key,MACHINE_A,body,MGMT.MGMT_OP_AI_JOB_CLAIM,"POST",path)
        headers["Connection"]="close"
        def open_claim(request_headers, payload=body):
            c=http.client.HTTPSConnection("127.0.0.1",port,context=trust,timeout=10)
            c.request("POST",path,payload,request_headers)
            return c
        def read(c):
            try:
                r=c.getresponse()
                return r.status,json.loads(r.read())
            finally:
                c.close()
        # Verify the exact signed response bytes using the enrolled key.
        def verify(payload, expected_nonce):
            self.assertEqual(payload["request_nonce"],expected_nonce)
            received=payload.pop("response_hmac")
            self.assertEqual(received,MGMT.hmac_hex(mac,MGMT.canonical_json(payload)))
        def wait_for_ingress_release():
            # Two slots, at most one continuation worker. Once both slots
            # are observed free, the previous ingress has unwound; a timer
            # wake can no longer consume all ingress capacity.
            self.assertTrue(server._slot_sem.acquire(timeout=2))
            try:
                self.assertTrue(server._slot_sem.acquire(timeout=2))
                server._slot_sem.release()
            finally:
                server._slot_sem.release()
        first=open_claim(headers)
        self.addCleanup(first.close)
        deadline=time.monotonic()+2
        while watcher.subscription_count()<1 and time.monotonic()<deadline:
            time.sleep(.005)
        self.assertEqual(watcher.subscription_count(),1)
        wait_for_ingress_release()
        # The shared claim-work gate may temporarily refuse ingress while
        # a continuation is executing. Once admitted, the same nonce must
        # be rejected as replay; SERVER_BUSY itself must never consume it.
        deadline = time.monotonic() + 2
        while True:
            code,payload=read(open_claim(headers))
            if code != 503:
                break
            self.assertEqual(payload["error_class"],"SERVER_BUSY")
            self.assertLess(time.monotonic(),deadline,payload)
            time.sleep(.02)
        self.assertEqual(code,403,payload)
        self.assertEqual(payload["error_class"],"REPLAY_REJECTED")
        wait_for_ingress_release()
        # Another admitted empty claim occupies the other parked token,
        # not another active worker. A third gets a signed empty reply.
        h2,_,n2,_=_signed_headers(key,MACHINE_A,body,MGMT.MGMT_OP_AI_JOB_CLAIM,"POST",path)
        # A keep-alive claim must also park without a dedicated worker.
        h2["Connection"]="keep-alive"
        second=open_claim(h2)
        self.addCleanup(second.close)
        deadline=time.monotonic()+2
        while watcher.subscription_count()<2 and time.monotonic()<deadline:
            time.sleep(.005)
        self.assertEqual(watcher.subscription_count(),2)
        self.assertEqual(server._parked,2)
        wait_for_ingress_release()
        h3,_,n3,_=_signed_headers(key,MACHINE_A,body,MGMT.MGMT_OP_AI_JOB_CLAIM,"POST",path)
        h3["Connection"]="close"
        code,payload=read(open_claim(h3))
        self.assertEqual(code,200,payload)
        verify(payload,n3)
        self.assertEqual(payload["jobs"],[])
        wait_for_ingress_release()
        # Another persistent request shares the same cap.
        legacy_headers,_,legacy_nonce,_=_signed_headers(key,MACHINE_A,body,MGMT.MGMT_OP_AI_JOB_CLAIM,"POST",path)
        legacy_headers["Connection"]="keep-alive"
        code,payload=read(open_claim(legacy_headers))
        self.assertEqual(code,200,payload)
        verify(payload,legacy_nonce)
        self.assertEqual(payload["jobs"],[])
        self.assertEqual(server._parked,2)
        # Real SQLite enqueue wakes a native token. A single job cannot
        # be delivered twice even when both subscriptions are signalled.
        job=self.seed.enqueue_ai_job(principal_id=None,endpoint_object_id=None,
            client_id=MACHINE_A,capability="read_file",arguments={"path":"/fixture"},
            patterns=["/fixture"],timeout=30)
        from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
        with ThreadPoolExecutor(max_workers=2) as readers:
            pending={readers.submit(read,first):nonce,readers.submit(read,second):n2}
            ready,_=wait(pending,timeout=3,return_when=FIRST_COMPLETED)
            self.assertEqual(len(ready),1)
            done=ready.pop()
            status,payload=done.result()
            self.assertEqual(status,200,payload)
            verify(payload,pending.pop(done))
            self.assertEqual([r["id"] for r in payload["jobs"]],[job])
            claimed=payload["jobs"][0]
            self.assertEqual(self.seed.conn.execute("SELECT status FROM ai_jobs WHERE id=?",(job,)).fetchone()[0],"running")
            wait_for_ingress_release()
            self.assertEqual(watcher.subscription_count(),1)
            # Completion must get the remaining active capacity while another
            # authenticated request remains parked.
            complete_path="/v1/ai-jobs/complete"
            complete=json.dumps({"id":job,"claim_token":claimed["claim_token"],
                "attempt_id":claimed["attempt_id"],"result":{"ok":True}}).encode()
            ch,_,cn,_=_signed_headers(key,MACHINE_A,complete,MGMT.MGMT_OP_AI_JOB_COMPLETE,"POST",complete_path)
            ch["Connection"]="close"
            c=http.client.HTTPSConnection("127.0.0.1",port,context=trust,timeout=4)
            c.request("POST",complete_path,complete,ch)
            status,payload=read(c)
            self.assertEqual(status,200,payload)
            verify(payload,cn)
            self.assertTrue(payload["ok"])
            for f,expected_nonce in pending.items():
                status,payload=f.result(timeout=6)
                self.assertEqual(status,200,payload)
                verify(payload,expected_nonce)
                self.assertEqual(payload["jobs"],[])
        deadline=time.monotonic()+2
        while watcher.subscription_count() and time.monotonic()<deadline:
            time.sleep(.005)
        self.assertEqual(watcher.subscription_count(),0)
        wait_for_ingress_release()
        # Server shutdown retires an outstanding token and its original
        # TLS socket without sending an unconfirmed result.
        h4,_,_,_=_signed_headers(key,MACHINE_A,body,MGMT.MGMT_OP_AI_JOB_CLAIM,"POST",path)
        h4["Connection"]="close"
        held=open_claim(h4)
        self.addCleanup(held.close)
        deadline=time.monotonic()+2
        while watcher.subscription_count()<1 and time.monotonic()<deadline:
            time.sleep(.005)
        self.assertEqual(watcher.subscription_count(),1)
        wait_for_ingress_release()
        server.shutdown()
        thread.join(2)
        server.server_close()
        self.assertEqual(watcher.subscription_count(),0)
        self.assertEqual(server._parked,0)
        self.assertFalse(server.native_deferred._dispatcher.is_alive())
        self.assertTrue(server.idle_probe_reader.closed)
        self.assertIsNone(server.idle_probe_reader.entry)
        with self.assertRaises((http.client.RemoteDisconnected, OSError)):
            held.getresponse()

    def test_deferred_idle_probe_never_returns_a_response_or_bypasses_full_validation(self):
        from types import SimpleNamespace
        from unittest import mock
        auth = SimpleNamespace(machine_id=MACHINE_A)
        handler = SimpleNamespace(server=SimpleNamespace(native_deferred=None),
                                  send_json=mock.Mock())
        task = self.mod.DeferredAllocatorClaim(handler, self.allocator, self.seed,
                                               auth, 1, 25)
        task._first_step = False
        with mock.patch.object(self.mod,"_open_control_plane",return_value=None) as opened:
            self.assertGreater(task.step(),0)
            opened.assert_not_called()
            handler.send_json.assert_not_called()
            job = self.seed.enqueue_ai_job(principal_id=None,endpoint_object_id=None,
                client_id=MACHINE_A,capability="read_file",arguments={"path":"/fixture"},
                patterns=["/fixture"],timeout=30)
            self.assertIsNone(task.step())
            opened.assert_called_once()
            self.assertEqual(handler.send_json.call_args.args[0],503)
            handler.send_json.reset_mock()
            opened.reset_mock()
            self.seed.conn.execute("DELETE FROM ai_jobs WHERE id=?",(job,))
            task.deadline = time.monotonic() - 1
            self.assertIsNone(task.step())
            opened.assert_called_once()
            self.assertEqual(handler.send_json.call_args.args[0],503)
        task.deadline = time.monotonic() + 25
        task.db_identity = (-1,-1)
        self.assertFalse(task._idle_probe())
        task.db_identity = self.seed._db_ident
        with mock.patch("drlink_control_db.connect_read_only",side_effect=OSError("fixture")):
            self.assertFalse(task._idle_probe())

    def test_deferred_claim_ends_without_a_job_once_the_agent_connection_closed(self):
        """A restarted Agent left its parked claim behind, which took the next job for nobody."""
        import socket
        from types import SimpleNamespace
        from unittest import mock
        near, far = socket.socketpair()
        self.addCleanup(near.close)
        self.addCleanup(far.close)
        handler = SimpleNamespace(server=SimpleNamespace(native_deferred=None),
                                  send_json=mock.Mock(), request=near)
        task = self.mod.DeferredAllocatorClaim(handler, self.allocator, self.seed,
                                               SimpleNamespace(machine_id=MACHINE_A), 1, 25)
        task._first_step = False
        self.assertGreater(task.step(), 0)
        job = self.seed.enqueue_ai_job(principal_id=None, endpoint_object_id=None,
            client_id=MACHINE_A, capability="read_file", arguments={"path": "/fixture"},
            patterns=["/fixture"], timeout=30)
        far.close()
        with mock.patch.object(self.mod, "_open_control_plane") as opened:
            self.assertIsNone(task.step())
            opened.assert_not_called()
        handler.send_json.assert_not_called()
        self.assertEqual(self.seed.get_ai_job(job)["status"], "queued")

    def test_deferred_claim_rejects_replaced_db_even_at_same_path(self):
        from types import SimpleNamespace
        from unittest import mock
        auth = SimpleNamespace(machine_id=MACHINE_A)
        for case in ("different-open-inode", "changed-live-inode", "unknown-inode", "same-inode"):
            with self.subTest(case=case):
                handler = SimpleNamespace(server=SimpleNamespace(native_deferred=None),
                                          send_json=mock.Mock())
                task = self.mod.DeferredAllocatorClaim(handler, self.allocator,
                                                       self.seed, auth, 1, 25)
                opened = mock.Mock()
                opened.db_file = self.seed.db_file
                ident = self.seed._db_ident
                opened._db_ident = ((-1, -1) if case == "different-open-inode"
                                    else ident)
                opened._db_file_ident.return_value = (
                    (-1, -1) if case == "changed-live-inode" else
                    None if case == "unknown-inode" else opened._db_ident)
                with mock.patch.object(self.allocator, "open_ai_request_plane",
                                       return_value=opened), \
                     mock.patch.object(self.mod.MGMT_SYNC, "resume_deferred_ai_claim",
                                       return_value=(200, {"jobs": []})) as resume:
                    self.assertIsNone(task.step())
                    if case == "same-inode":
                        resume.assert_called_once_with(opened, auth, 1, False)
                        self.assertEqual(handler.send_json.call_args.args[0], 200)
                    else:
                        resume.assert_not_called()
                        self.assertEqual(handler.send_json.call_args.args[0], 503)
                    opened.close.assert_called_once()

    def test_deferred_claim_rejects_actual_same_path_database_replacement(self):
        import sqlite3
        from types import SimpleNamespace
        from unittest import mock
        handler = SimpleNamespace(server=SimpleNamespace(native_deferred=None),
                                  send_json=mock.Mock())
        auth = SimpleNamespace(machine_id=MACHINE_A)
        task = self.mod.DeferredAllocatorClaim(handler, self.allocator,
                                               self.seed, auth, 1, 25)
        path = self.seed.db_file
        replacement = path.with_name("fixture-replacement.db")
        # Use a complete SQLite backup and replace only this disposable DB.
        # Close both connections so no old WAL remains attached.
        target = sqlite3.connect(str(replacement))
        try:
            self.seed.conn.backup(target)
        finally:
            target.close()
        self.seed.close()
        os.replace(str(replacement), str(path))
        st = path.stat()
        self.assertNotEqual((st.st_dev, st.st_ino), task.db_identity)
        self.assertFalse(task._idle_probe())
        with mock.patch.object(self.mod.MGMT_SYNC, "resume_deferred_ai_claim") as resume:
            self.assertIsNone(task.step())
            resume.assert_not_called()
        self.assertEqual(handler.send_json.call_args.args[0], 503)
        # The new DB itself remains usable; the old admission alone is refused.
        opened = self.allocator.open_ai_request_plane()
        self.assertIsNotNone(opened)
        try:
            self.assertEqual(opened.conn.execute(
                "SELECT id FROM clients WHERE id=?", (MACHINE_A,)).fetchone()[0], MACHINE_A)
        finally:
            opened.close()

    def test_native_claim_work_reserves_completion_and_lifecycle_capacity(self):
        """Actual TLS: both admission and resume share a claim-only limit.

        Hold one classified claim at a deterministic seam, not a timing
        race. Another signed claim is refused before nonce/DB mutation;
        completion and lifecycle still pass their real signed handlers.
        """
        import http.client
        import threading
        from concurrent.futures import ThreadPoolExecutor
        from unittest import mock
        from drlink_db_watch import get_watcher
        from drlink_mcp_runtime import open_native_deadline_queue

        if not sys.platform.startswith("linux"):
            self.skipTest("native Linux ingress required")
        queue = open_native_deadline_queue(1)
        if queue is None:
            self.skipTest("native deadline queue unavailable")
        queue.stop()
        queue.close()
        root = Path(self.tmp.name)
        key, pub, mac = _write_identity(root / "agent", MACHINE_A, "agent-a")
        state = self.mod.empty_registry()
        state["clients"][MACHINE_A] = {
            "hostname": "agent-a", "services": {}, "mgmt_status": "enrolled",
            "mgmt_pubkey": pub, "mgmt_mac_key": mac,
        }
        self.mod.atomic_write_json(self.cfg["registry_file"], state)
        # Create two already-running jobs; completion must still be admitted
        # when the only claim work permit is occupied.
        for _ in range(2):
            self.seed.enqueue_ai_job(principal_id=None,endpoint_object_id=None,
                client_id=MACHINE_A,capability="read_file",arguments={"path":"/fixture"},
                patterns=["/fixture"],timeout=60)
        jobs = self.seed.claim_ai_jobs(MACHINE_A,limit=2)
        self.assertEqual(len(jobs),2)
        pki = frp_pki.ensure_pki(str(root / "pki"), "127.0.0.1")
        ctx = self.mod.allocator_ssl_context({"tls_server_cert":pki["server_crt"],
                                             "tls_server_key":pki["server_key"]})
        trust = ssl.create_default_context(cafile=pki["ca_crt"])
        with mock.patch.object(self.mod,"ALLOCATOR_MAX_CONCURRENT",2):
            server = self.mod.make_allocator_server(self.allocator,"127.0.0.1",0,ctx)
        server.enable_native_ingress()
        server.enable_native_deferred()
        self.assertIsNotNone(server.native_deferred)
        thread = threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01})
        thread.start()
        watcher = get_watcher(self.seed.db_file)
        entered, release = threading.Event(), threading.Event()
        resumed, resume_release = threading.Event(), threading.Event()
        claim_path = "/v1/ai-jobs/claim"
        complete_path = "/v1/ai-jobs/complete"
        lifecycle_path = "/v1/agent-lifecycle"
        body = b'{"limit":1,"wait_ms":25000}'
        dispatch = self.mod.MGMT_SYNC.handle_allocator_http
        resume = self.mod.MGMT_SYNC.resume_deferred_ai_claim
        port = server.server_address[1]

        def blocked_dispatch(plane, method, path, *args, **kwargs):
            if path == claim_path:
                entered.set()
                if not release.wait(8):
                    raise RuntimeError("claim test release missing")
            return dispatch(plane,method,path,*args,**kwargs)

        def blocked_resume(*args, **kwargs):
            resumed.set()
            if not resume_release.wait(8):
                raise RuntimeError("resume test release missing")
            return resume(*args,**kwargs)

        def when_free(request):
            """With two slots, a slow host still owns the slot of the answer just read."""
            deadline = time.monotonic() + 3
            while True:
                try:
                    return request()
                except (ConnectionResetError, ssl.SSLEOFError):
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(.02)

        def post(path, payload, op):
            return when_free(lambda: post_once(path, payload, op))

        def post_once(path, payload, op):
            headers,_,nonce,_ = _signed_headers(key,MACHINE_A,payload,op,"POST",path)
            headers["Connection"] = "close"
            connection = http.client.HTTPSConnection("127.0.0.1",port,context=trust,timeout=15)
            try:
                connection.request("POST",path,payload,headers)
                response = connection.getresponse()
                return response.status,json.loads(response.read()),nonce
            finally:
                connection.close()

        def verified(receipt):
            code,payload,nonce = receipt
            self.assertEqual(code,200,payload)
            self.assertEqual(payload["request_nonce"],nonce)
            received = payload.pop("response_hmac")
            self.assertEqual(received,MGMT.hmac_hex(mac,MGMT.canonical_json(payload)))
            return payload

        def check_busy_then_complete(job):
            status,payload,rejected_nonce = post(claim_path,body,MGMT.MGMT_OP_AI_JOB_CLAIM)
            self.assertEqual(status,503,payload)
            self.assertEqual(payload["error_class"],"SERVER_BUSY")
            self.assertIsNone(self.allocator.check_nonce(MACHINE_A,rejected_nonce,int(time.time())))
            completion = json.dumps({"id":job["id"],"claim_token":job["claim_token"],
                "attempt_id":job["attempt_id"],"result":{"ok":True}}).encode()
            self.assertTrue(verified(post(complete_path,completion,MGMT.MGMT_OP_AI_JOB_COMPLETE))["ok"])
            self.assertEqual(self.seed.get_ai_job(job["id"])["status"],"done")
            verified(post(lifecycle_path,b'{"state":"connected"}',MGMT.MGMT_OP_AGENT_LIFECYCLE))
            # Health/control also has a free ingress slot despite claim work.
            def health():
                c = http.client.HTTPSConnection("127.0.0.1",port,context=trust,timeout=4)
                try:
                    c.request("GET","/healthz",headers={"Connection":"close"})
                    response = c.getresponse()
                    self.assertEqual(response.status,200,response.read())
                finally:
                    c.close()
            when_free(health)

        try:
            with mock.patch.object(self.mod.MGMT_SYNC,"handle_allocator_http",side_effect=blocked_dispatch), \
                 mock.patch.object(self.mod.MGMT_SYNC,"resume_deferred_ai_claim",side_effect=blocked_resume), \
                 ThreadPoolExecutor(max_workers=1) as reader:
                pending = reader.submit(post,claim_path,body,MGMT.MGMT_OP_AI_JOB_CLAIM)
                try:
                    self.assertTrue(entered.wait(3))
                    check_busy_then_complete(jobs[0])
                    release.set()
                    self.assertTrue(resumed.wait(3))
                    check_busy_then_complete(jobs[1])
                    new_job = self.seed.enqueue_ai_job(principal_id=None,endpoint_object_id=None,
                        client_id=MACHINE_A,capability="read_file",arguments={"path":"/fixture"},
                        patterns=["/fixture"],timeout=30)
                    resume_release.set()
                    reply = verified(pending.result(timeout=5))
                    self.assertEqual([job["id"] for job in reply["jobs"]],[new_job])
                finally:
                    release.set()
                    resume_release.set()
                    # If a test assertion fails while the request is held,
                    # close its exact listener rather than wait 25 seconds.
                    if not pending.done():
                        server.shutdown()
                        thread.join(2)
                        server.server_close()
        finally:
            release.set()
            resume_release.set()
            server.shutdown()
            thread.join(2)
            server.server_close()
            watcher.stop()
        self.assertEqual(server._parked,0)
        self.assertTrue(server.try_claim_work())
        server.release_claim_work()

    def test_native_agent_signed_https_reuse_proxy_and_no_replay(self):
        import threading
        from unittest import mock
        from connect_proxy_fixture import Server as ProxyServer
        from drlink_agent_proxy import save_proxy, parse_proxy_url
        from drlink_mcp_runtime import open_native_framed_stream
        if open_native_framed_stream() is None:
            self.skipTest("new native framed stream unavailable")
        root = Path(self.tmp.name)
        agent_root = root / "agent"
        key, pub, mac = _write_identity(agent_root, MACHINE_A, "agent-a")
        state = self.mod.empty_registry()
        state["clients"][MACHINE_A] = {
            "hostname": "agent-a", "services": {}, "mgmt_status": "enrolled",
            "mgmt_pubkey": pub, "mgmt_mac_key": mac,
        }
        self.mod.atomic_write_json(self.cfg["registry_file"], state)
        pki = frp_pki.ensure_pki(str(root / "pki"), "127.0.0.1")
        ca = agent_root / "etc/frp/allocator-ca.crt"
        original_ca = Path(pki["ca_crt"]).read_bytes()
        ca.write_bytes(original_ca)
        ctx = self.mod.allocator_ssl_context({"tls_server_cert":pki["server_crt"],
                                             "tls_server_key":pki["server_key"]})
        server = self.mod.make_allocator_server(self.allocator,"127.0.0.1",0,ctx)
        server.enable_native_ingress()
        server.enable_native_deferred()
        thread = threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01})
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join,2)
        self.addCleanup(server.shutdown)
        port=server.server_address[1]
        url="https://127.0.0.1:%d/v1/ai-jobs/claim" % port
        proxy=ProxyServer(("127.0.0.1",0),"fixture:secret")
        proxy_thread=threading.Thread(target=proxy.serve_forever,daemon=True)
        proxy_thread.start()
        self.addCleanup(proxy.server_close)
        self.addCleanup(proxy.shutdown)
        def claim():
            return mgmt._request_json("POST",url,{"limit":1},root=str(agent_root))
        with mock.patch.dict(os.environ,{"HTTP_PROXY":"http://127.0.0.1:1",
                                        "HTTPS_PROXY":"http://127.0.0.1:1",
                                        "NO_PROXY":"*"}), \
                mock.patch.object(mgmt,"_tls_context",wraps=mgmt._tls_context) as build, \
                mgmt.agent_management_transport() as session:
            self.assertIsNotNone(session)
            self.assertEqual(claim(),{"jobs":[]})
            first=session.connection
            first_context=session.context
            self.assertIsNotNone(first.sock)
            self.assertEqual(claim(),{"jobs":[]})
            self.assertIs(session.connection,first)
            self.assertIs(session.context,first_context)
            self.assertEqual(build.call_count,1)
            self.assertEqual(proxy.events,[])
            # An explicit saved proxy invalidates both cached trust/session
            # ownership. NO_PROXY must not bypass it.
            save_proxy(parse_proxy_url("http://fixture:secret@127.0.0.1:%d" %
                                       proxy.server_address[1]),str(agent_root))
            self.assertEqual(claim(),{"jobs":[]})
            proxied=session.connection
            self.assertIsNot(proxied,first)
            self.assertIsNone(first.sock)
            self.assertEqual(claim(),{"jobs":[]})
            self.assertIs(session.connection,proxied)
            self.assertEqual(proxy.events,["OK CONNECT 127.0.0.1:%d"%port])
            self.assertEqual(build.call_count,2)
            # Once the server has answered, simulate loss of the response.
            # One signed request was sent; no automatic replay/direct path.
            with mock.patch.object(session.native,"read",side_effect=OSError("fixture lost response")) as read, \
                    mock.patch.object(mgmt,"_sign_request_headers",wraps=mgmt._sign_request_headers) as sign:
                with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                    claim()
                self.assertEqual(read.call_count,1)
                self.assertEqual(sign.call_count,1)
            self.assertIsNone(session.connection)
            self.assertEqual(len(proxy.events),1)
            self.assertEqual(claim(),{"jobs":[]})
            self.assertEqual(len(proxy.events),2)
            ca.write_text("invalid trust")
            with self.assertRaises(mgmt.MgmtSyncError) as raised:
                claim()
            self.assertNotIsInstance(raised.exception,mgmt.MgmtAmbiguousWriteError)
            self.assertIsNone(session.connection)
            self.assertEqual(len(proxy.events),2)
            ca.write_bytes(original_ca)
            self.assertEqual(claim(),{"jobs":[]})
            self.assertEqual(len(proxy.events),3)
            # An idle connection is retired even when no further exchange
            # occurs; the one reusable idle worker is not per-request.
            idle_worker=session._idle_worker
            deadline=time.monotonic()+3
            while session.connection is not None and time.monotonic()<deadline:
                time.sleep(.01)
            self.assertIsNone(session.connection)
            self.assertIs(session._idle_worker,idle_worker)
            # A refused authenticated CONNECT must never use Direct.
            save_proxy(parse_proxy_url("http://fixture:wrong@127.0.0.1:%d" %
                                       proxy.server_address[1]),str(agent_root))
            with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                claim()
            self.assertIsNone(session.connection)
            self.assertEqual(proxy.events[-1],"DENY 407 CONNECT 127.0.0.1:%d"%port)
            self.assertEqual(len(proxy.events),4)
        self.assertFalse(idle_worker.is_alive())
        # The parser's declared length is an exact boundary before auth.
        import http.client
        body=b'{"limit":1}'
        headers,_,nonce,_=_signed_headers(key,MACHINE_A,body,MGMT.MGMT_OP_AI_JOB_CLAIM,
                                          "POST","/v1/ai-jobs/claim")
        headers["Content-Length"]=str(len(body)+1)
        headers["Connection"]="close"
        client_context=ssl.create_default_context(cafile=str(ca))
        with mock.patch.object(self.mod,"ALLOCATOR_REQUEST_TIMEOUT_SEC",.2):
            c=http.client.HTTPSConnection("127.0.0.1",port,context=client_context,timeout=3)
            try:
                c.request("POST","/v1/ai-jobs/claim",body,headers)
                response=c.getresponse()
                self.assertEqual(response.status,400)
                response.read()
            finally:
                c.close()
        self.assertIsNone(self.allocator.check_nonce(MACHINE_A,nonce,int(time.time())))
        # Once response headers/body are partially sent, a native error
        # may close the TLS connection but must not emit a second response.
        headers,_,nonce,_=_signed_headers(key,MACHINE_A,body,MGMT.MGMT_OP_AI_JOB_CLAIM,
                                          "POST","/v1/ai-jobs/claim")
        headers["Connection"]="close"
        def fail_write(writer, data, sock):
            writer(data[:2])
            raise OSError("fixture partial response")
        with mock.patch.object(server.native_framed_stream,"write",side_effect=fail_write) as write:
            c=http.client.HTTPSConnection("127.0.0.1",port,context=client_context,timeout=3)
            try:
                c.request("POST","/v1/ai-jobs/claim",body,headers)
                response=c.getresponse()
                self.assertEqual(response.status,200)
                with self.assertRaises(http.client.IncompleteRead):
                    response.read()
            finally:
                c.close()
            self.assertEqual(write.call_count,1)
        self.assertEqual(self.allocator.check_nonce(MACHINE_A,nonce,int(time.time())),"replayed request")

    def test_ai_claim_authentication_and_nonce_commit_share_registry_lock(self):
        from unittest import mock
        key, pub, mac = _write_identity(Path(self.tmp.name) / "agent", MACHINE_A, "agent-a")
        state = self.mod.empty_registry()
        state["clients"][MACHINE_A] = {
            "hostname": "agent-a", "services": {}, "mgmt_status": "enrolled",
            "mgmt_pubkey": pub, "mgmt_mac_key": mac,
        }
        self.mod.atomic_write_json(self.cfg["registry_file"], state)
        body = b'{"limit":1}'
        path = "/v1/ai-jobs/claim"
        headers, _, nonce, _ = _signed_headers(
            key, MACHINE_A, body, MGMT.MGMT_OP_AI_JOB_CLAIM, "POST", path)
        verifier = mgmt.AllocatorMgmtVerifier(self.allocator)
        with mock.patch.object(self.allocator, "registry_lock",
                               wraps=self.allocator.registry_lock) as lock, \
                mock.patch.object(self.allocator, "load_nonces", wraps=self.allocator.load_nonces) as load, \
                mock.patch.object(self.allocator, "save_nonces", wraps=self.allocator.save_nonces) as save:
            code, payload = mgmt.handle_allocator_http(
                self.seed, "POST", path, headers, body, verifier=verifier)
            self.assertEqual(code, 200, payload)
            self.assertEqual(lock.call_count, 1, "AI admission must acquire registry lock once")
            self.assertEqual(load.call_count,1,"AI admission loads one lock-owned nonce snapshot")
            self.assertEqual(save.call_count,1,"unexpired nonce state commits once")
        self.assertEqual(self.allocator.check_nonce(MACHINE_A, nonce, int(time.time())),
                         "replayed request")
        code, payload = mgmt.handle_allocator_http(
            self.seed, "POST", path, headers, body, verifier=verifier)
        self.assertEqual(code, 403, payload)
        self.assertEqual(payload.get("error_class"), "REPLAY_REJECTED")

        # A registry identity without a trusted Managed Host must not consume
        # its nonce or run a job, even if its signature is valid.
        self.seed.conn.execute("UPDATE clients SET trust_status='untrusted' WHERE id=?", (MACHINE_A,))
        headers, _, rejected_nonce, _ = _signed_headers(
            key, MACHINE_A, body, MGMT.MGMT_OP_AI_JOB_CLAIM, "POST", path)
        code, payload = mgmt.handle_allocator_http(
            self.seed, "POST", path, headers, body, verifier=verifier)
        self.assertEqual(code, 403, payload)
        self.assertIsNone(self.allocator.check_nonce(MACHINE_A, rejected_nonce, int(time.time())))

    def test_production_ai_admission_missing_response_key_never_mutates(self):
        from unittest import mock
        key,pub,_mac=_write_identity(Path(self.tmp.name)/"agent",MACHINE_A,"agent-a")
        state=self.mod.empty_registry()
        state["clients"][MACHINE_A]={"hostname":"agent-a","services":{},
            "mgmt_status":"enrolled","mgmt_pubkey":pub}
        self.mod.atomic_write_json(self.cfg["registry_file"],state)
        verifier=mgmt.AllocatorMgmtVerifier(self.allocator)
        for op,path,body in (
            (MGMT.MGMT_OP_AI_JOB_CLAIM,"/v1/ai-jobs/claim",b'{"limit":1}'),
            (MGMT.MGMT_OP_AI_JOB_COMPLETE,"/v1/ai-jobs/complete",b'{"id":"fixture"}'),
        ):
            headers,_,nonce,_=_signed_headers(key,MACHINE_A,body,op,"POST",path)
            with mock.patch.object(mgmt,"server_claim_ai_jobs") as claim, \
                    mock.patch.object(mgmt,"server_complete_ai_job") as complete:
                code,payload=mgmt.handle_allocator_http(self.seed,"POST",path,headers,body,verifier=verifier)
                self.assertEqual(code,403,payload)
                claim.assert_not_called()
                complete.assert_not_called()
            self.assertIsNone(self.allocator.check_nonce(MACHINE_A,nonce,int(time.time())))

    def test_parallel_ai_claim_replay_and_failed_nonce_write_fail_closed(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from unittest import mock

        key, pub, mac = _write_identity(Path(self.tmp.name) / "agent", MACHINE_A, "agent-a")
        state = self.mod.empty_registry()
        state["clients"][MACHINE_A] = {
            "hostname": "agent-a", "services": {}, "mgmt_status": "enrolled",
            "mgmt_pubkey": pub, "mgmt_mac_key": mac,
        }
        self.mod.atomic_write_json(self.cfg["registry_file"], state)
        path, body = "/v1/ai-jobs/claim", b'{"limit":1}'
        headers, _, nonce, _ = _signed_headers(
            key, MACHINE_A, body, MGMT.MGMT_OP_AI_JOB_CLAIM, "POST", path)
        verifier = mgmt.AllocatorMgmtVerifier(self.allocator)
        with mock.patch.object(self.allocator, "save_nonces", side_effect=OSError("injected fsync failure")), \
             mock.patch.object(mgmt, "server_claim_ai_jobs", wraps=mgmt.server_claim_ai_jobs) as claim:
            code, payload = mgmt.handle_allocator_http(
                self.seed, "POST", path, headers, body, verifier=verifier)
            self.assertEqual(code, 500, payload)
            claim.assert_not_called()
        self.assertIsNone(self.allocator.check_nonce(MACHINE_A, nonce, int(time.time())))

        # The merged allocator opens a request-local plane through this factory;
        # it no longer exposes the retired Allocator.ai_job_plane() pool API.
        ready = Barrier(2)
        connection_ids = []

        def request():
            plane = self.mod._open_control_plane(self.allocator.cfg)
            self.assertIsNotNone(plane)
            connection_ids.append(id(plane.conn))
            try:
                ready.wait(timeout=10)
                return mgmt.handle_allocator_http(
                    plane, "POST", path, headers, body, verifier=verifier)
            finally:
                plane.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: request(), range(2)))
        self.assertEqual(len(set(connection_ids)), 2)
        self.assertEqual(sorted(code for code, _ in outcomes), [200, 403])
        denied = next(payload for code, payload in outcomes if code == 403)
        self.assertEqual(denied.get("error_class"), "REPLAY_REJECTED")

class MgmtApiAuthTests(unittest.TestCase):
    def setUp(self):
        self.server_tmp = tempfile.mkdtemp(prefix="drlink-mgmt-auth-srv-")
        self.agent_tmp = tempfile.mkdtemp(prefix="drlink-mgmt-auth-agt-")
        Path(self.server_tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.server_tmp, "etc/drlink/config.json").write_text(
            '{"role":"server"}\n', encoding="utf-8"
        )
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ.pop("DRLINK_MGMT_TOKEN", None)
        os.environ.pop("DRLINK_MGMT_INSECURE", None)
        self.server = ControlPlane(self.server_tmp)
        v24.ensure_v2_schema(self.server.conn)
        v24.set_service_object(self.server, "ssh", type="tcp", port=22, oneshot=True)
        self.key_a, self.pub_a, self.mac_a = _write_identity(
            Path(self.agent_tmp), MACHINE_A, "agent-a"
        )
        self.server.upsert_client(MACHINE_A, label="agent-a", hostname="agent-a")
        self.verifier = mgmt.InMemoryMgmtVerifier()
        self.verifier.enroll(MACHINE_A, self.pub_a, mac_key=self.mac_a, hostname="agent-a")
        self.httpd, self.base, _ = mgmt.start_mgmt_server(
            self.server, verifier=self.verifier
        )
        os.environ["DRLINK_MGMT_URL"] = self.base
        Path(self.agent_tmp, "etc/frp/server-endpoint.json").write_text(
            '{"mgmt_url":"%s"}\n' % self.base, encoding="utf-8"
        )

    def tearDown(self):
        mgmt.stop_mgmt_server(self.httpd)
        self.server.close()
        for k in (
            "DRLINK_SKIP_ACTIVATION",
            "DRLINK_CONFIRM",
            "DRLINK_MGMT_URL",
            "DRLINK_MGMT_TOKEN",
            "DRLINK_MGMT_INSECURE",
        ):
            os.environ.pop(k, None)

    def test_native_management_signing_has_no_per_request_openssl_subprocess(self):
        from unittest import mock
        if getattr(MGMT, "_NATIVE_EC", None) is None:
            self.skipTest("optional cryptography package unavailable")
        path = "/v1/ai-jobs/claim"
        body = b'{"limit":1}'
        with mock.patch.object(MGMT.subprocess, "run", wraps=MGMT.subprocess.run) as proc:
            headers = mgmt._sign_request_headers("POST", self.base + path, body,
                                                root=self.agent_tmp)
            self.assertEqual(proc.call_count, 0,
                             "native management signing must not spawn OpenSSL")
        # Wire compatibility with the legacy portable verifier is mandatory.
        with mock.patch.object(MGMT, "_NATIVE_EC", None):
            error, _, _ = MGMT.verify_signed_mgmt_request(
                self.pub_a, MACHINE_A, headers, body, op=MGMT.MGMT_OP_AI_JOB_CLAIM,
                method="POST", path=path)
            self.assertIsNone(error)
            error, _, _ = MGMT.verify_signed_mgmt_request(
                self.pub_a, MACHINE_A, headers, b'{"limit":2}',
                op=MGMT.MGMT_OP_AI_JOB_CLAIM, method="POST", path=path)
            self.assertIsNotNone(error)

    def test_concurrent_signed_lifecycle_requests_use_distinct_db_connections(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from unittest import mock

        entered = Barrier(2)
        connection_ids = []
        original = mgmt.handle_allocator_http

        def observed(plane, *args, **kwargs):
            connection_ids.append(id(plane.conn))
            entered.wait(timeout=5)
            return original(plane, *args, **kwargs)

        with mock.patch.object(mgmt, "handle_allocator_http", side_effect=observed):
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [
                    pool.submit(mgmt.report_agent_lifecycle_on_server,
                                root=self.agent_tmp, state="connected")
                    for _ in range(2)
                ]
                results = []
                errors = []
                for future in futures:
                    try:
                        results.append(future.result(timeout=12))
                    except Exception as exc:
                        errors.append(type(exc).__name__)
        self.assertEqual(len(set(connection_ids)), 2,
                         "concurrent HTTP handlers must not share one SQLite connection")
        self.assertFalse(errors, errors)
        self.assertEqual(len(results), 2)

    def _snapshot(self):
        hosts = list(self.server.conn.execute("SELECT id FROM clients"))
        ports = list(
            self.server.conn.execute(
                "SELECT public_port FROM port_reservations WHERE released = 0"
            )
        )
        services = list(
            self.server.conn.execute(
                "SELECT id FROM published_services WHERE released = 0"
            )
        )
        return {
            "hosts": len(hosts),
            "ports": len(ports),
            "services": len(services),
            "rev": self.server.current_revision(),
        }

    def _http(self, method, path, headers=None, body=b"", timeout=3):
        req = urllib.request.Request(
            self.base + path,
            data=body if method != "GET" else None,
            headers=headers or {},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                return resp.status, json.loads(raw.decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                payload = {"error": raw.decode("utf-8", errors="replace")}
            return exc.code, payload

    def _create_body(self, name="ssh-access", **extra):
        payload = {
            "name": name,
            "destination": "this-host",
            "service": "ssh",
            "enabled": True,
            "pool_class": "normal",
            "target_host": "127.0.0.1",
            "target_port": 22,
            "target_mode": "self",
        }
        payload.update(extra)
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def test_AGENT_LIFECYCLE_HEARTBEAT_IS_SIGNED_AND_AI_INDEPENDENT(self):
        stale_ai = "2026-09-19T08:29:50Z"
        self.server.conn.execute(
            "UPDATE clients SET last_seen = ? WHERE id = ?", (stale_ai, MACHINE_A)
        )
        self.server.conn.commit()
        before_rev = self.server.current_revision()

        result = mgmt.report_agent_lifecycle_on_server(
            root=self.agent_tmp, state="connected"
        )
        self.assertEqual(result.get("state"), "connected")
        self.assertTrue(result.get("reconcile_required"))
        second = mgmt.report_agent_lifecycle_on_server(
            root=self.agent_tmp, state="connected"
        )
        self.assertFalse(second.get("reconcile_required"))
        row = self.server.conn.execute(
            "SELECT * FROM clients WHERE id = ?", (MACHINE_A,)
        ).fetchone()
        self.assertEqual(row["last_seen"], stale_ai)
        self.assertTrue(row["agent_heartbeat_at"])
        self.assertEqual(row["agent_lifecycle_state"], "connected")
        self.assertEqual(self.server.managed_host_connectivity(row), "connected")
        self.assertEqual(self.server.ai_executor_status(row), "not_ready")
        self.assertEqual(self.server.current_revision(), before_rev)

    def test_CATALOG_DOES_NOT_SUBSTITUTE_FOR_LIFECYCLE_HEARTBEAT(self):
        stale_ai = "2026-09-19T08:29:50Z"
        self.server.conn.execute(
            "UPDATE clients SET last_seen = ?, agent_lifecycle_state = 'disconnected', "
            "agent_heartbeat_at = NULL, connected = 0 WHERE id = ?",
            (stale_ai, MACHINE_A),
        )
        self.server.conn.commit()
        catalog = mgmt.fetch_server_catalog(root=self.agent_tmp)
        self.assertIn("managedHosts", catalog)
        row = self.server.conn.execute(
            "SELECT * FROM clients WHERE id = ?", (MACHINE_A,)
        ).fetchone()
        self.assertEqual(row["last_seen"], stale_ai)
        self.assertEqual(row["agent_lifecycle_state"], "disconnected")
        self.assertIsNone(row["agent_heartbeat_at"])
        self.assertEqual(self.server.managed_host_connectivity(row), "disconnected")
        self.assertEqual(self.server.ai_executor_status(row), "not_ready")

    def test_AGENT_LIFECYCLE_DISCONNECT_INVALIDATES_RUNTIME(self):
        self.server.set_published_service(
            MACHINE_A,
            "ssh-heartbeat",
            service_type="tcp",
            target_mode="self",
            target_host="127.0.0.1",
            target_port=22,
            enabled=True,
            public_port=6022,
        )
        pub = self.server.conn.execute(
            "SELECT id FROM published_services WHERE client_id = ? AND name = ?",
            (MACHINE_A, "ssh-heartbeat"),
        ).fetchone()
        self.server.conn.execute(
            "INSERT OR REPLACE INTO remote_service_meta"
            "(service_id, status, pool_class, destination_name, destination_client_id, "
            "pending_allocation, delete_pending, reason, runtime_verified) "
            "VALUES (?, 'HEALTHY', 'normal', 'this-host', ?, 0, 0, '', 1)",
            (pub["id"], MACHINE_A),
        )
        self.server.conn.commit()
        mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp, state="connected")
        result = mgmt.report_agent_lifecycle_on_server(
            root=self.agent_tmp, state="disconnected"
        )
        self.assertEqual(result.get("state"), "disconnected")
        row = self.server.conn.execute(
            "SELECT * FROM clients WHERE id = ?", (MACHINE_A,)
        ).fetchone()
        meta = self.server.conn.execute(
            "SELECT * FROM remote_service_meta WHERE service_id = ?", (pub["id"],)
        ).fetchone()
        self.assertEqual(self.server.managed_host_connectivity(row), "disconnected")
        self.assertEqual(int(row["connected"] or 0), 0)
        self.assertEqual(int(meta["runtime_verified"] or 0), 0)
        self.assertEqual(meta["status"], "DEGRADED")

    def test_MGMT_AUTH_MISSING_SIGNATURE_REJECT(self):
        before = self._snapshot()
        code, payload = self._http(
            "GET",
            "/v1/catalog",
            headers={"X-Machine-Id": MACHINE_A},
        )
        self.assertEqual(code, 403)
        self.assertNotIn("networkObjects", payload)
        self.assertEqual(self._snapshot(), before)

    def test_MGMT_AUTH_INVALID_SIGNATURE_REJECT(self):
        before = self._snapshot()
        body = self._create_body()
        headers, *_ = _signed_headers(
            self.key_a,
            MACHINE_A,
            body,
            MGMT.MGMT_OP_REMOTE_SERVICE_SET,
            "POST",
            "/v1/remote-services",
        )
        headers["X-Mgmt-Signature"] = "not-a-signature"
        code, payload = self._http("POST", "/v1/remote-services", headers=headers, body=body)
        self.assertEqual(code, 403)
        self.assertEqual(self._snapshot(), before)

    def test_MGMT_AUTH_UNKNOWN_MACHINE_REJECT(self):
        before = self._snapshot()
        other_dir = Path(tempfile.mkdtemp(prefix="drlink-unknown-"))
        key, pub, mac = _write_identity(other_dir, "nonexistent-host", "ghost")
        body = b""
        headers, *_ = _signed_headers(
            key,
            "nonexistent-host",
            body,
            MGMT.MGMT_OP_CATALOG_READ,
            "GET",
            "/v1/catalog",
        )
        code, payload = self._http("GET", "/v1/catalog", headers=headers, body=body)
        self.assertEqual(code, 403)
        self.assertIn("not enrolled", payload.get("error", "").lower() + "unknown")
        self.assertEqual(self._snapshot(), before)
        self.assertIsNone(self.server.get_client("nonexistent-host"))

    def test_UNKNOWN_AGENT_NOT_AUTO_CREATED(self):
        before = self._snapshot()
        code, _payload = self._http(
            "POST",
            "/v1/remote-services",
            headers={
                "X-Drlink-Machine-Id": "brand-new-host",
                "X-Drlink-Hostname": "evil",
                "Content-Type": "application/json",
            },
            body=self._create_body("pwned"),
        )
        self.assertEqual(code, 403)
        after = self._snapshot()
        self.assertEqual(after, before)
        self.assertIsNone(self.server.get_client("brand-new-host"))

    def test_MGMT_AUTH_REVOKED_AGENT_REJECT(self):
        self.verifier.revoke(MACHINE_A)
        before = self._snapshot()
        for method, path, body, op in (
            ("GET", "/v1/catalog", b"", MGMT.MGMT_OP_CATALOG_READ),
            (
                "POST",
                "/v1/remote-services",
                self._create_body(),
                MGMT.MGMT_OP_REMOTE_SERVICE_SET,
            ),
            (
                "DELETE",
                "/v1/remote-services/ssh-access",
                b"",
                MGMT.MGMT_OP_REMOTE_SERVICE_DELETE,
            ),
        ):
            headers, *_ = _signed_headers(
                self.key_a, MACHINE_A, body, op, method, path
            )
            code, payload = self._http(method, path, headers=headers, body=body)
            self.assertEqual(code, 403, payload)
            self.assertEqual(payload.get("error_class"), "REVOKED")
            self.assertIn("revoked", payload.get("error", "").lower())
        self.assertEqual(self._snapshot(), before)

    def test_MGMT_AUTH_WRONG_AGENT_KEY_REJECT(self):
        other = Path(tempfile.mkdtemp(prefix="drlink-other-key-"))
        key_b, pub_b, mac_b = _write_identity(other, MACHINE_B, "agent-b")
        before = self._snapshot()
        body = self._create_body()
        headers, *_ = _signed_headers(
            key_b,
            MACHINE_A,
            body,
            MGMT.MGMT_OP_REMOTE_SERVICE_SET,
            "POST",
            "/v1/remote-services",
        )
        code, _payload = self._http("POST", "/v1/remote-services", headers=headers, body=body)
        self.assertEqual(code, 403)
        self.assertEqual(self._snapshot(), before)

    def test_MGMT_AUTH_TIMESTAMP_MISSING_REJECT(self):
        body = b""
        headers, *_ = _signed_headers(
            self.key_a, MACHINE_A, body, MGMT.MGMT_OP_CATALOG_READ, "GET", "/v1/catalog"
        )
        headers.pop("X-Timestamp")
        code, _payload = self._http("GET", "/v1/catalog", headers=headers, body=body)
        self.assertEqual(code, 403)

    def test_MGMT_AUTH_TIMESTAMP_EXPIRED_REJECT(self):
        body = b""
        headers, *_ = _signed_headers(
            self.key_a,
            MACHINE_A,
            body,
            MGMT.MGMT_OP_CATALOG_READ,
            "GET",
            "/v1/catalog",
            ts=int(time.time()) - 10_000,
        )
        code, _payload = self._http("GET", "/v1/catalog", headers=headers, body=body)
        self.assertEqual(code, 403)

    def test_MGMT_AUTH_TIMESTAMP_FUTURE_REJECT(self):
        body = b""
        headers, *_ = _signed_headers(
            self.key_a,
            MACHINE_A,
            body,
            MGMT.MGMT_OP_CATALOG_READ,
            "GET",
            "/v1/catalog",
            ts=int(time.time()) + 10_000,
        )
        code, _payload = self._http("GET", "/v1/catalog", headers=headers, body=body)
        self.assertEqual(code, 403)

    def test_MGMT_AUTH_TIMESTAMP_VALIDATION(self):
        code, payload = self._http(
            "GET",
            "/v1/catalog",
            headers=_signed_headers(
                self.key_a, MACHINE_A, b"", MGMT.MGMT_OP_CATALOG_READ, "GET", "/v1/catalog"
            )[0],
            body=b"",
        )
        self.assertEqual(code, 200)
        self.assertIn("networkObjects", payload)

    def test_MGMT_AUTH_NONCE_REPLAY_REJECT(self):
        body = self._create_body("replay-svc")
        headers, *_ = _signed_headers(
            self.key_a,
            MACHINE_A,
            body,
            MGMT.MGMT_OP_REMOTE_SERVICE_SET,
            "POST",
            "/v1/remote-services",
        )
        code1, first = self._http("POST", "/v1/remote-services", headers=headers, body=body)
        self.assertEqual(code1, 200, first)
        port = first.get("endpoint_port")
        rev = self.server.current_revision()
        code2, second = self._http("POST", "/v1/remote-services", headers=headers, body=body)
        self.assertEqual(code2, 403, second)
        self.assertEqual(second.get("error_class"), "REPLAY_REJECTED")
        self.assertEqual(self.server.current_revision(), rev)
        ports = list(
            self.server.conn.execute(
                "SELECT public_port FROM port_reservations WHERE released = 0"
            )
        )
        self.assertEqual(len(ports), 1)
        self.assertEqual(int(ports[0]["public_port"]), int(port))

    def test_MGMT_AUTH_BODY_TAMPER_REJECT(self):
        body = self._create_body("orig")
        headers, *_ = _signed_headers(
            self.key_a,
            MACHINE_A,
            body,
            MGMT.MGMT_OP_REMOTE_SERVICE_SET,
            "POST",
            "/v1/remote-services",
        )
        tampered = self._create_body("orig", destination="other-host")
        before = self._snapshot()
        code, _payload = self._http(
            "POST", "/v1/remote-services", headers=headers, body=tampered
        )
        self.assertEqual(code, 403)
        self.assertEqual(self._snapshot(), before)

    def test_MGMT_AUTH_MACHINE_ID_TAMPER_REJECT(self):
        body = self._create_body()
        headers, *_ = _signed_headers(
            self.key_a,
            MACHINE_A,
            body,
            MGMT.MGMT_OP_REMOTE_SERVICE_SET,
            "POST",
            "/v1/remote-services",
        )
        headers["X-Machine-Id"] = MACHINE_B
        before = self._snapshot()
        code, _payload = self._http("POST", "/v1/remote-services", headers=headers, body=body)
        self.assertEqual(code, 403)
        self.assertEqual(self._snapshot(), before)

    def test_MGMT_AUTH_OPERATION_TAMPER_REJECT(self):
        headers, *_ = _signed_headers(
            self.key_a,
            MACHINE_A,
            b"",
            MGMT.MGMT_OP_CATALOG_READ,
            "GET",
            "/v1/catalog",
        )
        before = self._snapshot()
        code, payload = self._http(
            "POST",
            "/v1/remote-services",
            headers=headers,
            body=self._create_body("cross-op"),
        )
        self.assertEqual(code, 403)
        self.assertNotIn("endpoint_port", payload)
        self.assertEqual(self._snapshot(), before)

    def test_MGMT_AUTH_CATALOG_VALID_AGENT_PASS(self):
        v24.set_network_object(
            self.server, "github", type="fqdn", value="github.com", oneshot=True
        )
        catalog = mgmt.fetch_server_catalog(root=self.agent_tmp)
        names = [obj["name"] for obj in catalog.get("networkObjects") or []]
        self.assertIn("github", names)

    def test_catalog_owns_legacy_service_binding_without_port_guessing(self):
        for name in ("rdp", "enrolled-tcp-3389"):
            v24.set_service_object(self.server, name, type="tcp", port=3389, oneshot=True)
        published = mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp, name="rdp", destination="this-host",
            service="enrolled-tcp-3389", enabled=True, pool_class="normal",
            target_host="127.0.0.1", target_port=3389, target_mode="self",
        )
        before = self.server.current_revision()
        catalog = mgmt.fetch_server_catalog(root=self.agent_tmp)
        owned = catalog["ownedRemoteServices"]
        self.assertEqual(len(owned), 1)
        self.assertEqual(owned[0]["name"], "rdp")
        self.assertEqual(owned[0]["service"], "enrolled-tcp-3389")
        self.assertEqual(owned[0]["endpoint_port"], published["endpoint_port"])
        self.assertEqual(owned[0]["publication_id"], published["publication"]["id"])
        self.assertEqual(owned[0]["machine_id"], MACHINE_A)
        self.assertIn("public_hostname", owned[0])
        self.assertIsNone(owned[0]["public_hostname"])
        self.assertEqual(self.server.current_revision(), before)
        self.assertEqual(mgmt.build_catalog_payload(self.server, machine_id=MACHINE_B)["ownedRemoteServices"], [])

    def test_catalog_roundtrip_preserves_public_hostname_and_clear(self):
        v24.set_service_object(self.server, "web", type="tcp", port=8080, oneshot=True)
        def publish(hostname):
            body = json.loads(self._create_body("web-hostname"))
            body.update({"service": "web", "target_port": 8080, "public_hostname": hostname})
            return mgmt._request_json("POST", self.base + "/v1/remote-services", body, root=self.agent_tmp)
        for requested, expected in (("Portal.Example.com.", "portal.example.com"), ("", None)):
            result = publish(requested)
            self.assertEqual(result["public_hostname"], expected)
            revision = self.server.current_revision()
            catalog = mgmt.fetch_server_catalog(root=self.agent_tmp)
            owned = catalog["ownedRemoteServices"]
            self.assertEqual(len(owned), 1)
            self.assertIn("public_hostname", owned[0])
            self.assertEqual(owned[0]["public_hostname"], expected)
            if expected is not None:
                self.assertEqual(owned[0]["endpoint_host"], expected)
            else:
                # Catalog deliberately leaves an unavailable shared endpoint empty;
                # the Agent can fall back to its enrolled address.
                self.assertNotEqual(owned[0]["endpoint_host"], "portal.example.com")
            self.assertEqual(owned[0]["generation"], result["publication_generation"])
            self.assertEqual(self.server.current_revision(), revision)
            self.assertEqual(mgmt.build_catalog_payload(self.server, machine_id=MACHINE_B)["ownedRemoteServices"], [])

    def test_publication_compare_and_set_rejects_stale_offline_writes(self):
        url = self.base + "/v1/remote-services"
        def write(expected, enabled=True):
            body = json.loads(self._create_body("cas-rs", enabled=enabled))
            body["expected_publication_version"] = expected
            return mgmt._request_json("POST", url, body, root=self.agent_tmp)
        def version(result):
            return {"id": result["publication_id"], "generation": result["publication_generation"]}
        absent = {"id": None, "generation": None}
        first = write(absent)
        current = write(version(first), enabled=False)
        before = self._snapshot()
        for stale in (absent, version(first), {"id": "different", "generation": current["publication_generation"]}):
            with self.assertRaisesRegex(mgmt.MgmtSyncError, "PUBLICATION_CONFLICT"):
                write(stale)
            self.assertEqual(self._snapshot(), before)
        for invalid in (None, {}, {"id": current["publication_id"], "generation": True}, {"id": None, "generation": 1}):
            with self.assertRaisesRegex(mgmt.MgmtSyncError, "INVALID_PUBLICATION_VERSION"):
                write(invalid)
            self.assertEqual(self._snapshot(), before)
        with self.assertRaisesRegex(mgmt.MgmtSyncError, "PUBLICATION_CONFLICT"):
            mgmt._request_json("DELETE", url + "/cas-rs",
                               {"expected_publication_version": version(first)}, root=self.agent_tmp)
        self.assertEqual(self._snapshot(), before)
        self.assertFalse(self.server.conn.execute("SELECT enabled FROM published_services WHERE id=?", (current["publication_id"],)).fetchone()[0])
        self.assertEqual(write(version(current), enabled=False)["publication_generation"], current["publication_generation"])
        self.assertEqual(self._snapshot(), before)
        self.assertEqual(mgmt.fetch_server_catalog(root=self.agent_tmp)["publicationVersionCAS"], 1)
        result = mgmt._request_json("DELETE", url + "/cas-rs",
                                    {"expected_publication_version": version(current)}, root=self.agent_tmp)
        self.assertEqual(result["status"], "DELETED")
        recreated = write(absent)
        before = self._snapshot()
        with self.assertRaisesRegex(mgmt.MgmtSyncError, "PUBLICATION_CONFLICT"):
            mgmt._request_json("DELETE", url + "/cas-rs",
                               {"expected_publication_version": version(current)}, root=self.agent_tmp)
        self.assertEqual(self._snapshot(), before)
        self.assertEqual(self.server.conn.execute("SELECT public_port FROM published_services WHERE id=?", (recreated["publication_id"],)).fetchone()[0], recreated["endpoint_port"])

    def test_epoch_bound_port_restoration_and_stale_absence(self):
        url = self.base + "/v1/remote-services"
        catalog = mgmt.fetch_server_catalog(root=self.agent_tmp)
        self.assertEqual(catalog["portPublicationEpochCAS"], 1)
        epoch = catalog["pendingWebPublicationEpoch"]
        absent = {"id": None, "generation": None}
        body = json.loads(self._create_body("epoch-port"))
        body.update(expected_publication_version=absent, expected_server_epoch=epoch)
        before = self._snapshot()
        with self.assertRaisesRegex(mgmt.MgmtSyncError, "PUBLICATION_CONFLICT"):
            mgmt._request_json("POST", url, dict(body, expected_server_epoch="old"), root=self.agent_tmp)
        self.assertEqual(self._snapshot(), before)
        first = mgmt._request_json("POST", url, body, root=self.agent_tmp)
        version = {"id": first["publication_id"], "generation": first["publication_generation"]}
        delete = {"expected_publication_version": version, "expected_server_epoch": epoch}
        before = self._snapshot()
        with self.assertRaisesRegex(mgmt.MgmtSyncError, "PUBLICATION_CONFLICT"):
            mgmt._request_json("DELETE", url + "/epoch-port", dict(delete, expected_server_epoch="old"), root=self.agent_tmp)
        self.assertEqual(self._snapshot(), before)
        self.assertEqual(mgmt._request_json("DELETE", url+"/epoch-port", delete, root=self.agent_tmp)["status"], "DELETED")
        before = self._snapshot()
        with self.assertRaisesRegex(mgmt.MgmtSyncError, "PUBLICATION_CONFLICT"):
            mgmt._request_json("DELETE", url+"/epoch-port", delete, root=self.agent_tmp)
        self.assertEqual(self._snapshot(), before)
        restored = mgmt._request_json("POST", url, dict(body, preserve_endpoint_port=first["endpoint_port"],
                          require_exact_endpoint_port=True), root=self.agent_tmp)
        self.assertEqual(restored["endpoint_port"], first["endpoint_port"])

    def test_agent_web_wizard_signed_create_and_edit(self):
        import io
        from contextlib import redirect_stdout
        import drlink_v24_cli as cli
        from drlink_v24_wizard import ScriptedIO,set_wizard_io
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        def run(answers):
            out=[]
            set_wizard_io(ScriptedIO(answers,out=out))
            try:
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.handle_set(agent,["remote-service","portal"]),0)
            finally:
                set_wizard_io(None)
            return "".join(out)
        # Explicit Port-first review still offers the reviewed FQDN alternative.
        text=run(["","https","","2","4","3"])
        self.assertIn("Publication : FQDN",text)
        self.assertEqual(self._snapshot()["services"],0)
        # New classified Web service on a confirmed Server: FQDN is the first choice.
        text=run(["","https","","1","1"])
        self.assertIn("TLS Mode    : server",text)
        row=mgmt.cached_pending_web_publications(agent)[0]
        self.assertEqual(row["destination"],"this-host")
        self.assertEqual(row["public_hostname"],"portal.web.example.com")
        run(["2","7","passthrough","1"])
        row=mgmt.cached_pending_web_publications(agent)[0]
        self.assertEqual(row["tls_mode"],"passthrough")
        self.assertEqual(agent.conn.execute("SELECT COUNT(*) FROM agent_remote_services").fetchone()[0],0)
        self.assertEqual(self._snapshot()["ports"],0)

    def test_agent_cli_pending_fqdn_projection_and_no_legacy_runtime(self):
        import io
        from contextlib import redirect_stdout
        from unittest import mock
        import drlink_v24_cli as cli
        import frp_ctl_grammar as grammar
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        command=["set","remote-service","portal",
                 "service","https","publication","fqdn","tls","passthrough","enabled"]
        self.assertEqual(grammar.match(command,"client")["status"],"ok")
        output=io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(cli.handle_set(agent,command[1:]),0)
            self.assertEqual(cli.handle_show(agent,["remote-service","portal"]),0)
            self.assertEqual(cli.handle_show(agent,["remote-services"]),0)
        self.assertIn("PENDING_INGRESS",output.getvalue())
        self.assertIn("portal.web.example.com",output.getvalue())
        self.assertNotIn("HEALTHY",output.getvalue())
        self.assertEqual(agent.conn.execute("SELECT COUNT(*) FROM agent_remote_services").fetchone()[0],0)
        before=self._snapshot()
        with self.assertRaisesRegex(ControlPlaneError,"migration"):
            cli.handle_set(agent,["remote-service","portal","publication","port"])
        self.assertEqual(self._snapshot(),before)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.handle_set(agent,["remote-service","portal","disabled"]),0)
        pending=mgmt.fetch_server_catalog(root=self.agent_tmp)["ownedPendingWebPublications"][0]
        self.assertFalse(pending["desired_enabled"])
        self.assertEqual(pending["tls_mode"],"passthrough")
        mgmt.apply_catalog_to_agent(agent,{"serviceObjects":[]})
        self.assertTrue(mgmt.cached_pending_web_publications(agent))
        with mock.patch.object(mgmt,"fetch_server_catalog",side_effect=mgmt.MgmtSyncError("offline")):
            with self.assertRaises(mgmt.MgmtSyncError):
                cli.handle_set(agent,["remote-service","portal","enabled"])
        self.assertEqual(agent.conn.execute("SELECT COUNT(*) FROM agent_remote_services").fetchone()[0],0)
        with mock.patch("drlink_control_cli._stdin_is_interactive",return_value=True), \
             mock.patch("drlink_control_cli._confirm_from_stdin",return_value=True), redirect_stdout(io.StringIO()):
            self.assertEqual(cli.handle_unset(agent,["remote-service","portal"]),0)
        self.assertEqual(mgmt.cached_pending_web_publications(agent),[])
        self.assertEqual(self._snapshot()["ports"],0)

    def test_agent_public_surfaces_discover_server_created_fqdn_without_sync(self):
        import io
        from contextlib import redirect_stdout
        from unittest import mock
        import drlink_v24_cli as cli
        import drlink_v24_bundle as bundle
        from drlink_v24_wizard import ScriptedIO,set_wizard_io
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        def reserve():
            return self.server.reserve_pending_web_publication(MACHINE_A,"portal",
                destination="this-host",service="https",enabled=True)
        def clear_cache():
            with agent.batch():
                agent.conn.execute("DELETE FROM agent_object_catalog WHERE kind='pending-web-publication'")
            agent.commit_if_autonomous()
        first=reserve()
        self.assertFalse(mgmt.cached_pending_web_publications(agent))
        before=agent.current_revision()
        out=io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli.handle_show(agent,["remote-service","PORTAL"]),0)
            self.assertEqual(cli.handle_show(agent,["remote-services"]),0)
        self.assertEqual(out.getvalue().count("portal.web.example.com"),4)
        self.assertNotIn("INGRESS_READY",out.getvalue())
        self.assertEqual(agent.current_revision(),before)
        self.assertFalse(mgmt.cached_pending_web_publications(agent))
        # A legacy Port request cannot reinterpret the newly discovered FQDN.
        with self.assertRaisesRegex(ControlPlaneError,"migration"):
            cli.handle_set(agent,["remote-service","portal","publication","port"])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.handle_set(agent,["remote-service","portal","disabled"]),0)
        current=mgmt.pending_web_catalog_records(mgmt.fetch_server_catalog(root=self.agent_tmp))[1][0]
        self.assertEqual(current["id"],first["id"])
        self.assertFalse(current["desired_enabled"])
        clear_cache()
        wizard_out=[]
        set_wizard_io(ScriptedIO(["2","1","y","1"],out=wizard_out))
        try:
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli.handle_set(agent,["remote-service","portal"]),0)
        finally:
            set_wizard_io(None)
        self.assertIn("Publication : FQDN","".join(wizard_out))
        current=mgmt.pending_web_catalog_records(mgmt.fetch_server_catalog(root=self.agent_tmp))[1][0]
        self.assertTrue(current["desired_enabled"])
        clear_cache()
        exported=bundle.export_configuration_v24(agent,live_pending=True)
        self.assertIn("publication: fqdn",exported)
        self.assertIn("portal.web.example.com",exported)
        clear_cache()
        # Reject a deletion/recreation between discovery and the confirmed edit.
        original=v24.change_pending_web_agent
        raced=False
        def race(plane,name,fields,**kwargs):
            nonlocal raced
            if not raced:
                raced=True
                self.server.cancel_pending_web_publication(MACHINE_A,name,
                    expected_version={"id":current["id"],"generation":current["generation"]},
                    expected_epoch=current["server_epoch"])
                reserve()
            return original(plane,name,fields,**kwargs)
        with mock.patch.object(v24,"change_pending_web_agent",side_effect=race):
            with self.assertRaisesRegex(ControlPlaneError,"changed after review"):
                cli.handle_set(agent,["remote-service","portal","disabled"])
        clear_cache()
        with mock.patch("drlink_control_cli._stdin_is_interactive",return_value=True), \
             mock.patch("drlink_control_cli._confirm_from_stdin",return_value=False),redirect_stdout(io.StringIO()):
            self.assertEqual(cli.handle_unset(agent,["remote-service","portal"]),1)
        self.assertTrue(mgmt.pending_web_catalog_records(mgmt.fetch_server_catalog(root=self.agent_tmp))[1])
        with mock.patch("drlink_control_cli._stdin_is_interactive",return_value=True), \
             mock.patch("drlink_control_cli._confirm_from_stdin",return_value=True),redirect_stdout(io.StringIO()):
            self.assertEqual(cli.handle_unset(agent,["remote-service","portal"]),0)
        self.assertFalse(mgmt.cached_pending_web_publications(agent))
        self.assertEqual(agent.conn.execute("SELECT COUNT(*) FROM agent_remote_services").fetchone()[0],0)
        self.assertEqual(self._snapshot()["ports"],0)

    def test_pending_web_discovery_preserves_offline_and_rejects_invalid_authority(self):
        from unittest import mock
        import drlink_v24_cli as cli
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        self.server.reserve_pending_web_publication(MACHINE_A,"portal",
            destination="this-host",service="https",enabled=True)
        catalog=mgmt.fetch_server_catalog(root=self.agent_tmp)
        mgmt.refresh_pending_web_projection(agent,catalog)
        with mock.patch.object(mgmt,"fetch_server_catalog",side_effect=mgmt.MgmtUnavailableError("offline")):
            self.assertEqual(v24.observe_pending_web_agent_records(agent),mgmt.cached_pending_web_publications(agent))
        with mock.patch.object(mgmt,"fetch_server_catalog",return_value={"serviceObjects":[]}):
            self.assertEqual(v24.observe_pending_web_agent_records(agent),mgmt.cached_pending_web_publications(agent))
        with mock.patch.object(mgmt,"fetch_server_catalog",return_value={**catalog,"ownedPendingWebPublications":[{}]}):
            with self.assertRaises(mgmt.MgmtSyncError):
                v24.observe_pending_web_agent_records(agent)
        with agent.batch():
            agent.conn.execute("DELETE FROM agent_object_catalog WHERE kind='pending-web-publication'")
        agent.commit_if_autonomous()
        with mock.patch.object(mgmt,"fetch_server_catalog",side_effect=mgmt.MgmtAuthError("denied")), \
             mock.patch.object(v24,"set_remote_service_agent") as port:
            with self.assertRaises(mgmt.MgmtAuthError):
                cli.handle_set(agent,["remote-service","portal","service","https","enabled"])
            port.assert_not_called()
        self.assertEqual(self._snapshot()["ports"],0)

    def test_pending_web_bundle_plan_apply_export_rollback(self):
        from unittest import mock
        from drlink_v24_bundle import (prepare_v24_plan, apply_v24_plan,
            export_configuration_v24, build_v24_rollback_bundle, parse_v24_bundle, format_v24_plan)
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"old.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        empty=export_configuration_v24(agent)
        text="""configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      publication: fqdn
      service: https
      hostnameIntent: auto
      tlsMode: passthrough
      enabled: true
"""
        initial=self._snapshot()
        plan=prepare_v24_plan(agent,text)
        self.assertEqual(self._snapshot(),initial)
        self.assertIn("PENDING_INGRESS; not exposed",format_v24_plan(plan))
        with mock.patch("drlink_v24_runtime.apply_agent_runtime") as activate:
            self.assertEqual(apply_v24_plan(agent,plan,confirm=True)["status"],"APPLIED")
            activate.assert_not_called()
        snapshot=export_configuration_v24(agent)
        row=parse_v24_bundle(snapshot)["body"]["remoteServices"][0]
        self.assertEqual((row["publication"],row["hostnameIntent"],row["publicHostname"]),
                         ("fqdn","auto","portal.old.example.com"))
        self.assertEqual(row["tlsMode"],"passthrough")
        self.assertTrue(prepare_v24_plan(agent,snapshot).no_change)
        self.assertEqual(apply_v24_plan(agent,prepare_v24_plan(agent,snapshot),confirm=True)["status"],"NO_CHANGE")
        edit=text.replace("enabled: true","enabled: false")
        stale=prepare_v24_plan(agent,edit)
        v24.change_pending_web_agent(agent,"portal",{"tls":"server"})
        with self.assertRaisesRegex(ControlPlaneError,"PUBLICATION_CONFLICT"):
            apply_v24_plan(agent,stale,confirm=True)
        self.assertTrue(mgmt.cached_pending_web_publications(agent)[0]["desired_enabled"])
        rollback=build_v24_rollback_bundle(agent,empty)
        delete=parse_v24_bundle(rollback)["body"]["remoteServices"][0]
        self.assertEqual(delete,{"name":"portal","state":"absent","publication":"fqdn"})
        unchanged=self._snapshot()
        with mock.patch.object(v24,"detect_server_reachable",return_value=False):
            self.assertIn("publication: fqdn",export_configuration_v24(agent,live_pending=True))
            with self.assertRaisesRegex(ControlPlaneError,"Rollback of known pending FQDNs"):
                build_v24_rollback_bundle(agent,empty)
        self.assertEqual(self._snapshot(),unchanged)
        for rejected in (rollback.replace("publication: fqdn","publication: port"),
                         rollback.replace("state: absent","state: absent\n      service: https")):
            with self.assertRaises(ControlPlaneError):
                prepare_v24_plan(agent,rejected)
            self.assertEqual(self._snapshot(),unchanged)
        self.assertEqual(apply_v24_plan(agent,prepare_v24_plan(agent,rollback),confirm=True)["status"],"APPLIED")
        self.assertEqual(mgmt.cached_pending_web_publications(agent),[])
        explicit=rollback.replace("  sourceRevision: %d\n" % parse_v24_bundle(rollback)["body"]["sourceRevision"],"")
        self.assertTrue(prepare_v24_plan(agent,explicit).no_change)
        with mock.patch.object(mgmt,"fetch_server_catalog",side_effect=mgmt.MgmtUnavailableError("offline")):
            with self.assertRaisesRegex(ControlPlaneError,"pending FQDN"):
                prepare_v24_plan(agent,explicit)
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"new.example.com"}')
        rollback=build_v24_rollback_bundle(agent,snapshot)
        self.assertEqual(apply_v24_plan(agent,prepare_v24_plan(agent,rollback),confirm=True)["status"],"APPLIED")
        restored=mgmt.cached_pending_web_publications(agent)[0]
        self.assertEqual(restored["public_hostname"],"portal.old.example.com")
        self.assertEqual(restored["hostname_intent"],"auto")
        self.assertEqual(restored["tls_mode"],"passthrough")
        self.assertEqual(self._snapshot()["ports"],0)
        self.assertEqual(agent.conn.execute("SELECT COUNT(*) FROM agent_remote_services").fetchone()[0],0)

    def test_pending_web_bundle_second_write_failure_compensates_first(self):
        from unittest import mock
        from drlink_v24_bundle import prepare_v24_plan, apply_v24_plan
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        text="""configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      publication: fqdn
      service: https
    - name: other
      publication: fqdn
      service: http
"""
        plan=prepare_v24_plan(agent,text)
        revision=agent.current_revision()
        reserve=mgmt.reserve_pending_web_on_server
        def fail_second(*args,**kwargs):
            if kwargs.get("name")=="other":
                raise mgmt.MgmtSyncError("injected second reservation failure")
            return reserve(*args,**kwargs)
        with mock.patch.object(mgmt,"reserve_pending_web_on_server",side_effect=fail_second):
            with self.assertRaisesRegex(ControlPlaneError,"injected second reservation failure"):
                apply_v24_plan(agent,plan,confirm=True)
        self.assertEqual(agent.current_revision(),revision)
        self.assertEqual(mgmt.cached_pending_web_publications(agent),[])
        self.assertEqual(mgmt.fetch_server_catalog(root=self.agent_tmp)["ownedPendingWebPublications"],[])
        self.assertEqual(self._snapshot()["ports"],0)

    def test_mixed_bundle_compensates_port_and_fqdn_under_reviewed_versions(self):
        from unittest import mock
        import drlink_v24_bundle as bundle
        from drlink_control_plane import ConcurrencyError
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        text="""configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      publication: fqdn
      service: https
    - name: shell
      destination: this-host
      service: ssh
      publicHostname: shell.example.com
      enabled: true
"""
        plan=bundle.prepare_v24_plan(agent,text)
        self.assertEqual(sum(c.get("port_review") is not None for c in plan.changes),1)
        before=agent.current_revision()
        with mock.patch.object(bundle,"_verify_final_pending_web_bundle",
                               side_effect=ConcurrencyError("injected mixed final conflict")):
            with self.assertRaisesRegex(ControlPlaneError,"Previous desired configuration was restored"):
                bundle.apply_v24_plan(agent,plan,confirm=True)
        catalog=mgmt.fetch_server_catalog(root=self.agent_tmp)
        self.assertEqual(catalog["ownedRemoteServices"],[])
        self.assertEqual(catalog["ownedPendingWebPublications"],[])
        self.assertEqual(agent.current_revision(),before)
        self.assertEqual(agent.conn.execute("SELECT COUNT(*) FROM agent_remote_services").fetchone()[0],0)
        self.assertEqual(self._snapshot()["ports"],0)

    def test_port_and_pending_web_share_effective_binding_uniqueness(self):
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        v24.set_service_object(self.server,"shared-web",type="tcp",port=8443,application="https",oneshot=True)
        for name in ("origin-a","origin-b"):
            v24.set_network_object(self.server,name,type="ip",value="192.0.2.42",oneshot=True)
        catalog=mgmt.fetch_server_catalog(root=self.agent_tmp)
        epoch=catalog["pendingWebPublicationEpoch"]
        absent={"id":None,"generation":None}
        def reserve(name,dest):
            return mgmt.reserve_pending_web_on_server(root=self.agent_tmp,name=name,destination=dest,
                service="shared-web",enabled=True,expected_publication_version=absent,expected_server_epoch=epoch,
                expected_selector=mgmt.pending_web_selector_review(mgmt.fetch_server_catalog(root=self.agent_tmp),dest,"shared-web"))
        first=reserve("portal","origin-a")
        before=self._snapshot()
        with self.assertRaisesRegex(ControlPlaneError,"binding already uses"):
            reserve("duplicate","origin-b")
        desired={"destination":"origin-b","service":"shared-web","enabled":True}
        selector=mgmt.pending_web_selector_review(catalog,"origin-b","shared-web",allow_fixed=True)
        with self.assertRaisesRegex(ControlPlaneError,"binding already uses"):
            mgmt.reviewed_port_upsert(self.agent_tmp,"legacy",epoch,absent,selector,desired)
        self.assertEqual(self._snapshot(),before)
        mgmt.cancel_pending_web_on_server(root=self.agent_tmp,name="portal",
            expected_publication_version={"id":first["id"],"generation":first["generation"]},expected_server_epoch=epoch)
        mgmt.reviewed_port_upsert(self.agent_tmp,"legacy",epoch,absent,selector,desired)
        before=self._snapshot()
        with self.assertRaisesRegex(ControlPlaneError,"binding already uses"):
            reserve("portal","origin-a")
        self.assertEqual(self._snapshot(),before)

    def test_pending_web_bundle_final_conflict_compensates_owned_writes(self):
        from unittest import mock
        from drlink_control_plane import ConcurrencyError
        import drlink_v24_bundle as bundle
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        text="""configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      publication: fqdn
      service: https
"""
        plan=bundle.prepare_v24_plan(agent,text)
        revision=agent.current_revision()
        # Conflict at the final boundary, after an acknowledged reservation.
        with mock.patch.object(bundle,"_verify_final_pending_web_bundle",
                               side_effect=ConcurrencyError("injected late conflict")):
            with self.assertRaisesRegex(ControlPlaneError,"Previous desired configuration was restored"):
                bundle.apply_v24_plan(agent,plan,confirm=True)
        self.assertEqual(agent.current_revision(),revision)
        self.assertEqual(mgmt.cached_pending_web_publications(agent),[])
        self.assertEqual(mgmt.fetch_server_catalog(root=self.agent_tmp)["ownedPendingWebPublications"],[])
        self.assertEqual(self._snapshot()["ports"],0)

    def test_pending_web_bundle_rollback_fences_remote_only_drift_during_cli_review(self):
        from unittest import mock
        from drlink_control_plane import ConcurrencyError
        import drlink_control_cli as cli
        import drlink_v24_bundle as bundle
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        target=bundle.export_configuration_v24(agent)
        revision=agent.current_revision()
        original=bundle.build_v24_rollback_bundle
        def race(*args,**kwargs):
            text=original(*args,**kwargs)
            self.server.reserve_pending_web_publication(MACHINE_A,"new-remote",
                destination="this-host",service="https",enabled=True)
            return text
        with mock.patch.object(agent,"revision_configuration",return_value=target), \
                mock.patch.object(bundle,"build_v24_rollback_bundle",side_effect=race), \
                mock.patch.object(cli,"_approve_configuration_mutation") as confirm:
            with self.assertRaisesRegex(ConcurrencyError,"FQDN inventory changed"):
                cli._system_revision_rollback(agent,"1")
            confirm.assert_not_called()
        self.assertEqual(agent.current_revision(),revision)
        self.assertFalse(mgmt.cached_pending_web_publications(agent))
        epoch,rows=mgmt.pending_web_catalog_records(mgmt.fetch_server_catalog(root=self.agent_tmp))
        self.assertEqual([r["name"] for r in rows],["new-remote"])
        # The stale empty capture cannot be interpreted as a successful no-op.
        self.assertTrue(epoch)

    def test_pending_web_bundle_rollback_checks_baseline_after_confirmation(self):
        from unittest import mock
        from drlink_control_plane import ConcurrencyError
        import drlink_v24_bundle as bundle
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        target=bundle.export_configuration_v24(agent)
        v24.set_service_object(self.server,"second-web",type="tcp",port=8443,application="https",oneshot=True)
        portal=self.server.reserve_pending_web_publication(MACHINE_A,"portal",
            destination="this-host",service="https",enabled=True)
        plan=bundle.prepare_v24_rollback(agent,target)
        self.assertEqual([(c["name"],c["op"]) for c in plan.changes],[("portal","DELETE")])
        self.server.reserve_pending_web_publication(MACHINE_A,"new-remote",
            destination="this-host",service="second-web",enabled=True)
        with mock.patch.object(mgmt,"cancel_pending_web_on_server") as delete:
            with self.assertRaisesRegex(ConcurrencyError,"FQDN inventory changed"):
                bundle.apply_v24_plan(agent,plan,confirm=True)
            delete.assert_not_called()
        _,rows=mgmt.pending_web_catalog_records(mgmt.fetch_server_catalog(root=self.agent_tmp))
        self.assertEqual({r["name"] for r in rows},{"portal","new-remote"})
        self.assertEqual(next(r["id"] for r in rows if r["name"]=="portal"),portal["id"])

    def test_pending_web_bundle_rollback_late_remote_drift_compensates_only_owned_effect(self):
        from unittest import mock
        import drlink_v24_bundle as bundle
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        target=bundle.export_configuration_v24(agent)
        v24.set_service_object(self.server,"second-web",type="tcp",port=8443,application="https",oneshot=True)
        portal=self.server.reserve_pending_web_publication(MACHINE_A,"portal",
            destination="this-host",service="https",enabled=True)
        plan=bundle.prepare_v24_rollback(agent,target)
        revision=agent.current_revision()
        original=bundle._verify_final_pending_web_bundle
        created=[]
        def race(*args,**kwargs):
            created.append(self.server.reserve_pending_web_publication(MACHINE_A,"new-remote",
                destination="this-host",service="second-web",enabled=True))
            return original(*args,**kwargs)
        with mock.patch.object(bundle,"_verify_final_pending_web_bundle",side_effect=race):
            with self.assertRaisesRegex(ControlPlaneError,"Previous desired configuration was restored"):
                bundle.apply_v24_plan(agent,plan,confirm=True)
        _,rows=mgmt.pending_web_catalog_records(mgmt.fetch_server_catalog(root=self.agent_tmp))
        by_name={r["name"]:r for r in rows}
        self.assertEqual(set(by_name),{"portal","new-remote"})
        self.assertEqual(by_name["portal"]["public_hostname"],portal["public_hostname"])
        self.assertEqual(by_name["new-remote"]["id"],created[0]["id"])
        self.assertEqual(agent.current_revision(),revision)
        fresh=bundle.prepare_v24_rollback(agent,target)
        self.assertEqual(bundle.apply_v24_plan(agent,fresh,confirm=True)["status"],"APPLIED")
        self.assertEqual(mgmt.pending_web_catalog_records(mgmt.fetch_server_catalog(root=self.agent_tmp))[1],[])

    def test_pending_web_bundle_rollback_port_effect_uses_exact_compensation(self):
        from unittest import mock
        import drlink_v24_bundle as bundle
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        target=bundle.export_configuration_v24(agent)
        body="""configurationBundle:
  context: agent
  remoteServices:
    - name: shell
      publication: port
      destination: this-host
      service: ssh
"""
        with mock.patch("drlink_v24_runtime.apply_agent_runtime",return_value={"ok":True}):
            bundle.apply_v24_plan(agent,bundle.prepare_v24_plan(agent,body),confirm=True)
        catalog=mgmt.fetch_server_catalog(root=self.agent_tmp)
        _,old_port=mgmt.reviewed_port_record(catalog,"shell")
        plan=bundle.prepare_v24_rollback(agent,target)
        self.assertEqual(plan.changes[0]["port_review"]["prior"]["publication_id"],old_port["publication_id"])
        revision=agent.current_revision()
        original=bundle._verify_final_pending_web_bundle
        def race(*args,**kwargs):
            self.server.reserve_pending_web_publication(MACHINE_A,"new-remote",
                destination="this-host",service="https",enabled=True)
            return original(*args,**kwargs)
        with mock.patch.object(bundle,"_verify_final_pending_web_bundle",side_effect=race):
            with self.assertRaisesRegex(ControlPlaneError,"Previous desired configuration was restored"):
                bundle.apply_v24_plan(agent,plan,confirm=True)
        catalog=mgmt.fetch_server_catalog(root=self.agent_tmp)
        _,restored=mgmt.reviewed_port_record(catalog,"shell")
        self.assertEqual(mgmt.reviewed_port_definition(restored),mgmt.reviewed_port_definition(old_port))
        self.assertEqual([r["name"] for r in mgmt.pending_web_catalog_records(catalog)[1]],["new-remote"])
        self.assertEqual(agent.current_revision(),revision)

    def test_pending_web_bundle_absence_never_retargets_existing_port(self):
        from unittest import mock
        from drlink_v24_bundle import (prepare_v24_plan,apply_v24_plan,parse_v24_bundle,
                                      build_v24_rollback_bundle,export_configuration_v24)
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        empty=export_configuration_v24(agent)
        prefix="configurationBundle:\n  context: agent\n  remoteServices:\n    - name: portal\n"
        create=prefix+"      publication: port\n      destination: this-host\n      service: ssh\n"
        with mock.patch("drlink_v24_runtime.apply_agent_runtime",return_value={"ok":True}):
            self.assertEqual(apply_v24_plan(agent,prepare_v24_plan(agent,create),confirm=True)["status"],"APPLIED")
        original=self._snapshot()
        self.assertEqual(original["ports"],1)
        with self.assertRaisesRegex(ControlPlaneError,"existing port publication"):
            prepare_v24_plan(agent,prefix+"      publication: fqdn\n      state: absent\n")
        self.assertEqual(self._snapshot(),original)
        rollback=build_v24_rollback_bundle(agent,empty)
        self.assertEqual(parse_v24_bundle(rollback)["body"]["remoteServices"],
                         [{"name":"portal","state":"absent","publication":"port"}])
        reviewed=prepare_v24_plan(agent,rollback)
        self.assertEqual([(c["kind"],c["op"]) for c in reviewed.changes],[("remote-service","DELETE")])
        self.assertEqual(self._snapshot(),original)

    def test_pending_web_bundle_invalid_and_offline_never_falls_back(self):
        from unittest import mock
        from drlink_v24_bundle import prepare_v24_plan
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        base="configurationBundle:\n  context: agent\n  remoteServices:\n    - name: portal\n      publication: fqdn\n      service: https\n"
        initial=self._snapshot()
        for invalid in ("      hostnameIntent: none\n", "      hostnameIntent: explicit\n",
                        "      publicScheme: http\n      tlsMode: passthrough\n",
                        "      hostnameIntent: auto\n      publicHostname: BAD.Example.com\n",
                        "      destination: missing-target\n"):
            with self.subTest(invalid=invalid),self.assertRaises(ControlPlaneError):
                prepare_v24_plan(agent,base+invalid)
            self.assertEqual(self._snapshot(),initial)
        with mock.patch.object(mgmt,"fetch_server_catalog",side_effect=mgmt.MgmtUnavailableError("offline")), \
             mock.patch.object(mgmt,"reserve_pending_web_on_server") as write:
            with self.assertRaisesRegex(ControlPlaneError,"pending FQDN"):
                prepare_v24_plan(agent,base)
            write.assert_not_called()
        self.assertEqual(self._snapshot(),initial)

    def test_pending_web_bundle_compensation_preserves_desired_state(self):
        from unittest import mock
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"old.example.com"}')
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        def observed():
            epoch,rows=mgmt.pending_web_catalog_records(mgmt.fetch_server_catalog(root=self.agent_tmp))
            return epoch, next((r for r in rows if r["name"]=="portal"),None)
        def change(fields, cancel=False, fail_projection=False):
            epoch,prior=observed()
            catalog=mgmt.fetch_server_catalog(root=self.agent_tmp)
            mgmt.refresh_pending_web_projection(agent,catalog)
            prior_selector=(mgmt.pending_web_selector_review(catalog,prior["destination"],prior["service"])
                            if prior else None)
            reviewed=(epoch,prior["id"] if prior else None,prior["generation"] if prior else None)
            depth=v24._agent_synchronize_lock_enter()
            agent.conn.execute("BEGIN IMMEDIATE")
            try:
                with agent.batch(isolated=True):
                    if fail_projection:
                        with mock.patch.object(mgmt,"refresh_pending_web_projection",side_effect=ControlPlaneError("injected projection failure")):
                            v24.change_pending_web_agent(agent,"portal",fields,cancel=cancel,observed=prior,
                                reviewed=reviewed,prior_selector_review=prior_selector,_bundle_effect=True)
                    else:
                        v24.change_pending_web_agent(agent,"portal",fields,cancel=cancel,observed=prior,
                            reviewed=reviewed,prior_selector_review=prior_selector,_bundle_effect=True)
            finally:
                agent.conn.rollback()
                v24._agent_synchronize_lock_restore(depth)
        fields={"service":"https","enabled":"yes","publication":"fqdn"}
        change(fields)
        self.assertIsNotNone(observed()[1])
        self.assertTrue(v24.reconcile_agent_mgmt_side_effects(agent)["ok"])
        self.assertIsNone(observed()[1])
        v24.change_pending_web_agent(agent,"portal",fields)
        original=observed()[1]
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"new.example.com"}')
        with self.assertRaisesRegex(ControlPlaneError,"projection refresh failed"):
            change({"enabled":"no"},fail_projection=True)
        self.assertFalse(observed()[1]["desired_enabled"])
        self.assertTrue(v24.reconcile_agent_mgmt_side_effects(agent)["ok"])
        self.assertEqual(v24._pending_web_desired(observed()[1]),v24._pending_web_desired(original))
        change({},cancel=True)
        self.assertIsNone(observed()[1])
        self.assertTrue(v24.reconcile_agent_mgmt_side_effects(agent)["ok"])
        restored=observed()[1]
        self.assertEqual(v24._pending_web_desired(restored),v24._pending_web_desired(original))
        self.assertNotEqual(restored["id"],original["id"])
        self.assertEqual(mgmt.cached_pending_web_publications(agent),[restored])
        change({"enabled":"no"})
        current=observed()[1]
        mgmt.reserve_pending_web_on_server(root=self.agent_tmp,name="portal",
            destination=current["destination"],service=current["service"],enabled=True,
            expected_publication_version=v24._pending_web_version(current),
            expected_server_epoch=current["server_epoch"])
        newer=observed()[1]
        report=v24.reconcile_agent_mgmt_side_effects(agent)
        self.assertFalse(report["ok"])
        self.assertIn("PUBLICATION_CONFLICT",str(report))
        self.assertEqual(observed()[1],newer)
        self.assertEqual(self._snapshot()["ports"],0)
        self.assertEqual(agent.conn.execute("SELECT COUNT(*) FROM agent_remote_services").fetchone()[0],0)

    def test_pending_web_bundle_ambiguous_effect_never_guesses_ownership(self):
        from unittest import mock
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        v24._record_agent_mgmt_effect(agent,{"op":"ambiguous-web","name":"portal","root":self.agent_tmp})
        with mock.patch.object(mgmt,"reserve_pending_web_on_server") as reserve, \
             mock.patch.object(mgmt,"cancel_pending_web_on_server") as cancel:
            report=v24.reconcile_agent_mgmt_side_effects(agent)
        self.assertFalse(report["ok"])
        self.assertIn("outcome is unknown",str(report))
        reserve.assert_not_called()
        cancel.assert_not_called()

    def test_signed_pending_web_atomic_selector_review(self):
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        v24.set_service_object(self.server,"selector-web",type="tcp",port=8443,application="https",oneshot=True)
        v24.set_network_object(self.server,"selector-origin",type="ip",value="192.0.2.10",oneshot=True)
        def catalog():
            return mgmt.fetch_server_catalog(root=self.agent_tmp)
        def selector():
            return mgmt.pending_web_selector_review(catalog(),"selector-origin","selector-web")
        reviewed = selector()
        args = dict(root=self.agent_tmp,name="selector-portal",destination="selector-origin",
                    service="selector-web",enabled=True,expected_publication_version={"id":None,"generation":None},
                    expected_server_epoch=catalog()["pendingWebPublicationEpoch"],expected_selector=reviewed)
        v24.set_service_object(self.server,"selector-web",port=9443,oneshot=True)
        before = self._snapshot()
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"PUBLICATION_CONFLICT.*selector"):
            mgmt.reserve_pending_web_on_server(**args)
        self.assertEqual(self._snapshot(),before)
        args["expected_selector"] = selector()
        v24.set_network_object(self.server,"selector-origin",value="192.0.2.11",oneshot=True)
        before = self._snapshot()
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"PUBLICATION_CONFLICT.*selector"):
            mgmt.reserve_pending_web_on_server(**args)
        self.assertEqual(self._snapshot(),before)
        args["expected_selector"] = selector()
        result=mgmt.reserve_pending_web_on_server(**args)
        self.assertEqual(result["state"],"PENDING_INGRESS")
        row=self.server.conn.execute("SELECT target_host,target_port,public_port FROM published_services WHERE id=?",
                                     (result["id"],)).fetchone()
        self.assertEqual(tuple(row),("192.0.2.11",9443,None))
        self.assertEqual(self._snapshot()["ports"],before["ports"])

    def test_pending_web_origin_intent_is_negotiated_and_preserved(self):
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        catalog=mgmt.fetch_server_catalog(root=self.agent_tmp)
        self.assertEqual(catalog["pendingWebOriginIntent"],1)
        epoch=catalog["pendingWebPublicationEpoch"]
        selector=mgmt.pending_web_selector_review(catalog,"this-host","https")
        origin={"origin_host":"backend.internal:8443","origin_tls_name":"backend.internal"}
        args=dict(root=self.agent_tmp,name="portal",destination="this-host",service="https",
            enabled=True,expected_server_epoch=epoch,expected_selector=selector,
            expected_publication_version={"id":None,"generation":None})
        first=mgmt.reserve_pending_web_on_server(**args,origin_fields=origin)
        args["expected_publication_version"]={"id":first["id"],"generation":first["generation"]}
        before=self._snapshot()
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"origin intent capability"):
            mgmt.reserve_pending_web_on_server(**args)
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"origin intent capability"):
            mgmt.cancel_pending_web_on_server(root=self.agent_tmp,name="portal",
                expected_publication_version=args["expected_publication_version"],expected_server_epoch=epoch)
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"passthrough"):
            mgmt.reserve_pending_web_on_server(**args,tls_mode="passthrough",origin_contract=True)
        self.assertEqual(self._snapshot(),before)
        agent=ControlPlane(self.agent_tmp)
        self.addCleanup(agent.close)
        import drlink_v24_bundle as bundle
        mgmt.refresh_pending_web_projection(agent,mgmt.fetch_server_catalog(root=self.agent_tmp))
        exported=bundle.export_configuration_v24(agent)
        self.assertIn("backend.internal:8443",exported)
        self.assertIn("originTlsName:",exported)
        cleared=mgmt.reserve_pending_web_on_server(**args,
            origin_fields={"origin_host":None,"origin_tls_name":None},tls_mode="passthrough")
        self.assertNotIn("origin_host",cleared)
        self.assertNotIn("origin_tls_name",cleared)
        self.assertEqual(cleared["tls_mode"],"passthrough")
        self.assertIsNone(cleared["public_port"])

    def test_pending_web_prior_selector_fences_replace_and_cancel(self):
        import copy
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        v24.set_service_object(self.server,"prior-web",type="tcp",port=8443,application="https",oneshot=True)
        v24.set_service_object(self.server,"replacement-web",type="tcp",port=9443,application="https",oneshot=True)
        v24.set_network_object(self.server,"prior-origin",type="ip",value="192.0.2.15",oneshot=True)
        catalog=mgmt.fetch_server_catalog(root=self.agent_tmp)
        self.assertEqual(catalog["pendingWebPriorSelectorCAS"],1)
        original=mgmt.pending_web_selector_review(catalog,"prior-origin","prior-web")
        first=mgmt.reserve_pending_web_on_server(root=self.agent_tmp,name="portal",destination="prior-origin",
            service="prior-web",enabled=True,expected_publication_version={"id":None,"generation":None},
            expected_server_epoch=catalog["pendingWebPublicationEpoch"],expected_selector=original)
        # A stale prior-object generation must fail even if the current
        # publication version and the *new* destination are both correct.
        stale=copy.deepcopy(original)
        stale["service"]["generation"]+=1
        version={"id":first["id"],"generation":first["generation"]}
        epoch=catalog["pendingWebPublicationEpoch"]
        replacement=mgmt.pending_web_selector_review(mgmt.fetch_server_catalog(root=self.agent_tmp),
                                                     "this-host","replacement-web")
        before=self._snapshot()
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"PUBLICATION_CONFLICT.*prior FQDN selector"):
            mgmt.reserve_pending_web_on_server(root=self.agent_tmp,name="portal",destination="this-host",
                service="replacement-web",enabled=True,expected_publication_version=version,
                expected_server_epoch=epoch,expected_selector=replacement,expected_prior_selector=stale)
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"PUBLICATION_CONFLICT.*prior FQDN selector"):
            mgmt.cancel_pending_web_on_server(root=self.agent_tmp,name="portal",expected_publication_version=version,
                expected_server_epoch=epoch,expected_prior_selector=stale)
        self.assertEqual(self._snapshot(),before)
        updated=mgmt.reserve_pending_web_on_server(root=self.agent_tmp,name="portal",destination="this-host",
            service="replacement-web",enabled=True,expected_publication_version=version,expected_server_epoch=epoch,
            expected_selector=replacement,expected_prior_selector=original)
        self.assertEqual(updated["id"],first["id"])
        version={"id":updated["id"],"generation":updated["generation"]}
        mgmt.cancel_pending_web_on_server(root=self.agent_tmp,name="portal",expected_publication_version=version,
            expected_server_epoch=epoch,expected_prior_selector=replacement)
        self.assertFalse(mgmt.pending_web_catalog_records(mgmt.fetch_server_catalog(root=self.agent_tmp))[1])

    def test_pending_web_review_fences_managed_host_effective_address(self):
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        v24.set_service_object(self.server,"selector-managed-web",type="tcp",port=8443,
                               application="https",oneshot=True)
        self.server.upsert_client(MACHINE_B,label="selector-peer",hostname="selector-peer")
        self.server.set_endpoint_addresses("selector-peer",[
            {"address":"192.0.2.20","active":False},
            {"address":"192.0.2.21","active":True}])
        catalog=mgmt.fetch_server_catalog(root=self.agent_tmp)
        review=mgmt.pending_web_selector_review(catalog,"selector-peer","selector-managed-web")
        self.assertEqual(review["destination"]["target_host"],"192.0.2.21")
        self.assertEqual(review["destination"]["destination_client_id"],MACHINE_B)
        args=dict(root=self.agent_tmp,name="peer-portal",destination="selector-peer",
                  service="selector-managed-web",enabled=True,expected_selector=review,
                  expected_publication_version={"id":None,"generation":None},
                  expected_server_epoch=catalog["pendingWebPublicationEpoch"])
        self.server.set_endpoint_addresses("selector-peer",[
            {"address":"192.0.2.20","active":True},
            {"address":"192.0.2.21","active":False}])
        before=self._snapshot()
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"PUBLICATION_CONFLICT.*selector"):
            mgmt.reserve_pending_web_on_server(**args)
        self.assertEqual(self._snapshot(),before)
        args["expected_selector"]=mgmt.pending_web_selector_review(
            mgmt.fetch_server_catalog(root=self.agent_tmp),"selector-peer","selector-managed-web")
        result=mgmt.reserve_pending_web_on_server(**args)
        row=self.server.conn.execute("SELECT target_host,public_port FROM published_services WHERE id=?",
                                     (result["id"],)).fetchone()
        self.assertEqual(tuple(row),("192.0.2.20",None))

    def test_signed_pending_web_protocol_cas_and_cancellation(self):
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        url=self.base+"/v1/web-publications"
        absent={"id":None,"generation":None}
        before=self._snapshot()
        catalog=mgmt.fetch_server_catalog(root=self.agent_tmp)
        self.assertEqual(catalog["pendingWebPublicationCAS"],1)
        self.assertEqual(catalog["ownedPendingWebPublications"],[])
        args=dict(name="portal",destination="this-host",service="https",enabled=True,
                  expected_publication_version=absent,
                  expected_server_epoch=catalog["pendingWebPublicationEpoch"])
        first=mgmt.reserve_pending_web_on_server(root=self.agent_tmp,**args)
        self.assertEqual(first["public_hostname"],"portal.web.example.com")
        self.assertEqual(first["state"],"PENDING_INGRESS")
        self.assertIsNone(first["public_port"])
        self.assertEqual(self._snapshot()["ports"],before["ports"])
        version={"id":first["id"],"generation":first["generation"]}
        args["expected_publication_version"]=version
        self.assertEqual(mgmt.reserve_pending_web_on_server(root=self.agent_tmp,**args),first)
        catalog=mgmt.fetch_server_catalog(root=self.agent_tmp)
        self.assertEqual(catalog["ownedRemoteServices"],[])
        self.assertEqual(catalog["ownedPendingWebPublications"][0]["generation"],first["generation"])
        self.assertEqual(mgmt.build_catalog_payload(self.server,machine_id=MACHINE_B)["ownedPendingWebPublications"],[])
        self.assertNotIn("ownedPendingWebPublications",mgmt.build_catalog_payload(self.server))
        args["enabled"]=False
        second=mgmt.reserve_pending_web_on_server(root=self.agent_tmp,**args)
        self.assertGreater(second["generation"],first["generation"])
        snapshot=self._snapshot()
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"PUBLICATION_CONFLICT"):
            mgmt.reserve_pending_web_on_server(root=self.agent_tmp,**args)
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"PUBLICATION_CONFLICT"):
            mgmt.cancel_pending_web_on_server(root=self.agent_tmp,name="portal",expected_publication_version=version,
                                              expected_server_epoch=args["expected_server_epoch"])
        self.assertEqual(self._snapshot(),snapshot)
        args["expected_publication_version"]={"id":second["id"],"generation":second["generation"]}
        result=mgmt.cancel_pending_web_on_server(root=self.agent_tmp,name="portal",
                   expected_publication_version=args["expected_publication_version"],
                   expected_server_epoch=args["expected_server_epoch"])
        self.assertEqual(result["state"],"CANCELLED")
        self.assertEqual(self._snapshot()["services"],before["services"])
        self.assertEqual(self._snapshot()["ports"],before["ports"])
        args["expected_publication_version"]=absent
        third=mgmt.reserve_pending_web_on_server(root=self.agent_tmp,**args)
        self.assertNotEqual(third["id"],first["id"])
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"PUBLICATION_CONFLICT"):
            mgmt.cancel_pending_web_on_server(root=self.agent_tmp,name="portal",expected_publication_version=version,
                                              expected_server_epoch=args["expected_server_epoch"])
        self.assertEqual(self._snapshot()["ports"],before["ports"])

    def test_signed_pending_web_exact_automatic_restore_requires_capability(self):
        from unittest import mock
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"new.example.com"}')
        epoch=v24.current_server_epoch(self.server)
        args=dict(name="portal",destination="this-host",service="https",enabled=True,
                  expected_publication_version={"id":None,"generation":None},expected_server_epoch=epoch,
                  hostname="auto",assigned_hostname="portal.old.example.com")
        catalog=mgmt.fetch_server_catalog(root=self.agent_tmp)
        self.assertEqual(catalog.pop("pendingWebAssignedHostname"),1)
        with mock.patch.object(mgmt,"fetch_server_catalog",return_value=catalog), \
             mock.patch.object(mgmt,"_request_json") as send:
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"exact automatic FQDN restoration"):
                mgmt.reserve_pending_web_on_server(root=self.agent_tmp,**args)
            send.assert_not_called()
        before=self._snapshot()
        result=mgmt.reserve_pending_web_on_server(root=self.agent_tmp,**args)
        self.assertEqual(result["public_hostname"],args["assigned_hostname"])
        self.assertEqual(result["hostname_intent"],"auto")
        self.assertEqual(self._snapshot()["ports"],before["ports"])
        args["expected_publication_version"]={"id":result["id"],"generation":result["generation"]}
        self.assertEqual(mgmt.reserve_pending_web_on_server(root=self.agent_tmp,**args),result)

    def test_pending_web_protocol_concurrent_cas_and_restore_epoch(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        epoch=mgmt.fetch_server_catalog(root=self.agent_tmp)["pendingWebPublicationEpoch"]
        args=dict(name="portal",destination="this-host",service="http",enabled=True,
                  expected_publication_version={"id":None,"generation":None},
                  expected_server_epoch=epoch,protocol_version=1)
        url=self.base+"/v1/web-publications"
        barrier=Barrier(2)
        def create(hostname):
            barrier.wait(timeout=5)
            try:
                return mgmt._request_json("POST",url,dict(args,hostname=hostname),root=self.agent_tmp)
            except mgmt.MgmtSyncError as exc:
                return str(exc)
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(create,("one.example.com","two.example.com")))
        successes=[x for x in outcomes if isinstance(x,dict)]
        self.assertEqual(len(successes),1,outcomes)
        self.assertTrue(any(isinstance(x,str) and "PUBLICATION_CONFLICT" in x for x in outcomes),outcomes)
        first=successes[0]
        self.assertEqual(self._snapshot()["ports"],0)
        backup=self.server.backup(os.path.join(self.server_tmp,"pending-web-restore.tar"))
        version={"id":first["id"],"generation":first["generation"]}
        args.update(expected_publication_version=version,enabled=False)
        self.server.restore(backup)
        snapshot=self._snapshot()
        fresh=mgmt.fetch_server_catalog(root=self.agent_tmp)
        self.assertNotEqual(fresh["pendingWebPublicationEpoch"],epoch)
        self.assertEqual(fresh["ownedPendingWebPublications"][0]["id"],first["id"])
        self.assertEqual(fresh["ownedPendingWebPublications"][0]["generation"],first["generation"])
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"Server epoch changed"):
            mgmt._request_json("POST",url,args,root=self.agent_tmp)
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"Server epoch changed"):
            mgmt._request_json("DELETE",url+"/portal",{"protocol_version":1,
                "expected_server_epoch":epoch,"expected_publication_version":version},root=self.agent_tmp)
        self.assertEqual(self._snapshot(),snapshot)
        args["expected_server_epoch"]=fresh["pendingWebPublicationEpoch"]
        result=mgmt._request_json("POST",url,args,root=self.agent_tmp)
        self.assertGreater(result["generation"],first["generation"])
        self.assertFalse(result["desired_enabled"])
        self.assertIsNone(result["public_port"])

    def test_pending_web_protocol_rejects_legacy_server_and_invalid_writes(self):
        from unittest import mock
        args=dict(name="portal",destination="this-host",service="http",enabled=True,
                  expected_publication_version={"id":None,"generation":None},
                  expected_server_epoch=v24.current_server_epoch(self.server))
        before=self._snapshot()
        with mock.patch.object(mgmt,"fetch_server_catalog",return_value={"publicationVersionCAS":1}), \
             mock.patch.object(mgmt,"_request_json") as send:
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"does not support"):
                mgmt.reserve_pending_web_on_server(root=self.agent_tmp,**args)
            send.assert_not_called()
        Path(self.server_tmp,"etc/drlink/config.json").write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        url=self.base+"/v1/web-publications"
        for invalid in ({"expected_publication_version":None},{"enabled":"yes"},
                        {"target_host":"127.0.0.1"},{"protocol_version":2},
                        {"service":"ssh"},{"hostname":"none"}):
            body=dict(args,protocol_version=1)
            body.update(invalid)
            with self.subTest(invalid=invalid),self.assertRaises(mgmt.MgmtSyncError):
                mgmt._request_json("POST",url,body,root=self.agent_tmp)
            self.assertEqual(self._snapshot(),before)
        code,_=self._http("POST","/v1/web-publications",body=json.dumps(dict(args,protocol_version=1)).encode())
        self.assertEqual(code,403)
        self.assertEqual(self._snapshot(),before)

    def test_stale_publication_generation_cannot_verify_rebound_service(self):
        v24.set_service_object(self.server, "alternate-ssh", type="tcp", port=2222, oneshot=True)
        def publish(service, port):
            return mgmt.upsert_remote_service_on_server(
                root=self.agent_tmp, name="generation-test", destination="this-host",
                service=service, enabled=True, pool_class="normal",
                target_host="127.0.0.1", target_port=port, target_mode="self",
            )
        old = publish("ssh", 22)
        current = publish("alternate-ssh", 2222)
        self.assertEqual(old["publication_id"], current["publication_id"])
        self.assertGreater(current["publication_generation"], old["publication_generation"])
        self.assertEqual(current["publication_generation"], current["publication"]["row_version"])
        self.assertEqual(publish("alternate-ssh", 2222)["publication_generation"], current["publication_generation"])
        self.assertEqual(current["endpoint_port"], old["endpoint_port"])
        revision = self.server.current_revision()
        def report(receipt):
            return mgmt.report_remote_service_status_on_server(root=self.agent_tmp, services=[{
                "name": "generation-test", "status": "HEALTHY", "runtime_verified": True,
                "endpoint_port": current["endpoint_port"],
                "publication_id": receipt["publication_id"],
                "publication_generation": receipt["publication_generation"],
            }])["services"][0]
        stale = report(old)
        self.assertEqual(stale["status"], "DEGRADED")
        self.assertFalse(stale["runtime_verified"])
        self.assertEqual(stale["publication_generation"], current["publication_generation"])
        self.assertEqual(self.server.current_revision(), revision)
        fresh = report(current)
        self.assertEqual(fresh["status"], "HEALTHY")
        self.assertTrue(fresh["runtime_verified"])
        self.assertEqual(fresh["publication_generation"], current["publication_generation"])
        # An older claim must not overwrite an already verified current service.
        self.assertFalse(report(old)["runtime_verified"])
        meta = self.server.conn.execute("SELECT status,runtime_verified FROM remote_service_meta WHERE service_id=?", (current["publication_id"],)).fetchone()
        self.assertEqual(tuple(meta), ("HEALTHY", 1))

    def test_MGMT_AUTH_REMOTE_SERVICE_CREATE_VALID_AGENT_PASS(self):
        result = mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp,
            name="ssh-access",
            destination="this-host",
            service="ssh",
            enabled=True,
            pool_class="normal",
            target_host="127.0.0.1",
            target_port=22,
            target_mode="self",
        )
        # Server reservation alone is not HEALTHY — runtime verification required.
        self.assertEqual(result["status"], "DEGRADED")
        self.assertIsNotNone(result["endpoint_port"])
        self.assertEqual(result["machine_id"], MACHINE_A)
        pub = self.server.conn.execute(
            "SELECT client_id, public_port FROM published_services WHERE name = ? AND released = 0",
            ("ssh-access",),
        ).fetchone()
        self.assertEqual(pub["client_id"], MACHINE_A)
        acked = mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp,
            name="ssh-access",
            destination="this-host",
            service="ssh",
            enabled=True,
            pool_class="normal",
            target_host="127.0.0.1",
            target_port=22,
            target_mode="self",
            preserve_endpoint_port=result["endpoint_port"],
            runtime_verified=True,
        )
        self.assertEqual(acked["status"], "HEALTHY")
        self.assertEqual(acked["endpoint_port"], result["endpoint_port"])

    def test_agent_edit_timeout_after_server_commit_restores_previous_state(self):
        v24.set_service_object(
            self.server, "o004-a", type="tcp", port=18001, oneshot=True
        )
        v24.set_service_object(
            self.server, "o004-b", type="tcp", port=18002, oneshot=True
        )
        agent = ControlPlane(self.agent_tmp)
        try:
            v24.ensure_v2_schema(agent.conn)
            v24.sync_agent_catalog_from_server(agent, root=self.agent_tmp)
            v24.set_remote_service_agent(
                agent,
                "o004-rs",
                destination="this-host",
                service="o004-a",
                enabled=True,
                oneshot=True,
                root=self.agent_tmp,
            )
            before = agent.conn.execute(
                "SELECT service_object, endpoint_port FROM agent_remote_services "
                "WHERE name='o004-rs'"
            ).fetchone()
            original = mgmt.upsert_remote_service_on_server
            injected = {"done": False}

            def committed_then_timed_out(**kwargs):
                result = original(**kwargs)
                if kwargs.get("service") == "o004-b" and not injected["done"]:
                    injected["done"] = True
                    raise TimeoutError("simulated response timeout after Server commit")
                return result

            mgmt.upsert_remote_service_on_server = committed_then_timed_out
            try:
                with self.assertRaisesRegex(
                    Exception, "Previous configuration was restored"
                ) as raised:
                    v24.set_remote_service_agent(
                        agent,
                        "o004-rs",
                        destination="this-host",
                        service="o004-b",
                        enabled=True,
                        oneshot=True,
                        root=self.agent_tmp,
                    )
            finally:
                mgmt.upsert_remote_service_on_server = original

            self.assertNotIn("No changes were applied", str(raised.exception))
            local = agent.conn.execute(
                "SELECT service_object, endpoint_port FROM agent_remote_services "
                "WHERE name='o004-rs'"
            ).fetchone()
            remote = self.server.conn.execute(
                "SELECT so.name AS service, s.public_port "
                "FROM published_services s "
                "JOIN remote_service_meta m ON m.service_id=s.id "
                "LEFT JOIN service_objects so ON so.id=m.service_object_id "
                "WHERE s.name='o004-rs' AND s.released=0"
            ).fetchone()
            self.assertEqual(local["service_object"], "o004-a")
            self.assertEqual(remote["service"], "o004-a")
            self.assertEqual(int(local["endpoint_port"]), int(before["endpoint_port"]))
            self.assertEqual(int(remote["public_port"]), int(before["endpoint_port"]))
        finally:
            agent.close()

    def test_F002_reconcile_preserves_own_server_reserved_port(self):
        # A missing FRP registry proxy projection must not change an existing
        # public endpoint when the Server still owns the exact reservation.
        created = mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp, name="ssh-access", destination="this-host",
            service="ssh", enabled=True, pool_class="normal",
            target_host="127.0.0.1", target_port=22, target_mode="self",
        )
        original_port = int(created["endpoint_port"])
        v24.set_service_object(self.server, "other-ssh", type="tcp", port=2222, oneshot=True)
        another = mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp, name="second-ssh", destination="this-host",
            service="other-ssh", enabled=True, pool_class="normal",
            target_host="127.0.0.1", target_port=2222, target_mode="self",
        )
        other_port = int(another["endpoint_port"])
        self.assertNotEqual(original_port, other_port)

        class MissingRegistryProjection:
            seen_extra_used = None

            def reserve_remote_service_endpoint(self, machine_id, service_name,
                                                pool_class, *, preserve_port,
                                                extra_used, **kwargs):
                self.seen_extra_used = set(extra_used)
                # Mirrors the allocator when its proxy row is temporarily
                # absent: a port listed as externally used is reallocated.
                port = original_port + 6 if preserve_port in extra_used else preserve_port
                return {"remote_port": port, "proxy_id": "rs-ssh-access"}

        allocator = MissingRegistryProjection()
        auth = mgmt.MgmtAuthContext(
            MACHINE_A, {}, "fresh-nonce", int(time.time()), allocator=allocator
        )
        updated = mgmt.server_upsert_remote_service(
            self.server, auth, {
                "name": "ssh-access", "destination": "this-host", "service": "ssh",
                "enabled": True, "pool_class": "normal", "target_mode": "self",
                "target_host": "127.0.0.1", "target_port": 22,
                "preserve_endpoint_port": original_port,
            }
        )
        self.assertNotIn(original_port, allocator.seen_extra_used)
        self.assertIn(other_port, allocator.seen_extra_used)
        self.assertEqual(updated["endpoint_port"], original_port)
        self.assertEqual(
            self.server.conn.execute(
                "SELECT public_port FROM published_services WHERE name = 'ssh-access'"
            ).fetchone()[0], original_port,
        )

    def test_F041_reconcile_releases_obsolete_canonical_reservations(self):
        # Enrollment may move the authoritative publication while an earlier
        # promoted endpoint remains in port_reservations. Reconcile must free
        # only that same publication's unused old slot, not other owners.
        self.server.upsert_client(MACHINE_B, label="agent-b", hostname="agent-b")
        pending_other = self.server._allocate_port(MACHINE_B, "pending-other")
        self.server.conn.commit()
        for index in range(3):
            with self.subTest(cycle=index):
                name = "recover-%d" % index
                service = "recover-svc-%d" % index
                other_service = "new-owner-svc-%d" % index
                for obj, port in [(service, 2220 + index), (other_service, 2230 + index)]:
                    v24.set_service_object(self.server, obj, type="tcp", port=port, oneshot=True)
                args = dict(root=self.agent_tmp, name=name, destination="this-host",
                            service=service, enabled=True, pool_class="normal",
                            target_host="127.0.0.1", target_port=2220 + index,
                            target_mode="self")
                created = mgmt.upsert_remote_service_on_server(**args)
                old_port = int(created["endpoint_port"])
                new_port = 6040 + index
                self.server.set_published_service(MACHINE_A, name, public_port=new_port)
                self.assertEqual(self.server.conn.execute(
                    "SELECT released FROM port_reservations WHERE public_port=?", (old_port,)
                ).fetchone()[0], 1)
                # Also heal the exact stale row left by an older installation.
                self.server.conn.execute(
                    "UPDATE port_reservations SET released=0 WHERE public_port=?", (old_port,))
                self.server.conn.commit()
                updated = mgmt.upsert_remote_service_on_server(**args)
                self.assertEqual(updated["endpoint_port"], new_port)
                old = self.server.conn.execute(
                    "SELECT released FROM port_reservations WHERE public_port=?", (old_port,)
                ).fetchone()
                self.assertEqual(old["released"], 1)
                self.assertEqual(self.server.conn.execute(
                    "SELECT COUNT(*) FROM port_reservations WHERE service_id=("
                    "SELECT id FROM published_services WHERE client_id=? AND name=?) "
                    "AND released=0", (MACHINE_A, name)).fetchone()[0], 1)
                # A different Remote Service must actually reclaim the freed
                # endpoint; absence from a registry projection is insufficient.
                other = mgmt.upsert_remote_service_on_server(
                    root=self.agent_tmp, name="new-owner-%d" % index,
                    destination="this-host", service=other_service, enabled=True,
                    pool_class="normal", target_host="127.0.0.1",
                    target_port=2230 + index, target_mode="self")
                self.assertEqual(other["endpoint_port"], old_port)
                self.assertEqual(self.server.conn.execute(
                    "SELECT released FROM port_reservations WHERE public_port=?",
                    (pending_other,)).fetchone()[0], 0)

    def test_F041_cleanup_never_frees_a_live_other_publication(self):
        created = mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp, name="recover", destination="this-host", service="ssh",
            enabled=True, pool_class="normal", target_host="127.0.0.1",
            target_port=22, target_mode="self")
        old_port = int(created["endpoint_port"])
        self.server.set_published_service(MACHINE_A, "recover", public_port=6040)
        self.server.upsert_client(MACHINE_B, label="agent-b", hostname="agent-b")
        self.server.conn.execute(
            "UPDATE port_reservations SET released=0 WHERE public_port=?", (old_port,))
        self.server.conn.commit()
        self.server.set_published_service(
            MACHINE_B, "live-other", service_type="tcp", target_mode="self",
            target_host="127.0.0.1", target_port=2222, enabled=True,
            public_port=old_port)
        updated = mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp, name="recover", destination="this-host", service="ssh",
            enabled=True, pool_class="normal", target_host="127.0.0.1",
            target_port=22, target_mode="self")
        self.assertEqual(updated["endpoint_port"], 6040)
        self.assertEqual(self.server.conn.execute(
            "SELECT released FROM port_reservations WHERE public_port=?", (old_port,)
        ).fetchone()[0], 0)
        self.assertEqual(self.server.conn.execute(
            "SELECT public_port FROM published_services WHERE client_id=? AND name='live-other'",
            (MACHINE_B,)).fetchone()[0], old_port)

    def test_F041_cleanup_rolls_back_with_failed_runtime_commit(self):
        mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp, name="recover", destination="this-host", service="ssh",
            enabled=True, pool_class="normal", target_host="127.0.0.1",
            target_port=22, target_mode="self")
        old_port = self.server.conn.execute(
            "SELECT public_port FROM published_services WHERE name='recover'").fetchone()[0]
        self.server.set_published_service(MACHINE_A, "recover", public_port=6040)
        self.server.conn.execute(
            "UPDATE port_reservations SET released=0 WHERE public_port=?", (old_port,))
        self.server.conn.commit()
        before = [tuple(row) for row in self.server.conn.execute(
            "SELECT * FROM port_reservations ORDER BY public_port")]
        revision = self.server.current_revision()
        original_compile = self.server.compile_runtime
        os.environ.pop("DRLINK_SKIP_ACTIVATION", None)
        try:
            def fail_compile(**_kwargs):
                self.assertEqual(self.server.conn.execute(
                    "SELECT released FROM port_reservations WHERE public_port=?", (old_port,)
                ).fetchone()[0], 1)
                raise ControlPlaneError("injected post-cleanup activation failure")
            self.server.compile_runtime = fail_compile
            with self.assertRaisesRegex(ControlPlaneError, "Runtime activation failed"):
                mgmt.server_upsert_remote_service(self.server, mgmt.MgmtAuthContext(
                    MACHINE_A, {}, "cleanup-rollback", int(time.time())), {
                        "name": "recover", "destination": "this-host", "service": "ssh",
                        "enabled": True, "pool_class": "normal", "target_mode": "self",
                        "target_host": "127.0.0.1", "target_port": 22})
            self.assertEqual(self.server.current_revision(), revision)
            self.assertEqual([tuple(row) for row in self.server.conn.execute(
                "SELECT * FROM port_reservations ORDER BY public_port")], before)
        finally:
            self.server.compile_runtime = original_compile
            os.environ["DRLINK_SKIP_ACTIVATION"] = "1"

    def test_F002_server_reservation_overrides_stale_agent_port_hint(self):
        created = mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp, name="ssh-access", destination="this-host",
            service="ssh", enabled=True, pool_class="normal",
            target_host="127.0.0.1", target_port=22, target_mode="self",
        )
        actual_port = int(created["endpoint_port"])

        class RecordingAllocator:
            preserved_port = None

            def reserve_remote_service_endpoint(self, machine_id, service_name,
                                                pool_class, *, preserve_port, **kwargs):
                self.preserved_port = preserve_port
                return {"remote_port": preserve_port, "proxy_id": "rs-ssh-access"}

        allocator = RecordingAllocator()
        auth = mgmt.MgmtAuthContext(
            MACHINE_A, {}, "fresh-nonce", int(time.time()), allocator=allocator
        )
        updated = mgmt.server_upsert_remote_service(self.server, auth, {
            "name": "ssh-access", "destination": "this-host", "service": "ssh",
            "enabled": True, "pool_class": "normal", "target_mode": "self",
            "target_host": "127.0.0.1", "target_port": 22,
            "preserve_endpoint_port": actual_port + 12,  # stale Agent cache
        })
        self.assertEqual(allocator.preserved_port, actual_port)
        self.assertEqual(updated["endpoint_port"], actual_port)

    def test_MGMT_AUTH_REMOTE_SERVICE_DELETE_VALID_AGENT_PASS(self):
        mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp,
            name="ssh-access",
            destination="this-host",
            service="ssh",
            enabled=True,
            pool_class="normal",
            target_host="127.0.0.1",
            target_port=22,
            target_mode="self",
        )
        deleted = mgmt.delete_remote_service_on_server(
            root=self.agent_tmp, name="ssh-access"
        )
        self.assertEqual(deleted["status"], "DELETED")
        remaining = self.server.conn.execute(
            "SELECT 1 FROM published_services WHERE name = ? AND released = 0",
            ("ssh-access",),
        ).fetchone()
        self.assertIsNone(remaining)
        ports = self.server.conn.execute(
            "SELECT 1 FROM port_reservations WHERE released = 0"
        ).fetchone()
        self.assertIsNone(ports)

    def test_remote_service_server_mutations_compile_runtime_without_full_checkpoint(self):
        # Publication advances the Server revision and therefore must advance the
        # remote-policy generation before commit.  It must not take the slower
        # pre-activation backup used by ordinary policy mutations.
        os.environ.pop("DRLINK_SKIP_ACTIVATION", None)
        original_checkpoint = self.server._pre_activation_checkpoint
        original_compile = self.server.compile_runtime
        calls = {"compile": 0}
        try:
            self.server._pre_activation_checkpoint = lambda: self.fail(
                "Remote Service management must not take the full activation checkpoint"
            )

            def counted_compile(**kwargs):
                calls["compile"] += 1
                return original_compile(**kwargs)

            self.server.compile_runtime = counted_compile
            created = mgmt.server_upsert_remote_service(
                self.server,
                mgmt.MgmtAuthContext(
                    MACHINE_A, {}, "transactional-upsert", int(time.time()), allocator=None
                ),
                {
                    "name": "transactional-activation",
                    "destination": "this-host",
                    "service": "ssh",
                    "enabled": True,
                    "pool_class": "normal",
                    "target_mode": "self",
                    "target_host": "127.0.0.1",
                    "target_port": 22,
                },
            )
            self.assertIsNotNone(created["endpoint_port"])
            self.assertEqual(calls["compile"], 1)
            remote_gen = self.server.conn.execute(
                "SELECT generation,status FROM runtime_generations WHERE plane='remote'"
            ).fetchone()
            self.assertEqual(remote_gen["generation"], self.server.current_revision())
            self.assertEqual(remote_gen["status"], "active")

            deleted = mgmt.server_delete_remote_service(
                self.server,
                mgmt.MgmtAuthContext(
                    MACHINE_A, {}, "transactional-delete", int(time.time()), allocator=None
                ),
                "transactional-activation",
            )
            self.assertEqual(deleted["status"], "DELETED")
            self.assertEqual(calls["compile"], 2)
            remote_gen = self.server.conn.execute(
                "SELECT generation,status FROM runtime_generations WHERE plane='remote'"
            ).fetchone()
            self.assertEqual(remote_gen["generation"], self.server.current_revision())
            self.assertEqual(remote_gen["status"], "active")
        finally:
            self.server._pre_activation_checkpoint = original_checkpoint
            self.server.compile_runtime = original_compile
            os.environ["DRLINK_SKIP_ACTIVATION"] = "1"

    def test_remote_service_transactional_activation_failure_rolls_back(self):
        os.environ.pop("DRLINK_SKIP_ACTIVATION", None)
        original_compile = self.server.compile_runtime
        before_revision = self.server.current_revision()
        before_runtime = self.server._runtime_activation_snapshot()
        try:
            def fail_compile(**_kwargs):
                runtime = self.server.runtime
                runtime.mkdir(parents=True, exist_ok=True)
                (runtime / "remote-access.json").write_text(
                    '{"corrupt":"partial"}\n', encoding="utf-8"
                )
                raise ControlPlaneError("simulated transactional activation failure")

            self.server.compile_runtime = fail_compile
            with self.assertRaisesRegex(ControlPlaneError, "Runtime activation failed"):
                mgmt.server_upsert_remote_service(
                    self.server,
                    mgmt.MgmtAuthContext(
                        MACHINE_A, {}, "transactional-failure", int(time.time()), allocator=None
                    ),
                    {
                        "name": "activation-failure",
                        "destination": "this-host",
                        "service": "ssh",
                        "enabled": True,
                        "pool_class": "normal",
                        "target_mode": "self",
                        "target_host": "127.0.0.1",
                        "target_port": 22,
                    },
                )
            self.assertEqual(self.server.current_revision(), before_revision)
            self.assertIsNone(
                self.server.conn.execute(
                    "SELECT 1 FROM published_services "
                    "WHERE name='activation-failure' AND released=0"
                ).fetchone()
            )
            self.assertEqual(self.server._runtime_activation_snapshot(), before_runtime)
        finally:
            self.server.compile_runtime = original_compile
            os.environ["DRLINK_SKIP_ACTIVATION"] = "1"

    def test_F020_failed_registry_release_cannot_report_deleted(self):
        # The public DELETE must never discard Server publication/dependency
        # metadata when the authoritative allocator failed to release its port.
        from types import SimpleNamespace

        created = mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp,
            name="f020-keep-on-failure",
            destination="this-host",
            service="ssh",
            enabled=True,
            pool_class="normal",
            target_host="127.0.0.1",
            target_port=22,
            target_mode="self",
        )
        port = int(created["endpoint_port"])
        before = self.server.conn.execute(
            "SELECT id, released, public_port FROM published_services "
            "WHERE name = 'f020-keep-on-failure'"
        ).fetchone()
        self.assertEqual(before["released"], 0)

        class FailingAllocator:
            def release_remote_service_endpoint(self, *_args):
                raise RuntimeError("simulated registry storage failure")

        class WrongPortAllocator:
            def release_remote_service_endpoint(self, *_args):
                return {"released_port": port + 1, "proxy_id": "rs-f020-keep-on-failure"}

        auth = SimpleNamespace(machine_id=MACHINE_A, allocator=None)
        for allocator in (FailingAllocator(), WrongPortAllocator()):
            with self.subTest(allocator=type(allocator).__name__):
                auth.allocator = allocator
                with self.assertRaises(mgmt.MgmtSyncError):
                    mgmt.server_delete_remote_service(
                        self.server, auth, "f020-keep-on-failure"
                    )
                row = self.server.conn.execute(
                    "SELECT id, released, public_port FROM published_services "
                    "WHERE name = 'f020-keep-on-failure'"
                ).fetchone()
                self.assertEqual(tuple(row), tuple(before))
                reserved = self.server.conn.execute(
                    "SELECT released FROM port_reservations WHERE public_port=?", (port,)
                ).fetchone()
                self.assertIsNotNone(reserved)
                self.assertEqual(reserved["released"], 0)

        class ConfirmingAllocator:
            def release_remote_service_endpoint(self, *_args):
                return {"released_port": port, "proxy_id": "rs-f020-keep-on-failure"}

        auth.allocator = ConfirmingAllocator()
        deleted = mgmt.server_delete_remote_service(
            self.server, auth, "f020-keep-on-failure"
        )
        self.assertEqual(deleted["status"], "DELETED")
        row = self.server.conn.execute(
            "SELECT released FROM published_services WHERE name='f020-keep-on-failure'"
        ).fetchone()
        self.assertEqual(row["released"], 1)

    def test_UNAUTHENTICATED_REQUEST_NO_PORT_RESERVATION(self):
        before = self._snapshot()
        code, _payload = self._http(
            "POST",
            "/v1/remote-services",
            headers={"X-Machine-Id": MACHINE_A, "Content-Type": "application/json"},
            body=self._create_body("unauth"),
        )
        self.assertEqual(code, 403)
        self.assertEqual(self._snapshot()["ports"], before["ports"])
        self.assertEqual(self._snapshot()["rev"], before["rev"])

    def test_UNAUTHENTICATED_REQUEST_NO_REVISION(self):
        before = self._snapshot()
        self._http(
            "GET",
            "/v1/catalog",
            headers={"X-Drlink-Machine-Id": MACHINE_A},
        )
        self.assertEqual(self.server.current_revision(), before["rev"])

    def test_MGMT_AGENT_OWNERSHIP_ENFORCEMENT(self):
        other = Path(tempfile.mkdtemp(prefix="drlink-agent-b-"))
        key_b, pub_b, mac_b = _write_identity(other, MACHINE_B, "agent-b")
        self.server.upsert_client(MACHINE_B, label="agent-b", hostname="agent-b")
        self.verifier.enroll(MACHINE_B, pub_b, mac_key=mac_b, hostname="agent-b")
        Path(other, "etc/frp/server-endpoint.json").write_text(
            '{"mgmt_url":"%s"}\n' % self.base, encoding="utf-8"
        )
        created = mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp,
            name="owned-by-a",
            destination="this-host",
            service="ssh",
            enabled=True,
            pool_class="normal",
            target_host="127.0.0.1",
            target_port=22,
            target_mode="self",
        )
        self.assertEqual(created["machine_id"], MACHINE_A)
        body = self._create_body("stolen", machine_id=MACHINE_A)
        headers, *_ = _signed_headers(
            key_b,
            MACHINE_B,
            body,
            MGMT.MGMT_OP_REMOTE_SERVICE_SET,
            "POST",
            "/v1/remote-services",
        )
        code, payload = self._http("POST", "/v1/remote-services", headers=headers, body=body)
        self.assertEqual(code, 200, payload)
        self.assertEqual(payload["machine_id"], MACHINE_B)
        pub = self.server.conn.execute(
            "SELECT client_id FROM published_services WHERE name = 'stolen' AND released = 0"
        ).fetchone()
        self.assertEqual(pub["client_id"], MACHINE_B)
        deleted = mgmt.delete_remote_service_on_server(root=str(other), name="owned-by-a")
        self.assertEqual(deleted["status"], "ABSENT")
        still = self.server.conn.execute(
            "SELECT client_id FROM published_services WHERE name = 'owned-by-a' AND released = 0"
        ).fetchone()
        self.assertEqual(still["client_id"], MACHINE_A)

    def test_legacy_machine_id_header_is_not_identity(self):
        before = self._snapshot()
        code, payload = self._http(
            "GET",
            "/v1/catalog",
            headers={"X-Drlink-Machine-Id": MACHINE_A, "X-Drlink-Mgmt-Token": "x"},
        )
        self.assertEqual(code, 403)
        self.assertNotIn("serviceObjects", payload)
        self.assertEqual(self._snapshot(), before)

    def test_cross_delete_path_binding(self):
        mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp,
            name="keep-me",
            destination="this-host",
            service="ssh",
            enabled=True,
            pool_class="normal",
            target_host="127.0.0.1",
            target_port=22,
            target_mode="self",
        )
        headers, *_ = _signed_headers(
            self.key_a,
            MACHINE_A,
            b"",
            MGMT.MGMT_OP_REMOTE_SERVICE_DELETE,
            "DELETE",
            "/v1/remote-services/keep-me",
        )
        code, _payload = self._http(
            "DELETE", "/v1/remote-services/other-name", headers=headers, body=b""
        )
        self.assertEqual(code, 403)
        still = self.server.conn.execute(
            "SELECT 1 FROM published_services WHERE name = 'keep-me' AND released = 0"
        ).fetchone()
        self.assertIsNotNone(still)


class MgmtTlsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-mgmt-tls-")
        os.environ.pop("DRLINK_MGMT_INSECURE", None)
        Path(self.tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/frp").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/drlink/config.json").write_text(
            '{"role":"server"}\n', encoding="utf-8"
        )
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.pki = frp_pki.ensure_pki(str(Path(self.tmp) / "pki"), "127.0.0.1")
        ca_dest = Path(self.tmp, "etc/drlink/allocator-ca.crt")
        ca_dest.write_bytes(Path(self.pki["ca_crt"]).read_bytes())
        self.machine_id = MACHINE_A
        self.key, self.pub, self.mac = _write_identity(
            Path(self.tmp), self.machine_id, "tls-agent"
        )
        self.server = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.server.conn)
        v24.set_service_object(self.server, "ssh", type="tcp", port=22, oneshot=True)
        self.server.upsert_client(self.machine_id, label="tls-agent", hostname="tls-agent")
        self.verifier = mgmt.InMemoryMgmtVerifier()
        self.verifier.enroll(self.machine_id, self.pub, mac_key=self.mac, hostname="tls-agent")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.pki["server_crt"], self.pki["server_key"])
        self.httpd, self.base, _ = mgmt.start_mgmt_server(
            self.server, verifier=self.verifier, ssl_context=ctx
        )
        Path(self.tmp, "etc/frp/server-endpoint.json").write_text(
            '{"mgmt_url":"%s"}\n' % self.base, encoding="utf-8"
        )
        os.environ["DRLINK_MGMT_URL"] = self.base

    def tearDown(self):
        mgmt.stop_mgmt_server(self.httpd)
        self.server.close()
        for k in (
            "DRLINK_SKIP_ACTIVATION",
            "DRLINK_CONFIRM",
            "DRLINK_MGMT_URL",
            "DRLINK_MGMT_INSECURE",
        ):
            os.environ.pop(k, None)

    def test_MGMT_TLS_DEFAULT_VERIFY(self):
        self.assertFalse(mgmt.mgmt_insecure_tls_enabled())
        catalog = mgmt.fetch_server_catalog(root=self.tmp)
        self.assertIn("serviceObjects", catalog)

    def test_MGMT_TLS_UNTRUSTED_CERT_REJECT(self):
        other = frp_pki.ensure_pki(str(Path(self.tmp) / "other-pki"), "127.0.0.1")
        Path(self.tmp, "etc/drlink/allocator-ca.crt").write_bytes(
            Path(other["ca_crt"]).read_bytes()
        )
        with self.assertRaises(mgmt.MgmtSyncError) as raised:
            mgmt.fetch_server_catalog(root=self.tmp)
        self.assertIn("unreachable", str(raised.exception).lower())
        self.assertFalse(mgmt.mgmt_insecure_tls_enabled())

    def test_MGMT_TLS_NO_AUTOMATIC_INSECURE_FALLBACK(self):
        Path(self.tmp, "etc/drlink/allocator-ca.crt").write_text(
            "not-a-cert\n", encoding="utf-8"
        )
        with self.assertRaises(mgmt.MgmtSyncError):
            mgmt.fetch_server_catalog(root=self.tmp)
        self.assertNotIn(os.environ.get("DRLINK_MGMT_INSECURE", ""), ("1", "yes", "true"))
        src = Path(mgmt.__file__).read_text(encoding="utf-8")
        self.assertNotRegex(src, r"except[\s\S]{0,400}DRLINK_MGMT_INSECURE")

    def test_MGMT_TLS_EXPLICIT_LAB_OVERRIDE(self):
        os.environ["DRLINK_MGMT_INSECURE"] = "1"
        Path(self.tmp, "etc/drlink/allocator-ca.crt").write_text(
            "untrusted\n", encoding="utf-8"
        )
        buf = io.StringIO()
        with redirect_stderr(buf):
            catalog = mgmt.fetch_server_catalog(root=self.tmp)
        self.assertIn("serviceObjects", catalog)
        self.assertIn("management TLS certificate verification is disabled", buf.getvalue())


class MgmtApiErrorClassificationTests(unittest.TestCase):
    """P1: MgmtAuthError stays auth-class; MgmtSyncError/ControlPlaneError stay operational."""

    def setUp(self):
        self.server_tmp = tempfile.mkdtemp(prefix="drlink-mgmt-err-srv-")
        self.agent_tmp = tempfile.mkdtemp(prefix="drlink-mgmt-err-agt-")
        Path(self.server_tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.server_tmp, "etc/drlink/config.json").write_text(
            '{"role":"server"}\n', encoding="utf-8"
        )
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ.pop("DRLINK_MGMT_TOKEN", None)
        os.environ.pop("DRLINK_MGMT_INSECURE", None)
        os.environ.pop("DRLINK_FAULT_ACTIVATION", None)
        self.server = ControlPlane(self.server_tmp)
        v24.ensure_v2_schema(self.server.conn)
        v24.set_service_object(self.server, "ssh", type="tcp", port=22, oneshot=True)
        self.key, self.pub, self.mac = _write_identity(
            Path(self.agent_tmp), MACHINE_A, "agent-a"
        )
        self.server.upsert_client(MACHINE_A, label="agent-a", hostname="agent-a")
        self.verifier = mgmt.InMemoryMgmtVerifier()
        self.verifier.enroll(MACHINE_A, self.pub, mac_key=self.mac, hostname="agent-a")
        self.httpd, self.base, _ = mgmt.start_mgmt_server(
            self.server, verifier=self.verifier
        )
        os.environ["DRLINK_MGMT_URL"] = self.base
        Path(self.agent_tmp, "etc/frp/server-endpoint.json").write_text(
            '{"mgmt_url":"%s"}\n' % self.base, encoding="utf-8"
        )

    def tearDown(self):
        mgmt.stop_mgmt_server(self.httpd)
        self.server.close()
        for k in (
            "DRLINK_SKIP_ACTIVATION",
            "DRLINK_CONFIRM",
            "DRLINK_MGMT_URL",
            "DRLINK_MGMT_TOKEN",
            "DRLINK_MGMT_INSECURE",
            "DRLINK_FAULT_ACTIVATION",
        ):
            os.environ.pop(k, None)

    def _http(self, method, path, headers=None, body=b"", timeout=3):
        req = urllib.request.Request(
            self.base + path,
            data=body if method != "GET" else None,
            headers=headers or {},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                return resp.status, json.loads(raw.decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                payload = {"error": raw.decode("utf-8", errors="replace")}
            return exc.code, payload

    def _assert_agent_non_auth(self, exc):
        msg = str(exc)
        self.assertNotEqual(msg, mgmt.AUTH_REJECTED)
        self.assertNotIn("re-enrolled", msg.lower())
        self.assertNotIn("management identity has been revoked", msg.lower())

    def test_reviewed_publication_missing_local_response_key_never_sends(self):
        from unittest import mock
        requests = [
            ("POST", "/v1/web-publications", {"name": "portal"}),
            ("DELETE", "/v1/web-publications/portal", {"expected_server_epoch": "epoch"}),
            ("POST", "/v1/remote-services", {"name": "shell", "expected_server_epoch": "epoch"}),
            ("DELETE", "/v1/remote-services/shell", {"expected_server_epoch": "epoch"}),
        ]
        with mock.patch.dict(os.environ, {"DRLINK_TEST_ROOT": self.agent_tmp}), \
             mock.patch.object(mgmt, "_load_response_mac", return_value=""), \
             mock.patch.object(mgmt, "_sign_request_headers") as sign, \
             mock.patch.object(mgmt, "_management_opener") as opener:
            for method, path, body in requests:
                with self.subTest(method=method, path=path), self.assertRaises(mgmt.MgmtSyncError) as exc:
                    mgmt._request_json(method, self.base + path, body, root=self.agent_tmp)
                self.assertNotIsInstance(exc.exception, mgmt.MgmtAmbiguousWriteError)
                self.assertIn("response key", str(exc.exception))
            sign.assert_not_called()
            opener.assert_not_called()

    def test_private_relay_refuses_insecure_or_unsigned_transport(self):
        from unittest import mock
        endpoint="https://control.example.com/v1/web-relay/material"
        with mock.patch.object(mgmt,"_sign_request_headers") as sign, \
             mock.patch.object(mgmt,"_management_opener") as opener, \
             mock.patch.object(mgmt,"_load_response_mac",return_value="a"*64):
            with self.assertRaises(mgmt.MgmtSyncError):
                mgmt._request_json("POST",endpoint.replace("https:","http:"),{},root=self.agent_tmp)
            with mock.patch.object(mgmt,"mgmt_insecure_tls_enabled",return_value=True):
                with self.assertRaises(mgmt.MgmtSyncError):
                    mgmt._request_json("POST",endpoint,{},root=self.agent_tmp)
            sign.assert_not_called()
            opener.assert_not_called()
        with mock.patch.dict(os.environ,{"DRLINK_TEST_ROOT":self.agent_tmp}), \
             mock.patch.object(mgmt,"_load_response_mac",return_value=""):
            with self.assertRaises(mgmt.MgmtSyncError):
                mgmt._verify_response_mac({},root=self.agent_tmp,request_nonce="nonce",require_key=True)

    def test_pending_web_gateway_and_invalid_encoding_are_ambiguous(self):
        from io import BytesIO
        from unittest import mock
        import urllib.error
        from types import SimpleNamespace
        url=self.base+"/v1/web-publications"
        for code in (500,502,503,504):
            error=urllib.error.HTTPError(url,code,"fixture gateway failure",{},BytesIO(b'{"error":"fixture"}'))
            opener=SimpleNamespace(open=mock.Mock(side_effect=error))
            with self.subTest(code=code),mock.patch.object(mgmt,"_management_opener",return_value=opener):
                with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                    mgmt._request_json("POST",url,{"name":"portal"},root=self.agent_tmp)
        for body in (b"\xff",b'{"error":"unexpected"}'):
            response=mock.MagicMock()
            response.__enter__.return_value=response
            response.read.return_value=body
            opener=SimpleNamespace(open=mock.Mock(return_value=response))
            with self.subTest(body=body),mock.patch.object(mgmt,"_management_opener",return_value=opener):
                with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                    mgmt._request_json("POST",url,{"name":"portal"},root=self.agent_tmp)

    def test_mutating_transport_failure_is_ambiguous(self):
        original = mgmt.AGENT_PROXY.build_opener

        def timed_out(*args, **kwargs):
            raise TimeoutError("simulated lost write response")

        mgmt.AGENT_PROXY.build_opener = lambda *a, **k: __import__('types').SimpleNamespace(open=timed_out)
        try:
            with self.assertRaises(mgmt.MgmtAmbiguousWriteError) as raised:
                mgmt._request_json(
                    "POST",
                    self.base + "/v1/remote-services",
                    {"name": "ambiguous"},
                    root=self.agent_tmp,
                )
        finally:
            mgmt.AGENT_PROXY.build_opener = original
        msg = str(raised.exception)
        self.assertIn("may have applied", msg)
        self.assertNotIn("No changes were applied", msg)

    def test_read_transport_failure_remains_no_change(self):
        original = mgmt.AGENT_PROXY.build_opener

        def timed_out(*args, **kwargs):
            raise TimeoutError("simulated read timeout")

        mgmt.AGENT_PROXY.build_opener = lambda *a, **k: __import__('types').SimpleNamespace(open=timed_out)
        try:
            with self.assertRaises(mgmt.MgmtSyncError) as raised:
                mgmt._request_json(
                    "GET",
                    self.base + "/v1/catalog",
                    root=self.agent_tmp,
                )
        finally:
            mgmt.AGENT_PROXY.build_opener = original
        self.assertNotIsInstance(raised.exception, mgmt.MgmtAmbiguousWriteError)
        self.assertIn("No changes were applied", str(raised.exception))

    def test_mutating_response_integrity_failure_is_ambiguous(self):
        original = mgmt.AGENT_PROXY.build_opener

        class MissingMacResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return b'{"name":"ambiguous"}'

        mgmt.AGENT_PROXY.build_opener = lambda *a, **k: __import__('types').SimpleNamespace(open=lambda *a2, **k2: MissingMacResponse())
        try:
            with self.assertRaises(mgmt.MgmtAmbiguousWriteError) as raised:
                mgmt._request_json(
                    "POST",
                    self.base + "/v1/remote-services",
                    {"name": "ambiguous"},
                    root=self.agent_tmp,
                )
        finally:
            mgmt.AGENT_PROXY.build_opener = original
        msg = str(raised.exception)
        self.assertIn("may have applied", msg)
        self.assertNotIn("No changes were applied", msg)

    def test_auth_error_http_remains_auth_class(self):
        body = b"{}"
        headers, *_ = _signed_headers(
            self.key,
            MACHINE_A,
            body,
            MGMT.MGMT_OP_REMOTE_SERVICE_SET,
            "POST",
            "/v1/remote-services",
        )
        headers["X-Mgmt-Signature"] = "not-a-signature"
        code, payload = self._http("POST", "/v1/remote-services", headers=headers, body=body)
        self.assertEqual(code, 403)
        self.assertEqual(payload.get("error_class"), "AUTH_FAILED")

    def test_revoked_identity_agent_maps_to_auth_guidance(self):
        self.verifier.revoke(MACHINE_A)
        with self.assertRaises(mgmt.MgmtSyncError) as raised:
            mgmt.fetch_server_catalog(root=self.agent_tmp)
        msg = str(raised.exception)
        self.assertIn("revoked", msg.lower())
        self.assertEqual(msg, mgmt.AUTH_REVOKED)

    def test_missing_remote_service_fields_are_non_auth(self):
        body = json.dumps({"name": "only-name"}, separators=(",", ":")).encode("utf-8")
        headers, *_ = _signed_headers(
            self.key,
            MACHINE_A,
            body,
            MGMT.MGMT_OP_REMOTE_SERVICE_SET,
            "POST",
            "/v1/remote-services",
        )
        code, payload = self._http("POST", "/v1/remote-services", headers=headers, body=body)
        self.assertEqual(code, 400, payload)
        self.assertNotEqual(payload.get("error_class"), "AUTH_FAILED")
        err = str(payload.get("error") or "").lower()
        self.assertIn("required", err)
        self.assertNotIn("re-enroll", err)

    def test_missing_service_object_is_non_auth(self):
        with self.assertRaises(mgmt.MgmtSyncError) as raised:
            mgmt.upsert_remote_service_on_server(
                root=self.agent_tmp,
                name="svc",
                destination="this-host",
                service="no-such-service",
                enabled=True,
                pool_class="normal",
                target_host="127.0.0.1",
                target_port=22,
                target_mode="self",
            )
        self._assert_agent_non_auth(raised.exception)
        self.assertIn("does not exist", str(raised.exception).lower())

    def test_invalid_service_object_port_is_non_auth(self):
        self.server.conn.execute(
            "UPDATE service_objects SET port = 0 WHERE name = 'ssh'"
        )
        self.server.conn.commit()
        with self.assertRaises(mgmt.MgmtSyncError) as raised:
            mgmt.upsert_remote_service_on_server(
                root=self.agent_tmp,
                name="svc",
                destination="this-host",
                service="ssh",
                enabled=True,
                pool_class="normal",
                target_host="127.0.0.1",
                target_port=22,
                target_mode="self",
            )
        self._assert_agent_non_auth(raised.exception)
        self.assertIn("invalid port", str(raised.exception).lower())

    def test_udp_unsupported_is_non_auth(self):
        v24.set_service_object(self.server, "dns", type="udp", port=53, oneshot=True)
        with self.assertRaises(mgmt.MgmtSyncError) as raised:
            mgmt.upsert_remote_service_on_server(
                root=self.agent_tmp,
                name="udp-svc",
                destination="this-host",
                service="dns",
                enabled=True,
                pool_class="normal",
                target_host="127.0.0.1",
                target_port=53,
                target_mode="self",
            )
        self._assert_agent_non_auth(raised.exception)
        self.assertIn("tcp", str(raised.exception).lower())

    def test_pool_class_mismatch_is_non_auth(self):
        with self.assertRaises(mgmt.MgmtSyncError) as raised:
            mgmt.upsert_remote_service_on_server(
                root=self.agent_tmp,
                name="svc",
                destination="this-host",
                service="ssh",
                enabled=True,
                pool_class="fixed-tcp",
                target_host="127.0.0.1",
                target_port=22,
                target_mode="self",
            )
        self._assert_agent_non_auth(raised.exception)
        self.assertIn("pool_class", str(raised.exception).lower())

    def test_allocator_mgmt_sync_error_http_is_non_auth(self):
        class _FailAllocator:
            def reserve_remote_service_endpoint(self, *a, **k):
                raise RuntimeError("pool exhausted")

        body = json.dumps(
            {
                "name": "svc",
                "destination": "this-host",
                "service": "ssh",
                "enabled": True,
                "pool_class": "normal",
                "target_host": "127.0.0.1",
                "target_port": 22,
                "target_mode": "self",
            },
            separators=(",", ":"),
        ).encode("utf-8")
        headers, *_ = _signed_headers(
            self.key,
            MACHINE_A,
            body,
            MGMT.MGMT_OP_REMOTE_SERVICE_SET,
            "POST",
            "/v1/remote-services",
        )
        real_upsert = mgmt.server_upsert_remote_service

        def boom_upsert(plane_arg, auth_arg, data):
            auth_arg.allocator = _FailAllocator()
            return real_upsert(plane_arg, auth_arg, data)

        mgmt.server_upsert_remote_service = boom_upsert
        try:
            code, payload = mgmt.handle_allocator_http(
                self.server,
                "POST",
                "/v1/remote-services",
                headers,
                body,
                verifier=self.verifier,
            )
        finally:
            mgmt.server_upsert_remote_service = real_upsert
        self.assertEqual(code, 400, payload)
        self.assertNotEqual(payload.get("error_class"), "AUTH_FAILED")
        self.assertIn("allocation failed", str(payload.get("error") or "").lower())

    def test_control_plane_error_is_non_auth_not_re_enroll(self):
        original = self.server.set_published_service

        def fail_publication(*_args, **_kwargs):
            raise ControlPlaneError("simulated publication control-plane failure")

        self.server.set_published_service = fail_publication
        try:
            with self.assertRaises(mgmt.MgmtSyncError) as raised:
                mgmt.upsert_remote_service_on_server(
                    root=self.agent_tmp,
                    name="svc",
                    destination="this-host",
                    service="ssh",
                    enabled=True,
                    pool_class="normal",
                    target_host="127.0.0.1",
                    target_port=22,
                    target_mode="self",
                )
        finally:
            self.server.set_published_service = original
        self._assert_agent_non_auth(raised.exception)
        self.assertIn("simulated publication control-plane failure", str(raised.exception))

    def test_success_path_unchanged(self):
        result = mgmt.upsert_remote_service_on_server(
            root=self.agent_tmp,
            name="ok-svc",
            destination="this-host",
            service="ssh",
            enabled=True,
            pool_class="normal",
            target_host="127.0.0.1",
            target_port=22,
            target_mode="self",
        )
        self.assertEqual(result.get("name"), "ok-svc")
        self.assertGreater(int(result.get("endpoint_port") or 0), 0)
        catalog = mgmt.fetch_server_catalog(root=self.agent_tmp)
        names = [s.get("name") for s in (catalog.get("serviceObjects") or [])]
        self.assertIn("ssh", names)

    def test_exception_order_mgmt_sync_before_control_plane(self):
        src = Path(mgmt.__file__).read_text(encoding="utf-8")
        # Restrict to the HTTP dispatch handler region.
        region = src[src.index("def handle_allocator_http") :]
        auth_i = region.index("except MgmtAuthError")
        sync_i = region.index("except MgmtSyncError")
        cp_i = region.index("except ControlPlaneError")
        self.assertLess(auth_i, sync_i)
        self.assertLess(sync_i, cp_i)


class SourceAudit(unittest.TestCase):
    def test_no_machine_id_only_allow_path(self):
        src = Path(ROOT, "lib/drlink_mgmt_sync.py").read_text(encoding="utf-8")
        self.assertNotIn("X-Drlink-Machine-Id", src)
        self.assertNotIn("_ensure_managed_host", src)
        self.assertNotIn("_authenticate_request", src)
        self.assertIn("AllocatorMgmtVerifier", src)
        self.assertIn("ecdsa", src.lower() + "ECDSA")
        alloc = Path(ROOT, "server/frp-port-allocator.py").read_text(encoding="utf-8")
        self.assertIn("AllocatorMgmtVerifier(allocator)", alloc)
        self.assertIn("/v1/remote-services-status", alloc)


if __name__ == "__main__":
    unittest.main()

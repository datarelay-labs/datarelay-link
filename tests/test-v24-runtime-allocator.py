#!/usr/bin/env python3
"""v2.4 Remote Service runtime activation + single allocator authority tests."""
from __future__ import annotations

import contextlib
import json
import os
import socket
import sys
import tempfile
import threading
import subprocess
import tarfile
import time
from contextlib import contextmanager
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "server"))

import drlink_v24 as v24
import drlink_v24_runtime as runtime
from drlink_control_plane import ControlPlane


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


class RuntimeRenderTests(unittest.TestCase):
    def test_the_service_counts_only_when_its_process_is_the_supervisor(self):
        active = "ActiveState=active\nInvocationID=" + "a" * 32 + "\nMainPID=%d\n"
        with mock.patch.object(runtime.sys, "platform", "linux"):
            for text, command, expected in (
                    (active % 77, b"python3\0/usr/local/lib/drlink/drlink_frpc_supervisor.py\0", (77, "a" * 32)),
                    (active % 77, b"/usr/local/bin/frpc\0-c\0/etc/frp/frpc.toml\0", (0, "")),
                    ((active % 77).replace("active", "failed", 1), b"drlink_frpc_supervisor.py", (0, ""))):
                with mock.patch.object(runtime.subprocess, "check_output", return_value=text), \
                     mock.patch.object(runtime.Path, "read_bytes", return_value=command):
                    self.assertEqual(runtime._agent_service_instance(), expected)
        printed = "system/com.datarelay.drlink.frpc = {\n\tstate = %s\n\tpid = 88\n}\n"
        with mock.patch.object(runtime.sys, "platform", "darwin"):
            for state, command, expected in (("running", "python3 /x/drlink_frpc_supervisor.py /x/frpc.toml", (88, "")),
                                             ("running", "/x/bin/frpc -c /x/frpc.toml", (0, "")),
                                             ("waiting", "python3 /x/drlink_frpc_supervisor.py", (0, ""))):
                with mock.patch.object(runtime.subprocess, "check_output", side_effect=[printed % state, command]):
                    self.assertEqual(runtime._agent_service_instance(), expected)

    def test_readiness_is_that_of_the_asked_services(self):
        up = {"ready": True, "connected": True, "current": True, "reason": ""}
        live = {"h-rs-a": up, "h-rs-b": dict(up, ready=False), "h-rs-c": dict(up, current=False)}
        wanted = lambda *names: {"rs-" + n: {"id": "rs-" + n, "enabled": True} for n in names}
        with mock.patch.object(runtime, "live_services", return_value=live):
            self.assertTrue(runtime._current_runtime_ready(None, "h", wanted("a")))
            for names in ("b", "c", "ab", "d"):
                self.assertFalse(runtime._current_runtime_ready(None, "h", wanted(*names)), names)
            self.assertTrue(runtime._current_runtime_ready(None, "h", {}), "the Agent is connected")
        with mock.patch.object(runtime, "live_services", return_value=None):
            self.assertFalse(runtime._current_runtime_ready(None, "h", wanted("a")))


    def test_REMOTE_SERVICE_RUNTIME_RENDER(self):
        text = runtime.render_frpc_toml_text(
            server="203.0.113.9",
            server_port=443,
            token="tok",
            host_id="host-abc",
            services={
                "ssh": {
                    "id": "ssh",
                    "enabled": True,
                    "local_ip": "127.0.0.1",
                    "local_port": 22,
                    "remote_port": 6003,
                },
                "rs-web": {
                    "id": "rs-web",
                    "enabled": True,
                    "local_ip": "127.0.0.1",
                    "local_port": 8080,
                    "remote_port": 6010,
                    "v24_remote_service": True,
                },
            },
        )
        self.assertIn('name = "host-abc-ssh"', text)
        self.assertIn('name = "host-abc-rs-web"', text)
        self.assertIn("remotePort = 6010", text)
        runtime.validate_frpc_toml_text(text)

    def test_proxy_id_stable(self):
        self.assertEqual(runtime.remote_service_proxy_id("Web-API"), "rs-web-api")
        self.assertTrue(runtime.remote_service_proxy_id("x").startswith("rs-"))


class RuntimeApplyRemoveTests(unittest.TestCase):
    def test_unknown_client_state_schema_refuses_runtime_projection(self):
        path = Path(self.tmp, "etc/frp/client-state.json")
        toml = Path(self.tmp, "etc/frp/frpc.toml")
        original = json.loads(path.read_text())
        toml_before = toml.read_bytes()
        for version in (2, 99, True, 1.0, "1", None):
            with self.subTest(version=version):
                state = dict(original, schema_version=version)
                _write_json(path, state)
                before = path.read_bytes()
                with mock.patch.object(runtime, "_restart_frpc") as restart:
                    result = runtime.apply_agent_runtime(self.plane, root=self.tmp)
                self.assertFalse(result["ok"], result)
                self.assertIn("STATE_SCHEMA_UNSUPPORTED", result["error"])
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(toml.read_bytes(), toml_before)
                restart.assert_not_called()
                self.assertEqual(runtime.load_client_state(self.tmp), {})

    def _populate_capacity_projection(self):
        # Distinct canonical services with a shared local target are sufficient
        # to expose projection work growth; no wall-clock/SLO assertion.
        for index in range(1, 199):
            self.plane.conn.execute(
                "INSERT INTO agent_remote_services "
                "(name,destination,service_object,enabled,status,endpoint_host,endpoint_port,"
                "pending_allocation,delete_pending,pool_class,reason,updated_at) "
                "SELECT ?,destination,service_object,enabled,status,endpoint_host,?,"
                "pending_allocation,delete_pending,pool_class,reason,updated_at "
                "FROM agent_remote_services WHERE name='web'",
                ('capacity-%s' % index, 6010 + index))
        self.plane.conn.commit()

    def test_capacity_projection_reads_identity_once_and_refreshes_next_call(self):
        self._populate_capacity_projection()
        state = runtime.load_client_state(self.tmp)
        with mock.patch.object(v24, 'load_agent_identity', wraps=v24.load_agent_identity) as identity:
            first = runtime.build_desired_runtime_services(self.plane, state, root=self.tmp)
            self.assertEqual(sum(bool(rec.get('v24_remote_service')) for rec in first.values()), 199)
            self.assertEqual(identity.call_count, 1)
            second = runtime.build_desired_runtime_services(self.plane, state, root=self.tmp)
            self.assertEqual(second, first)
            self.assertEqual(identity.call_count, 2)  # no cache across operations

    def test_hsi_agent_cli_hostname_is_sent_and_persisted(self):
        import drlink_mgmt_sync as mgmt
        captured = {}

        def upsert(**body):
            captured.update(body)
            return {
                "status": "HEALTHY", "endpoint_host": body["public_hostname"],
                "public_hostname": body["public_hostname"], "endpoint_port": 6010,
                "pending_allocation": 0, "reason": "",
            }

        with mock.patch.object(mgmt, "use_live_mgmt_path", return_value=True), \
             mock.patch.object(v24, "sync_agent_catalog_from_server"), \
             mock.patch.object(mgmt, "upsert_remote_service_on_server", side_effect=upsert), \
             mock.patch.object(runtime, "apply_agent_runtime", return_value={"ok": True}), \
             mock.patch.object(runtime, "verified_remote_service_status", return_value=("HEALTHY", "")), \
             mock.patch.object(v24, "_push_agent_remote_service_status"):
            result = v24.set_remote_service_agent(
                self.plane, "web", destination="agent-1", service="web",
                public_hostname="Portal.Example.com.", enabled=True, root=self.tmp,
            )
        self.assertEqual(captured["public_hostname"], "portal.example.com")
        row = self.plane.conn.execute(
            "SELECT public_hostname, endpoint_host, endpoint_port FROM agent_remote_services WHERE name='web'"
        ).fetchone()
        self.assertEqual(tuple(row), ("portal.example.com", "portal.example.com", 6010))
        self.assertIn("Hostname    : portal.example.com", v24.format_remote_service_view(result["view"]))

    def test_capacity_single_service_status_only_resolves_its_target(self):
        self._populate_capacity_projection()
        queries = []
        self.plane.conn.set_trace_callback(queries.append)
        try:
            status, _ = runtime.verified_remote_service_status(self.plane, 'web', root=self.tmp)
        finally:
            self.plane.conn.set_trace_callback(None)
        self.assertEqual(status, 'DEGRADED')  # fixture has no installed v2.4 proxy
        targets = [q for q in queries if "kind='service-object'" in q]
        self.assertEqual(len(targets), 1, 'one status must not resolve all 199 targets')

    def test_restrictive_failure_does_not_restore_revoked_proxy(self):
        from drlink_control_db import ControlPlaneError
        config = Path(self.tmp, "etc/frp/frpc.toml")
        self.assertTrue(runtime.apply_agent_runtime(self.plane, root=self.tmp)["ok"])
        state_path = Path(self.tmp, "etc/frp/client-state.json")
        old_state = json.loads(state_path.read_text())
        self.assertIn("rs-web", old_state["services"])
        for change in ("disabled", "deleted", "endpoint_changed"):
            with self.subTest(change=change):
                # Restore isolated test fixture only, not a product rollback.
                _write_json(state_path, old_state)
                config.write_text(runtime.render_frpc_toml_text(
                    server=old_state["frp_server"], server_port=443, token="tok",
                    host_id=old_state["host_id"], services=old_state["services"]))
                self.plane.conn.execute(
                    "UPDATE agent_remote_services SET enabled=1,delete_pending=0,endpoint_port=6010,status='HEALTHY' WHERE name='web'")
                if change == "disabled":
                    self.plane.conn.execute("UPDATE agent_remote_services SET enabled=0,status='DISABLED' WHERE name='web'")
                elif change == "deleted":
                    self.plane.conn.execute("UPDATE agent_remote_services SET delete_pending=1 WHERE name='web'")
                else:
                    self.plane.conn.execute("UPDATE agent_remote_services SET endpoint_port=6011 WHERE name='web'")
                self.plane.conn.commit()
                with (mock.patch.object(runtime, "_restart_frpc", side_effect=ControlPlaneError("activation failed")) as restart,
                      mock.patch.object(runtime, "_stop_frpc_for_recovery") as stop):
                    result = runtime.apply_agent_runtime(self.plane, root=self.tmp)
                restart.assert_called_once()
                stop.assert_not_called()  # nothing ran before and the stored configuration has the old endpoint no more
                self.assertFalse(result["ok"], result)
                self.assertNotIn("remotePort = 6010", config.read_text())
                stored = json.loads(state_path.read_text())["services"].get("rs-web")
                self.assertEqual((stored or {}).get("remote_port"), 6011 if change == "endpoint_changed" else None)
                self.assertIn("remotePort = 6003", config.read_text())

    def test_the_restricted_configuration_keeps_the_customer_proxy(self):
        from drlink_control_db import ControlPlaneError
        store = Path(self.tmp, "etc/frp/agent-proxy.json")
        store.write_text(json.dumps({"version": 1, "url": "http://proxy.example.test:3128"}))
        store.chmod(0o600)
        self.assertTrue(runtime.apply_agent_runtime(self.plane, root=self.tmp)["ok"])
        self.plane.conn.execute("UPDATE agent_remote_services SET delete_pending=1 WHERE name='web'")
        self.plane.conn.commit()
        with mock.patch.object(runtime, "_restart_frpc", side_effect=ControlPlaneError("activation failed")), \
             mock.patch.object(runtime, "_stop_frpc_for_recovery"):
            self.assertFalse(runtime.apply_agent_runtime(self.plane, root=self.tmp)["ok"])
        written = Path(self.tmp, "etc/frp/frpc.toml").read_text()
        self.assertNotIn("remotePort = 6010", written)
        self.assertIn('transport.proxyURL = "http://proxy.example.test:3128"', written)

    def test_reconnect_forces_fresh_generation_even_with_identical_artifacts(self):
        with mock.patch.object(runtime, '_restart_frpc') as restart:
            self.assertTrue(runtime.apply_agent_runtime(self.plane, root=self.tmp)['ok'])
            result = runtime.apply_agent_runtime(self.plane, root=self.tmp, force_reapply=True)
            self.assertTrue(result['ok'], result)
            self.assertFalse(result.get('no_change'))
            self.assertEqual(restart.call_count, 2)

    def test_same_runtime_keeps_sessions_and_all_verified_rows(self):
        with mock.patch.object(runtime, '_restart_frpc') as restart:
            first = runtime.apply_agent_runtime(self.plane, root=self.tmp)
            self.assertTrue(first['ok'], first)
            runtime.mark_runtime_status(self.plane, ok=True)
            second = runtime.apply_agent_runtime(self.plane, root=self.tmp)
            self.assertTrue(second['ok'], second)
            self.assertEqual(restart.call_count, 1)
            self.assertTrue(second.get('no_change'))
            row = self.plane.conn.execute("SELECT runtime_verified, status FROM agent_remote_services WHERE name='web'").fetchone()
            self.assertEqual(row['runtime_verified'], 1)
            self.assertEqual(row['status'], 'HEALTHY')

    def test_wss_runtime_apply_preserves_trusted_allocator_ca(self):
        """A Remote Service reconciliation must keep the WSS trust anchor."""
        frp = Path(self.tmp, "etc/frp")
        state_path = frp / "client-state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["frp_transport"] = "wss"
        _write_json(state_path, state)
        ca_path = Path(self.tmp, "etc/drlink/allocator-ca.crt")
        ca_path.parent.mkdir(parents=True, exist_ok=True)
        ca_path.write_text("test-owned CA fixture", encoding="utf-8")

        applied = runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertTrue(applied["ok"], applied)
        rendered = (frp / "frpc.toml").read_text(encoding="utf-8")
        self.assertIn('transport.protocol = "wss"', rendered)
        self.assertIn('transport.tls.trustedCaFile = "%s"' % ca_path, rendered)
        self.assertNotIn('transport.tls.trustedCaFile = ""', rendered)

    def test_wss_macos_flat_state_uses_its_own_allocator_ca(self):
        """Apple Silicon's flat Application Support state keeps its own CA."""
        linux = Path(self.tmp, "etc/frp")
        state = json.loads((linux / "client-state.json").read_text(encoding="utf-8"))
        state["frp_transport"] = "wss"
        mac = Path(self.tmp, "Library/Application Support/drlink")
        mac.mkdir(parents=True, exist_ok=True)
        _write_json(mac / "client-state.json", state)
        (mac / "frpc.toml").write_text(
            (linux / "frpc.toml").read_text(encoding="utf-8"), encoding="utf-8"
        )
        ca_path = mac / "allocator-ca.crt"
        ca_path.write_text("test-owned macOS CA fixture", encoding="utf-8")
        (linux / "client-state.json").unlink()
        (linux / "frpc.toml").unlink()

        with mock.patch.dict(os.environ, {"FRP_MACOS_STATE_ROOT": str(mac)}):
            result = runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertTrue(result["ok"], result)
        rendered = (mac / "frpc.toml").read_text(encoding="utf-8")
        self.assertIn('transport.tls.trustedCaFile = "%s"' % ca_path, rendered)

    def test_unsupported_transport_does_not_silently_fallback_to_tcp(self):
        """An invalid enrolled transport must not rewrite the live Agent."""
        frp = Path(self.tmp, "etc/frp")
        state_path = frp / "client-state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["frp_transport"] = "invalid-transport"
        _write_json(state_path, state)
        existing = (frp / "frpc.toml").read_text(encoding="utf-8")

        with mock.patch.object(runtime, "_restart_frpc") as restart:
            result = runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertFalse(result["ok"], result)
        self.assertIn("unsupported Link Control transport", result["error"])
        self.assertEqual((frp / "frpc.toml").read_text(encoding="utf-8"), existing)
        restart.assert_not_called()

    def test_wss_missing_allocator_ca_fails_before_runtime_rewrite(self):
        """Missing WSS CA must not install an untrusted frpc configuration."""
        frp = Path(self.tmp, "etc/frp")
        state_path = frp / "client-state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["frp_transport"] = "wss"
        _write_json(state_path, state)
        existing = (frp / "frpc.toml").read_text(encoding="utf-8")

        result = runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertFalse(result["ok"], result)
        self.assertIn("CA of the Link Server", result["error"])
        self.assertEqual((frp / "frpc.toml").read_text(encoding="utf-8"), existing)

    def test_successful_full_apply_refreshes_all_included_verification(self):
        self.plane.conn.execute("UPDATE agent_remote_services SET runtime_verified=1, status='HEALTHY', reason=''")
        self.plane.conn.commit()
        result = runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertTrue(result['ok'], result)
        self.assertEqual(self.plane.conn.execute("SELECT runtime_verified FROM agent_remote_services WHERE name='web'").fetchone()[0], 1)

    def test_fresh_apply_without_continuing_generation_proof_stays_degraded(self):
        # A native startup check can succeed even though the current process
        # cannot later be bound to that verified proxy generation.
        with mock.patch.object(runtime, '_current_runtime_ready', return_value=False):
            result = runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertTrue(result['ok'], result)
        row = self.plane.conn.execute(
            "SELECT status, runtime_verified, reason FROM agent_remote_services "
            "WHERE name='web'"
        ).fetchone()
        self.assertEqual((row['status'], row['runtime_verified']), ('DEGRADED', 0))
        self.assertIn('active generation', row['reason'])

    def test_same_artifacts_with_unhealthy_runtime_reapply_for_recovery(self):
        with mock.patch.object(runtime, '_restart_frpc') as restart:
            self.assertTrue(runtime.apply_agent_runtime(self.plane, root=self.tmp)['ok'])
            with mock.patch.object(runtime, '_current_runtime_ready', return_value=False):
                recovered = runtime.apply_agent_runtime(self.plane, root=self.tmp)
            self.assertTrue(recovered['ok'], recovered)
            self.assertEqual(restart.call_count, 2)
            self.assertFalse(recovered.get('no_change'))

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-rt-")
        frp = Path(self.tmp, "etc/frp")
        frp.mkdir(parents=True)
        frp.chmod(0o700)
        _write_json(
            frp / "client-state.json",
            {
                "schema_version": 1,
                "allocator_url": "https://example:6099/enroll",
                "frp_server": "203.0.113.9",
                "frp_server_port": 443,
                "frp_transport": "tcp",
                "hostname": "agent-1",
                "machine_id": "aabbccddeeff00112233445566778899",
                "host_id": "agent-1-aabbccdd",
                "services": {
                    "ssh": {
                        "id": "ssh",
                        "name": "SSH",
                        "preset": "ssh",
                        "protocol": "tcp",
                        "local_ip": "127.0.0.1",
                        "local_port": 22,
                        "remote_port": 6003,
                        "enabled": True,
                        "ssh_user": "ec2-user",
                    }
                },
            },
        )
        (frp / "frpc.toml").write_text(
            'serverAddr = "203.0.113.9"\nserverPort = 443\n\n'
            'auth.method = "token"\nauth.token = "tok"\n\n'
            "transport.tls.enable = true\n\n"
            "[[proxies]]\nname = \"agent-1-aabbccdd-ssh\"\ntype = \"tcp\"\n"
            'localIP = "127.0.0.1"\nlocalPort = 22\nremotePort = 6003\n',
            encoding="utf-8",
        )
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_SKIP_ACTIVATION"] = "0"
        os.environ["FRP_SKIP_SYSTEMD"] = "1"
        # These tests simulate native activation separately. Bind their
        # continuing-generation proof explicitly instead of relying on an
        # arbitrary non-root path to stand in for a live process.
        self.runtime_ready_patch = mock.patch.object(
            runtime, "_current_runtime_ready", return_value=True)
        self.runtime_ready_patch.start()
        self.addCleanup(self.runtime_ready_patch.stop)
        self.plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.plane.conn)
        now = v24.utc_now_iso()
        self.plane.conn.execute(
            "INSERT OR REPLACE INTO agent_object_catalog(kind, name, payload, synced_at) VALUES (?,?,?,?)",
            ("service-object", "web", '{"name":"web","type":"tcp","port":8080}', now),
        )
        self.plane.conn.execute(
            "INSERT OR REPLACE INTO agent_remote_services"
            "(name, destination, service_object, enabled, status, endpoint_host, endpoint_port, "
            "pending_allocation, delete_pending, pool_class, reason, updated_at) "
            "VALUES ('web','agent-1','web',1,'DEGRADED','drlink.local',6010,0,0,'normal','',?)",
            (now,),
        )
        self.plane.conn.commit()

    def tearDown(self):
        self.plane.close()
        for k in ("FRP_DEPLOY_TEST_ROOT", "DRLINK_SKIP_ACTIVATION", "FRP_SKIP_SYSTEMD",
                  "DRLINK_FAULT_RUNTIME_CONFIG", "DRLINK_FAULT_RUNTIME_VERIFY", "DRLINK_FAULT_RUNTIME_RESTART"):
            os.environ.pop(k, None)

    @contextmanager
    def _pinned_local_frp_fixture(self):
        # Every connection belongs to disposable loopback fixtures. No host
        # service/systemd, external endpoint or operational identity is used.
        def port():
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                return sock.getsockname()[1]

        target = socket.socket()
        target.bind(('127.0.0.1', 0))
        target.listen()
        target.settimeout(0.1)
        target_port = target.getsockname()[1]
        marker = b'SSH-2.0-U001-local-target-marker\r\n'
        stop = threading.Event()
        def serve():
            while not stop.is_set():
                try:
                    connection, _ = target.accept()
                except socket.timeout:
                    continue
                with connection:
                    connection.sendall(marker)
        thread = threading.Thread(target=serve)
        thread.start()
        binaries = Path(self.tmp, 'fixture-bin')
        binaries.mkdir()
        archive = ROOT / 'third_party/frp/v0.72.1/binaries/frp_0.72.1_linux_amd64.tar.gz'
        with tarfile.open(archive) as package:
            for name in ('frpc', 'frps'):
                member = next(item for item in package.getmembers() if item.name.endswith('/'+name))
                (binaries/name).write_bytes(package.extractfile(member).read())
                (binaries/name).chmod(0o755)
        control_port, web_port = port(), port()
        state = runtime.load_client_state(self.tmp)
        state.update(frp_server='127.0.0.1', frp_server_port=control_port, services={})
        _write_json(Path(self.tmp, 'etc/frp/client-state.json'), state)
        self.plane.conn.execute("UPDATE agent_object_catalog SET payload=? WHERE kind='service-object' AND name='web'",
            (json.dumps({'name':'web','type':'tcp','port':target_port}),))
        self.plane.conn.execute("UPDATE agent_remote_services SET endpoint_port=? WHERE name='web'",(web_port,))
        self.plane.commit_if_autonomous()
        server_config=Path(self.tmp,'fixture-frps.toml')
        server_config.write_text('bindAddr = "127.0.0.1"\nbindPort = %d\nproxyBindAddr = "127.0.0.1"\nauth.method = "token"\nauth.token = "tok"\n'%control_port)
        server_log=Path(self.tmp,'fixture-frps.log').open('w')
        client_log=Path(self.tmp,'fixture-frpc.log')
        client_output=client_log.open('w')
        server=subprocess.Popen([str(binaries/'frps'),'-c',str(server_config)],stdout=server_log,stderr=subprocess.STDOUT)
        clients=[]
        def restart(root):
            for process in clients:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=5)
            client_output.seek(0)
            client_output.truncate()
            config=Path(self.tmp,'etc/frp/frpc.toml')
            clients.append(subprocess.Popen([str(binaries/'frpc'),'-c',str(config)],stdout=client_output,stderr=subprocess.STDOUT))
            verify([line.split('"')[1] for line in config.read_text().splitlines() if line.startswith('name = ')])
        def verify(names):
            deadline=time.monotonic()+8
            while time.monotonic()<deadline:
                logs=client_log.read_text()
                if clients[-1].poll() is not None:
                    raise AssertionError('fixture frpc exited: '+logs)
                if 'login to server success' in logs and all('[%s] start proxy success'%name in logs for name in names):
                    return
                time.sleep(0.01)
            raise AssertionError('fixture proxy registration timed out: '+client_log.read_text())
        def fresh(endpoint):
            with socket.create_connection(('127.0.0.1',endpoint),timeout=2) as connection:
                return connection.recv(1024)
        try:
            deadline=time.monotonic()+8
            while 'frps started successfully' not in Path(self.tmp,'fixture-frps.log').read_text():
                if server.poll() is not None or time.monotonic()>deadline:
                    raise AssertionError('fixture frps did not start')
                time.sleep(0.01)
            with mock.patch('drlink_mgmt_sync.use_live_mgmt_path',return_value=False), mock.patch.object(runtime,'_restart_frpc',side_effect=restart):
                initial=runtime.apply_agent_runtime(self.plane,root=self.tmp)
                self.assertTrue(initial['ok'],initial)
                self.assertEqual(fresh(web_port),marker)
                yield port, target_port, marker, fresh
        finally:
            for process in clients+[server]:
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=5)
            stop.set()
            thread.join(timeout=2)
            target.close()
            server_log.close()
            client_output.close()

    def test_U001_public_create_cannot_promote_proxy_omitted_by_catalog_race(self):
        with self._pinned_local_frp_fixture() as (port, _, _, fresh):
            endpoint=port()
            self.plane.conn.execute("INSERT INTO agent_object_catalog(kind,name,payload,synced_at) VALUES ('service-object','u001-ssh',?,?)",
                (json.dumps({'name':'u001-ssh','type':'tcp','port':22}),v24.utc_now_iso()))
            self.plane.commit_if_autonomous()
            apply=runtime.apply_agent_runtime
            observed=[]
            def catalog_race(plane, **kwargs):
                # A concurrent authoritative catalog refresh removes a definition
                # after setter validation but before projection. Real apply must
                # still verify the unaffected proxy and demote the omitted row.
                plane.conn.execute("DELETE FROM agent_object_catalog WHERE kind='service-object' AND name='u001-ssh'")
                plane.commit_if_autonomous()
                result=apply(plane,**kwargs)
                observed.append(result)
                return result
            with mock.patch.object(v24,'allocate_endpoint_port',return_value=endpoint), mock.patch.object(runtime,'apply_agent_runtime',side_effect=catalog_race):
                result=v24.set_remote_service_agent(self.plane,'u001-ssh-access',destination='this-host',service='u001-ssh',enabled=True,root=self.tmp)
            self.assertTrue(observed[-1]['ok'],observed)
            self.assertNotIn('rs-u001-ssh-access',runtime.load_client_state(self.tmp)['services'])
            self.assertNotIn('rs-u001-ssh-access',Path(self.tmp,'etc/frp/frpc.toml').read_text())
            with self.assertRaises(OSError):
                fresh(endpoint)
            view=result['view']
            self.assertEqual(view['endpoint_port'],endpoint)
            self.assertEqual(view['status'],'DEGRADED',v24.format_remote_service_view(view))
            self.assertNotIn('Remote Service activated',v24.format_remote_service_view(view))
            self.assertIsNone(view['connection'])
            row=self.plane.conn.execute("SELECT enabled,runtime_verified,endpoint_port FROM agent_remote_services WHERE name='u001-ssh-access'").fetchone()
            self.assertEqual(tuple(row),(1,0,endpoint))

    def test_U001_runtime_invalidation_before_final_status_write_is_not_overwritten(self):
        with self._pinned_local_frp_fixture() as (port,target_port,marker,fresh):
            endpoint=port()
            self.plane.conn.execute("INSERT INTO agent_object_catalog(kind,name,payload,synced_at) VALUES ('service-object','u001-window',?,?)",
                (json.dumps({'name':'u001-window','type':'tcp','port':target_port}),v24.utc_now_iso()))
            self.plane.commit_if_autonomous()
            verify=runtime.verified_remote_service_status
            proofs=[]
            def invalidate_after_guard(plane,name,**kwargs):
                proof=verify(plane,name,**kwargs)
                self.assertEqual(proof,('HEALTHY',''))
                self.assertEqual(fresh(endpoint),marker)
                proofs.append(proof)
                # Product runtime invalidates proof before replacing config.
                # Finish that real generation between the final read and write.
                plane.conn.execute("DELETE FROM agent_object_catalog WHERE kind='service-object' AND name='u001-window'")
                plane.commit_if_autonomous()
                applied=runtime.apply_agent_runtime(plane,root=self.tmp)
                self.assertTrue(applied['ok'],applied)
                return proof
            with mock.patch.object(v24,'allocate_endpoint_port',return_value=endpoint), \
                 mock.patch.object(runtime,'verified_remote_service_status',side_effect=invalidate_after_guard):
                result=v24.set_remote_service_agent(self.plane,'u001-window-access',destination='this-host',service='u001-window',enabled=True,root=self.tmp)
            self.assertEqual(len(proofs),1)
            with self.assertRaises(OSError):
                fresh(endpoint)
            self.assertEqual(result['view']['status'],'DEGRADED',result)
            row=self.plane.conn.execute("SELECT status,runtime_verified,enabled,endpoint_port FROM agent_remote_services WHERE name='u001-window-access'").fetchone()
            self.assertEqual(tuple(row),('DEGRADED',0,1,endpoint))

    def test_U001_management_ack_cannot_restore_health_after_generation_lost_proxy(self):
        import drlink_mgmt_sync as mgmt
        with self._pinned_local_frp_fixture() as (port,target_port,_,fresh):
            endpoint=port()
            self.plane.conn.execute("INSERT INTO agent_object_catalog(kind,name,payload,synced_at) VALUES ('service-object','u001-ack',?,?)",
                (json.dumps({'name':'u001-ack','type':'tcp','port':target_port}),v24.utc_now_iso()))
            self.plane.commit_if_autonomous()
            publication={'status':'DEGRADED','endpoint_port':endpoint}
            receipts=[]
            def upsert(**body):
                receipts.append(body['runtime_verified'])
                if body['runtime_verified']:
                    # Another reconciliation completes during this management
                    # response. Actual FRP projects the remaining valid proxy.
                    self.plane.conn.execute("DELETE FROM agent_object_catalog WHERE kind='service-object' AND name='u001-ack'")
                    self.plane.commit_if_autonomous()
                    applied=runtime.apply_agent_runtime(self.plane,root=self.tmp)
                    self.assertTrue(applied['ok'],applied)
                    publication['status']='HEALTHY'  # Stale successful response.
                return dict(publication,endpoint_host='127.0.0.1',pending_allocation=0,reason='')
            def push(plane,**kwargs):
                row=plane.conn.execute("SELECT status FROM agent_remote_services WHERE name='u001-ack-access'").fetchone()
                publication['status']=row['status']
            with mock.patch.object(mgmt,'use_live_mgmt_path',return_value=True), \
                 mock.patch.object(v24,'sync_agent_catalog_from_server'), \
                 mock.patch.object(mgmt,'upsert_remote_service_on_server',side_effect=upsert), \
                 mock.patch.object(v24,'_push_agent_remote_service_status',side_effect=push):
                result=v24.set_remote_service_agent(self.plane,'u001-ack-access',destination='this-host',service='u001-ack',enabled=True,root=self.tmp)
            self.assertEqual(receipts,[False,True])
            self.assertNotIn('rs-u001-ack-access',runtime.load_client_state(self.tmp)['services'])
            with self.assertRaises(OSError):
                fresh(endpoint)
            self.assertEqual(result['view']['status'],'DEGRADED',result)
            self.assertEqual(publication,{'status':'DEGRADED','endpoint_port':endpoint})
            self.assertNotIn('Remote Service activated',v24.format_remote_service_view(result['view']))

    def test_U001_public_healthy_create_has_proxy_and_fresh_target_traffic(self):
        with self._pinned_local_frp_fixture() as (port,target_port,marker,fresh):
            endpoint=port()
            self.plane.conn.execute("INSERT INTO agent_object_catalog(kind,name,payload,synced_at) VALUES ('service-object','u001-target',?,?)",
                (json.dumps({'name':'u001-target','type':'tcp','port':target_port}),v24.utc_now_iso()))
            self.plane.commit_if_autonomous()
            with mock.patch.object(v24,'allocate_endpoint_port',return_value=endpoint):
                result=v24.set_remote_service_agent(self.plane,'u001-access',destination='this-host',service='u001-target',enabled=True,root=self.tmp)
            self.assertEqual(result['view']['status'],'HEALTHY',result)
            self.assertIn('Remote Service activated',v24.format_remote_service_view(result['view']))
            self.assertIn('rs-u001-access',runtime.load_client_state(self.tmp)['services'])
            self.assertEqual(fresh(endpoint),marker)

    def test_F004_F017_runtime_omitted_service_cannot_be_healthy(self):
        # PASS1 F004/F017: a published row with a public port but no local
        # service object is excluded from the generated frpc proxy config.
        # A successful apply of other proxies must never mark that row HEALTHY.
        self.plane.conn.execute(
            "INSERT INTO agent_remote_services"
            "(name,destination,service_object,enabled,status,endpoint_host,endpoint_port,"
            "pending_allocation,delete_pending,pool_class,reason,updated_at) "
            "VALUES ('orphan','agent-1','absent-service-object',1,'DEGRADED',"
            "'example.test',6090,0,0,'normal','Runtime activation pending.',"
            "'2026-10-09T00:00:00Z')"
        )
        self.plane.conn.commit()
        result = runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["applied"], ["rs-web"])
        state = runtime.load_client_state(self.tmp)["services"]
        self.assertNotIn("rs-orphan", state)
        orphan = self.plane.conn.execute(
            "SELECT status,runtime_verified,reason FROM agent_remote_services "
            "WHERE name='orphan'"
        ).fetchone()
        self.assertEqual(orphan["status"], "DEGRADED", dict(orphan))
        self.assertEqual(orphan["runtime_verified"], 0, dict(orphan))
        self.assertIn("runtime proxy", orphan["reason"].lower())
        valid = self.plane.conn.execute(
            "SELECT status,runtime_verified FROM agent_remote_services "
            "WHERE name='web'"
        ).fetchone()
        self.assertEqual((valid["status"],valid["runtime_verified"]), ("HEALTHY",1))

    def test_F004_stale_port_mismatch_cannot_be_marked_verified(self):
        applied = runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertTrue(applied["ok"], applied)
        self.plane.conn.execute(
            "UPDATE agent_remote_services SET endpoint_port=6091, "
            "status='HEALTHY', runtime_verified=1 WHERE name='web'"
        )
        self.plane.conn.commit()
        runtime.mark_runtime_status(self.plane, ok=True)
        row = self.plane.conn.execute(
            "SELECT status,runtime_verified FROM agent_remote_services "
            "WHERE name='web'"
        ).fetchone()
        self.assertEqual((row["status"],row["runtime_verified"]), ("DEGRADED",0))

    def test_isolated_skip_fixture_can_simulate_activation_only_with_matching_root(self):
        # The synthetic historical lifecycle suite uses explicit disposable
        # FRP_DEPLOY_TEST_ROOT + DRLINK_SKIP_ACTIVATION; it must not punch a
        # verification hole in a normal real Client process.
        for deployment_root, expected in ((self.tmp, ("HEALTHY", 1)),
                                          (self.tmp + "-wrong", ("DEGRADED", 0))):
            with self.subTest(root_matches=deployment_root == self.tmp):
                self.plane.conn.execute(
                    "UPDATE agent_remote_services SET status='DEGRADED', "
                    "reason='Runtime activation pending.', runtime_verified=0 "
                    "WHERE name='web'"
                )
                self.plane.conn.commit()
                with mock.patch.dict(os.environ, {
                    "FRP_DEPLOY_TEST_ROOT": deployment_root,
                    "DRLINK_SKIP_ACTIVATION": "1",
                }):
                    runtime.mark_runtime_status(self.plane, ok=True)
                row = self.plane.conn.execute(
                    "SELECT status,runtime_verified FROM agent_remote_services WHERE name='web'"
                ).fetchone()
                self.assertEqual((row["status"], row["runtime_verified"]), expected)

    def test_REMOTE_SERVICE_RUNTIME_APPLY(self):
        result = runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertTrue(result["ok"], result)
        text = Path(self.tmp, "etc/frp/frpc.toml").read_text(encoding="utf-8")
        self.assertIn("rs-web", text)
        self.assertIn("remotePort = 6010", text)
        self.assertIn("remotePort = 6003", text)  # legacy preserved
        state = json.loads(Path(self.tmp, "etc/frp/client-state.json").read_text(encoding="utf-8"))
        self.assertIn("ssh", state["services"])
        self.assertIn("rs-web", state["services"])

    def test_REMOTE_SERVICE_RUNTIME_REMOVE(self):
        runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.plane.conn.execute("DELETE FROM agent_remote_services WHERE name='web'")
        self.plane.conn.commit()
        result = runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertTrue(result["ok"], result)
        text = Path(self.tmp, "etc/frp/frpc.toml").read_text(encoding="utf-8")
        self.assertNotIn("rs-web", text)
        self.assertIn("remotePort = 6003", text)

    def test_REMOTE_SERVICE_RUNTIME_ROLLBACK(self):
        os.environ["DRLINK_FAULT_RUNTIME_CONFIG"] = "1"
        before = Path(self.tmp, "etc/frp/frpc.toml").read_text(encoding="utf-8")
        result = runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertFalse(result["ok"])
        after = Path(self.tmp, "etc/frp/frpc.toml").read_text(encoding="utf-8")
        self.assertEqual(before, after)

    def test_REMOTE_SERVICE_HEALTHY_REQUIRES_RUNTIME_ACK(self):
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        os.environ["DRLINK_SERVER_REACHABLE"] = "1"
        os.environ["DRLINK_MGMT_MODE"] = "local"
        # The destination answers: nothing but the missing proof can make the service DEGRADED.
        destination = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(destination.close)
        port = destination.getsockname()[1]
        v24.set_service_object(self.plane, "ssh", type="tcp", port=port, oneshot=True)
        # Without skip, runtime would be required; with skip unit tests still allocate.
        # Prove production helper refuses HEALTHY language without runtime when not skipped:
        os.environ["DRLINK_SKIP_ACTIVATION"] = "0"
        # Missing usable token path already present; force verify failure.
        os.environ["DRLINK_FAULT_RUNTIME_VERIFY"] = "1"
        self.plane.conn.execute("DELETE FROM agent_remote_services")
        self.plane.conn.commit()
        # Seed catalog + create via local path
        now = v24.utc_now_iso()
        self.plane.conn.execute(
            "INSERT OR REPLACE INTO agent_object_catalog(kind, name, payload, synced_at) VALUES (?,?,?,?)",
            ("service-object", "ssh", json.dumps({"name": "ssh", "type": "tcp", "port": port}), now),
        )
        result = v24.set_remote_service_agent(
            self.plane,
            "needs-runtime",
            destination="this-host",
            service="ssh",
            enabled=True,
            oneshot=True,
            root=self.tmp,
            server_reachable=True,
        )
        self.assertEqual(result["view"]["status"], "DEGRADED")
        self.assertTrue(result.get("activation_failed"), result)
        self.assertNotEqual(result["view"]["status"], "HEALTHY")


class AllocatorAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-alloc-")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        Path(self.tmp, "etc/drlink").mkdir(parents=True)
        Path(self.tmp, "var/lib/drlink/runtime").mkdir(parents=True)
        _write_json(
            Path(self.tmp, "etc/drlink/config.json"),
            {
                "port_start": 6000,
                "port_end": 6098,
                "tcp_relay_port_start": 6200,
                "tcp_relay_port_end": 6299,
                "allocator_listen_port": 6099,
                "frp_control_listen_port": 443,
                "egress_listen_port": 6102,
                "access_plugin_addr": "127.0.0.1:6101",
            },
        )
        _write_json(
            Path(self.tmp, "var/lib/drlink/runtime/client-inventory.json"),
            {
                "schema_version": 2,
                "reserved": [],
                "clients": {
                    "legacyhost00112233445566778899aabb": {
                        "hostname": "legacy",
                        "services": {
                            "ssh": {
                                "name": "SSH",
                                "protocol": "tcp",
                                "local_ip": "127.0.0.1",
                                "local_port": 22,
                                "remote_port": 6002,
                                "preset": "ssh",
                                "enabled": True,
                                "ssh_user": "root",
                            }
                        },
                    }
                },
            },
        )
        self.plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.plane.conn)
        now = v24.utc_now_iso()
        self.plane.conn.execute(
            "INSERT OR IGNORE INTO clients(id, label, hostname, status, trust_status, connected, "
            "row_version, created_at, updated_at) VALUES (?,?,?,?,?,?,1,?,?)",
            ("agent1", "agent1", "agent1", "connected", "trusted", 1, now, now),
        )
        self.plane.conn.commit()

    def tearDown(self):
        self.plane.close()
        os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)

    def _reserve(self, *ports):
        for p in ports:
            self.plane.conn.execute(
                "INSERT OR REPLACE INTO port_reservations(public_port, client_id, service_id, service_name, released, created_at) "
                "VALUES (?,?,?,?,0,?)",
                (p, "agent1", "", "hold-%s" % p, v24.utc_now_iso()),
            )
        self.plane.conn.commit()

    def test_ALLOCATOR_SEES_LEGACY_SERVICE_PORTS(self):
        # Only the inventory file knows 6002, and it is the next candidate.
        self._reserve(6000, 6001)
        self.assertEqual(v24.allocate_endpoint_port(self.plane, "agent1", "new-svc", "normal"), 6003)

    def test_ALLOCATOR_SEES_PROTECTED_PORTS(self):
        # The Server's own ports, here inside the service range and first in line. Nothing listens on
        # them in this test, so only the protection can keep them out.
        path = Path(self.tmp, "etc/drlink/config.json")
        config = json.loads(path.read_text(encoding="utf-8"))
        _write_json(path, dict(config, egress_listen_port=6000, access_plugin_addr="127.0.0.1:6001"))
        self.assertEqual(v24.allocate_endpoint_port(self.plane, "agent1", "beside", "normal"), 6003)
        self._reserve(*range(6004, 6099))
        with self.assertRaises(v24.ControlPlaneError):
            v24.allocate_endpoint_port(self.plane, "agent1", "overflow", "normal")

    def test_ALLOCATOR_SEES_OS_BOUND_PORTS(self):
        # Bind an otherwise free port and ensure allocator skips it.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", 6005))
        sock.listen(1)
        try:
            # Mark 6000-6004 used so next candidate is 6005 then 6006
            for p in range(6000, 6005):
                self.plane.conn.execute(
                    "INSERT OR REPLACE INTO port_reservations(public_port, client_id, service_id, service_name, released, created_at) "
                    "VALUES (?,?,?,?,0,?)",
                    (p, "agent1", "", "hold-%s" % p, v24.utc_now_iso()),
                )
            self.plane.conn.commit()
            port = v24.allocate_endpoint_port(self.plane, "agent1", "after-bound", "normal")
            self.assertNotEqual(port, 6005)
            self.assertEqual(port, 6006)
        finally:
            sock.close()

    def test_ALLOCATOR_USES_EXISTING_REGISTRY(self):
        # The registry file and its reserved list count too, not only the projected inventory.
        Path(self.tmp, "var/lib/drlink/runtime/client-inventory.json").unlink()
        _write_json(Path(self.tmp, "var/lib/drlink/registry.json"), {
            "schema_version": 2, "reserved": [6000],
            "clients": {"b" * 32: {"hostname": "other", "services": {"ssh": {"remote_port": 6001}}}}})
        self.assertEqual(v24.allocate_endpoint_port(self.plane, "agent1", "reg-aware", "normal"), 6002)

    def test_ALLOCATOR_CONCURRENT_UNIQUE_PORTS(self):
        results = []
        errors = []

        def worker(i):
            try:
                p = ControlPlane(self.tmp)
                v24.ensure_v2_schema(p.conn)
                port = v24.allocate_endpoint_port(p, "agent1", "c-%s" % i, "normal")
                results.append(port)
                p.close()
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertFalse(errors, errors)
        self.assertEqual(len(results), len(set(results)))


class OfflineRuntimeReconcileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-off-")
        frp = Path(self.tmp, "etc/frp")
        frp.mkdir(parents=True)
        _write_json(
            frp / "client-state.json",
            {
                "schema_version": 1,
                "allocator_url": "https://example:6099/enroll",
                "frp_server": "203.0.113.9",
                "frp_server_port": 443,
                "hostname": "agent-1",
                "machine_id": "aabbccddeeff00112233445566778899",
                "host_id": "agent-1-aabbccdd",
                "services": {},
            },
        )
        (frp / "frpc.toml").write_text(
            'serverAddr = "203.0.113.9"\nserverPort = 443\nauth.method = "token"\n'
            'auth.token = "tok"\ntransport.tls.enable = true\n',
            encoding="utf-8",
        )
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["FRP_SKIP_SYSTEMD"] = "1"
        os.environ["DRLINK_SKIP_ACTIVATION"] = "0"
        self.plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.plane.conn)
        now = v24.utc_now_iso()
        self.plane.conn.execute(
            "INSERT OR REPLACE INTO agent_object_catalog(kind, name, payload, synced_at) VALUES (?,?,?,?)",
            ("service-object", "http", '{"name":"http","type":"tcp","port":80}', now),
        )
        self.plane.conn.commit()

    def tearDown(self):
        self.plane.close()
        for k in ("FRP_DEPLOY_TEST_ROOT", "FRP_SKIP_SYSTEMD", "DRLINK_SKIP_ACTIVATION"):
            os.environ.pop(k, None)

    def test_REMOTE_SERVICE_OFFLINE_CREATE_RUNTIME_RECONCILE(self):
        # Offline create stores DEGRADED without endpoint → runtime must not emit proxy.
        v24.set_remote_service_agent(
            self.plane,
            "offline-new",
            destination="this-host",
            service="http",
            enabled=True,
            oneshot=True,
            root=self.tmp,
            server_reachable=False,
        )
        applied = runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertTrue(applied.get("ok"), applied)
        text = Path(self.tmp, "etc/frp/frpc.toml").read_text(encoding="utf-8")
        self.assertNotIn("rs-offline-new", text)

    def test_REMOTE_SERVICE_DEPENDENCY_INVALIDATION_REMOVES_STALE_RUNTIME(self):
        now = v24.utc_now_iso()
        self.plane.conn.execute(
            "INSERT OR REPLACE INTO agent_remote_services"
            "(name, destination, service_object, enabled, status, endpoint_host, endpoint_port, "
            "pending_allocation, delete_pending, pool_class, reason, updated_at) "
            "VALUES ('stale','agent-1','http-gone',1,'DEGRADED','drlink.local',6011,0,0,'normal',"
            "'Required Service Object ''http-gone'' is missing or invalid after reconnect.',?)",
            (now,),
        )
        self.plane.conn.commit()
        # Seed a stale proxy then reconcile should drop it due to dependency reason.
        state = json.loads(Path(self.tmp, "etc/frp/client-state.json").read_text(encoding="utf-8"))
        state["services"]["rs-stale"] = {
            "id": "rs-stale",
            "local_ip": "127.0.0.1",
            "local_port": 80,
            "remote_port": 6011,
            "enabled": True,
            "v24_remote_service": True,
        }
        _write_json(Path(self.tmp, "etc/frp/client-state.json"), state)
        toml = Path(self.tmp, "etc/frp/frpc.toml")
        with toml.open("a", encoding="utf-8") as stream:
            stream.write('\n[[proxies]]\nname = "agent-1-aabbccdd-rs-stale"\ntype = "tcp"\n'
                         'localIP = "127.0.0.1"\nlocalPort = 80\nremotePort = 6011\n')
        applied = runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertTrue(applied.get("ok"), applied)
        self.assertNotIn("rs-stale", toml.read_text(encoding="utf-8"))
        self.assertNotIn("6011", toml.read_text(encoding="utf-8"))
        self.assertNotIn("rs-stale", json.loads(
            Path(self.tmp, "etc/frp/client-state.json").read_text(encoding="utf-8"))["services"])

    def test_REMOTE_SERVICE_DELETE_CLOSES_RUNTIME_PROXY(self):
        now = v24.utc_now_iso()
        self.plane.conn.execute(
            "INSERT OR REPLACE INTO agent_remote_services"
            "(name, destination, service_object, enabled, status, endpoint_host, endpoint_port, "
            "pending_allocation, delete_pending, pool_class, reason, updated_at) "
            "VALUES ('gone','agent-1','http',1,'HEALTHY','drlink.local',6012,0,0,'normal','',?)",
            (now,),
        )
        self.plane.conn.commit()
        runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertIn("rs-gone", Path(self.tmp, "etc/frp/frpc.toml").read_text(encoding="utf-8"))
        self.plane.conn.execute("DELETE FROM agent_remote_services WHERE name='gone'")
        self.plane.conn.commit()
        runtime.apply_agent_runtime(self.plane, root=self.tmp)
        self.assertNotIn("rs-gone", Path(self.tmp, "etc/frp/frpc.toml").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

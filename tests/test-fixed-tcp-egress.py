#!/usr/bin/env python3
"""Fixed TCP Egress schema, policy, and runtime regressions."""
from __future__ import annotations

import importlib.util
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys_path_lib = str(ROOT / "lib")
import sys

sys.path.insert(0, sys_path_lib)


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


EG = _load("frp_egress_control", ROOT / "lib" / "frp_egress_control.py")
RT = _load("frp_egress_runtime", ROOT / "lib" / "frp_egress_runtime.py")
TCP = _load("drlink_tcp_egress", ROOT / "server" / "drlink-tcp-egress.py")


class FixedTcpSchemaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = str(self.root)
        self.path = self.root / "var/lib/drlink/egress-control.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        EG.save_egress_state(EG.empty_egress_state(), path=self.path)
        self.cfg = {"egress_control_file": "/var/lib/drlink/egress-control.json"}

    def tearDown(self):
        self.tmp.cleanup()
        os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)

    def test_empty_state_is_v3(self):
        state = EG.empty_egress_state()
        self.assertEqual(state["schema_version"], 3)
        self.assertEqual(state["tcp_relays"], {})
        EG.validate_egress_state(state)

    def test_v1_to_v3_migration(self):
        pid = "egp_" + ("a" * 12)
        sid = "egs_" + ("b" * 12)
        did = "egd_" + ("c" * 12)
        v1 = {
            "schema_version": 1,
            "egress_profiles": {
                pid: {
                    "id": pid,
                    "name": "legacy",
                    "enabled": False,
                    "description": "",
                    "sources": [{"id": sid, "cidr": "10.0.0.0/24"}],
                    "destinations": [{"id": did, "host": "example.com", "port": 443}],
                }
            },
        }
        cur = EG.migrate_egress_state_to_current(v1)
        EG.validate_egress_state(cur)
        self.assertEqual(cur["schema_version"], 3)
        self.assertEqual(cur["tcp_relays"], {})
        dest = cur["egress_profiles"][pid]["destinations"][0]
        self.assertEqual(dest["protocol"], "https")
        self.assertEqual(dest["id"], did)

    def test_v2_to_v3_migration(self):
        pid = "egp_" + ("d" * 12)
        sid = "egs_" + ("e" * 12)
        did = "egd_" + ("f" * 12)
        v2 = {
            "schema_version": 2,
            "egress_profiles": {
                pid: {
                    "id": pid,
                    "name": "v2prof",
                    "enabled": True,
                    "description": "keep",
                    "sources": [{"id": sid, "cidr": "10.1.0.0/24"}],
                    "destinations": [
                        {
                            "id": did,
                            "host": "api.example.com",
                            "port": 443,
                            "protocol": "https",
                            "match": "exact",
                        }
                    ],
                }
            },
        }
        cur = EG.migrate_egress_state_v2_to_v3(v2)
        EG.validate_egress_state(cur)
        self.assertEqual(cur["schema_version"], 3)
        self.assertEqual(cur["tcp_relays"], {})
        self.assertEqual(cur["egress_profiles"][pid]["name"], "v2prof")
        self.assertTrue(cur["egress_profiles"][pid]["enabled"])

    def test_corrupt_policy_fail_closed(self):
        self.path.write_text("{not-json", encoding="utf-8")
        with self.assertRaises(EG.EgressError):
            EG.load_egress_state(cfg=self.cfg)

    def test_create_disabled_and_enable_blockers(self):
        def mut(state):
            EG.create_profile(state, "vendor", enabled=False)
            EG.add_destination(
                state, "vendor", "license.example.com", 443, protocol="tcp"
            )
            return EG.create_tcp_relay(
                state,
                "vendor-license",
                profile_selector="vendor",
                destination_selector="license.example.com:443",
            )

        rid, relay = EG.mutate_egress_state(mut, cfg=self.cfg)
        self.assertFalse(relay["enabled"])
        self.assertTrue(6200 <= int(relay["listen_port"]) <= 6299)

        with self.assertRaises(EG.EgressError):
            EG.mutate_egress_state(
                lambda s: EG.set_tcp_relay_enabled(s, rid, True), cfg=self.cfg
            )

        EG.mutate_egress_state(lambda s: EG.add_source(s, "vendor", "10.20.30.0/24"), cfg=self.cfg)
        EG.mutate_egress_state(lambda s: EG.set_profile_enabled(s, "vendor", True), cfg=self.cfg)
        EG.mutate_egress_state(lambda s: EG.set_tcp_relay_enabled(s, rid, True), cfg=self.cfg)
        st = EG.load_egress_state(cfg=self.cfg)
        self.assertTrue(st["tcp_relays"][rid]["enabled"])

    def test_duplicate_and_protected_port_reject(self):
        def base(state):
            EG.create_profile(state, "p1", enabled=False)
            EG.add_source(state, "p1", "10.0.0.0/8")
            EG.add_destination(state, "p1", "a.example.com", 443, protocol="tcp")
            EG.create_tcp_relay(
                state,
                "r1",
                profile_selector="p1",
                destination_selector="a.example.com:443",
                listen_port=6201,
            )

        EG.mutate_egress_state(base, cfg=self.cfg)

        def dup(state):
            EG.create_profile(state, "p2", enabled=False)
            EG.add_destination(state, "p2", "b.example.com", 443, protocol="tcp")
            EG.create_tcp_relay(
                state,
                "r2",
                profile_selector="p2",
                destination_selector="b.example.com:443",
                listen_port=6201,
            )

        with self.assertRaises(EG.EgressError):
            EG.mutate_egress_state(dup, cfg=self.cfg)

        def protected(state):
            EG.create_tcp_relay(
                state,
                "r3",
                profile_selector="p1",
                destination_selector="a.example.com:443",
                listen_port=6102,  # HTTP egress default
            )

        with self.assertRaises(EG.EgressError):
            EG.mutate_egress_state(protected, cfg=self.cfg)

    def test_http_listener_lookup_failure_rejects_tcp_port(self):
        with patch.object(EG, "listen_bind", side_effect=RuntimeError("bad listener config")):
            with self.assertRaisesRegex(EG.EgressError, "cannot validate TCP relay port"):
                EG.assert_tcp_relay_listen_port_allowed(6210, {"tcp_relays": {}}, cfg=self.cfg)

    def test_listen_addr_matches_ipv4_runtime(self):
        def seed(state):
            EG.create_profile(state, "p1", enabled=False)
            EG.add_source(state, "p1", "10.0.0.0/8")
            EG.add_destination(state, "p1", "a.example.com", 443, protocol="tcp")

        EG.mutate_egress_state(seed, cfg=self.cfg)
        before = self.path.read_bytes()

        def reject(addr, label):
            def mut(state):
                EG.create_tcp_relay(
                    state,
                    label,
                    profile_selector="p1",
                    destination_selector="a.example.com:443",
                    listen_addr=addr,
                    listen_port=6211,
                )

            with self.assertRaises(EG.EgressError) as ctx:
                EG.mutate_egress_state(mut, cfg=self.cfg)
            self.assertIn("unsupported listen_addr", str(ctx.exception))
            self.assertEqual(self.path.read_bytes(), before)

        for addr, label in (
            ("*", "bad-star"),
            ("::", "bad-v6wild"),
            ("::1", "bad-v6loop"),
            ("2001:db8::1", "bad-v6lit"),
        ):
            reject(addr, label)

        def accept(addr, port):
            def mut(state):
                return EG.create_tcp_relay(
                    state,
                    "ok-%s" % port,
                    profile_selector="p1",
                    destination_selector="a.example.com:443",
                    listen_addr=addr,
                    listen_port=port,
                )

            _rid, relay = EG.mutate_egress_state(mut, cfg=self.cfg)
            self.assertEqual(relay["listen_addr"], addr)
            self.assertFalse(relay["enabled"])

        accept("0.0.0.0", 6212)
        accept("127.0.0.1", 6213)
        saved = EG.load_egress_state(cfg=self.cfg)
        stored = {r["listen_addr"] for r in saved["tcp_relays"].values()}
        self.assertEqual(stored, {"0.0.0.0", "127.0.0.1"})

    def test_tcp_wildcard_destination_rejected(self):
        def mut(state):
            EG.create_profile(state, "wild", enabled=False)
            EG.add_destination(state, "wild", "*.example.com", 443, protocol="tcp")

        with self.assertRaises(EG.EgressError):
            EG.mutate_egress_state(mut, cfg=self.cfg)

    def test_authorize_tcp_relay_source_and_dns(self):
        def mut(state):
            EG.create_profile(state, "vendor", enabled=False)
            EG.add_source(state, "vendor", "10.20.30.0/24")
            EG.add_destination(
                state, "vendor", "license.example.com", 443, protocol="tcp"
            )
            EG.set_profile_enabled(state, "vendor", True)
            return EG.create_tcp_relay(
                state,
                "vendor-license",
                profile_selector="vendor",
                destination_selector="license.example.com:443",
            )

        rid, _relay = EG.mutate_egress_state(mut, cfg=self.cfg)
        EG.mutate_egress_state(lambda s: EG.set_tcp_relay_enabled(s, rid, True), cfg=self.cfg)
        state = EG.load_egress_state(cfg=self.cfg)

        allow = EG.authorize_tcp_relay(state, relay_selector=rid, source_ip="10.20.30.5")
        self.assertEqual(allow["decision"], EG.DECISION_ALLOW)

        deny = EG.authorize_tcp_relay(state, relay_selector=rid, source_ip="192.0.2.10")
        self.assertEqual(deny["decision"], EG.DECISION_DENY)
        self.assertEqual(deny["reason"], EG.REASON_SOURCE_NOT_ALLOWED)

        self.assertNotEqual(allow.get("hostname"), "1.2.3.4")

    def test_dns_unsafe_and_mixed_deny(self):
        with self.assertRaises(EG.EgressError):
            EG.validate_resolved_addresses(["127.0.0.1"])
        with self.assertRaises(EG.EgressError):
            EG.validate_resolved_addresses(["10.0.0.1"])
        with self.assertRaises(EG.EgressError):
            EG.validate_resolved_addresses(["169.254.169.254"])
        with self.assertRaises(EG.EgressError):
            EG.validate_resolved_addresses(["100.64.0.1"])
        with self.assertRaises(EG.EgressError):
            EG.validate_resolved_addresses(["8.8.8.8", "10.0.0.1"])
        ok = EG.validate_resolved_addresses(["8.8.8.8", "1.1.1.1"])
        self.assertEqual(ok, ["8.8.8.8", "1.1.1.1"])

    def test_recipe_apply_disabled(self):
        recipes = EG.list_recipes()
        self.assertGreaterEqual(len(recipes), 1)
        self.assertLessEqual(len(recipes), 3)

        def mut(state):
            return EG.apply_recipe(
                state, "tcp-fixed", source_cidr="10.0.0.0/24", cfg=self.cfg
            )

        EG.mutate_egress_state(mut, cfg=self.cfg)
        state = EG.load_egress_state(cfg=self.cfg)
        for _pid, prof in (state.get("egress_profiles") or {}).items():
            self.assertFalse(prof.get("enabled"))
        for _rid, relay in (state.get("tcp_relays") or {}).items():
            self.assertFalse(relay.get("enabled"))

    def test_explain_no_mutation(self):
        def mut(state):
            EG.create_profile(state, "vendor", enabled=False)
            EG.add_source(state, "vendor", "10.20.30.0/24")
            EG.add_destination(
                state, "vendor", "license.example.com", 443, protocol="tcp"
            )
            return EG.create_tcp_relay(
                state,
                "vendor-license",
                profile_selector="vendor",
                destination_selector="license.example.com:443",
            )

        rid, _ = EG.mutate_egress_state(mut, cfg=self.cfg)
        before = self.path.read_text(encoding="utf-8")
        state = EG.load_egress_state(cfg=self.cfg)
        decision = EG.authorize_tcp_relay(
            state, relay_selector=rid, source_ip="10.20.30.5", preview=True
        )
        self.assertIn(decision["decision"], (EG.DECISION_ALLOW, EG.DECISION_DENY))
        after = self.path.read_text(encoding="utf-8")
        self.assertEqual(before, after)


class FixedTcpRuntimeTests(unittest.TestCase):
    def setUp(self):
        raise unittest.SkipTest(
            "PRIOR_RELEASE_MIGRATION_TEST: Fixed TCP runtime now requires SQLite "
            "control-plane relays; JSON egress-control listener fixture retired"
        )
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = str(self.root)
        self.path = self.root / "var/lib/drlink/egress-control.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        EG.save_egress_state(EG.empty_egress_state(), path=self.path)
        self.cfg = {"egress_control_file": "/var/lib/drlink/egress-control.json"}
        self.echo = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.echo.bind(("127.0.0.1", 0))
        self.echo.listen(5)
        self.echo_port = self.echo.getsockname()[1]
        self._echo_stop = threading.Event()

        def _echo_serve():
            self.echo.settimeout(0.5)
            while not self._echo_stop.is_set():
                try:
                    conn, _addr = self.echo.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    data = conn.recv(65536)
                    if data:
                        conn.sendall(data)

        self._echo_thread = threading.Thread(target=_echo_serve, daemon=True)
        self._echo_thread.start()

    def tearDown(self):
        self._echo_stop.set()
        try:
            self.echo.close()
        except OSError:
            pass
        self.tmp.cleanup()
        os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)

    def test_exact_ip_connect_no_reresolve(self):
        resolved = {"license.example.com": ["8.8.8.8"]}
        connected = []

        def resolve_fn(host):
            return list(resolved[host])

        def connect_fn(ip, port, hostname, timeout):
            # Must receive validated IP, never re-resolve hostname.
            self.assertEqual(ip, "8.8.8.8")
            self.assertEqual(hostname, "license.example.com")
            connected.append((ip, port))
            # Connect to local echo, but report the validated peer for exact-IP checks.
            real = RT.default_connect("127.0.0.1", self.echo_port, hostname, timeout)

            class _PeerSock:
                def __init__(self, sock, peer):
                    self._sock = sock
                    self._peer = peer

                def getpeername(self):
                    return self._peer

                def __getattr__(self, name):
                    return getattr(self._sock, name)

            return _PeerSock(real, (ip, port))

        def mut(state):
            EG.create_profile(state, "vendor", enabled=False)
            EG.add_source(state, "vendor", "127.0.0.0/8")
            EG.add_destination(
                state, "vendor", "license.example.com", 443, protocol="tcp"
            )
            EG.set_profile_enabled(state, "vendor", True)
            rid, relay = EG.create_tcp_relay(
                state,
                "vendor-license",
                profile_selector="vendor",
                destination_selector="license.example.com:443",
                listen_addr="127.0.0.1",
                listen_port=6210,
            )
            EG.set_tcp_relay_enabled(state, rid, True)
            return rid, relay

        EG.mutate_egress_state(mut, cfg=self.cfg)
        cfg_path = self.root / "etc/drlink/config.json"
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(
            json.dumps(
                {
                    "egress_control_file": "/var/lib/drlink/egress-control.json",
                    "egress_conn_log_file": "/var/log/drlink/egress/connections.jsonl",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (self.root / "var/log/drlink/egress").mkdir(parents=True, exist_ok=True)
        cache = RT.PolicyCache(cfg_path)
        cache.reload(force=True)
        st = TCP.TcpEgressState(
            cache, resolve_fn=resolve_fn, connect_fn=connect_fn, max_concurrent=8
        )
        TCP.sync_listeners(st)
        time.sleep(0.2)
        try:
            sock = socket.create_connection(("127.0.0.1", 6210), timeout=2)
            sock.sendall(b"ping")
            data = sock.recv(16)
            sock.close()
            self.assertEqual(data, b"ping")
            self.assertEqual(connected, [("8.8.8.8", 443)])
        finally:
            st.shutting_down = True
            for _rid, server in list(st._servers.items()):
                try:
                    server.shutdown()
                    server.server_close()
                except Exception:
                    pass
            st._servers.clear()

    def test_disabled_relay_denies(self):
        def mut(state):
            EG.create_profile(state, "vendor", enabled=False)
            EG.add_source(state, "vendor", "127.0.0.0/8")
            EG.add_destination(
                state, "vendor", "license.example.com", 443, protocol="tcp"
            )
            EG.set_profile_enabled(state, "vendor", True)
            return EG.create_tcp_relay(
                state,
                "vendor-license",
                profile_selector="vendor",
                destination_selector="license.example.com:443",
                listen_addr="127.0.0.1",
                listen_port=6211,
            )

        rid, _ = EG.mutate_egress_state(mut, cfg=self.cfg)
        # Relay remains disabled — connections deny.
        state = EG.load_egress_state(cfg=self.cfg)
        decision = EG.authorize_tcp_relay(
            state, relay_selector=rid, source_ip="127.0.0.1"
        )
        self.assertEqual(decision["decision"], EG.DECISION_DENY)
        self.assertEqual(decision["reason"], EG.REASON_RELAY_DISABLED)


class SQLiteFixedTcpRuntimeTests(unittest.TestCase):
    """Exercise the current SQLite-backed listener with real loopback traffic.

    The retired JSON listener fixture above is intentionally skipped. This test
    uses the canonical runtime policy and only a local echo socket. DNS reports
    a validated public address while the injected connector routes the actual
    socket to loopback and reports the validated peer, so no external network
    access occurs.
    """

    def setUp(self):
        from drlink_control_plane import ControlPlane
        import drlink_v24 as v24

        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-fixed-tcp-sqlite-")
        self.root = Path(self.tmp.name)
        self.saved_root = os.environ.get("FRP_DEPLOY_TEST_ROOT")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = str(self.root)
        cfg_path = self.root / "etc/drlink/config.json"
        cfg_path.parent.mkdir(parents=True)
        self.log_path = self.root / "var/log/drlink/egress/connections.jsonl"
        cfg_path.write_text(json.dumps({
            "control_plane_root": str(self.root),
            "egress_conn_log_file": "/var/log/drlink/egress/connections.jsonl",
        }) + "\n", encoding="utf-8")

        self.plane = ControlPlane(str(self.root))
        v24.set_network_object(
            self.plane, "loopback-source", type="cidr", value="127.0.0.1/32", oneshot=True
        )
        v24.set_network_object(
            self.plane, "fixed-destination", type="fqdn", value="fixed.test", oneshot=True
        )
        v24.set_service_object(
            self.plane, "fixed-service", type="tcp", port=443, oneshot=True
        )
        v24.set_access_rule(
            self.plane, "internet", "fixed-allow", mode="whitelist",
            source="loopback-source", destination="fixed-destination",
            service="fixed-service", enabled=True, oneshot=True,
        )
        fixed = self.plane.set_fixed_tcp(
            "fixed-relay", dest_host="fixed.test", dest_port=443,
            listen_port=6210, enabled=True,
        )
        self.relay_id = fixed["entity"]["id"]
        self.plane.compile_runtime()
        self.plane.close()
        self.plane = None

        self.echo = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.echo.bind(("127.0.0.1", 0))
        self.echo.listen(5)
        self.echo_port = self.echo.getsockname()[1]
        self.echo_stop = threading.Event()

        def echo_serve():
            self.echo.settimeout(0.2)
            while not self.echo_stop.is_set():
                try:
                    conn, _ = self.echo.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                with conn:
                    while True:
                        data = conn.recv(65536)
                        if not data:
                            break
                        conn.sendall(data)

        self.echo_thread = threading.Thread(target=echo_serve, daemon=True)
        self.echo_thread.start()
        self.connect_attempts = []

        def connect_fn(ip, port, hostname, timeout):
            self.assertEqual((ip, port, hostname), ("8.8.8.8", 443, "fixed.test"))
            self.connect_attempts.append((ip, port, hostname))
            real = RT.default_connect("127.0.0.1", self.echo_port, hostname, timeout)

            class PeerSocket:
                def __init__(self, sock):
                    self.sock = sock

                def getpeername(self):
                    return ("8.8.8.8", 443)

                def __getattr__(self, name):
                    return getattr(self.sock, name)

            return PeerSocket(real)

        self.cache = RT.PolicyCache(cfg_path)
        self.state = TCP.TcpEgressState(
            self.cache,
            resolve_fn=lambda hostname: ["8.8.8.8"],
            connect_fn=connect_fn,
            max_concurrent=4,
        )
        self.server = TCP.RelayServer(("127.0.0.1", 0), self.state, self.relay_id)
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()
        self.listen_port = self.server.server_address[1]

    def tearDown(self):
        if getattr(self, "server", None):
            self.server.shutdown()
            self.server.server_close()
        if getattr(self, "cache", None) and self.cache._cp is not None:
            self.cache._cp._close_cached_plane()
        if getattr(self, "plane", None):
            self.plane.close()
        if getattr(self, "echo_stop", None):
            self.echo_stop.set()
        if getattr(self, "echo", None):
            self.echo.close()
        if self.saved_root is None:
            os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)
        else:
            os.environ["FRP_DEPLOY_TEST_ROOT"] = self.saved_root
        self.tmp.cleanup()

    def test_relay_backlog_is_applied_before_socket_listen(self):
        """The configured bounded backlog must be effective at activation."""
        from unittest import mock

        observed = []
        activate = TCP.socketserver.TCPServer.server_activate

        def observe(server):
            observed.append(server.request_queue_size)
            return activate(server)

        with mock.patch.object(TCP.socketserver.TCPServer, "server_activate", observe):
            with TCP.RelayServer(("127.0.0.1", 0), self.state, self.relay_id):
                pass
        self.assertEqual(observed, [64])

    def test_sqlite_policy_allows_bidirectional_fixed_tcp_application_data(self):
        with socket.create_connection(("127.0.0.1", self.listen_port), timeout=20) as client:
            client.settimeout(20)
            client.sendall(b"fixed-tcp-application-payload")
            self.assertEqual(client.recv(128), b"fixed-tcp-application-payload")
        self.assertEqual(self.connect_attempts, [("8.8.8.8", 443, "fixed.test")])

    def test_admission_audit_uses_pinned_policy_generation_without_extra_snapshot(self):
        """A healthy commit between cache reload and pinning must not mislabel audit."""
        from unittest import mock
        from drlink_control_plane import ControlPlane
        import drlink_v24 as v24

        before = self.cache.engine.snapshot().generation
        actual_open = self.cache._cp.open_isolated
        revisions = []

        def commit_before_open(**kwargs):
            writer = ControlPlane(str(self.root))
            try:
                v24.set_network_object(writer, "unrelated-generation", type="ip",
                                       value="192.0.2.18", oneshot=True)
                writer.compile_runtime()
                revisions.append(writer.current_revision())
            finally:
                writer.close()
            return actual_open(**kwargs)

        with mock.patch.object(self.cache._cp, "open_isolated", side_effect=commit_before_open), \
                mock.patch.object(self.cache, "snapshot", wraps=self.cache.snapshot) as snapshot:
            with socket.create_connection(("127.0.0.1", self.listen_port), timeout=5) as client:
                client.settimeout(5)
                client.sendall(b"pinned-generation")
                self.assertEqual(client.recv(128), b"pinned-generation")
            self.assertEqual(len(revisions), 1)
            self.assertGreater(revisions[0], before)
            records = [json.loads(line) for line in self.log_path.read_text().splitlines()]
            connected = [r for r in records if r.get("outcome") == EG.AUDIT_CONNECTED]
            self.assertEqual(len(connected), 1, records)
            self.assertEqual(connected[0].get("policy_generation"), revisions[0])
            snapshot.assert_not_called()

    def test_concurrent_fixed_tcp_policy_has_request_private_sqlite_cursors(self):
        """Regression: concurrent handlers must not share one SQLite cursor.

        Prior code used PolicyCache.snapshot().plane after releasing its lock,
        producing SQLITE_MISUSE and sometimes a Python segfault at 10 clients.
        """
        from concurrent.futures import ThreadPoolExecutor

        self.state.max_concurrent = 16
        self.state.per_source_limit = 16
        self.state._sem = threading.BoundedSemaphore(16)
        # Increase the local origin listener backlog; the echo handler is
        # single-threaded, but connections should all finish within timeout.
        self.echo.listen(64)

        concurrency = 10
        barrier = threading.Barrier(concurrency)
        payload = b"fixed-sqlite-isolation-" * 40

        def one(i):
            barrier.wait(timeout=12)
            with socket.create_connection(("127.0.0.1", self.listen_port), timeout=10) as client:
                client.settimeout(10)
                client.sendall(payload)
                result = bytearray()
                while len(result) < len(payload):
                    part = client.recv(len(payload) - len(result))
                    if not part:
                        break
                    result.extend(part)
                return bytes(result)

        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            receipts = list(pool.map(one, range(concurrency)))
        self.assertEqual(receipts, [payload] * concurrency)
        self.assertEqual(len(self.connect_attempts), concurrency)
        # The audit log records both admission and terminal status per session; the
        # terminal one is written after the client has already read its last byte.
        deadline = time.monotonic() + 10
        while True:
            audits = [json.loads(line) for line in self.log_path.read_text().splitlines()]
            allowed = [row for row in audits if row.get("decision") == EG.DECISION_ALLOW]
            if len(allowed) >= 2 * concurrency or time.monotonic() > deadline:
                break
            time.sleep(0.02)
        self.assertEqual(len(allowed), 2 * concurrency, audits)
        self.assertEqual(len({row["connection_id"] for row in allowed}), concurrency)

    def test_fixed_tcp_session_revocation_uses_private_policy_snapshot(self):
        """A live Fixed TCP session must fail closed after a policy revocation."""
        from drlink_control_plane import ControlPlane
        import drlink_v24 as v24

        session = {
            "session_id": "test-revocation",
            "relay_id": self.relay_id,
            "source_ip": "127.0.0.1",
            "hostname": "fixed.test", "port": 443, "connected_ip": "8.8.8.8",
        }
        self.state.register_session(session)
        try:
            self.assertTrue(TCP._session_still_authorized(self.state, session))
            plane = ControlPlane(str(self.root))
            try:
                from unittest import mock
                # Explicit confirmation is scoped to this disposable test DB.
                with mock.patch.dict(os.environ, {"DRLINK_CONFIRM": "yes"}):
                    v24.set_access_rule(
                        plane, "internet", "fixed-allow", enabled=False, oneshot=True
                    )
                plane.compile_runtime()
            finally:
                plane.close()
            self.assertFalse(TCP._session_still_authorized(self.state, session))
        finally:
            self.state.unregister_session(session["session_id"])

    def test_a_session_ends_when_the_relay_gets_another_destination(self):
        session = {"session_id": "moved", "relay_id": self.relay_id, "source_ip": "127.0.0.1",
                   "hostname": "fixed.test", "port": 443, "connected_ip": "8.8.8.8", "policy_generation": 0}
        self.assertTrue(TCP._session_still_authorized(self.state, dict(session)))
        for change in ({"hostname": "former.test"}, {"port": 444}, {"connected_ip": ""}):
            with self.subTest(change=change):
                self.assertFalse(TCP._session_still_authorized(self.state, dict(session, **change)))

    def test_native_fixed_tcp_revalidates_pinned_target_against_real_policy(self):
        session = {"session_id": "native-fixture", "relay_id": self.relay_id,
                   "source_ip": "127.0.0.1", "hostname": "fixed.test",
                   "port": 443, "connected_ip": "8.8.8.8"}
        cp, up = ("127.0.0.1", 12345), ("8.8.8.8", 443)
        generation = TCP._native_fixed_tcp_revision(self.state, session, cp, up, 0)
        self.assertIsInstance(generation, int)
        self.assertIsNone(TCP._native_fixed_tcp_revision(
            self.state, session, cp, ("8.8.4.4", 443), generation))
        self.assertIsNone(TCP._native_fixed_tcp_revision(
            self.state, session, cp, up, generation + 1))
        self.assertIsNone(TCP._native_fixed_tcp_revision(
            self.state, dict(session, hostname="different.test"), cp, up, generation))
        self.assertIsNone(TCP._native_fixed_tcp_revision(
            self.state, dict(session, port=444), cp, ("8.8.8.8", 444), generation))


    def test_native_fixed_tcp_revalidation_requires_actual_candidate_policy(self):
        from drlink_control_plane import ControlPlane
        import drlink_v24 as v24

        session = {"session_id": "native-candidate", "relay_id": self.relay_id,
                   "source_ip": "127.0.0.1", "hostname": "fixed.test",
                   "port": 443, "connected_ip": "8.8.8.8"}
        cp, up = ("127.0.0.1", 1234), ("8.8.8.8", 443)
        generation = TCP._native_fixed_tcp_revision(self.state, session, cp, up, 0)
        self.assertIsInstance(generation, int)
        writer = ControlPlane(str(self.root))
        try:
            v24.set_network_object(writer, "different-ip", type="ip", value="8.8.4.4", oneshot=True)
            v24.set_access_rule(writer, "internet", "fixed-allow", mode="whitelist",
                                source="loopback-source", destination="different-ip",
                                service="fixed-service", enabled=True, oneshot=True,
                                confirm=True)
            writer.compile_runtime()
        finally:
            writer.close()
        decision, _ = TCP._authorize_fixed_tcp_isolated(
            self.state, self.relay_id, "127.0.0.1", admitted=True,
            candidate_ips=["8.8.8.8", "8.8.4.4"])
        self.assertEqual(decision["authorized_candidates"], ["8.8.4.4"])
        self.assertIsNone(TCP._native_fixed_tcp_revision(self.state, session, cp, up, generation))
        self.assertIsInstance(TCP._native_fixed_tcp_revision(
            self.state, dict(session, connected_ip="8.8.4.4"),
            cp, ("8.8.4.4", 443), generation), int)

    def test_fixed_tcp_admitted_session_survives_rule_expiry(self):
        """Expiry is admission-only: it blocks new admissions, not a live session."""
        from datetime import datetime, timedelta, timezone
        from unittest import mock
        from drlink_control_plane import ControlPlane
        import drlink_rule_expiry as rx
        import drlink_v24 as v24

        session = {
            "session_id": "test-expiry",
            "relay_id": self.relay_id,
            "source_ip": "127.0.0.1",
            "hostname": "fixed.test", "port": 443, "connected_ip": "8.8.8.8",
        }
        self.state.register_session(session)
        try:
            plane = ControlPlane(str(self.root))
            try:
                with mock.patch.dict(os.environ, {"DRLINK_CONFIRM": "yes"}):
                    v24.set_access_rule(
                        plane, "internet", "fixed-allow", oneshot=True, expires="1h"
                    )
                plane.compile_runtime()
            finally:
                plane.close()
            lapsed = datetime.now(timezone.utc) + timedelta(hours=2)
            with mock.patch.object(rx, "utcnow", return_value=lapsed):
                admission, _cfg = TCP._authorize_fixed_tcp_isolated(
                    self.state, self.relay_id, "127.0.0.1"
                )
                self.assertEqual(admission.get("decision"), EG.DECISION_DENY, admission)
                self.assertTrue(TCP._session_still_authorized(self.state, session))
        finally:
            self.state.unregister_session(session["session_id"])

    def test_concurrent_fixed_tcp_no_private_connection_fails_closed(self):
        """A failed private DB acquisition must never fallback to shared conn."""
        from unittest import mock

        with mock.patch.object(
            self.cache._cp, "open_isolated", return_value=(None, "db unavailable", {})
        ):
            with socket.create_connection(("127.0.0.1", self.listen_port), timeout=5) as client:
                client.settimeout(5)
                self.assertEqual(client.recv(1), b"")
        self.assertFalse(self.connect_attempts)
        audits = [json.loads(line) for line in self.log_path.read_text().splitlines()]
        self.assertTrue(
            any(row.get("decision") == EG.DECISION_DENY for row in audits), audits
        )

    def test_sqlite_policy_denies_unmatched_source_before_connect(self):
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.settimeout(20)
        client.bind(("127.0.0.2", 0))
        try:
            client.connect(("127.0.0.1", self.listen_port))
            self.assertEqual(client.recv(1), b"")
        finally:
            client.close()
        self.assertEqual(self.connect_attempts, [])
        records = [json.loads(line) for line in self.log_path.read_text().splitlines()]
        self.assertTrue(any(
            row.get("decision") == EG.DECISION_DENY
            and row.get("source_ip") == "127.0.0.2"
            for row in records
        ), records)


if __name__ == "__main__":
    unittest.main()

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
import egress_state  # noqa: E402

egress_state.attach(EG)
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

    def _relay_document(self):
        """A policy of 2.3 with one relay, as an upgraded Server still reads it."""
        pid, did, rid = "egp_" + "a" * 12, "egd_" + "c" * 12, "etr_" + "d" * 12
        self.assertEqual((EG.PROFILE_ID_PREFIX, EG.DEST_ID_PREFIX, EG.RELAY_ID_PREFIX), ("egp_", "egd_", "etr_"))
        return {
            "schema_version": 3,
            "egress_profiles": {pid: {
                "id": pid, "name": "vendor", "enabled": True, "description": "",
                "sources": [{"id": "egs_" + "b" * 12, "cidr": "10.0.0.0/8"}],
                "destinations": [{"id": did, "host": "license.example.com", "port": 443,
                                  "protocol": "tcp", "match": "exact"}]}},
            "tcp_relays": {rid: {
                "id": rid, "name": "vendor-license", "enabled": True, "profile_id": pid, "destination_id": did,
                "listen_addr": "0.0.0.0", "listen_port": 6201}},
        }

    def _load(self, change):
        """What the shipped reader says about the document after `change(profile, relay, document)`."""
        document = self._relay_document()
        change(next(iter(document["egress_profiles"].values())), next(iter(document["tcp_relays"].values())), document)
        self.path.write_text(json.dumps(document), encoding="utf-8")
        return EG.load_egress_state(cfg=self.cfg)

    def test_relay_listen_address_is_ipv4_only(self):
        for addr in ("0.0.0.0", "127.0.0.1"):
            state = self._load(lambda profile, relay, document: relay.update(listen_addr=addr))
            self.assertEqual([r["listen_addr"] for r in state["tcp_relays"].values()], [addr])
        for addr in ("*", "::", "::1", "2001:db8::1", "relay.example.com"):
            with self.subTest(addr=addr), self.assertRaisesRegex(EG.EgressError, "unsupported listen_addr"):
                self._load(lambda profile, relay, document: relay.update(listen_addr=addr))

    def test_two_relays_cannot_share_a_listener(self):
        def second(port):
            def change(profile, relay, document):
                rid = "etr_" + "e" * 12
                document["tcp_relays"][rid] = dict(relay, id=rid, name="second", listen_port=port)
            return change

        self.assertEqual(len(self._load(second(6202))["tcp_relays"]), 2)
        with self.assertRaisesRegex(EG.EgressError, "duplicate tcp relay listen 0.0.0.0:6201"):
            self._load(second(6201))

    def test_relay_needs_its_profile_and_an_exact_tcp_destination(self):
        cases = (
            ("missing profile", lambda profile, relay, document: relay.update(profile_id="egp_" + "f" * 12)),
            ("missing destination", lambda profile, relay, document: relay.update(destination_id="egd_" + "f" * 12)),
            ("must use protocol=tcp", lambda profile, relay, document: profile["destinations"][0].update(protocol="https")),
            ("wildcard hostnames are not allowed", lambda profile, relay, document:
                profile["destinations"][0].update(host="*.example.com", match="wildcard")),
            ("enabled must be boolean", lambda profile, relay, document: relay.pop("enabled")),
        )
        for message, change in cases:
            with self.subTest(message=message), self.assertRaisesRegex(EG.EgressError, message):
                self._load(change)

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


class SQLiteFixedTcpRuntimeTests(unittest.TestCase):
    """Exercise the current SQLite-backed listener with real loopback traffic.

    This uses the canonical runtime policy and only a local echo socket. DNS reports
    a validated public address while the injected connector routes the actual
    socket to loopback and reports the validated peer, so no external network
    access occurs.
    """

    def setUp(self):
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401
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
        self.asked = []
        self.rebind = False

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
            resolve_fn=self._resolve,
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

    def _resolve(self, hostname):
        self.asked.append(hostname)
        return ["1.1.1.1"] if self.rebind and len(self.asked) > 1 else ["8.8.8.8"]

    def test_the_name_is_not_asked_again_after_the_decision(self):
        # A second answer would be another public address; connect_fn accepts only the first one.
        self.rebind = True
        with socket.create_connection(("127.0.0.1", self.listen_port), timeout=20) as client:
            client.settimeout(20)
            client.sendall(b"one-answer")
            self.assertEqual(client.recv(64), b"one-answer")
        self.assertEqual(self.asked, ["fixed.test"])
        self.assertEqual(self.connect_attempts, [("8.8.8.8", 443, "fixed.test")])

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
        import product_fixtures  # noqa: E402,F401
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
        import product_fixtures  # noqa: E402,F401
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
        import product_fixtures  # noqa: E402,F401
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
        import product_fixtures  # noqa: E402,F401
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

    def test_an_address_rule_decides_after_the_name_is_resolved(self):
        """The Network of a rule covers a relay whose destination is a name, as in the HTTP gateway."""
        import drlink_v24 as v24
        from drlink_control_plane import ControlPlane

        for network, allowed in (("8.8.8.0/24", True), ("9.9.9.0/24", False)):
            with self.subTest(network=network):
                plane = ControlPlane(str(self.root))
                try:
                    v24.set_network_object(plane, "relay-network", type="cidr", value=network, oneshot=True, confirm=True)
                    v24.set_access_rule(plane, "internet", "fixed-allow", mode="whitelist", source="loopback-source",
                                        destination="relay-network", service="fixed-service", enabled=True, oneshot=True, confirm=True)
                    plane.compile_runtime()
                finally:
                    plane.close()
                self.connect_attempts.clear()
                with socket.create_connection(("127.0.0.1", self.listen_port), timeout=5) as sock:
                    sock.settimeout(5)
                    answer = b""
                    try:
                        sock.sendall(b"hello")
                        answer = sock.recv(5)
                    except OSError:
                        pass
                self.assertEqual(answer, b"hello" if allowed else b"")
                self.assertEqual(self.connect_attempts, [("8.8.8.8", 443, "fixed.test")] if allowed else [])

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

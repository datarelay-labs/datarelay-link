#!/usr/bin/env python3
"""Internet Access concurrency: isolated SQLite auth and bounded resources.

A shared ControlPlane connection raises sqlite3.InterfaceError under concurrent
CONNECT. Those faults must not become HTTP 400, and a 20-way burst must release
slots, threads, and sockets so the next request succeeds immediately.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))


def build_client_hello(sni: str) -> bytes:
    host = sni.encode("ascii")
    name_entry = b"\x00" + len(host).to_bytes(2, "big") + host
    sni_list = len(name_entry).to_bytes(2, "big") + name_entry
    sni_ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    body = bytearray()
    body += b"\x03\x03"
    body += b"\x00" * 32
    body += b"\x00"
    body += b"\x00\x02\x00\x2f"
    body += b"\x01\x00"
    body += len(sni_ext).to_bytes(2, "big") + sni_ext
    handshake = b"\x01" + len(body).to_bytes(3, "big") + bytes(body)
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def _seed_internet_allow(root: Path) -> None:
    from drlink_control_plane import ControlPlane
    import drlink_v24 as v24

    plane = ControlPlane(str(root))
    try:
        v24.set_network_object(plane, "proxy-src", type="ip", value="127.0.0.1", oneshot=True)
        v24.set_network_object(plane, "allowed-host", type="fqdn", value="allowed.test", oneshot=True)
        v24.set_service_object(plane, "https", type="tcp", port=443, oneshot=True)
        v24.set_access_rule(
            plane,
            "internet",
            "allow-https",
            mode="whitelist",
            source="proxy-src",
            destination="allowed-host",
            service="https",
            enabled=True,
            oneshot=True,
        )
        plane.compile_runtime()
    finally:
        plane.close()


class _Origin(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self._srv = socket.socket()
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(64)
        self.port = self._srv.getsockname()[1]
        self._stop = threading.Event()

    def run(self):
        self._srv.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _addr = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        conn.settimeout(2.0)
        try:
            while True:
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self):
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass


def _fd_count() -> int:
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError:
        return 0


def _free_slots(sem, limit: int) -> int:
    held = 0
    for _ in range(limit):
        if not sem.acquire(blocking=False):
            break
        held += 1
    for _ in range(held):
        sem.release()
    return held


class InternetAccessConcurrency(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = str(self.root)
        cfg_path = self.root / "etc/drlink/config.json"
        cfg_path.parent.mkdir(parents=True)
        (self.root / "var/log/drlink/egress").mkdir(parents=True)
        (self.root / "var/lib/drlink").mkdir(parents=True)
        cfg = {
            "egress_conn_log_file": "/var/log/drlink/egress/connections.jsonl",
            "egress_listen_addr": "127.0.0.1",
            "egress_listen_port": 0,
        }
        cfg_path.write_text(json.dumps(cfg) + "\n", encoding="utf-8")
        _seed_internet_allow(self.root)
        self.origin = _Origin()
        self.origin.start()
        gw_path = ROOT / "server" / "frp-egress-gateway.py"
        spec = importlib.util.spec_from_file_location("frp_egress_gateway_conc", gw_path)
        self.GW = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.GW)
        origin_port = self.origin.port

        def resolve(hostname: str):
            if hostname in ("allowed.test", "denied.test"):
                return ["1.2.3.4"]
            raise OSError("nxdomain")

        def connect(ip, port, hostname, timeout):
            return socket.create_connection(("127.0.0.1", origin_port), timeout=timeout)

        cache = self.GW.PolicyCache(cfg_path)
        self.state = self.GW.GatewayState(
            cache,
            resolve_fn=resolve,
            connect_fn=connect,
            max_concurrent=64,
            per_source_limit=256,
        )
        self.server = self.GW.ThreadedTCPServer(("127.0.0.1", 0), self.state)
        self.proxy_port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.hello = build_client_hello("allowed.test")

    def tearDown(self):
        try:
            self.server.shutdown()
            self.server.server_close()
        except Exception:
            pass
        try:
            self.origin.stop()
        except Exception:
            pass
        self.tmp.cleanup()
        os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)

    def _connect(self, host: str, timeout: float = 5.0) -> bytes:
        payload = (
            "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n" % (host, host)
        ).encode()
        with socket.create_connection(("127.0.0.1", self.proxy_port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(payload)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            if buf.startswith(b"HTTP/1.1 200"):
                sock.sendall(self.hello)
            return buf

    def test_concurrent_connect_isolated_and_resources_released(self):
        workers = 20
        total = 100
        hosts = ["allowed.test" if i % 5 else "denied.test" for i in range(total)]
        stderr = io.StringIO()
        threads_before = threading.active_count()
        fds_before = _fd_count()
        started = time.monotonic()
        with redirect_stderr(stderr):
            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(self._connect, hosts))
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 30.0, "concurrent CONNECT burst did not finish")
        log = stderr.getvalue()
        self.assertNotIn("InterfaceError", log)
        self.assertNotIn("bad parameter", log.lower())
        allow = [buf for host, buf in zip(hosts, results) if host == "allowed.test"]
        deny = [buf for host, buf in zip(hosts, results) if host == "denied.test"]
        self.assertEqual(len(allow), 80)
        self.assertEqual(len(deny), 20)
        for buf in allow:
            self.assertTrue(buf.startswith(b"HTTP/1.1 200"), buf[:120])
            self.assertNotIn(b"bad request", buf.lower())
        for buf in deny:
            self.assertTrue(buf.startswith(b"HTTP/1.1 403"), buf[:120])
            self.assertNotIn(b"bad request", buf.lower())

        seq_started = time.monotonic()
        sequential = self._connect("allowed.test", timeout=2.0)
        seq_elapsed = time.monotonic() - seq_started
        self.assertTrue(sequential.startswith(b"HTTP/1.1 200"), sequential[:120])
        self.assertLess(seq_elapsed, 2.0, "sequential CONNECT did not recover after the burst")

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if self.state._active == 0 and not self.state._per_source:
                break
            time.sleep(0.02)
        self.assertEqual(self.state._active, 0)
        self.assertEqual(self.state._per_source, {})
        self.assertEqual(_free_slots(self.server._slot_sem, self.server.max_concurrent), self.server.max_concurrent)
        outbound = self.GW._OUTBOUND_CONNECT_SEM
        self.assertEqual(
            _free_slots(outbound, self.GW.OUTBOUND_CONNECT_ATTEMPTS),
            self.GW.OUTBOUND_CONNECT_ATTEMPTS,
        )
        self.assertLessEqual(threading.active_count(), threads_before + 4)
        if fds_before:
            self.assertLessEqual(_fd_count(), fds_before + 16)

    def test_internal_authorize_fault_is_not_http_400(self):
        def boom(**_kwargs):
            raise RuntimeError("control DB wedged")

        self.state.cache.authorize = boom
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            buf = self._connect("allowed.test", timeout=3.0)
        self.assertTrue(buf.startswith(b"HTTP/1.1 403"), buf[:160])
        self.assertIn(b"authorization unavailable", buf)
        self.assertNotIn(b"bad request", buf.lower())
        text = stderr.getvalue()
        self.assertIn("internal failure", text)
        self.assertIn("control DB wedged", text)


def _db_fd_count(db_path: str) -> int:
    count = 0
    for name in os.listdir("/proc/self/fd"):
        try:
            target = os.readlink("/proc/self/fd/%s" % name)
        except OSError:
            continue
        if target == db_path:
            count += 1
    return count


class InternetAccessDbFdIsolation(unittest.TestCase):
    """A long-lived control connection must not keep fds from request planes."""

    @unittest.skipUnless(Path('/proc/self/fd').is_dir(), 'Linux fd accounting required')
    def test_readonly_database_requests_release_descriptors(self):
        import frp_egress_runtime as rt

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.environ['FRP_DEPLOY_TEST_ROOT'] = tmp
            self.addCleanup(os.environ.pop, 'FRP_DEPLOY_TEST_ROOT', None)
            cfg = root / 'etc/drlink/config.json'
            cfg.parent.mkdir(parents=True)
            cfg.write_text('{}\n', encoding='utf-8')
            _seed_internet_allow(root)
            cache = rt.PolicyCache(cfg)
            db = cache._cp.plane.db_file
            self.assertEqual(cache._cp.plane.conn.execute('PRAGMA query_only').fetchone()[0], 1)
            # Runtime auth runs with a read-only control DB under systemd's
            # ProtectSystem=strict. SQLite's implicit RW -> RO fallback keeps
            # unmatched deferred-close fds while the cached plane stays open.
            db.chmod(0o444)
            before = _db_fd_count(str(db))
            try:
                for _ in range(100):
                    decision = cache.authorize(
                        source_ip='127.0.0.1', hostname='allowed.test', port=443,
                        protocol='https', candidate_ips=['1.2.3.4'],
                    )
                    self.assertEqual(decision['decision'], 'ALLOW')
                self.assertLessEqual(_db_fd_count(str(db)), before + 1)
            finally:
                db.chmod(0o600)
                cache._cp.plane.close()

    def test_concurrent_isolated_planes_do_not_accumulate_db_fds(self):
        import frp_egress_runtime as rt
        import drlink_v24 as v24
        from drlink_control_plane import ControlPlane

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = str(root)
        self.addCleanup(os.environ.pop, "FRP_DEPLOY_TEST_ROOT", None)
        cfg_path = root / "etc/drlink/config.json"
        cfg_path.parent.mkdir(parents=True)
        (root / "var/lib/drlink").mkdir(parents=True)
        (root / "var/log/drlink/egress").mkdir(parents=True)
        cfg_path.write_text("{}\n", encoding="utf-8")
        plane = ControlPlane(str(root))
        try:
            v24.set_network_object(plane, "proxy-src", type="ip", value="127.0.0.1", oneshot=True)
            v24.set_network_object(plane, "allowed-host", type="fqdn", value="allowed.test", oneshot=True)
            v24.set_service_object(plane, "https", type="tcp", port=443, oneshot=True)
            v24.set_access_rule(
                plane,
                "internet",
                "allow-https",
                mode="whitelist",
                source="proxy-src",
                destination="allowed-host",
                service="https",
                enabled=True,
                oneshot=True,
            )
            plane.compile_runtime()
        finally:
            plane.close()
        cache = rt.PolicyCache(cfg_path)
        self.addCleanup(cache._cp.plane.close)
        db_path = str(cache._cp.plane.db_file)
        before = _db_fd_count(db_path)

        def worker():
            cache.authorize(
                source_ip="127.0.0.1",
                hostname="allowed.test",
                port=443,
                protocol="https",
                method="CONNECT",
                candidate_ips=["1.2.3.4"],
            )

        threads = [threading.Thread(target=worker) for _ in range(60)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertLessEqual(_db_fd_count(db_path), before + 1)


class GatewayDenyPathNoDuplicateSnapshotTests(unittest.TestCase):
    """Guard a single fail-closed authorization pass, including missing API fallback."""

    def setUp(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        self.SimpleNamespace = SimpleNamespace
        self.patch = patch
        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-p013-gateway-")
        self.addCleanup(self.tmp.cleanup)
        self.previous_root = os.environ.get("FRP_DEPLOY_TEST_ROOT")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp.name
        self.addCleanup(self.restore_root)
        gateway_file = ROOT / "server" / "frp-egress-gateway.py"
        spec = importlib.util.spec_from_file_location("p013_gateway_no_duplicate", gateway_file)
        self.GW = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.GW)

    def restore_root(self):
        if self.previous_root is None:
            os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)
        else:
            os.environ["FRP_DEPLOY_TEST_ROOT"] = self.previous_root

    def fake_cache(self, with_authorize):
        class Cache:
            def __init__(self):
                self.lock = threading.RLock()
                self.cfg = {}
                self.authorize_count = 0
                self.snapshot_count = 0

            def snapshot(self):
                self.snapshot_count += 1
                raise AssertionError("DENY must not trigger a redundant full Control DB snapshot")

        cache = Cache()
        if with_authorize:
            def authorize(**kwargs):
                cache.authorize_count += 1
                return {
                    "decision": "DENY",
                    "reason": "NO_POLICY",
                    "authorized_candidates": [],
                    "candidate_ips": list(kwargs.get("candidate_ips") or []),
                }

            cache.authorize = authorize
        return cache

    def test_policy_deny_uses_single_authorize_without_extra_db_snapshot(self):
        cache = self.fake_cache(True)
        gw = self.SimpleNamespace(cache=cache)
        with self.patch.object(self.GW.EG, "emit_conn_log") as audit:
            upstream, decision = self.GW._authorize_and_connect(
                gw, source_ip="127.0.0.1", hostname="1.1.1.1", port=443,
                method="CONNECT", protocol="https", connection_id="p013-regression",
            )
        self.assertIsNone(upstream)
        self.assertEqual(decision["decision"], "DENY")
        self.assertEqual(cache.authorize_count, 1)
        self.assertEqual(cache.snapshot_count, 0)
        audit.assert_called_once()

    def test_missing_policy_authorize_api_denies_without_name_error_or_scan(self):
        cache = self.fake_cache(False)
        gw = self.SimpleNamespace(cache=cache)
        decision, cfg = self.GW._authorize_policy_only(
            gw, source_ip="127.0.0.1", hostname="1.1.1.1", port=443,
            method="CONNECT", protocol="https", candidate_ips=["1.1.1.1"],
        )
        self.assertEqual(decision["decision"], "DENY")
        self.assertEqual(decision["reason"], "CONTROL_PLANE_UNAVAILABLE")
        self.assertIn("authorize unavailable", decision["detail"])
        self.assertEqual(decision["authorized_candidates"], [])
        self.assertEqual(cache.snapshot_count, 0)
        self.assertEqual(cfg, {})


class DecisionCost(unittest.TestCase):
    """A burst of new connections cut off sessions that were already open.

    A connected session has to prove its authorization within a second. Each
    decision scanned the database twice while other requests committed, asked
    the database once per Network Object, and took the interpreter from the
    decisions beside it, so the proof came too late and the session was reset.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.addCleanup(os.environ.pop, "FRP_DEPLOY_TEST_ROOT", None)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = str(self.root)
        _seed_internet_allow(self.root)
        config = self.root / "egress.json"
        config.write_text(json.dumps({"control_plane_root": str(self.root)}))
        import frp_egress_runtime
        self.runtime = frp_egress_runtime
        self.cache = frp_egress_runtime.PolicyCache(config)
        self.addCleanup(self.cache._cp._close_cached_plane)

    def decide(self, admitted=False):
        return self.cache.authorize(source_ip="127.0.0.1", hostname="allowed.test", port=443, protocol="tcp",
                                    candidate_ips=["203.0.113.5"], admitted=admitted)["decision"]

    def commit(self):
        import sqlite3
        with contextlib.closing(sqlite3.connect(self.cache.plane.db_file, timeout=10)) as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS unrelated(x)")
            conn.execute("INSERT INTO unrelated VALUES(1)")
            conn.commit()

    def test_a_commit_during_a_decision_does_not_repeat_the_scan(self):
        import drlink_control_plane as control_plane
        real_open, real_scan, scans = self.cache._cp.open_isolated, control_plane.decision_integrity_check, []

        def commit_and_open(**kwargs):
            self.commit()
            return real_open(**kwargs)

        def scan(conn):
            scans.append(1)
            return real_scan(conn)

        with mock.patch.object(control_plane, "decision_integrity_check", scan), \
                mock.patch.object(self.cache._cp, "open_isolated", commit_and_open):
            self.commit()
            for _ in range(3):
                scans.clear()
                self.assertEqual(self.decide(), "ALLOW")
                self.assertEqual(len(scans), 1, "every change is still verified before the next decision")

    def test_the_number_of_network_objects_does_not_multiply_the_queries(self):
        import drlink_v24 as v24
        from drlink_control_plane import ControlPlane

        def queries():
            seen = []
            plane = ControlPlane(str(self.root), read_only=True)
            try:
                plane.conn.set_trace_callback(seen.append)
                result = plane.evaluate_internet_access("127.0.0.1", "allowed.test", 443, "tcp",
                                                        candidate_ips=["203.0.113.5"])
            finally:
                plane.close()
            return len(seen), result

        few, before = queries()
        plane = ControlPlane(str(self.root))
        try:
            with plane.batch():
                for i in range(60):
                    v24.set_network_object(plane, "net-%02d" % i, type="ip", value="198.51.100.%d" % i, oneshot=True)
                v24.set_network_object(plane, "same-host", type="ip", value="203.0.113.5", oneshot=True)
            plane.upsert_client("a" * 32, label="agent", hostname="agent", connected=True)
        finally:
            plane.close()
        many, after = queries()
        self.assertEqual(many, few)
        self.assertEqual(after["effective"], before["effective"])
        self.assertEqual(sorted(after["destination_matches"]), ["allowed-host", "same-host"])
        self.assertEqual(after["source_matches"], ["proxy-src"])

    def test_an_open_session_is_decided_before_new_connections(self):
        order, entered, go_on = [], threading.Event(), threading.Event()

        def decision(*args):
            admitted = args[-1]
            order.append("session" if admitted else "new")
            entered.set()
            go_on.wait(10)
            return {"decision": "ALLOW"}

        with mock.patch.object(self.cache, "_authorize", decision):
            threads = [threading.Thread(target=self.decide)]
            threads[0].start()
            self.assertTrue(entered.wait(5))
            line = self.cache._decisions
            for admitted in (False, False, False, True):
                waiting = len(line._first) + len(line._later)
                threads.append(threading.Thread(target=self.decide, args=(admitted,)))
                threads[-1].start()
                deadline = time.monotonic() + 5
                while len(line._first) + len(line._later) == waiting and time.monotonic() < deadline:
                    time.sleep(0.001)
            go_on.set()
            for thread in threads:
                thread.join(10)
        self.assertEqual(order, ["new", "session", "new", "new", "new"])


if __name__ == "__main__":
    unittest.main()

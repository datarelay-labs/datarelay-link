#!/usr/bin/env python3
"""Unit coverage for Access Control Pack helpers."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_acl():
    path = ROOT / "lib" / "frp_access_control.py"
    spec = importlib.util.spec_from_file_location("frp_access_control", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ACL = load_acl()


class AccessControlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.access_path = self.root / "access-control.json"
        self.log_path = self.root / "access-conn.jsonl"
        self.state = {"schema_version": ACL.ACCESS_SCHEMA_VERSION, "access_lists": {}, "service_access": {}}
        self.registry = {
            "schema_version": 2,
            "clients": {
                "machine-aaa": {
                    "label": "alpha",
                    "hostname": "alpha-host",
                    "services": {
                        "ssh": {"remote_port": 6001, "enabled": True},
                        "web": {"remote_port": 6002, "enabled": True},
                    },
                }
            },
            "reserved": [6001, 6002],
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_cidr_canonicalize_ipv4_ipv6(self):
        self.assertEqual(ACL.canonicalize_cidr("192.0.2.10"), "192.0.2.10/32")
        self.assertEqual(ACL.canonicalize_cidr("192.0.2.0/24"), "192.0.2.0/24")
        self.assertEqual(ACL.canonicalize_cidr("2001:db8::1"), "2001:db8::1/128")
        self.assertEqual(ACL.canonicalize_cidr("2001:db8::/64"), "2001:db8::/64")

    def test_invalid_cidr(self):
        with self.assertRaises(ACL.AccessError):
            ACL.canonicalize_cidr("not-an-ip")
        with self.assertRaises(ACL.AccessError):
            ACL.canonicalize_cidr("192.0.2.0/99")

    def test_public_allow(self):
        result = ACL.authorize(
            self.state,
            self.registry,
            client_id="machine-aaa",
            service_id="ssh",
            source_ip="198.51.100.9",
        )
        self.assertEqual(result["decision"], ACL.DECISION_ALLOW)
        self.assertEqual(result["reason"], ACL.REASON_PUBLIC)

    def test_missing_list_fail_closed(self):
        self.state.setdefault("service_access", {}).setdefault("machine-aaa", {})["ssh"] = {
            "access_mode": ACL.MODE_ALLOWLIST,
            "access_list_id": "acl_missing",
        }
        result = ACL.authorize(
            self.state,
            self.registry,
            client_id="machine-aaa",
            service_id="ssh",
            source_ip="203.0.113.5",
        )
        self.assertEqual(result["decision"], ACL.DECISION_DENY)
        self.assertEqual(result["reason"], ACL.REASON_ACCESS_LIST_MISSING)

    def test_conn_log_allow_deny_without_secrets(self):
        event = {
            "timestamp": ACL.utc_now_iso(),
            "client_id": "machine-aaa",
            "client_label": "alpha",
            "service_id": "ssh",
            "public_port": 6001,
            "source_ip": "198.51.100.1",
            "access_mode": ACL.MODE_PUBLIC,
            "decision": ACL.DECISION_ALLOW,
            "reason": ACL.REASON_PUBLIC,
            "token": "should-not-appear",
            "server_token": "nope",
        }
        ACL.emit_conn_log(event, path=self.log_path)
        deny = dict(event)
        deny["decision"] = ACL.DECISION_DENY
        deny["reason"] = ACL.REASON_SOURCE_NOT_ALLOWED
        ACL.emit_conn_log(deny, path=self.log_path)
        text = self.log_path.read_text(encoding="utf-8")
        self.assertIn('"decision":"ALLOW"', text)
        self.assertIn('"decision":"DENY"', text)
        self.assertNotIn("should-not-appear", text)
        self.assertNotIn("server_token", text)
        self.assertNotIn("nope", text)

    def test_proxy_name_collision_fail_closed(self):
        """AUDIT-009: colliding derived proxy names must not last-write-wins."""
        # Same hostname + same first 8 machine-id chars + same service id
        self.registry["clients"]["machineaabb01"] = {
            "label": "one",
            "hostname": "same-host",
            "services": {"ssh": {"remote_port": 6011, "enabled": True}},
        }
        self.registry["clients"]["machineaabb02"] = {
            "label": "two",
            "hostname": "same-host",
            "services": {"ssh": {"remote_port": 6012, "enabled": True}},
        }
        # Prefixes: machineaabb01[:8]=machinea, machineaabb02[:8]=machinea — collision
        with self.assertRaises(ACL.AccessError) as ctx:
            ACL.build_proxy_map(self.registry)
        self.assertIn("collision", str(ctx.exception).lower())

        # Unique names remain usable
        ok_reg = {
            "schema_version": 2,
            "clients": {
                "aaaaaaaa0001": {
                    "hostname": "host-a",
                    "services": {"ssh": {"remote_port": 6001, "enabled": True}},
                },
                "bbbbbbbb0002": {
                    "hostname": "host-b",
                    "services": {"ssh": {"remote_port": 6002, "enabled": True}},
                },
            },
        }
        mapping = ACL.build_proxy_map(ok_reg)
        self.assertEqual(len(mapping), 2)




class PolicyCacheFailClosedTests(unittest.TestCase):
    """PolicyCache must fail closed when SQLite control plane is unavailable."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = str(self.root)
        (self.root / "etc" / "drlink").mkdir(parents=True)
        (self.root / "var" / "lib" / "drlink").mkdir(parents=True)
        self.config_path = self.root / "etc" / "drlink" / "config.json"
        self.config_path.write_text(json.dumps({"deployment_mode": "direct"}) + "\n", encoding="utf-8")
        sys.path.insert(0, str(ROOT / "lib"))
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401
        import drlink_runtime_policy as RP
        self.RP = RP
        self.plane = ControlPlane(str(self.root))
        self.mid = "machineaaamachineaaamachineaaa0001"
        self.plane.set_object_type("office", "network")
        self.plane.set_object_value("office", "198.51.100.0/24")
        self.plane.upsert_client(self.mid, label="alpha", hostname="alpha-host",
                                 addresses=[{"address": "10.0.0.5", "active": True}])
        self.plane.set_published_service(
            self.mid, "ssh", service_type="ssh", target_mode="self",
            target_host="127.0.0.1", target_port=22, enabled=True, public_port=6001,
        )
        self.plane.set_rule("remote", "allow-office")
        self.plane.set_rule_source("remote", "allow-office", "office")
        self.plane.set_rule_destination("remote", "allow-office", "alpha")
        self.plane.set_rule_service("remote", "allow-office", "tcp", 22)
        self.plane.set_rule_action("remote", "allow-office", "allow")
        self.plane.set_rule_enabled("remote", "allow-office", True)
        import drlink_v24
        drlink_v24.ensure_policy_mode(self.plane, "remote", "whitelist", oneshot=True)
        self.plane.close()
        plugin_path = ROOT / "server" / "frp-access-plugin.py"
        spec = importlib.util.spec_from_file_location("frp_access_plugin_test", str(plugin_path))
        self.plugin = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.plugin)
        self.cache = self.plugin.PolicyCache(self.config_path)

    def tearDown(self):
        self.tmp.cleanup()

    def _authorize_via_cache(self, source_ip="198.51.100.9"):
        plane, load_error, _cfg = self.cache.snapshot()
        if load_error is not None or plane is None:
            return {
                "decision": self.RP.DECISION_DENY,
                "reason": self.RP.REASON_DB_UNAVAILABLE,
                "load_error": load_error,
            }
        proxy = self.RP.expected_proxy_name("alpha-host", self.mid, "ssh")
        return self.RP.authorize_remote(plane, proxy_name=proxy, source_ip=source_ip)

    def test_policy_cache_healthy_allowlist(self):
        plane, load_error, _cfg = self.cache.snapshot()
        self.assertIsNone(load_error)
        self.assertIsNotNone(plane)
        result = self._authorize_via_cache()
        self.assertEqual(result["decision"], self.RP.DECISION_ALLOW)
        self.assertIn("allow-office", json.dumps(result, default=str), "allowed by the rule, not for want of a policy")
        self.assertEqual(self._authorize_via_cache("203.0.113.9")["decision"], self.RP.DECISION_DENY)

    def test_missing_db_fail_closed(self):
        result = self._authorize_via_cache()
        self.assertEqual(result["decision"], self.RP.DECISION_ALLOW)
        db = self.root / "var" / "lib" / "drlink" / "drlink.db"
        db.unlink(missing_ok=True)
        for suffix in ("-wal", "-shm"):
            (self.root / "var" / "lib" / "drlink" / ("drlink.db" + suffix)).unlink(missing_ok=True)
        self.cache.reload(force=True)
        plane, load_error, _cfg = self.cache.snapshot()
        self.assertTrue(load_error or plane is None)
        denied = self._authorize_via_cache()
        self.assertEqual(denied["decision"], self.RP.DECISION_DENY)

    def test_healthz_503_when_policy_missing(self):
        from http.client import HTTPConnection
        from threading import Thread

        handler = self.plugin.make_handler(self.cache, "/access-auth")
        server = self.plugin.AccessServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            body = json.loads(resp.read().decode())
            self.assertTrue(body.get("ok"))
            self.assertEqual(body.get("authority"), "sqlite")
            conn.close()

            db = self.root / "var" / "lib" / "drlink" / "drlink.db"
            db.unlink(missing_ok=True)
            self.cache.reload(force=True)
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 503)
            body = json.loads(resp.read().decode())
            self.assertFalse(body.get("ok"))
            conn.close()

            payload = {
                "op": "NewUserConn",
                "content": {
                    "proxy_name": self.RP.expected_proxy_name("alpha-host", self.mid, "ssh"),
                    "remote_addr": "198.51.100.9:12345",
                },
            }
            raw = json.dumps(payload).encode()
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request(
                "POST",
                "/access-auth?op=NewUserConn",
                body=raw,
                headers={"Content-Type": "application/json", "Content-Length": str(len(raw))},
            )
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            out = json.loads(resp.read().decode())
            self.assertTrue(out.get("reject"))
            conn.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_concurrent_newuserconn_sqlite_isolation(self):
        """Parallel NewUserConn workers must not share one SQLite connection.

        The pre-fix plugin returned one cached ControlPlane from snapshot()
        and authorized after releasing the cache lock. Threaded workers then
        raised sqlite3.InterfaceError / IndexError and fail-closed rejects.
        """
        import io
        from concurrent.futures import ThreadPoolExecutor
        from contextlib import redirect_stderr
        from http.client import HTTPConnection
        from threading import Thread

        import drlink_v24 as v24
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401

        mode_plane = ControlPlane(str(self.root))
        try:
            v24.ensure_policy_mode(mode_plane, "remote", "whitelist", oneshot=True)
        finally:
            mode_plane.close()
        self.cache.reload(force=True)

        handler = self.plugin.make_handler(self.cache, "/access-auth")
        server = self.plugin.AccessServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        proxy = self.RP.expected_proxy_name("alpha-host", self.mid, "ssh")
        allow_addr = "198.51.100.9:%s"
        deny_addr = "203.0.113.9:%s"

        def one(index):
            allowed = index % 2 == 0
            remote = (allow_addr if allowed else deny_addr) % (10000 + index)
            payload = {
                "op": "NewUserConn",
                "content": {"proxy_name": proxy, "remote_addr": remote},
            }
            raw = json.dumps(payload).encode()
            last = b"no response"
            for _attempt in range(2):
                conn = HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    conn.request(
                        "POST",
                        "/access-auth?op=NewUserConn",
                        body=raw,
                        headers={"Content-Type": "application/json", "Content-Length": str(len(raw))},
                    )
                    resp = conn.getresponse()
                    body = resp.read()
                    return allowed, resp.status, body
                except Exception as exc:
                    last = repr(exc).encode()
                finally:
                    conn.close()
            return allowed, 0, last

        stderr = io.StringIO()
        try:
            with redirect_stderr(stderr):
                with ThreadPoolExecutor(max_workers=32) as pool:
                    results = list(pool.map(one, range(96)))
        finally:
            server.shutdown()
            server.server_close()

        log = stderr.getvalue()
        self.assertNotIn("InterfaceError", log)
        self.assertNotIn("bad parameter or other API misuse", log)
        self.assertNotIn("tuple index out of range", log)
        self.assertNotIn("NoneType", log)
        for allowed, status, body in results:
            self.assertEqual(status, 200, "%s\n%s" % (body, log))
            out = json.loads(body.decode())
            if allowed:
                self.assertFalse(out.get("reject"), out)
            else:
                self.assertTrue(out.get("reject"), out)
                reason = str(out.get("reject_reason") or "")
                self.assertNotIn("authorization unavailable", reason)
                self.assertNotIn("DB_UNAVAILABLE", reason)

    def test_production_access_server_busy_recovery_and_fd_bound(self):
        """The production server must reject overload, recover slots, and not leak FDs."""
        import io
        import threading
        from concurrent.futures import ThreadPoolExecutor
        from contextlib import redirect_stderr
        from http.client import HTTPConnection
        from unittest import mock

        self.assertIsNotNone(self.plugin.AccessServer)

        class BlockingCache:
            """The control DB does not answer until ``gate`` opens."""
            def __init__(self):
                self.gate, self.reading = threading.Event(), threading.Semaphore(0)

            def open_isolated(self):
                self.reading.release()
                self.gate.wait(20)
                return None, "fixture DB unavailable", {}

        # The production default is much larger (F-008: connection bursts must not be rejected; see
        # test-access-plugin-burst-capacity.py).
        bound = 32
        cache = BlockingCache()
        # One decision at a time: a second one would start beside the hanging one and empty the queue.
        deciders = mock.patch.object(self.plugin, "ACCESS_DB_MAX_CONCURRENT", 1)
        deciders.start()
        self.addCleanup(deciders.stop)
        handler = self.plugin.make_handler(cache, "/access-auth")
        small = type("SmallAccessServer", (self.plugin.AccessServer,), {"max_waiting": bound})
        server = small(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def ask(number):
            body = json.dumps({"op": "NewUserConn", "content": {
                "proxy_name": "p", "remote_addr": "198.51.100.%d:4000" % number}})
            conn = HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                conn.request("POST", "/access-auth?op=NewUserConn", body)
                return json.loads(conn.getresponse().read())
            finally:
                conn.close()

        def health():
            conn = HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                conn.request("GET", "/healthz")
                resp = conn.getresponse()
                return resp.status, json.loads(resp.read())
            finally:
                conn.close()

        fd_path = Path("/proc/self/fd")
        before_fds = len(list(fd_path.iterdir())) if fd_path.is_dir() else None
        try:
            with redirect_stderr(io.StringIO()), ThreadPoolExecutor(max_workers=bound + 10) as pool:
                first = pool.submit(ask, 0)
                self.assertTrue(cache.reading.acquire(timeout=5))
                held = [pool.submit(ask, number) for number in range(1, bound + 1)]
                deadline = time.monotonic() + 5
                while handler._queue.waiting < bound and time.monotonic() < deadline:
                    time.sleep(0.005)
                self.assertEqual(handler._queue.waiting, bound)
                started = time.monotonic()
                self.assertEqual(ask(200), {"reject": True, "reject_reason": "server busy", "unchange": True})
                self.assertLess(time.monotonic() - started, 2, "a full queue refuses at once")
                checks = [pool.submit(health) for _ in range(handler.HEALTH_CHECKS)]
                for _ in checks:
                    self.assertTrue(cache.reading.acquire(timeout=5))
                status, busy = health()
                self.assertEqual((status, busy.get("reject_reason")), (503, "server busy"))
                cache.gate.set()
                answers = [f.result() for f in [first, *held]]
                self.assertEqual({a["reject"] for a in answers}, {True}, "without a policy nobody is allowed")
                self.assertEqual({a["reject_reason"] for a in answers}, {"authorization unavailable"})
                self.assertEqual({f.result()[1].get("error") for f in checks}, {"fixture DB unavailable"})
                self.assertEqual(ask(201)["reject_reason"], "authorization unavailable", "and capacity is back")
        finally:
            cache.gate.set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

        after_fds = len(list(fd_path.iterdir())) if fd_path.is_dir() else None
        if before_fds is not None and after_fds is not None:
            self.assertLessEqual(after_fds, before_fds + 1, (before_fds, after_fds))

    def test_callback_exact_framing_and_current_policy(self):
        import threading
        from http.client import HTTPConnection
        import drlink_v24 as v24
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401
        mode_plane=ControlPlane(str(self.root))
        try:
            v24.ensure_policy_mode(mode_plane,"remote","whitelist",oneshot=True)
        finally:
            mode_plane.close()
        self.cache.reload(force=True)
        cls=type("AccessFixture",(self.plugin.AccessServer,),{"request_timeout":.25})
        server=cls(("127.0.0.1",0),self.plugin.make_handler(self.cache,"/access-auth"))
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True)
        thread.start()
        port=server.server_address[1]
        proxy=self.RP.expected_proxy_name("alpha-host",self.mid,"ssh")
        def callback(ip, body=None, headers=None):
            payload=json.dumps({"op":"NewUserConn","content":{"proxy_name":proxy,
                       "remote_addr":ip+":12345"}}).encode() if body is None else body
            c=HTTPConnection("127.0.0.1",port,timeout=3)
            try:
                c.request("POST","/access-auth?op=NewUserConn",payload,headers or {})
                reply=c.getresponse()
                return reply.status,json.loads(reply.read())
            finally:
                c.close()
        try:
            # Real listener and canonical SQLite authority, not a mock verdict.
            self.assertEqual(callback("198.51.100.9"),(200,{"reject":False,"unchange":True}))
            self.assertTrue(callback("203.0.113.9")[1]["reject"])
            self.assertTrue(callback("198.51.100.9",b"{bad")[1]["reject"])
            # A complete valid JSON prefix with a longer declared length
            # must fail closed, never be evaluated as an allowed callback.
            valid=json.dumps({"op":"NewUserConn","content":{"proxy_name":proxy,
                        "remote_addr":"198.51.100.9:12345"}}).encode()
            self.assertTrue(callback("198.51.100.9",valid,
                                      {"Content-Length":str(len(valid)+1)})[1]["reject"])
            self.assertTrue(callback("198.51.100.9",valid,
                                      {"Transfer-Encoding":"chunked","Content-Length":str(len(valid))})[1]["reject"])
            # New committed policy must be observed on the next request.
            update=ControlPlane(str(self.root))
            try:
                update.set_rule_enabled("remote","allow-office",False,confirm=True)
            finally:
                update.close()
            self.assertTrue(callback("198.51.100.9")[1]["reject"])
            # Each real authorization, including the changed-policy
            # denial, retains its existing audit correlation. Malformed
            # framing never reaches authorization.
            log_path=self.plugin.ACL.conn_log_path(self.cache.cfg)
            self.assertTrue(log_path.is_relative_to(self.root))
            deadline=time.monotonic()+5  # the answer goes out before its record is written
            while len(log_path.read_text().splitlines())<3 and time.monotonic()<deadline:
                time.sleep(0.02)
            events=[json.loads(line) for line in log_path.read_text().splitlines()]
            self.assertEqual([e["decision"] for e in events],
                [self.RP.DECISION_ALLOW,self.RP.DECISION_DENY,self.RP.DECISION_DENY])
            self.assertEqual([e["proxy_name"] for e in events],[proxy]*3)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)

    def test_newuserconn_integrity_scan_count(self):
        """Quantify the current full integrity-scan cost per NewUserConn request."""
        import io
        import threading
        from contextlib import redirect_stderr
        from http.client import HTTPConnection
        from unittest import mock

        import drlink_control_plane as control_plane
        import product_fixtures  # noqa: E402,F401
        import drlink_v24 as v24
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401

        mode_plane = ControlPlane(str(self.root))
        try:
            v24.ensure_policy_mode(mode_plane, "remote", "whitelist", oneshot=True)
        finally:
            mode_plane.close()
        self.cache.reload(force=True)

        handler = self.plugin.make_handler(self.cache, "/access-auth")
        server = self.plugin.AccessServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        proxy = self.RP.expected_proxy_name("alpha-host", self.mid, "ssh")
        raw = json.dumps({
            "op": "NewUserConn",
            "content": {"proxy_name": proxy, "remote_addr": "198.51.100.9:12345"},
        }).encode()
        original = control_plane.decision_integrity_check
        calls = []
        self.assertIsNone(
            self.cache._inner.plane,
            "production NewUserConn cache must not retain a long-lived SQLite connection",
        )
        force_integrity_failure = [False]

        def counted(conn):
            calls.append(id(conn))
            if force_integrity_failure[0]:
                raise RuntimeError("simulated integrity failure")
            return original(conn)

        try:
            with redirect_stderr(io.StringIO()):
                with mock.patch.object(control_plane, "decision_integrity_check", side_effect=counted):
                    for _ in range(6):
                        conn = HTTPConnection("127.0.0.1", port, timeout=5)
                        try:
                            conn.request(
                                "POST",
                                "/access-auth?op=NewUserConn",
                                body=raw,
                                headers={
                                    "Content-Type": "application/json",
                                    "Content-Length": str(len(raw)),
                                },
                            )
                            resp = conn.getresponse()
                            body = json.loads(resp.read().decode())
                            self.assertEqual(resp.status, 200)
                            self.assertFalse(body.get("reject"), body)
                        finally:
                            conn.close()
                    successful_calls = len(calls)
                    force_integrity_failure[0] = True
                    conn = HTTPConnection("127.0.0.1", port, timeout=5)
                    try:
                        conn.request(
                            "POST",
                            "/access-auth?op=NewUserConn",
                            body=raw,
                            headers={
                                "Content-Type": "application/json",
                                "Content-Length": str(len(raw)),
                            },
                        )
                        resp = conn.getresponse()
                        denied = json.loads(resp.read().decode())
                        self.assertEqual(resp.status, 200)
                        self.assertTrue(denied.get("reject"), denied)
                        self.assertEqual(denied.get("reject_reason"), self.RP.REASON_DB_UNAVAILABLE)
                    finally:
                        conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

        self.assertEqual(successful_calls, 6, "expected one integrity scan per successful request")
        self.assertEqual(len(calls), 7, "failed integrity scan must also fail closed per request")
        self.assertIsNone(
            self.cache._inner.plane,
            "request authorization must not recreate a long-lived cached SQLite connection",
        )

    def test_newuserconn_isolated_plane_readers_are_bounded_and_shared(self):
        """NewUserConn callbacks that arrive together must not be decided one by one."""
        import io
        import os
        import threading
        import time
        from concurrent.futures import ThreadPoolExecutor
        from contextlib import redirect_stderr
        from http.client import HTTPConnection
        from unittest import mock

        import drlink_v24 as v24
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401

        mode_plane = ControlPlane(str(self.root))
        try:
            v24.ensure_policy_mode(mode_plane, "remote", "whitelist", oneshot=True)
        finally:
            mode_plane.close()
        self.cache.reload(force=True)

        handler = self.plugin.make_handler(self.cache, "/access-auth")

        server = self.plugin.AccessServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        proxy = self.RP.expected_proxy_name("alpha-host", self.mid, "ssh")
        original = self.plugin.RP.authorize_remote
        lock = threading.Lock()
        active = 0
        peak = 0
        db_path = str(self.RP.db_path(str(self.root)))

        def db_fds():
            count = 0
            fd_root = Path("/proc/self/fd")
            if not fd_root.is_dir():
                return None
            for item in fd_root.iterdir():
                try:
                    if os.readlink(str(item)) == db_path:
                        count += 1
                except OSError:
                    pass
            return count

        def observed(*args, **kwargs):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            try:
                time.sleep(0.05)
                return original(*args, **kwargs)
            finally:
                with lock:
                    active -= 1

        def one(index):
            raw = json.dumps({
                "op": "NewUserConn",
                "content": {
                    "proxy_name": proxy,
                    "remote_addr": "198.51.100.9:%d" % (12000 + index),
                },
            }).encode()
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request(
                    "POST",
                    "/access-auth?op=NewUserConn",
                    body=raw,
                    headers={"Content-Type": "application/json", "Content-Length": str(len(raw))},
                )
                resp = conn.getresponse()
                body = json.loads(resp.read().decode())
                return resp.status, body
            finally:
                conn.close()

        before_fds = db_fds()
        started = time.monotonic()
        try:
            with redirect_stderr(io.StringIO()):
                with mock.patch.object(self.plugin.RP, "authorize_remote", side_effect=observed):
                    with ThreadPoolExecutor(max_workers=16) as pool:
                        results = list(pool.map(one, range(16)))
                    request_elapsed = time.monotonic() - started
                    parallel_peak = peak
                    started = time.monotonic()
                    results += [one(index) for index in range(16)]
                    serial_elapsed = time.monotonic() - started
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
        after_fds = db_fds()

        self.assertLessEqual(parallel_peak, self.plugin.ACCESS_DB_MAX_CONCURRENT)
        # Requests that wait together are decided together: the same requests, one after the other on the
        # same machine, are what the parallel ones must beat.
        self.assertGreaterEqual(request_elapsed, 0.09, request_elapsed)
        self.assertLess(request_elapsed, serial_elapsed, (request_elapsed, serial_elapsed))
        if before_fds is not None and after_fds is not None:
            self.assertLessEqual(after_fds, before_fds + 1, (before_fds, after_fds))
        for status, body in results:
            self.assertEqual(status, 200, body)
            self.assertFalse(body.get("reject"), body)



class AccessTtlBoundsTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


class AccessAuditFieldsTests(unittest.TestCase):
    def test_event_names_cover_documented_mutations(self):
        self.assertEqual(
            set(ACL.ACCESS_AUDIT_EVENTS),
            {
                "access.list.created",
                "access.list.updated",
                "access.list.deleted",
                "access.source.added",
                "access.source.updated",
                "access.source.removed",
                "access.service.assigned",
                "access.service.public",
            },
        )


if __name__ == "__main__":
    unittest.main()

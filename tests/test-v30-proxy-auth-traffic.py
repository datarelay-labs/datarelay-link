#!/usr/bin/env python3
"""Proxy User authentication with real sockets, real TLS and real HTTP clients.

Everything runs on loopback. The proxy port uses a certificate issued by a real
project CA, the origins are real HTTP and HTTPS servers, and only name resolution
and the upstream address are replaced, so no test traffic leaves the machine.
"""
from __future__ import annotations

import base64
import http.server
import importlib.util
import io
import json
import os
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_proxy_tls as PTLS
import drlink_proxy_users as PU
import drlink_v24 as v24
import frp_pki
from drlink_control_plane import ControlPlane

ALICE = "alice secret password"
BOB = "bob's other password"
BIG = os.urandom(1024) * 2048  # 2 MiB, larger than every relay buffer


class _OriginHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _reply(self, body: bytes):
        self.server.seen.append((self.command, self.path, dict(self.headers.items())))
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        name = self.path.split("?")[0].lstrip("/")
        target = self.server.files / name if self.server.files else None
        if name.startswith("repo.git/"):
            if not target.is_file():
                self.send_error(404)
                return
            self._reply(target.read_bytes())
            return
        self._reply(BIG if self.path == "/big" else b"origin-ok\n")

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        self._reply(b"got %d\n" % len(self.rfile.read(size)))

    def log_message(self, *_args):
        return


class _Origin(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

    def __init__(self, context=None):
        super().__init__(("127.0.0.1", 0), _OriginHandler)
        self.seen = []
        self.files = None
        if context is not None:
            self.socket = context.wrap_socket(self.socket, server_side=True)
        threading.Thread(target=self.serve_forever, daemon=True).start()


def basic(name: str, password: str) -> str:
    return "Basic " + base64.b64encode(
        ("%s:%s" % (name, password)).encode("utf-8")
    ).decode("ascii")


class RecordFraming(unittest.TestCase):
    """One inner TLS record never shares an outer record with the next one."""

    def cut(self, stream, step=None, last=True):
        framer, data, out = PTLS._RecordFramer(), bytearray(), []
        position = 0
        while position < len(stream) or data:
            if position < len(stream):
                size = step or len(stream)
                data += stream[position:position + size]
                position += size
            limit = framer.limit(data, position < len(stream) or not last)
            if limit:
                out.append(bytes(data[:limit]))
                framer.sent(limit)
                del data[:limit]
            elif position >= len(stream):
                break
        return out, bytes(data)

    @staticmethod
    def record(kind, body):
        return bytes([kind, 3, 3]) + len(body).to_bytes(2, "big") + body

    def test_records_are_separated_whatever_the_read_sizes(self):
        records = [self.record(23, b"a" * 200), self.record(23, b""), self.record(21, b"xy")]
        stream = PTLS.CONNECT_ESTABLISHED + b"".join(records)
        out, _rest = self.cut(stream)
        self.assertEqual(out, [PTLS.CONNECT_ESTABLISHED] + records)
        for step in (39, 40, 50, 97):
            out, _rest = self.cut(stream, step)
            self.assertEqual(b"".join(out), stream)
            edges, total = set(), 0
            for item in [PTLS.CONNECT_ESTABLISHED] + records:
                total += len(item)
                edges.add(total)
            sizes, total = set(), 0
            for piece in out:
                total += len(piece)
                sizes.add(total)
            self.assertTrue(edges <= sizes, step)

    def test_other_streams_are_unchanged(self):
        for stream in (
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\nbody",
            b"HTTP/1.1 200 OK\r\n\r\n" + b"\x17\x03\x03\x00\x01zzzz",
        ):
            self.assertEqual(self.cut(stream)[0], [stream])
        plain = PTLS.CONNECT_ESTABLISHED + b"not tls at all"
        self.assertEqual(self.cut(plain)[0], [PTLS.CONNECT_ESTABLISHED, b"not tls at all"])

    def test_a_tunnel_after_a_challenge_is_still_framed(self):
        records = [self.record(22, b"a" * 90), self.record(23, b"b" * 40)]
        stream = PTLS.CHALLENGE_KEPT_OPEN + PTLS.CONNECT_ESTABLISHED + b"".join(records)
        self.assertEqual(
            self.cut(stream)[0], [PTLS.CHALLENGE_KEPT_OPEN, PTLS.CONNECT_ESTABLISHED] + records
        )

    def test_a_partial_header_waits_only_while_more_can_come(self):
        stream = PTLS.CONNECT_ESTABLISHED + b"\x17\x03\x03"
        self.assertEqual(self.cut(stream, last=False), ([PTLS.CONNECT_ESTABLISHED], b"\x17\x03\x03"))
        self.assertEqual(self.cut(stream)[0], [PTLS.CONNECT_ESTABLISHED, b"\x17\x03\x03"])


@unittest.skipUnless(shutil.which("openssl"), "openssl is required")
class ProxyAuthTraffic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pki = tempfile.TemporaryDirectory(prefix="drlink-proxy-pki-")
        base = Path(cls.pki.name)
        frp_pki.ensure_pki(str(base / "pki"), "localhost")
        leaf = frp_pki.ensure_leaf(str(base / "pki"), str(base / "leaf"), "localhost")
        cls.ca = str(base / "pki" / "ca.crt")
        cls.cert, cls.key = leaf["server_crt"], leaf["server_key"]
        site = frp_pki.ensure_leaf(str(base / "pki"), str(base / "site"), "allowed.test")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(site["server_crt"], site["server_key"])
        cls.http_origin = _Origin()
        cls.https_origin = _Origin(context)
        with mock.patch.object(PU, "KDF_ITERATIONS", 1000):
            cls.verifiers = {"alice": PU.make_verifier(ALICE), "bob": PU.make_verifier(BOB)}

    @classmethod
    def tearDownClass(cls):
        for origin in (cls.http_origin, cls.https_origin):
            origin.shutdown()
            origin.server_close()
        cls.pki.cleanup()

    def setUp(self):
        for name in ("KDF_ITERATIONS", "KDF_MIN_ITERATIONS"):
            patcher = mock.patch.object(PU, name, 1000)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-proxy-traffic-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        env = mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": str(self.root)})
        env.start()
        self.addCleanup(env.stop)
        self.cfg_path = self.root / "etc/drlink/config.json"
        self.cfg_path.parent.mkdir(parents=True)
        self.log_path = self.root / "var/log/drlink/egress/connections.jsonl"
        self.log_path.parent.mkdir(parents=True)
        self.cfg_path.write_text(
            json.dumps(
                {
                    "egress_conn_log_file": "/var/log/drlink/egress/connections.jsonl",
                    "egress_listen_addr": "127.0.0.1",
                }
            ),
            encoding="utf-8",
        )
        self.plane = ControlPlane(str(self.root))
        self.addCleanup(lambda: self.plane.close())
        for name, kind, value in (
            ("local", "ip", "127.0.0.1"),
            ("elsewhere", "ip", "10.9.9.9"),
            ("site", "fqdn", "allowed.test"),
            ("open-site", "fqdn", "open.test"),
            ("vendor-net", "cidr", "185.199.108.0/22"),
        ):
            v24.set_network_object(self.plane, name, type=kind, value=value, oneshot=True)
        v24.set_service_object(self.plane, "https", type="tcp", port=443, oneshot=True)
        v24.set_service_object(self.plane, "http", type="tcp", port=80, oneshot=True)
        v24.set_service_group(self.plane, "web", members=["http", "https"], oneshot=True)
        for name, password in (("alice", ALICE), ("bob", BOB)):
            PU.create_proxy_user(self.plane, name, password)
        self.rule("guarded", "site", proxy_users="alice")
        self.resolved = []
        self.connected = []
        self.addresses = {
            "allowed.test": ["1.2.3.4"],
            "open.test": ["1.2.3.5"],
            "vendor.test": ["185.199.108.9"],
            "other.test": ["1.2.3.6"],
        }
        spec = importlib.util.spec_from_file_location(
            "frp_egress_gateway_auth", ROOT / "server" / "frp-egress-gateway.py"
        )
        self.GW = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.GW)
        self.start_gateway()

    def rule(self, name, destination, source="local", **kw):
        args = dict(
            mode="whitelist", source=source, destination=destination, service="web",
            enabled=True, oneshot=True, confirm=True,
        )
        args.update(kw)
        v24.set_access_rule(self.plane, "internet", name, **args)
        self.plane.compile_runtime()

    def start_gateway(self):
        def resolve(host):
            self.resolved.append(host)
            if host not in self.addresses:
                raise OSError("nxdomain")
            return self.addresses[host]

        def connect(ip, port, _host, timeout):
            self.connected.append((ip, port))
            origin = self.https_origin if port == 443 else self.http_origin
            return socket.create_connection(origin.server_address, timeout=timeout)

        self.state = self.GW.GatewayState(
            self.GW.PolicyCache(self.cfg_path),
            resolve_fn=resolve,
            connect_fn=connect,
            max_concurrent=64,
            per_source_limit=64,
        )
        self.plain = self.GW.ThreadedTCPServer(("127.0.0.1", 0), self.state)
        self.tls = self.GW.TlsProxyServer(
            ("127.0.0.1", 0),
            self.state,
            PTLS.server_context(self.cert, self.key),
            slots=self.plain._slot_sem,
        )
        for server in (self.plain, self.tls):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        self.plain_port = self.plain.server_address[1]
        self.tls_port = self.tls.server_address[1]

    # -- clients -----------------------------------------------------------

    def client_context(self):
        return ssl.create_default_context(cafile=self.ca)

    def open(self, secure=True):
        raw = socket.create_connection(
            ("127.0.0.1", self.tls_port if secure else self.plain_port), timeout=10
        )
        if not secure:
            return raw
        return self.client_context().wrap_socket(raw, server_hostname="localhost")

    def ask(self, request_line, *, host="ignored.test", auth=None, secure=True, headers=(),
            body=b"", raw_auth=()):
        # This client reads until the connection closes, so it asks for that.
        lines = [request_line, "Host: " + host, "Proxy-Connection: close"]
        if auth:
            lines.append("Proxy-Authorization: " + basic(*auth))
        lines.extend("Proxy-Authorization: " + value for value in raw_auth)
        lines.extend(headers)
        with self.open(secure) as sock:
            sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body)
            data = b""
            while True:
                try:
                    chunk = sock.recv(65536)
                except (ConnectionResetError, ssl.SSLError):
                    break
                if not chunk:
                    break
                data += chunk
        head, _sep, rest = data.partition(b"\r\n\r\n")
        return (int(head.split(b" ", 2)[1]) if head else 0), head.decode("latin-1"), rest

    def get(self, host="allowed.test", path="/", **kw):
        return self.ask("GET http://%s%s HTTP/1.1" % (host, path), host=host, **kw)

    def connect(self, host="allowed.test", **kw):
        return self.ask("CONNECT %s:443 HTTP/1.1" % host, **kw)

    def tunnel(self, host="allowed.test", auth=("alice", ALICE), secure=True):
        """Open CONNECT and a verified end-to-end TLS session inside it."""
        outer = self.open(secure)
        text = "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n" % (host, host)
        if auth:
            text += "Proxy-Authorization: %s\r\n" % basic(*auth)
        outer.sendall((text + "\r\n").encode("ascii"))
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = outer.recv(1)
            if not chunk:
                raise AssertionError("closed: %r" % head)
            head += chunk
        self.assertIn(b"200 Connection Established", head)
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        inner = self.client_context().wrap_bio(incoming, outgoing, server_hostname=host)

        def step(call, *args):
            while True:
                try:
                    result = call(*args)
                    if outgoing.pending:
                        outer.sendall(outgoing.read())
                    return result
                except ssl.SSLWantReadError:
                    if outgoing.pending:
                        outer.sendall(outgoing.read())
                    data = outer.recv(65536)
                    if not data:
                        raise ConnectionError("tunnel closed")
                    incoming.write(data)

        step(inner.do_handshake)
        return outer, inner, step

    def logs(self):
        try:
            return [json.loads(line) for line in self.log_path.read_text().splitlines()]
        except FileNotFoundError:
            return []

    # -- tests -------------------------------------------------------------

    def test_connect_with_valid_user_keeps_application_tls_end_to_end(self):
        outer, inner, step = self.tunnel()
        with outer:
            self.assertEqual(
                dict(x[0] for x in inner.getpeercert()["subject"]).get("commonName") is not None, True
            )
            step(inner.write, b"GET /big HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n")
            data = b""
            while len(data) < len(BIG):
                try:
                    chunk = step(inner.read, 65536)
                except (ssl.SSLZeroReturnError, ConnectionError):
                    break
                if not chunk:
                    break
                data += chunk
        self.assertTrue(data.endswith(BIG[-4096:]))
        allowed = [e for e in self.logs() if e["decision"] == "ALLOW"]
        self.assertEqual({e.get("proxy_user") for e in allowed}, {"alice"})

    def test_missing_or_wrong_credentials_get_407_and_cause_no_upstream_work(self):
        PU.set_proxy_user_status(self.plane, "bob", "disabled")
        self.plane.compile_runtime()
        cases = (
            {},
            {"auth": ("alice", "not the password")},
            {"auth": ("ghost", ALICE)},
            {"auth": ("bob", BOB)},
            {"raw_auth": ["Bearer abc"]},
            {"raw_auth": ["Basic !!!"]},
        )
        for kw in cases:
            for call in (self.connect, self.get):
                status, head, _body = call(**kw)
                self.assertEqual(status, 407, (kw, head))
                self.assertIn('Proxy-Authenticate: Basic realm="Data Relay Link"', head)
        self.assertEqual(self.resolved, [])
        self.assertEqual(self.connected, [])

    def talk(self, *requests):
        """Send requests on one TLS connection. Returns the status lines and whether it closed."""
        statuses = []
        with self.open() as tls:
            tls.settimeout(5)
            for request in requests:
                try:
                    tls.sendall(request)
                    data = b""
                    while b"\r\n\r\n" not in data:
                        chunk = tls.recv(4096)
                        if not chunk:
                            return statuses, True
                        data += chunk
                    head, body = data.split(b"\r\n\r\n", 1)
                    size = [line for line in head.lower().split(b"\r\n") if line.startswith(b"content-length:")]
                    while size and len(body) < int(size[0].split(b":")[1]):
                        body += tls.recv(4096)
                except OSError:
                    return statuses, True
                statuses.append(int(head.split()[1]))
            tls.settimeout(1.5)
            try:
                return statuses, tls.recv(1) == b""
            except TimeoutError:
                return statuses, False
            except OSError:
                return statuses, True

    def test_credentials_may_follow_a_challenge_on_the_same_connection_once(self):
        def connect(auth=None, extra="", version="1.1"):
            line = "Proxy-Authorization: %s\r\n" % basic(*auth) if auth else ""
            return ("CONNECT allowed.test:443 HTTP/%s\r\nHost: allowed.test:443\r\n%s%s\r\n"
                    % (version, line, extra)).encode()

        good, wrong = connect(("alice", ALICE)), connect(("alice", "wrong"))
        plain = b"GET http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\n\r\n"
        self.assertEqual(self.talk(connect()), ([407], False))
        self.assertEqual(self.talk(connect(), good), ([407, 200], False))
        self.assertEqual(self.talk(plain, good), ([407, 200], False))
        self.assertEqual(self.talk(connect(), connect(), good), ([407, 407], True))
        self.assertEqual(self.talk(connect(), wrong, good), ([407, 407], True))
        self.assertEqual(self.talk(wrong, good), ([407], True))
        self.assertEqual(self.talk(connect(version="1.0"), good), ([407], True))
        self.assertEqual(self.talk(connect(extra="Proxy-Connection: close\r\n"), good), ([407], True))
        body = b"POST http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\nContent-Length: 4\r\n\r\nbody"
        self.assertEqual(self.talk(body, good), ([407], True))

    def test_valid_user_does_not_open_other_sources_hosts_ports_or_rules(self):
        self.assertEqual(self.connect("other.test", auth=("alice", ALICE))[0], 403)
        self.assertEqual(
            self.ask("CONNECT allowed.test:8443 HTTP/1.1", auth=("alice", ALICE))[0], 403
        )
        self.assertEqual(self.connect(auth=("bob", BOB))[0], 403)
        self.rule("guarded", "site", source="elsewhere", proxy_users="alice")
        self.assertEqual(self.connect(auth=("alice", ALICE))[0], 403)
        self.assertEqual(self.connected, [])

    def test_plain_port_never_asks_for_or_accepts_a_password(self):
        for auth in (None, ("alice", ALICE), ("alice", "wrong password")):
            for call in (self.connect, self.get):
                status, head, body = call(auth=auth, secure=False)
                self.assertEqual(status, 403)
                self.assertNotIn("Proxy-Authenticate", head)
                self.assertIn(b"TLS proxy port", body)
        self.assertEqual(self.resolved, [])
        self.assertEqual({e["reason"] for e in self.logs()}, {"PROXY_AUTH_TLS_REQUIRED"})

    def test_source_only_rules_still_work_on_both_ports(self):
        self.rule("open", "open-site")
        for secure in (True, False):
            status, _head, body = self.get("open.test", secure=secure)
            self.assertEqual((status, body), (200, b"origin-ok\n"))

    def test_http_forwarding_strips_the_credential_and_preserves_bodies(self):
        self.http_origin.seen.clear()
        status, _head, body = self.get(auth=("alice", ALICE), headers=["X-Keep: 1"])
        self.assertEqual((status, body), (200, b"origin-ok\n"))
        status, _head, body = self.get(path="/big", auth=("alice", ALICE))
        self.assertEqual(status, 200)
        self.assertEqual(body, BIG)
        payload = os.urandom(400_000)
        status, _head, body = self.ask(
            "POST http://allowed.test/up HTTP/1.1",
            host="allowed.test",
            auth=("alice", ALICE),
            headers=["Content-Length: %d" % len(payload)],
            body=payload,
        )
        self.assertEqual((status, body), (200, b"got 400000\n"))
        for _command, _path, headers in self.http_origin.seen:
            names = {name.lower() for name in headers}
            self.assertFalse(names & {"proxy-authorization", "proxy-authenticate"})
        self.assertIn("x-keep", {name.lower() for name in self.http_origin.seen[0][2]})

    def test_duplicate_credentials_are_a_malformed_request(self):
        for call in (self.connect, self.get):
            status, _head, _body = call(
                raw_auth=[basic("alice", ALICE), basic("ghost", "whatever")]
            )
            self.assertEqual(status, 400)
        self.assertEqual(self.connected, [])

    def test_address_rule_covers_hostnames_over_http_and_connect(self):
        self.rule("vendor", "vendor-net", proxy_users="alice")
        for call in (self.connect, self.get):
            self.assertEqual(call("vendor.test")[0], 407)
        self.assertEqual(self.resolved, [])  # asked before DNS
        self.addresses["open.test"] = ["185.199.108.9"]
        self.rule("open", "open-site")
        for call in (self.connect, self.get):
            # The name alone is source-only, but its address needs a user.
            self.assertEqual(call("open.test")[0], 407)
            self.assertEqual(call("open.test", secure=False)[0], 403)
        self.assertEqual(self.connected, [])
        status, _head, body = self.get("open.test", auth=("alice", ALICE))
        self.assertEqual((status, body), (200, b"origin-ok\n"))

    def test_address_blacklist_covers_hostnames_over_http(self):
        v24.reset_access_policy(self.plane, "internet", confirm=True)
        self.rule("block", "vendor-net", mode="blacklist")
        for secure in (True, False):
            self.assertEqual(self.get("vendor.test", secure=secure)[0], 403)
            self.assertEqual(self.get("other.test", secure=secure)[0], 200)
        self.assertEqual({ip for ip, _port in self.connected}, {"1.2.3.6"})

    def test_account_failures_are_throttled_without_blocking_others(self):
        self.rule("guarded", "site", proxy_users="alice,bob")
        self.assertEqual(self.get(auth=("bob", BOB))[0], 200)
        for _ in range(5):
            self.assertEqual(self.get(auth=("alice", "not the password"))[0], 407)
        self.assertEqual(self.get(auth=("alice", ALICE))[0], 429)
        self.assertEqual(self.get(auth=("bob", BOB))[0], 200)

    def test_finished_tunnel_releases_its_slot_when_the_client_closes(self):
        outer, inner, step = self.tunnel()
        step(inner.write, b"GET / HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n")
        data = b""
        while b"origin-ok" not in data:
            data += step(inner.read, 65536)
        self.assertEqual(self.state._per_source, {"127.0.0.1": 1})
        outer.close()
        deadline = time.monotonic() + 5
        while self.state._per_source and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.state._per_source, {})

    def test_two_users_behind_one_address_are_told_apart(self):
        self.rule("guarded", "site", proxy_users="alice,bob")
        with ThreadPoolExecutor(max_workers=16) as pool:
            jobs = [
                pool.submit(self.get, auth=("alice", ALICE) if i % 2 else ("bob", BOB))
                for i in range(32)
            ]
            self.assertEqual([job.result()[0] for job in jobs], [200] * 32)
        connected = [e for e in self.logs() if e.get("outcome") == "CONNECTED"]
        users = [e.get("proxy_user") for e in connected]
        self.assertEqual((users.count("alice"), users.count("bob")), (16, 16))

    def test_password_change_and_revoke_apply_to_the_next_request(self):
        self.assertEqual(self.get(auth=("alice", ALICE))[0], 200)
        PU.set_proxy_user_password(self.plane, "alice", BOB)
        self.assertEqual(self.get(auth=("alice", ALICE))[0], 407)
        self.assertEqual(self.get(auth=("alice", BOB))[0], 200)
        PU.set_proxy_user_status(self.plane, "alice", "revoked", confirm=True)
        self.assertEqual(self.get(auth=("alice", BOB))[0], 407)

    def test_open_tunnel_ends_after_the_user_is_disabled(self):
        outer, inner, step = self.tunnel()
        with outer:
            PU.set_proxy_user_status(self.plane, "alice", "disabled")
            self.plane.compile_runtime()
            self.state.cache.reload(force=False)  # the service does this every 2 seconds
            outer.settimeout(15)
            started = time.monotonic()
            try:
                while outer.recv(65536):
                    pass
            except (OSError, ssl.SSLError):
                pass
            self.assertLess(time.monotonic() - started, 12)
        self.assertIn("POLICY_REVOKED", json.dumps(self.logs()))

    def test_unreadable_auth_state_denies(self):
        self.assertEqual(self.get(auth=("alice", ALICE))[0], 200)
        self.plane.conn.execute(
            "UPDATE proxy_users SET password_verifier='broken' WHERE name='alice'"
        )
        self.assertEqual(self.get(auth=("alice", ALICE))[0], 407)
        self.plane.conn.execute("DELETE FROM rule_proxy_users")
        self.assertEqual(self.get(auth=("bob", BOB))[0], 403)
        self.assertEqual(self.get()[0], 407)
        with mock.patch.object(PU, "load_account", side_effect=RuntimeError("boom")):
            err = io.StringIO()
            with redirect_stderr(err):
                self.assertEqual(self.get(auth=("alice", ALICE))[0], 403)

    def test_no_credential_reaches_logs_audit_or_live_state(self):
        self.get(auth=("alice", ALICE))
        self.connect(auth=("alice", "mistyped-password-1"))
        self.connect(auth=("password-typed-as-name", ALICE))
        text = ""
        for path in (self.root / "var/log").rglob("*"):
            if path.is_file():
                text += path.read_text(errors="replace")
        for path in (self.root / "run").rglob("*") if (self.root / "run").exists() else ():
            if path.is_file():
                text += path.read_text(errors="replace")
        self.assertIn("alice", text)
        for secret in (
            ALICE, "mistyped-password-1", "password-typed-as-name",
            basic("alice", ALICE).split()[1],
        ):
            self.assertNotIn(secret, text)

    def test_tls_port_rejects_plain_http_and_old_tls(self):
        with socket.create_connection(("127.0.0.1", self.tls_port), timeout=10) as raw:
            raw.sendall(b"CONNECT allowed.test:443 HTTP/1.1\r\n\r\n")
            try:
                reply = raw.recv(1024)
            except ConnectionResetError:
                reply = b""
            self.assertNotIn(b"HTTP/1.1", reply)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.maximum_version = ssl.TLSVersion.TLSv1_1
        with self.assertRaises((ssl.SSLError, OSError)):
            context.wrap_socket(socket.create_connection(("127.0.0.1", self.tls_port), timeout=10))
        self.assertEqual(self.get(auth=("alice", ALICE))[0], 200)

    def test_unfinished_handshake_releases_its_slot(self):
        with mock.patch.object(PTLS.accept_tls, "__kwdefaults__", {"timeout": 0.3}):
            held = [socket.create_connection(("127.0.0.1", self.tls_port)) for _ in range(5)]
            time.sleep(1.2)
            for sock in held:
                sock.close()
        self.assertEqual(self.state._per_source, {})
        self.assertEqual(self.get(auth=("alice", ALICE))[0], 200)

    def test_tls_port_opens_only_while_a_rule_needs_it(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        cfg = json.loads(self.cfg_path.read_text())
        cfg.update(egress_tls_listen_port=port, egress_tls_cert="/leaf.crt", egress_tls_key="/leaf.key")
        self.cfg_path.write_text(json.dumps(cfg))
        cache = self.GW.PolicyCache(self.cfg_path)
        state = self.GW.GatewayState(cache)
        tls = self.GW.TlsProxyPort(state, "127.0.0.1", self.plain._slot_sem)
        self.addCleanup(tls.stop)
        with redirect_stderr(io.StringIO()):
            tls.sync()
            self.assertEqual(tls.status()["state"], "error")  # no certificate yet
            shutil.copy(self.cert, self.root / "leaf.crt")
            shutil.copy(self.key, self.root / "leaf.key")
            tls.sync()
            self.assertEqual(tls.status()["state"], "listening")
            socket.create_connection(("127.0.0.1", port), timeout=5).close()
            self.rule("guarded", "site", proxy_users="none")
            tls.sync()
        self.assertEqual(tls.status()["state"], "off")
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=5)

    def clean_env(self, **extra):
        env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
        env.update(HOME=str(self.root), **extra)
        return env

    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_real_git_over_https_proxy(self):
        work, bare = self.root / "work", self.root / "repo.git"
        env = self.clean_env(
            GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com",
            GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1",
        )

        def git(*args, **kw):
            return subprocess.run(["git", *args], capture_output=True, text=True, env=env, timeout=60, **kw)

        for args in (
            ("init", "-q", str(work)),
            ("-C", str(work), "commit", "-q", "--allow-empty", "-m", "one"),
            ("clone", "-q", "--bare", str(work), str(bare)),
            ("-C", str(bare), "update-server-info"),
        ):
            done = git(*args)
            self.assertEqual(done.returncode, 0, done.stderr)
        self.https_origin.files = self.root
        self.addCleanup(setattr, self.https_origin, "files", None)

        def remote(userinfo):
            return git(
                "-c", "http.proxy=https://%slocalhost:%d" % (userinfo, self.tls_port),
                "-c", "http.proxySSLCAInfo=" + self.ca, "-c", "http.sslCAInfo=" + self.ca,
                "ls-remote", "https://allowed.test/repo.git",
            )

        good = remote("alice:%s@" % ALICE.replace(" ", "%20"))
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn("HEAD", good.stdout)
        self.assertNotEqual(remote("").returncode, 0)
        self.assertNotEqual(remote("alice:wrong@").returncode, 0)

    @unittest.skipUnless(Path("/usr/lib/apt/apt-helper").exists(), "apt is required")
    def test_real_apt_over_https_proxy(self):
        def fetch(url, userinfo):
            target = self.root / "download"
            target.unlink(missing_ok=True)
            proxy = "https://%slocalhost:%d/" % (userinfo, self.tls_port)
            done = subprocess.run(
                [
                    "/usr/lib/apt/apt-helper", "-o", "Acquire::http::Proxy=" + proxy,
                    "-o", "Acquire::https::Proxy=" + proxy, "-o", "Acquire::https::CaInfo=" + self.ca,
                    "-o", "Acquire::Retries=0", "download-file", url, str(target),
                ],
                capture_output=True, text=True, env=self.clean_env(), timeout=60,
            )
            return done, target.read_bytes() if target.exists() else b""

        user = "alice:%s@" % ALICE.replace(" ", "%20")
        for url in ("http://allowed.test/file", "https://allowed.test/file"):
            done, body = fetch(url, user)
            self.assertEqual((done.returncode, body), (0, b"origin-ok\n"), done.stdout + done.stderr)
            done, body = fetch(url, "")
            self.assertNotEqual(done.returncode, 0)
            self.assertEqual(body, b"")

    @unittest.skipUnless(shutil.which("curl"), "curl is required")
    def test_real_curl_over_https_proxy(self):
        features = subprocess.run(["curl", "-V"], capture_output=True, text=True).stdout
        if "HTTPS-proxy" not in features:
            self.skipTest("this curl has no HTTPS proxy support")

        def curl(url, *extra):
            env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
            return subprocess.run(
                [
                    "curl", "-sS", "--max-time", "20", "-w", "%{http_code} %{http_connect}",
                    "--proxy", "https://localhost:%d" % self.tls_port,
                    "--proxy-cacert", self.ca, "--cacert", self.ca, *extra, url,
                ],
                capture_output=True, text=True, env=env,
            )

        good = ["--proxy-user", "alice:" + ALICE]
        for url in ("http://allowed.test/", "https://allowed.test/"):
            done = curl(url, *good)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertTrue(done.stdout.startswith("origin-ok\n200"), done.stdout)
        # The way git signs in: without credentials first, then with them.
        for url in ("http://allowed.test/", "https://allowed.test/"):
            done = curl(url, "--proxy-anyauth", *good)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertTrue(done.stdout.startswith("origin-ok\n200"), done.stdout)
        self.assertTrue(curl("http://allowed.test/").stdout.endswith("407 000"))
        self.assertTrue(curl("https://allowed.test/").stdout.endswith("000 407"))
        self.assertTrue(curl("https://other.test/", *good).stdout.endswith("000 403"))


if __name__ == "__main__":
    unittest.main()

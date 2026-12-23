#!/usr/bin/env python3
"""The network-facing console process has no authority of its own."""
from __future__ import annotations

import ast
import configparser
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_console_frontend as frontend
import drlink_web_service as web
from drlink_web_auth import LOGIN_MAX_FAILURES, WebAuthService, totp_code


class ConsoleSplitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="drlink-split-")
        self.root = self.temp.name
        self.env = mock.patch.dict(os.environ, {"DRLINK_WEB_QUIET": "1", "DRLINK_SKIP_ACTIVATION": "1"})
        self.env.start()
        Path(self.root, "etc/drlink").mkdir(parents=True)
        Path(self.root, "etc/drlink/config.json").write_text('{"role":"server"}\n')
        Path(self.root, "etc/drlink/version").write_text("PROJECT_VERSION=3.0.0\n")
        auth = WebAuthService(self.root)
        material = auth.prepare_mfa_material("admin")
        now = datetime.now(timezone.utc)
        code, _ = totp_code(material["totp_secret"], at=now)
        auth.create_first_admin(
            username="admin", password="ValidPass1", totp_secret=material["totp_secret"],
            recovery_codes=material["recovery_codes"], totp_value=code, now=now)
        auth.close()
        self.recovery = material["recovery_codes"]
        self.socket_path = os.path.join(self.root, "core.sock")
        self.running = []

    def tearDown(self):
        for server, thread in reversed(self.running):
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()
        self.env.stop()
        self.temp.cleanup()

    def serve(self, server):
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.running.append((server, thread))
        return server

    def core(self, *, uids=None, proxies=()):
        app = web.WebApplication(self.root, static_root=str(ROOT / "web/dist"), trusted_proxy_cidrs=proxies)
        return self.serve(web.ConsoleCoreServer(
            app, allowed_uids=uids if uids is not None else {os.getuid()}, path=self.socket_path))

    def front(self, **kwargs):
        return self.serve(frontend.create_frontend(port=0, core_socket=self.socket_path, **kwargs))

    def request(self, server, method, path, body=None, headers=None, context=None):
        kind = http.client.HTTPSConnection if context else http.client.HTTPConnection
        conn = kind("127.0.0.1", server.server_port, timeout=10, **({"context": context} if context else {}))
        data = None if body is None else json.dumps(body)
        conn.request(method, path, body=data, headers=dict(headers or {}, **({"Content-Type": "application/json"} if data else {})))
        reply = conn.getresponse()
        raw = reply.read()
        conn.close()
        return reply.status, dict((k.lower(), v) for k, v in reply.getheaders()), raw

    def raw(self, server, data: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", server.server_port), timeout=10) as conn:
            conn.sendall(data)
            conn.shutdown(socket.SHUT_WR)
            out = b""
            while True:
                part = conn.recv(65536)
                if not part:
                    return out
                out += part

    def login(self, server, index=0, password="ValidPass1", **kwargs):
        return self.request(server, "POST", "/api/v1/auth/login", {
            "username": "admin", "password": password, "recovery_code": self.recovery[index]}, **kwargs)

    # -- behaviour through both processes --------------------------------

    def test_console_works_end_to_end(self):
        self.core()
        server = self.front()
        status, headers, body = self.request(server, "GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"foundation.css", body)
        self.assertIn("default-src 'self'", headers["content-security-policy"])
        self.assertEqual(self.request(server, "GET", "/api/v1/summary")[0], 401)
        status, headers, body = self.login(server)
        self.assertEqual(status, 200, body)
        self.assertIn("HttpOnly", headers["set-cookie"])
        self.assertNotIn("Secure", headers["set-cookie"])
        cookie = {"Cookie": headers["set-cookie"].split(";", 1)[0]}
        status, _, body = self.request(server, "GET", "/api/v1/session", headers=cookie)
        self.assertEqual(status, 200, body)
        # The CSRF check still belongs to Core and still sees the header.
        self.assertEqual(self.request(server, "POST", "/api/v1/auth/logout", {}, headers=cookie)[0], 403)
        cookie["X-CSRF-Token"] = json.loads(body)["csrf_token"]
        self.assertEqual(self.request(server, "POST", "/api/v1/auth/logout", {}, headers=cookie)[0], 200)

    def test_tls_marks_the_cookie_secure_and_a_silent_client_blocks_nobody(self):
        cert, key = os.path.join(self.root, "c.pem"), os.path.join(self.root, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost"],
                       check=True, stderr=subprocess.DEVNULL)
        self.core()
        server = self.front(tls_cert=cert, tls_key=key)
        silent = socket.create_connection(("127.0.0.1", server.server_port))
        try:
            context = ssl.create_default_context(cafile=cert)
            context.check_hostname = False
            started = time.monotonic()
            status, headers, body = self.login(server, context=context)
            self.assertEqual(status, 200, body)
            self.assertIn("Secure", headers["set-cookie"])
            self.assertLess(time.monotonic() - started, frontend.HANDSHAKE_SECONDS / 2)
        finally:
            silent.close()

    def test_core_unavailable_is_reported_and_recovers(self):
        server = self.front()
        status, _, body = self.request(server, "GET", "/healthz")
        self.assertEqual(status, 503)
        self.assertIn(b"not available", body)
        self.core()
        self.assertEqual(self.request(server, "GET", "/healthz")[0], 200)

    def test_a_lost_reply_to_a_change_is_unknown(self):
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(self.socket_path)
        listener.listen(4)

        def drop():
            for _ in range(2):
                conn, _ = listener.accept()
                conn.recv(65536)
                conn.close()
        thread = threading.Thread(target=drop, daemon=True)
        thread.start()
        server = self.front()
        status, _, body = self.request(server, "POST", "/api/v1/auth/logout", {})
        self.assertEqual(status, 502)
        self.assertIn(b"UNKNOWN", body)
        status, _, body = self.request(server, "GET", "/healthz")
        self.assertEqual(status, 502)
        self.assertNotIn(b"UNKNOWN", body)
        listener.close()

    # -- the boundary ----------------------------------------------------

    def test_clients_cannot_state_their_own_address(self):
        self.core()
        server = self.front()
        for name in (frontend.PEER_HEADER, frontend.TLS_HEADER.lower()):
            self.assertEqual(self.request(server, "GET", "/healthz", headers={name: "1"})[0], 400)

    def test_ambiguous_framing_is_refused(self):
        self.core()
        server = self.front()
        head = b"POST /api/v1/auth/login HTTP/1.1\r\nHost: x\r\n"
        cases = {
            "chunked": head + b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "two lengths": head + b"Content-Length: 2\r\nContent-Length: 40\r\n\r\n{}",
            "signed length": head + b"Content-Length: +2\r\n\r\n{}",
            "two cookies": b"GET /healthz HTTP/1.1\r\nHost: x\r\nCookie: a=1\r\nCookie: a=2\r\n\r\n",
            "absolute target": b"GET http://other/healthz HTTP/1.1\r\nHost: x\r\n\r\n",
        }
        for name, data in cases.items():
            with self.subTest(name):
                self.assertTrue(self.raw(server, data).startswith(b"HTTP/1.1 400 "))
        self.assertTrue(self.raw(server, head + b"Content-Length: 65537\r\n\r\n").startswith(b"HTTP/1.1 413 "))

    def test_core_refuses_other_accounts(self):
        self.core(uids={os.getuid() + 1})
        self.assertIn(self.request(self.front(), "GET", "/healthz")[0], (502, 503))

    def test_core_requires_the_frontend_context(self):
        self.core()
        for headers in (b"", b"X-Drlink-Console-Peer: 127.0.0.1\r\n",
                        b"X-Drlink-Console-Peer: nonsense\r\nX-Drlink-Console-Tls: 0\r\n",
                        b"X-Drlink-Console-Peer: 127.0.0.1\r\nX-Drlink-Console-Peer: 10.0.0.1\r\nX-Drlink-Console-Tls: 0\r\n",
                        b"X-Drlink-Console-Peer: 127.0.0.1\r\nX-Drlink-Console-Tls: yes\r\n"):
            with self.subTest(headers), socket.socket(socket.AF_UNIX) as conn:
                conn.settimeout(10)
                conn.connect(self.socket_path)
                conn.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" + headers + b"\r\n")
                self.assertTrue(conn.recv(65536).startswith(b"HTTP/1.1 400 "))

    def test_core_socket_is_private(self):
        self.core()
        self.assertEqual(os.stat(self.socket_path).st_mode & 0o777, 0o600)

    def test_one_client_cannot_lock_out_others_behind_the_proxy(self):
        self.core(proxies=("127.0.0.1/32",))
        server = self.front()
        attacker, colleague = {"X-Forwarded-For": "198.51.100.66"}, {"X-Forwarded-For": "198.51.100.7"}
        for _ in range(LOGIN_MAX_FAILURES):
            self.assertEqual(self.login(server, password="Wrong1234", headers=attacker)[0], 401)
        self.assertEqual(self.login(server, headers=attacker)[0], 401, "attacker must stay limited")
        self.assertEqual(self.login(server, index=1, headers=colleague)[0], 200)

    def test_untrusted_forwarded_address_does_not_evade_the_limit(self):
        self.core()
        server = self.front()
        for n in range(LOGIN_MAX_FAILURES):
            self.login(server, password="Wrong1234", headers={"X-Forwarded-For": "198.51.100.%d" % n})
        self.assertEqual(self.login(server, headers={"X-Forwarded-For": "198.51.100.200"})[0], 401)

    # -- packaging contracts ---------------------------------------------

    def test_frontend_imports_no_core(self):
        for name in ("lib/drlink_console_frontend.py", "server/drlink-web.py"):
            modules = set()
            for node in ast.walk(ast.parse((ROOT / name).read_text())):
                if isinstance(node, ast.ImportFrom):
                    modules.add(node.module)
                elif isinstance(node, ast.Import):
                    modules.update(alias.name for alias in node.names)
            self.assertFalse({m for m in modules if m.startswith(("drlink", "frp"))} - {"drlink_console_frontend"})

    def test_frontend_refuses_root_and_remote_plain_http(self):
        with mock.patch.object(frontend.os, "geteuid", return_value=0), mock.patch("sys.stderr"):
            self.assertEqual(frontend.main([]), 2)
        self.assertIn("TLS", frontend.bind_error("0.0.0.0", None, None))
        self.assertIsNone(frontend.bind_error("::1", None, None))

    def unit(self, name):
        parser = configparser.RawConfigParser(strict=False)
        parser.optionxform = str
        parser.read(ROOT / "server" / name)
        return parser

    def test_units_keep_the_boundary(self):
        front, core = self.unit("drlink-web.service"), self.unit("drlink-console-core.service")
        sock = self.unit("drlink-console-core.socket")
        self.assertEqual(front["Service"]["User"], "drlink-console")
        self.assertEqual(front["Service"]["InaccessiblePaths"], "/var/lib/drlink")
        self.assertEqual(front["Service"]["CapabilityBoundingSet"], "")
        self.assertNotIn("ReadWritePaths", front["Service"])
        self.assertEqual((sock["Socket"]["SocketGroup"], sock["Socket"]["SocketMode"]), ("drlink-console", "0660"))
        self.assertEqual(sock["Socket"]["ListenStream"], frontend.DEFAULT_CORE_SOCKET)
        # Stopping the one documented service stops every console process.
        for unit in (core, sock):
            self.assertEqual(unit["Unit"]["PartOf"], "drlink-web.service")
        self.assertNotIn("--listen", core["Service"]["ExecStart"])


if __name__ == "__main__":
    unittest.main()

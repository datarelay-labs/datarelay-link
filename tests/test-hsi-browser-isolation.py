#!/usr/bin/env python3
"""HSI-3 real Chromium check for independent HTTPS service cookie sessions.

The disposable apps share a loopback HTTPS listener and cookie name. Browser
host-resolver rules provide two service FQDNs; no DNS, hosts file, nginx
service, or product configuration is changed. Cookie values stay in memory.
"""
from __future__ import annotations

import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
import uuid
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


ALPHA = "alpha.hsi.test"
BETA = "beta.hsi.test"
MARKERS = (
    "HSI_BROWSER_SESSION_ISOLATION=PASS",
    "concurrent_login=true",
    "refresh_stable=true",
    "logout_isolated=true",
    "cookie_values_logged=false",
)


def _chromium() -> str | None:
    configured = os.environ.get("CHROMIUM_BIN")
    candidates = [
        Path(configured) if configured else None,
        Path("/home/aella/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome"),
        Path("/home/aella/.cache/ms-playwright/chromium-1194/chrome-linux/chrome"),
    ]
    for candidate in candidates:
        if candidate is not None and candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which("chromium") or shutil.which("chromium-browser")


def self_signed(tmp, cn="alpha.hsi.test"):
    cert = Path(tmp, "loopback.pem")
    key = Path(tmp, "loopback.key")
    openssl = shutil.which("openssl")
    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=" + cn, "-addext", "subjectAltName=DNS:%s,DNS:%s" % (ALPHA, BETA),
            "-keyout", str(key), "-out", str(cert),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


def tls_listener(server, cert, key, lazy_handshake=True):
    """Wrap a ThreadingHTTPServer socket in TLS.

    With the default eager handshake, ``accept()`` runs the TLS handshake in the
    single serve_forever thread, so one idle connection (Chromium opens
    speculative preconnects) stalls every other client. The lazy handshake
    moves it into the per-request thread.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server.socket = context.wrap_socket(
        server.socket, server_side=True, do_handshake_on_connect=not lazy_handshake
    )


class TlsListenerIdleConnection(unittest.TestCase):
    def _probe(self, lazy):
        import socket

        class Quiet(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        with tempfile.TemporaryDirectory(prefix="drlink-hsi-tls-") as tmp:
            cert, key = self_signed(tmp)
            tls_listener(server, cert, key, lazy_handshake=lazy)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            idle = socket.create_connection(("127.0.0.1", server.server_port))
            try:
                client = ssl.create_default_context()
                client.check_hostname = False
                client.verify_mode = ssl.CERT_NONE
                try:
                    with socket.create_connection(("127.0.0.1", server.server_port), timeout=4) as raw:
                        with client.wrap_socket(raw, server_hostname=ALPHA) as tls:
                            tls.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
                            return b"200" in tls.recv(64)
                except OSError:
                    return False
            finally:
                idle.close()
                server.shutdown()
                thread.join(timeout=5)
                server.server_close()

    def test_eager_handshake_is_stalled_by_an_idle_connection(self):
        self.assertFalse(self._probe(lazy=False))

    def test_lazy_handshake_serves_clients_despite_an_idle_connection(self):
        self.assertTrue(self._probe(lazy=True))


class HsiBrowserIsolation(unittest.TestCase):
    def test_two_https_hosts_keep_same_named_sessions_independent(self):
        chrome = _chromium()
        if not chrome:
            self.skipTest("Chromium unavailable: set CHROMIUM_BIN or install Chromium")
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("OpenSSL unavailable: required to make a loopback-only test certificate")

        sessions: dict[str, str] = {}
        allowed_hosts: set[str] = set()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _format, *_args):
                # Never put request headers or cookie values in test logs.
                return

            def _write(self, status: int, body: bytes, content_type: str, extra=()):
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Cache-Control", "no-store")
                origin = self.headers.get("Origin")
                if origin == "https://%s:%d" % (ALPHA, server.server_port):
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                    self.send_header("Vary", "Origin")
                for key, value in extra:
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _host(self):
                return (self.headers.get("Host") or "").split(":", 1)[0].lower()

            def _cookie_session(self):
                cookie = SimpleCookie()
                cookie.load(self.headers.get("Cookie", ""))
                morsel = cookie.get("session")
                return morsel.value if morsel else ""

            def do_GET(self):
                host = self._host()
                if host not in allowed_hosts:
                    self._write(421, b"misdirected request", "text/plain")
                    return
                path = urlsplit(self.path).path
                if path == "/login":
                    token = str(uuid.uuid4())
                    sessions[host] = token
                    self._write(
                        200,
                        ("{\"authenticated\":true,\"session\":\"%s\"}" % token).encode(),
                        "application/json",
                        (("Set-Cookie", "session=%s; Path=/; Secure; HttpOnly; SameSite=Lax" % token),),
                    )
                    return
                if path == "/session":
                    token = self._cookie_session()
                    authenticated = bool(token and token == sessions.get(host))
                    self._write(
                        200,
                        ("{\"authenticated\":%s,\"session\":\"%s\"}" % (
                            "true" if authenticated else "false", token if authenticated else ""
                        )).encode(),
                        "application/json",
                    )
                    return
                if path == "/logout":
                    sessions.pop(host, None)
                    self._write(
                        200,
                        b"{\"logged_out\":true}",
                        "application/json",
                        (("Set-Cookie", "session=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax"),),
                    )
                    return
                if path == "/driver" and host == ALPHA:
                    html = r"""<!doctype html><meta charset="utf-8"><body>HSI browser test running
<script>
(async () => {
  const a = 'https://alpha.hsi.test:' + location.port;
  const b = 'https://beta.hsi.test:' + location.port;
  const get = async (url) => {
    const r = await fetch(url, {credentials: 'include', cache: 'no-store'});
    if (!r.ok) throw new Error('fixture request failed: ' + r.status);
    return r.json();
  };
  const [loginA, loginB] = await Promise.all([get(a + '/login'), get(b + '/login')]);
  const simultaneous = loginA.authenticated && loginB.authenticated && loginA.session !== loginB.session;
  let refreshStable = true;
  for (let i = 0; i < 3; i++) {
    const [stateA, stateB] = await Promise.all([get(a + '/session'), get(b + '/session')]);
    refreshStable = refreshStable && stateA.authenticated && stateB.authenticated &&
      stateA.session === loginA.session && stateB.session === loginB.session;
  }
  await get(a + '/logout');
  const [afterA, afterB] = await Promise.all([get(a + '/session'), get(b + '/session')]);
  const logoutIsolated = !afterA.authenticated && afterB.authenticated &&
    afterB.session === loginB.session;
  document.body.textContent = [
    'HSI_BROWSER_SESSION_ISOLATION=' + (simultaneous && refreshStable && logoutIsolated ? 'PASS' : 'FAIL'),
    'concurrent_login=' + simultaneous,
    'refresh_stable=' + refreshStable,
    'logout_isolated=' + logoutIsolated,
    'cookie_values_logged=false'
  ].join(';');
})().catch(() => {
  document.body.textContent = 'HSI_BROWSER_SESSION_ISOLATION=FAIL; fixture_error=redacted';
});
</script></body>"""
                    self._write(200, html.encode(), "text/html; charset=utf-8")
                    return
                self._write(404, b"not found", "text/plain")

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_port
        allowed_hosts.update((ALPHA, BETA))
        with tempfile.TemporaryDirectory(prefix="drlink-hsi-chromium-") as tmp:
            cert = Path(tmp, "loopback.pem")
            key = Path(tmp, "loopback.key")
            subprocess.run(
                [
                    openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=alpha.hsi.test", "-addext",
                    "subjectAltName=DNS:alpha.hsi.test,DNS:beta.hsi.test",
                    "-keyout", str(key), "-out", str(cert),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            tls_listener(server, cert, key)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                result = subprocess.run(
                    [
                        chrome,
                        "--headless=new",
                        "--no-sandbox",
                        "--disable-dev-shm-usage",
                        "--disable-gpu",
                        "--disable-background-networking",
                        "--no-first-run",
                        "--ignore-certificate-errors",
                        "--host-resolver-rules=MAP %s 127.0.0.1,MAP %s 127.0.0.1" % (ALPHA, BETA),
                        "--user-data-dir=" + str(Path(tmp, "profile")),
                        "--virtual-time-budget=8000",
                        "--dump-dom",
                        "https://%s:%d/driver" % (ALPHA, port),
                    ],
                    text=True,
                    capture_output=True,
                    # 8 s of virtual time finishes in ~3 s locally, but loaded CI runners
                    # hung past 30 s twice (N-005); a hang still fails, just later.
                    timeout=120,
                    check=False,
                )
            finally:
                server.shutdown()
                thread.join(timeout=2)
                server.server_close()

        if result.returncode:
            self.fail("Chromium exited %d; stdout/stderr omitted to protect session data" % result.returncode)
        self.assertTrue(
            all(marker in result.stdout for marker in MARKERS),
            "Chromium did not emit all redacted HSI isolation markers",
        )
        self.assertNotIn("session=", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)

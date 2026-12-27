#!/usr/bin/env python3
"""HSI-3 real Chromium check for independent HTTPS service cookie sessions.

Two disposable apps with the same cookie name stand behind the frontend of the product: the nginx
configuration that frp_frontend renders for two HTTPS names on its one public port. Each app answers
only for its own name. Browser host-resolver rules provide the two service FQDNs; no DNS, hosts file
or installed nginx service is changed. Cookie values stay in memory. The relay behind which web
services of Agents stand is checked for the same in tests/test-web-relay-dataplane.py.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import frp_frontend  # noqa: E402
import frp_pki  # noqa: E402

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


def _nginx() -> str | None:
    for candidate in (os.environ.get("FRP_NGINX_BIN"), "/usr/sbin/nginx", shutil.which("nginx")):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    return None


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def product_frontend(base: Path, port: int, apps: dict[str, int]) -> Path:
    """The configuration of the product for these HTTPS names on one public port."""
    control = "control.hsi.test"
    pki = frp_pki.ensure_pki(str(base / "etc/drlink/pki"), control)
    entries = []
    for name, backend in apps.items():
        own = frp_pki.ensure_pki(str(base / name), name)
        entries.append({"hostname": name, "certificate": own["server_crt"],
                        "private_key": own["server_key"], "backend_port": backend})
    manifest = base / frp_frontend.EXTERNAL_VHOST_REL
    manifest.write_text(json.dumps({"schema_version": 1, "vhosts": entries}))
    manifest.chmod(0o600)
    temp = base / "var/lib/drlink/nginx"
    for name in ("body", "proxy", "fastcgi", "uwsgi", "scgi"):
        (temp / name).mkdir(parents=True)
    (base / "run/drlink/frontend").mkdir(parents=True)
    config = base / "etc/drlink/frontend.conf"
    config.write_text(frp_frontend.render_nginx_conf(
        public_host=control, frontend_port=port, allocator_listen_port=6099, control_listen_port=7000,
        ca_cert=pki["ca_crt"], server_cert=pki["server_crt"], server_key=pki["server_key"],
        pid_path=str(base / "run/drlink/frontend/nginx.pid"), temp_root=str(temp), external_root=base))
    return config


class HsiBrowserIsolation(unittest.TestCase):
    def test_two_https_hosts_keep_same_named_sessions_independent(self):
        chrome = _chromium()
        if not chrome:
            self.skipTest("Chromium unavailable: set CHROMIUM_BIN or install Chromium")
        nginx = _nginx()
        if not nginx:
            self.skipTest("nginx unavailable: the frontend of the product needs it")

        sessions: dict[str, str] = {}
        port = _free_port()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _format, *_args):
                # Never put request headers or cookie values in test logs.
                return

            def _write(self, status: int, body: bytes, content_type: str, extra=()):
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Cache-Control", "no-store")
                origin = self.headers.get("Origin")
                if origin == "https://%s:%d" % (ALPHA, port):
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
                if host != self.server.own_host:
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

        servers = {}
        for name in (ALPHA, BETA):
            servers[name] = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            servers[name].own_host = name
            threading.Thread(target=servers[name].serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory(prefix="drlink-hsi-chromium-") as tmp:
            config = product_frontend(Path(tmp), port, {name: server.server_port for name, server in servers.items()})
            frontend = subprocess.Popen([nginx, "-c", str(config)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 20
                while True:
                    self.assertIsNone(frontend.poll(), "the frontend ended")
                    try:
                        socket.create_connection(("127.0.0.1", port), timeout=1).close()
                        break
                    except OSError:
                        self.assertLess(time.monotonic(), deadline, "the frontend does not answer")
                        time.sleep(0.05)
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
                frontend.terminate()
                frontend.wait(timeout=10)
                for server in servers.values():
                    server.shutdown()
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

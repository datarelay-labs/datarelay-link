#!/usr/bin/env python3
"""AP-1: Agent management API calls use the saved customer proxy."""
import http.server
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "lib"))
sys.path.insert(0, str(HERE))
import drlink_agent_proxy as AP  # noqa: E402
import drlink_mgmt_sync as MS  # noqa: E402
from connect_proxy_fixture import Server  # noqa: E402


class Api(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits += 1
        body = json.dumps({"ok": True}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@unittest.skipUnless(shutil.which("openssl"), "openssl required")
class MgmtViaProxy(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        (d / "etc/frp").mkdir(parents=True)
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-keyout", str(d / "k.pem"), "-out", str(d / "c.pem"), "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
        self.web = http.server.HTTPServer(("127.0.0.1", 0), Api)
        self.web.hits = 0
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(d / "c.pem"), str(d / "k.pem"))
        self.web.socket = ctx.wrap_socket(self.web.socket, server_side=True)
        threading.Thread(target=self.web.serve_forever, daemon=True).start()
        self.addCleanup(self.web.server_close)
        self.addCleanup(self.web.shutdown)
        self.url = "https://127.0.0.1:%d/v1/catalog" % self.web.server_address[1]
        self.client_ctx = ssl.create_default_context(cafile=str(d / "c.pem"))
        self.root = str(d)
        # Hermetic fixture without an enrolled response key (see _verify_response_mac):
        # this test covers proxy routing, response integrity has its own test.
        p = mock.patch.dict(os.environ, {"DRLINK_TEST_ROOT": self.root})
        p.start(); self.addCleanup(p.stop)
        p = mock.patch.object(MS, "_sign_request_headers", return_value={})
        p.start(); self.addCleanup(p.stop)
        p = mock.patch.object(MS, "_tls_context", return_value=self.client_ctx)
        p.start(); self.addCleanup(p.stop)

    def start_proxy(self, auth=None):
        srv = Server(("127.0.0.1", 0), auth)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv

    def test_saved_proxy_carries_management_request(self):
        srv = self.start_proxy("alice:s3cret")
        AP.save_proxy(AP.parse_proxy_url(
            "http://alice:s3cret@127.0.0.1:%d" % srv.server_address[1]), self.root)
        out = MS._request_json("GET", self.url, root=self.root)
        self.assertEqual(out, {"ok": True})
        self.assertEqual(srv.events,
                         ["OK CONNECT 127.0.0.1:%d" % self.web.server_address[1]])

    def test_no_saved_proxy_is_direct(self):
        out = MS._request_json("GET", self.url, root=self.root)
        self.assertEqual(out, {"ok": True})

    def test_unreachable_saved_proxy_fails_without_direct_fallback(self):
        AP.save_proxy(AP.parse_proxy_url("http://127.0.0.1:1"), self.root)
        with self.assertRaises(Exception):
            MS._request_json("GET", self.url, root=self.root, timeout=3)
        self.assertEqual(self.web.hits, 0)


if __name__ == "__main__":
    unittest.main()

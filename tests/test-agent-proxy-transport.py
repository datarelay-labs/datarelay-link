#!/usr/bin/env python3
"""AP-1: Agent HTTPS client chains through a real customer CONNECT proxy."""
import http.server
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "lib"))
sys.path.insert(0, str(HERE))
import drlink_agent_proxy as AP  # noqa: E402
from connect_proxy_fixture import Server  # noqa: E402


class Hit(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits += 1
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


@unittest.skipUnless(shutil.which("openssl"), "openssl required")
class Chain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-keyout", str(d / "k.pem"), "-out", str(d / "c.pem"), "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1"],
            check=True, capture_output=True)
        cls.ca = str(d / "c.pem")
        cls.web = http.server.HTTPServer(("127.0.0.1", 0), Hit)
        cls.web.hits = 0
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(d / "c.pem"), str(d / "k.pem"))
        cls.web.socket = ctx.wrap_socket(cls.web.socket, server_side=True)
        threading.Thread(target=cls.web.serve_forever, daemon=True).start()
        cls.url = "https://127.0.0.1:%d/x" % cls.web.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.web.shutdown()
        cls.tmp.cleanup()

    def proxy(self, auth=None):
        srv = Server(("127.0.0.1", 0), auth)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv, srv.server_address[1]

    def ctx(self):
        return ssl.create_default_context(cafile=self.ca)

    def test_https_goes_through_connect_proxy(self):
        srv, port = self.proxy()
        cfg = AP.parse_proxy_url("http://127.0.0.1:%d" % port)
        before = self.web.hits
        with AP.build_opener(cfg, self.ctx()).open(self.url, timeout=10) as r:
            self.assertEqual(r.read(), b"ok")
        self.assertEqual(self.web.hits, before + 1)
        self.assertEqual(srv.events, ["OK CONNECT 127.0.0.1:%d" % self.web.server_address[1]])

    def test_authenticated_proxy_succeeds_and_wrong_credentials_fail_closed(self):
        srv, port = self.proxy("alice:s3cret")
        good = AP.parse_proxy_url("http://alice:s3cret@127.0.0.1:%d" % port)
        with AP.build_opener(good, self.ctx()).open(self.url, timeout=10) as r:
            self.assertEqual(r.status, 200)
        bad = AP.parse_proxy_url("http://alice:wrong@127.0.0.1:%d" % port)
        before = self.web.hits
        with self.assertRaises(OSError):
            AP.build_opener(bad, self.ctx()).open(self.url, timeout=10)
        self.assertEqual(self.web.hits, before, "denied proxy must not reach target")
        self.assertTrue(any(e.startswith("DENY 407") for e in srv.events))

    def test_dead_proxy_never_falls_back_to_direct(self):
        cfg = AP.parse_proxy_url("http://127.0.0.1:1")
        before = self.web.hits
        with self.assertRaises(OSError):
            AP.build_opener(cfg, self.ctx()).open(self.url, timeout=5)
        self.assertEqual(self.web.hits, before)

    def test_proxy_env_vars_are_ignored_for_agent_client(self):
        import os
        srv, port = self.proxy()
        cfg = AP.parse_proxy_url("http://127.0.0.1:%d" % port)
        old = os.environ.get("HTTPS_PROXY")
        os.environ["HTTPS_PROXY"] = "http://127.0.0.1:2"
        self.addCleanup(lambda: os.environ.__setitem__("HTTPS_PROXY", old) if old
                        else os.environ.pop("HTTPS_PROXY", None))
        with AP.build_opener(cfg, self.ctx()).open(self.url, timeout=10) as r:
            self.assertEqual(r.status, 200)

    def test_direct_opener_ignores_environment_proxy(self):
        import os
        os.environ["HTTPS_PROXY"] = "http://127.0.0.1:2"
        self.addCleanup(os.environ.pop, "HTTPS_PROXY", None)
        with AP.build_opener(None, self.ctx()).open(self.url, timeout=10) as r:
            self.assertEqual(r.status, 200)


if __name__ == "__main__":
    unittest.main()

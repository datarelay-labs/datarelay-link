#!/usr/bin/env python3
"""AP-2: set/show/unset proxy helpers (candidate, route probe, masked output)."""
import http.server
import json
import os
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "lib"))
sys.path.insert(0, str(HERE))
import drlink_agent_proxy as AP  # noqa: E402
from connect_proxy_fixture import Server  # noqa: E402

MODULE = str(HERE.parent / "lib" / "drlink_agent_proxy.py")


class Quiet(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(401)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


class Show(unittest.TestCase):
    def test_show_direct(self):
        self.assertEqual(AP.format_show(None),
                         "Customer proxy: not set (Direct)\nScope: this Agent only")

    def test_show_masks_credentials(self):
        cfg = AP.parse_proxy_url("http://alice:s3cret@proxy.example:3128")
        text = AP.format_show(cfg)
        self.assertIn("http://proxy.example:3128", text)
        self.assertIn("authenticated", text)
        self.assertNotIn("s3cret", text)
        self.assertNotIn("alice", text)


class Candidate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name

    def test_url_with_credentials_is_refused(self):
        with self.assertRaises(AP.ProxyConfigError) as cm:
            AP.candidate_from_url("http://alice:s3cret@10.0.0.1:8080", self.dir)
        self.assertNotIn("s3cret", str(cm.exception))
        self.assertFalse((Path(self.dir) / AP.CANDIDATE_NAME).exists())

    def test_noninteractive_means_no_authentication(self):
        cfg = AP.candidate_from_url("http://10.0.0.1:8080", self.dir, prompt=None)
        self.assertFalse(cfg.authenticated)
        path = Path(self.dir) / AP.CANDIDATE_NAME
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_prompted_credentials_are_stored_not_echoed(self):
        answers = {"Proxy username (blank = no authentication): ": "alice",
                   "Proxy password: ": "p@ss word"}
        cfg = AP.candidate_from_url("http://10.0.0.1:8080", self.dir,
                                    prompt=lambda label, secret: answers[label])
        self.assertEqual((cfg.username, cfg.password), ("alice", "p@ss word"))
        stored = json.loads((Path(self.dir) / AP.CANDIDATE_NAME).read_text())
        self.assertEqual(AP.parse_proxy_url(stored["url"]), cfg)

    def test_blank_username_skips_password_prompt(self):
        asked = []

        def prompt(label, secret):
            asked.append(label)
            return ""
        cfg = AP.candidate_from_url("http://10.0.0.1:8080", self.dir, prompt=prompt)
        self.assertFalse(cfg.authenticated)
        self.assertEqual(len(asked), 1)


@unittest.skipUnless(shutil.which("openssl"), "openssl required")
class Probe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-keyout", str(d / "k.pem"), "-out", str(d / "c.pem"), "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
        cls.web = http.server.HTTPServer(("127.0.0.1", 0), Quiet)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(d / "c.pem"), str(d / "k.pem"))
        cls.web.socket = ctx.wrap_socket(cls.web.socket, server_side=True)
        threading.Thread(target=cls.web.serve_forever, daemon=True).start()
        cls.port = cls.web.server_address[1]
        cls.ctx = ssl.create_default_context(cafile=str(d / "c.pem"))

    @classmethod
    def tearDownClass(cls):
        cls.web.shutdown()
        cls.web.server_close()
        cls.tmp.cleanup()

    def proxy(self, auth=None):
        srv = Server(("127.0.0.1", 0), auth)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv, AP.parse_proxy_url("http://127.0.0.1:%d" % srv.server_address[1])

    def test_route_ok_reaches_management_and_frp_endpoints(self):
        srv, cfg = self.proxy()
        res = AP.probe_route(cfg, "https://127.0.0.1:%d" % self.port,
                             "127.0.0.1", self.port, self.ctx, timeout=5)
        self.assertEqual([name for name, ok in res], ["management HTTPS", "Link Control connection"])
        self.assertTrue(all(ok for _, ok in res))
        self.assertEqual(sum(1 for e in srv.events if e.startswith("OK CONNECT")), 2)

    def test_proxy_authentication_failure_is_reported(self):
        srv, _ = self.proxy("alice:s3cret")
        bad = AP.parse_proxy_url("http://127.0.0.1:%d" % srv.server_address[1])
        with self.assertRaises(AP.ProxyConfigError) as cm:
            AP.probe_route(bad, "https://127.0.0.1:%d" % self.port,
                           "127.0.0.1", self.port, self.ctx, timeout=5)
        self.assertIn("authentication", str(cm.exception).lower())

    def test_dead_proxy_is_reported_without_direct_attempt(self):
        cfg = AP.parse_proxy_url("http://127.0.0.1:1")
        with self.assertRaises(AP.ProxyConfigError):
            AP.probe_route(cfg, "https://127.0.0.1:%d" % self.port,
                           "127.0.0.1", self.port, self.ctx, timeout=3)


class Names(unittest.TestCase):
    def test_proxy_names_for_enabled_services(self):
        svc = [{"id": "ssh", "enabled": True}, {"id": "web", "enabled": False},
               {"id": "rdp"}]
        self.assertEqual(AP.proxy_names("host-a", svc), ["host-a-ssh", "host-a-rdp"])


class Cli(unittest.TestCase):
    def run_cli(self, *args, input=None):
        return subprocess.run([sys.executable, MODULE, *args], input=input,
                              capture_output=True, text=True)

    def test_show_and_clear_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.run_cli("show", "--dir", d)
            self.assertEqual(r.returncode, 0)
            self.assertIn("not set (Direct)", r.stdout)
            r = self.run_cli("candidate", "--dir", d, "http://10.0.0.1:8080")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("http://10.0.0.1:8080", r.stdout)
            self.assertTrue((Path(d) / AP.CANDIDATE_NAME).exists())
            self.assertFalse((Path(d) / "agent-proxy.json").exists())

    def test_cli_refuses_credentials_in_url_without_echo(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.run_cli("candidate", "--dir", d, "http://u:topsecret@10.0.0.1:8080")
            self.assertNotEqual(r.returncode, 0)
            self.assertNotIn("topsecret", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()

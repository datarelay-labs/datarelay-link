#!/usr/bin/env python3
"""AP-1/AP-2: Agent-local customer proxy setting (parse, mask, store, FRP line)."""
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import drlink_agent_proxy as AP  # noqa: E402


class ParseProxy(unittest.TestCase):
    def test_plain_http_proxy(self):
        cfg = AP.parse_proxy_url("http://10.10.10.100:8080")
        self.assertEqual((cfg.host, cfg.port, cfg.username, cfg.password),
                         ("10.10.10.100", 8080, "", ""))
        self.assertFalse(cfg.authenticated)

    def test_authenticated_proxy_decodes_userinfo(self):
        cfg = AP.parse_proxy_url("http://alice:p%40ss@proxy.corp.example:3128")
        self.assertEqual((cfg.username, cfg.password), ("alice", "p@ss"))
        self.assertTrue(cfg.authenticated)

    def test_rejects_unsupported_or_malformed(self):
        for bad in ("", "10.10.10.100:8080", "socks5://h:1", "https://h:1",
                    "http://", "http://h", "http://h:0", "http://h:70000",
                    "http://h:1/path", "http://h:1?x=1", "http://h:1#f",
                    "http://h:1 x", "http://h:1\n", "http://a b:1", "ftp://h:1"):
            with self.assertRaises(AP.ProxyConfigError, msg=repr(bad)):
                AP.parse_proxy_url(bad)

    def test_ipv6_literal(self):
        cfg = AP.parse_proxy_url("http://[2001:db8::1]:8080")
        self.assertEqual(cfg.host, "2001:db8::1")
        self.assertEqual(cfg.endpoint, "http://[2001:db8::1]:8080")


class Masking(unittest.TestCase):
    def test_display_never_contains_credentials(self):
        cfg = AP.parse_proxy_url("http://alice:s3cret@proxy.example:3128")
        for text in (cfg.display(), repr(cfg), str(cfg)):
            self.assertNotIn("s3cret", text)
            self.assertNotIn("alice", text)
        self.assertIn("proxy.example:3128", cfg.display())
        self.assertIn("authenticated", cfg.display())


class Store(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        (Path(self.root) / "etc/frp").mkdir(parents=True)

    def test_absent_means_direct(self):
        self.assertIsNone(AP.load_proxy(self.root))

    def test_save_load_roundtrip_is_private(self):
        cfg = AP.parse_proxy_url("http://alice:s3cret@proxy.example:3128")
        path = AP.save_proxy(cfg, self.root)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(AP.load_proxy(self.root), cfg)

    def test_clear_restores_direct_and_is_idempotent(self):
        AP.save_proxy(AP.parse_proxy_url("http://h:1"), self.root)
        self.assertTrue(AP.clear_proxy(self.root))
        self.assertIsNone(AP.load_proxy(self.root))
        self.assertFalse(AP.clear_proxy(self.root))

    def test_corrupt_store_fails_closed_not_direct(self):
        (Path(self.root) / "etc/frp/agent-proxy.json").write_text("{not json")
        with self.assertRaises(AP.ProxyConfigError):
            AP.load_proxy(self.root)


class FrpLine(unittest.TestCase):
    def test_no_proxy_emits_nothing(self):
        self.assertEqual(AP.frpc_transport_lines(None), [])

    def test_proxy_emits_transport_proxy_url_with_encoded_userinfo(self):
        cfg = AP.parse_proxy_url("http://alice:p%40ss@proxy.example:3128")
        self.assertEqual(AP.frpc_transport_lines(cfg),
                         ['transport.proxyURL = "http://alice:p%40ss@proxy.example:3128"'])

    def test_plain_proxy_line(self):
        cfg = AP.parse_proxy_url("http://10.10.10.100:8080")
        self.assertEqual(AP.frpc_transport_lines(cfg),
                         ['transport.proxyURL = "http://10.10.10.100:8080"'])

class DirectNeverUsesEnvProxy(unittest.TestCase):
    def test_direct_opener_ignores_environment_proxy_variables(self):
        import urllib.request
        old = {k: os.environ.get(k) for k in ("http_proxy", "https_proxy", "HTTPS_PROXY", "HTTP_PROXY")}
        os.environ.update({k: "http://127.0.0.1:9" for k in old})
        try:
            default = urllib.request.build_opener()
            self.assertTrue(any(isinstance(h, urllib.request.ProxyHandler) for h in default.handlers),
                            "precondition: the stdlib default consults the environment")
            opener = AP.build_opener(None)
            self.assertFalse(any(isinstance(h, urllib.request.ProxyHandler) for h in opener.handlers))
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


class ProxyIgnoresNoProxyEnv(unittest.TestCase):
    """no_proxy / OS exception lists must never turn a proxied call Direct."""

    def _routed(self, url, target="https://mgmt.example.test/v1"):
        import urllib.request
        from unittest import mock

        opener = AP.build_opener(AP.parse_proxy_url(url))
        handler = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)][0]
        req = urllib.request.Request(target)
        env = {"NO_PROXY": "*", "no_proxy": "*"}
        with mock.patch.dict(os.environ, env):
            handler.https_open(req)
        return req

    def test_no_proxy_star_still_uses_proxy(self):
        req = self._routed("http://10.0.0.1:8080")
        self.assertEqual(req.host, "10.0.0.1:8080")
        self.assertEqual(req.type, "https")
        self.assertIsNone(req.get_header("Proxy-authorization"))

    def test_basic_credentials_are_sent_to_proxy_only(self):
        import base64

        req = self._routed("http://user%40x:p%3Aw@10.0.0.1:8080")
        self.assertEqual(req.host, "10.0.0.1:8080")
        want = "Basic " + base64.b64encode(b"user@x:p:w").decode()
        self.assertEqual(req.get_header("Proxy-authorization"), want)


class ActivateCandidateKeepsStore(unittest.TestCase):
    def test_second_replace_failure_restores_previous_store(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            AP._atomic_private_write(root / AP.STORE_NAME, json.dumps(
                {"version": AP.STORE_VERSION, "url": "http://10.0.0.1:8080"}))
            AP.candidate_from_url("http://10.0.0.2:8080", root)
            real = os.replace
            calls = {"n": 0}

            def flaky(a, b):
                calls["n"] += 1
                if calls["n"] == 2:
                    raise OSError("simulated replace failure")
                return real(a, b)

            with mock.patch.object(AP.os, "replace", flaky):
                with self.assertRaises(OSError):
                    AP.activate_candidate(root)
            self.assertEqual(AP.load_proxy_beside(root / "frpc.toml").endpoint, "http://10.0.0.1:8080")


if __name__ == "__main__":
    unittest.main()

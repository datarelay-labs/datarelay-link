#!/usr/bin/env python3
"""AP-1/AP-2: Agent-local customer proxy setting (parse, mask, store, FRP line)."""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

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

    def test_recovery_transport_is_single_source_for_store_format(self):
        import drlink_install_transport as transport
        cfg = AP.parse_proxy_url("http://alice:s3cret@proxy.example:3128")
        AP.save_proxy(cfg, self.root)
        self.assertEqual(transport.load_customer_proxy(self.root), cfg)
        self.assertEqual(AP.parse_proxy_url, transport.parse_proxy_url)

    def test_the_macos_agent_setting_is_found_by_the_management_connection(self):
        import drlink_install_transport as transport
        state = Path(self.root) / "Library/Application Support/drlink"
        state.mkdir(parents=True)
        (state / "client-state.json").write_text("{}")
        cfg = AP.parse_proxy_url("http://proxy.example:3128")
        self.assertEqual(AP.save_proxy(cfg, self.root).parent, state)
        self.assertEqual(transport.load_customer_proxy(self.root), cfg)

    def test_recovery_transport_rejects_invalid_store(self):
        import drlink_install_transport as transport
        (Path(self.root) / "etc/frp/agent-proxy.json").write_text('{"version":1,"url":"socks5://proxy:5"}')
        with self.assertRaises(transport.ProxyConfigError):
            transport.load_customer_proxy(self.root)


class ReachabilityProxyRouting(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "etc/frp").mkdir(parents=True)
        (self.root / "etc/frp/agent-proxy.json").write_text(
            json.dumps({"version": 1, "url": "http://proxy.example:3128"}))
        import drlink_v24 as v24
        self.v24 = v24

    def test_saved_proxy_is_used_without_direct_probe(self):
        from unittest import mock
        import drlink_agent_proxy
        with mock.patch.object(self.v24, "load_agent_server_endpoint", return_value=("server.example", 6099)), \
             mock.patch.object(drlink_agent_proxy, "connect_tunnel", return_value=200) as tunnel, \
             mock.patch.object(self.v24, "_probe_tcp", side_effect=AssertionError("direct fallback")):
            self.assertTrue(self.v24.detect_server_reachable(root=str(self.root)))
        self.assertEqual(tunnel.call_args.args[1:3], ("server.example", 6099))

    def test_no_saved_proxy_keeps_direct_probe(self):
        from unittest import mock
        (self.root / "etc/frp/agent-proxy.json").unlink()
        with mock.patch.object(self.v24, "load_agent_server_endpoint", return_value=("server.example", 6099)), \
             mock.patch.object(self.v24, "_probe_tcp", return_value=True) as direct:
            self.assertTrue(self.v24.detect_server_reachable(root=str(self.root)))
        direct.assert_called_once_with("server.example", 6099, timeout=0.75)

    def test_bad_proxy_store_fails_closed_without_direct_probe(self):
        from unittest import mock
        (self.root / "etc/frp/agent-proxy.json").write_text("invalid")
        with mock.patch.object(self.v24, "load_agent_server_endpoint", return_value=("server.example", 6099)), \
             mock.patch.object(self.v24, "_probe_tcp", side_effect=AssertionError("direct fallback")):
            self.assertFalse(self.v24.detect_server_reachable(root=str(self.root)))

    def test_show_status_explains_unreadable_proxy_store(self):
        from unittest import mock
        from drlink_control_plane import ControlPlane

        class _Row:
            def fetchone(self):
                return (0,)

        plane = object.__new__(ControlPlane)
        plane.root = str(self.root)
        plane.status = lambda: {
            "db_healthy": True, "mismatch": False, "revision": 1,
            "clients": 0, "services": 0,
        }
        plane.conn = type("_Conn", (), {"execute": lambda *_args, **_kwargs: _Row()})()
        (self.root / "etc/frp/agent-proxy.json").write_text("invalid")
        with mock.patch.object(self.v24, "detect_cli_role", return_value="agent"), \
             mock.patch.object(self.v24, "format_show_status", return_value="Data Relay Link\n"), \
             mock.patch.object(self.v24, "probe_agent_runtime_unit", return_value={"level": "Healthy", "runtime_required": False}), \
             mock.patch.object(self.v24, "load_agent_identity", return_value={"machine_id": "fixture"}), \
             mock.patch.object(self.v24, "detect_server_reachable", return_value=False):
            status = plane.format_status()
        self.assertIn("Server          : Disconnected — Customer proxy setting is unreadable.", status)

    def test_management_recovery_reads_saved_proxy_without_agent_proxy_module(self):
        from unittest import mock
        import drlink_mgmt_sync as mgmt
        with mock.patch.object(mgmt, "AGENT_PROXY", None):
            cfg = mgmt._customer_proxy_for_management(str(self.root))
        self.assertEqual((cfg.host, cfg.port), ("proxy.example", 3128))

    def test_management_recovery_invalid_store_fails_closed_without_agent_proxy_module(self):
        from unittest import mock
        import drlink_mgmt_sync as mgmt
        (self.root / "etc/frp/agent-proxy.json").write_text("invalid")
        with mock.patch.object(mgmt, "AGENT_PROXY", None):
            with self.assertRaises(Exception):
                mgmt._customer_proxy_for_management(str(self.root))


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


class UsernameOnlyCredentials(unittest.TestCase):
    """A proxy user with an empty password is still authenticated."""

    def test_url_always_carries_a_colon(self):
        cfg = AP.parse_proxy_url("http://alice@10.0.0.1:8080")
        self.assertTrue(cfg.authenticated)
        self.assertEqual((cfg.username, cfg.password), ("alice", ""))
        self.assertEqual(cfg.url(), "http://alice:@10.0.0.1:8080")
        again = AP.parse_proxy_url(cfg.url())
        self.assertEqual((again.username, again.password), ("alice", ""))

    def test_store_roundtrip_keeps_username_only(self):
        with tempfile.TemporaryDirectory() as d:
            AP.save_proxy(AP.parse_proxy_url("http://alice@10.0.0.1:8080"), d)
            cfg = AP.load_proxy(d)
            self.assertEqual((cfg.username, cfg.password), ("alice", ""))

    def test_handler_sends_user_colon_basic_header(self):
        import base64
        import urllib.request

        opener = AP.build_opener(AP.parse_proxy_url("http://alice@10.0.0.1:8080"))
        handler = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)][0]
        req = urllib.request.Request("https://mgmt.example.test/v1")
        handler.https_open(req)
        want = "Basic " + base64.b64encode(b"alice:").decode()
        self.assertEqual(req.get_header("Proxy-authorization"), want)
        self.assertEqual(req.host, "10.0.0.1:8080")

    def test_connect_tunnel_sends_user_colon_basic_header(self):
        import base64

        got = _FakeProxy.run_once(lambda cfg: AP.connect_tunnel(cfg, "link.example.test", 443),
                                  "http://alice@{host}:{port}")
        self.assertEqual(got["status"], 200)
        want = "Proxy-Authorization: Basic " + base64.b64encode(b"alice:").decode()
        self.assertIn(want, got["request"])
        self.assertTrue(got["request"].startswith("CONNECT link.example.test:443 HTTP/1.1"))


class HandlerSchemeBranches(unittest.TestCase):
    def _handler(self, url="http://10.0.0.1:8080"):
        import urllib.request

        opener = AP.build_opener(AP.parse_proxy_url(url))
        return [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)][0]

    def test_http_target_is_routed_through_proxy_and_continues(self):
        import urllib.request

        handler = self._handler()
        req = urllib.request.Request("http://mgmt.example.test/v1")
        self.assertIsNone(handler.http_open(req))
        self.assertEqual((req.type, req.host), ("http", "10.0.0.1:8080"))

    def test_other_scheme_restarts_through_the_opener(self):
        import urllib.request
        from unittest import mock

        handler = self._handler()
        parent = mock.Mock()
        parent.open.return_value = "restarted"
        handler.parent = parent
        req = urllib.request.Request("ftp://files.example.test/x")
        req.timeout = 7  # OpenerDirector.open() sets this before any handler runs
        self.assertEqual(handler.proxy_open(req, "http://10.0.0.1:8080", "ftp"), "restarted")
        parent.open.assert_called_once_with(req, timeout=7)
        self.assertEqual(req.type, "http")

    def test_bypass_lists_never_make_a_proxied_call_direct(self):
        """macOS SystemConfiguration / NO_PROXY exception lists are ignored."""
        import urllib.request
        from unittest import mock

        handler = self._handler()
        req = urllib.request.Request("https://mgmt.example.test/v1")
        with mock.patch.object(urllib.request, "proxy_bypass", lambda host: True), \
                mock.patch.object(urllib.request, "proxy_bypass_environment",
                                  lambda host, proxies=None: True), \
                mock.patch.dict(os.environ, {"NO_PROXY": "*", "no_proxy": "*"}):
            handler.https_open(req)
        self.assertEqual(req.host, "10.0.0.1:8080")


class RealConnectThroughFakeProxy(unittest.TestCase):
    """The opener issues a real CONNECT to the proxy and never goes Direct."""

    def test_opener_connects_via_proxy_with_credentials_and_no_direct_fallback(self):
        import base64
        import urllib.error

        def attempt(cfg):
            opener = AP.build_opener(cfg)
            try:
                opener.open("https://mgmt.invalid.example/v1", timeout=5)
            except (urllib.error.URLError, OSError):
                return "failed"
            return "opened"

        got = _FakeProxy.run_once(attempt, "http://alice:s3cret@{host}:{port}", status=403)
        self.assertEqual(got["result"], "failed")
        self.assertTrue(got["request"].startswith("CONNECT mgmt.invalid.example:443 HTTP/1.1"))
        want = "Proxy-Authorization: Basic " + base64.b64encode(b"alice:s3cret").decode()
        self.assertIn(want, got["request"])


class _FakeProxy:
    """One-shot local HTTP proxy that records the first request it receives."""

    @staticmethod
    def run_once(fn, url_template, status=200):
        import socket
        import threading

        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        host, port = srv.getsockname()
        seen = {}

        def serve():
            srv.settimeout(10)
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                data = b""
                try:
                    while b"\r\n\r\n" not in data and len(data) < 8192:
                        chunk = conn.recv(1024)
                        if not chunk:
                            break
                        data += chunk
                    seen["request"] = data.decode("latin-1")
                    conn.sendall(("HTTP/1.1 %d X\r\nContent-Length: 0\r\n\r\n" % status).encode())
                except OSError:
                    pass

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        try:
            cfg = AP.parse_proxy_url(url_template.format(host=host, port=port))
            seen["result"] = fn(cfg)
            seen["status"] = seen["result"] if isinstance(seen["result"], int) else None
        finally:
            t.join(timeout=10)
            srv.close()
        return {"request": seen.get("request", ""), "result": seen.get("result"),
                "status": seen.get("status")}


class RecoverInterrupted(unittest.TestCase):
    """SIGINT between 'store changed' and 'frpc.toml rewritten' is undone."""

    def _store(self, root, url):
        AP._atomic_private_write(root / AP.STORE_NAME,
                                 json.dumps({"version": AP.STORE_VERSION, "url": url}))

    def test_set_over_existing_restores_previous(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self._store(root, "http://10.0.0.1:8080")
            AP.candidate_from_url("http://10.0.0.2:8080", root)
            AP.activate_candidate(root)
            AP.recover_interrupted(root, "set")
            self.assertEqual(AP.load_proxy_beside(root / "frpc.toml").endpoint, "http://10.0.0.1:8080")

    def test_set_over_direct_returns_to_direct(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            AP.candidate_from_url("http://10.0.0.2:8080", root)
            AP.activate_candidate(root)
            AP.recover_interrupted(root, "set")
            self.assertIsNone(AP.load_proxy_beside(root / "frpc.toml"))

    def test_unset_restores_previous(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self._store(root, "http://10.0.0.1:8080")
            self.assertTrue(AP.clear_active(root))
            AP.recover_interrupted(root, "unset")
            self.assertEqual(AP.load_proxy_beside(root / "frpc.toml").endpoint, "http://10.0.0.1:8080")

    def test_interrupt_before_activation_keeps_active_setting(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self._store(root, "http://10.0.0.1:8080")
            AP.candidate_from_url("http://10.0.0.2:8080", root)
            AP.recover_interrupted(root, "set")
            self.assertEqual(AP.load_proxy_beside(root / "frpc.toml").endpoint, "http://10.0.0.1:8080")


class ServerInstalledModuleClosure(unittest.TestCase):
    """Every module the Server installs must import with only the installed set.

    Regression: drlink_agent_proxy imports drlink_install_transport, and the
    Server allocator imports drlink_mgmt_sync -> drlink_agent_proxy. A Server
    install list without drlink_install_transport.py broke the allocator on a
    real in-place upgrade (rolled back).
    """

    def _server_install_list(self):
        text = (ROOT / "install-server.sh").read_text(encoding="utf-8")
        return sorted(set(re.findall(r'"\$BASE_DIR/lib/([A-Za-z0-9_]+\.py)"', text)))

    def _upgrade_lists(self):
        text = (ROOT / "lib/frp-server-upgrade.sh").read_text(encoding="utf-8")
        return [set(re.findall(r"^\s+([A-Za-z0-9_]+\.py)$", block, re.M))
                for block in re.findall(r"=\(\n(.*?)\n\)", text, re.S)]

    def test_transport_shipped_wherever_agent_proxy_is(self):
        names = self._server_install_list()
        self.assertIn("drlink_agent_proxy.py", names)
        self.assertIn("drlink_install_transport.py", names)
        for block in self._upgrade_lists():
            if "drlink_agent_proxy.py" in block:
                self.assertIn("drlink_install_transport.py", block)
        bundles = (ROOT / "scripts/build-bundles.py").read_text(encoding="utf-8")
        self.assertIn("'lib/drlink_install_transport.py'", bundles)
        manifest = (ROOT / "lib/server-project-files.manifest").read_text(encoding="utf-8").split()
        self.assertIn("lib/drlink_agent_proxy.py", manifest)
        self.assertIn("lib/drlink_install_transport.py", manifest)

    def test_agent_proxy_loads_by_path_without_lib_on_sys_path(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("drlink_agent_proxy.py", "drlink_install_transport.py"):
                shutil.copy2(ROOT / "lib" / name, Path(d) / name)
            code = (
                "import importlib.util as u, sys; p=sys.argv[1]+'/drlink_agent_proxy.py'; "
                "s=u.spec_from_file_location('drlink_agent_proxy', p); m=u.module_from_spec(s); "
                "sys.modules['drlink_agent_proxy']=m; s.loader.exec_module(m); "
                "print(m.parse_proxy_url('http://10.0.0.1:8080').endpoint)"
            )
            run = subprocess.run([sys.executable, "-I", "-B", "-c", code, d],
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stderr[-2000:])
            self.assertIn("http://10.0.0.1:8080", run.stdout)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""IE-1/IE-2 Agent side: request, use and close an installation grant.

The grant is carried on the existing signed management channel and is used only
by installer-owned download processes; nothing becomes an OS-wide proxy setting.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_mgmt_sync as mgmt  # noqa: E402

GRANT = {
    "grant_id": "ig_abc123",
    "session_secret": "one-time-session-secret",
    "expires_at": 1 << 31,
    "lifetime_sec": 900,
    "repositories": ["archive.ubuntu.com:80"],
    "proxy": {"host": "xyz.example.test", "port": 18080},
}


class ClientGrantCalls(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.response = dict(GRANT)
        self.base = "https://xyz.example.test:6099"
        self._request = mgmt._request_json
        self._resolve = mgmt.resolve_mgmt_base_url
        mgmt._request_json = self.fake_request
        mgmt.resolve_mgmt_base_url = lambda root=None: self.base
        self.addCleanup(self.restore)

    def restore(self):
        mgmt._request_json = self._request
        mgmt.resolve_mgmt_base_url = self._resolve

    def fake_request(self, method, url, body=None, *, root=None, timeout=8.0):
        self.calls.append((method, url, body))
        return self.response

    def test_open_posts_signed_request_and_uses_management_origin(self):
        grant = mgmt.open_install_grant_on_server(
            root="/tmp/none", repositories=["archive.ubuntu.com:80"], os_family="ubuntu")
        self.assertEqual(self.calls, [(
            "POST", self.base + "/v1/install-grant",
            {"repositories": ["archive.ubuntu.com:80"], "os_family": "ubuntu"})])
        self.assertEqual(grant["grant_id"], "ig_abc123")
        self.assertEqual(grant["session_secret"], "one-time-session-secret")
        self.assertEqual(grant["management_url"], "https://xyz.example.test:6099")

    def test_bootstrap_open_uses_ticket_endpoint_and_server_scope(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self):
                import json
                return json.dumps(GRANT).encode("utf-8")

        class Opener:
            def open(self, request, timeout):
                self.request = request
                self.timeout = timeout
                return Response()

        opener = Opener()
        with mock.patch.object(mgmt.AGENT_PROXY, "load_proxy", return_value=None), \
             mock.patch.object(mgmt.AGENT_PROXY, "build_opener", return_value=opener), \
             mock.patch.object(mgmt, "_tls_context", return_value=object()):
            grant = mgmt.open_bootstrap_install_grant_on_server(
                root="/tmp/none", ticket="bt1.ticket.secret", machine_id="a" * 32,
                os_family="ubuntu")
        self.assertEqual(opener.request.full_url, self.base + "/bootstrap/install-grant")
        self.assertEqual(opener.request.get_method(), "POST")
        self.assertEqual(grant["session_secret"], "one-time-session-secret")
        self.assertEqual(grant["management_url"], "https://xyz.example.test:6099")

    def test_bootstrap_open_uses_explicit_zero_touch_customer_proxy(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self):
                import json
                return json.dumps(GRANT).encode("utf-8")

        class Opener:
            def open(self, request, timeout):
                self.request = request
                return Response()

        opener = Opener()
        with mock.patch.dict("os.environ", {
                 "DRLINK_CUSTOMER_PROXY": "http://zt-proxy.example.test:8080"}), \
             mock.patch.object(mgmt.AGENT_PROXY, "load_proxy", return_value=None), \
             mock.patch.object(mgmt.AGENT_PROXY, "build_opener", return_value=opener) as build, \
             mock.patch.object(mgmt, "_tls_context", return_value=object()):
            mgmt.open_bootstrap_install_grant_on_server(
                root="/tmp/none", ticket="bt1.ticket.secret", machine_id="a" * 32,
                os_family="ubuntu")
        proxy = build.call_args.args[0]
        self.assertEqual((proxy.host, proxy.port), ("zt-proxy.example.test", 8080))

    def test_invalid_explicit_zero_touch_proxy_fails_closed(self):
        with mock.patch.dict("os.environ", {"DRLINK_CUSTOMER_PROXY": "https://proxy.example.test"}), \
             mock.patch.object(mgmt.AGENT_PROXY, "load_proxy", return_value=None):
            with self.assertRaises(mgmt.MgmtSyncError):
                mgmt._customer_proxy_for_management("/tmp/none")

    def test_signed_management_request_uses_explicit_zero_touch_proxy(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self): return b"{}"

        class Opener:
            def open(self, request, timeout):
                self.request = request
                return Response()

        opener = Opener()
        with mock.patch.dict("os.environ", {
                 "DRLINK_CUSTOMER_PROXY": "http://zt-proxy.example.test:8080",
                 "HTTPS_PROXY": "http://unrelated.example.test:8888"}), \
             mock.patch.object(mgmt.AGENT_PROXY, "load_proxy", return_value=None), \
             mock.patch.object(mgmt.AGENT_PROXY, "build_opener", return_value=opener) as build, \
             mock.patch.object(mgmt, "_tls_context", return_value=object()), \
             mock.patch.object(mgmt, "_sign_request_headers", return_value={}), \
             mock.patch.object(mgmt, "_verify_response_mac",
                               side_effect=lambda data, **_kw: data):
            self._request("GET", self.base + "/v1/health", root="/tmp/none")
        proxy = build.call_args.args[0]
        self.assertEqual((proxy.host, proxy.port), ("zt-proxy.example.test", 8080))

    def test_generic_proxy_environment_does_not_change_direct_management(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self): return b"{}"

        class Opener:
            def open(self, request, timeout): return Response()

        with mock.patch.dict("os.environ", {
                 "HTTPS_PROXY": "http://unrelated.example.test:8888"}, clear=True), \
             mock.patch.object(mgmt.AGENT_PROXY, "load_proxy", return_value=None), \
             mock.patch.object(mgmt.AGENT_PROXY, "build_opener", return_value=Opener()) as build, \
             mock.patch.object(mgmt, "_tls_context", return_value=object()), \
             mock.patch.object(mgmt, "_sign_request_headers", return_value={}), \
             mock.patch.object(mgmt, "_verify_response_mac",
                               side_effect=lambda data, **_kw: data):
            self._request("GET", self.base + "/v1/health", root="/tmp/none")
        self.assertIsNone(build.call_args.args[0])

    def test_open_without_repositories_makes_no_request(self):
        with self.assertRaises(mgmt.MgmtSyncError):
            mgmt.open_install_grant_on_server(root="/tmp/none", repositories=[], os_family="ubuntu")
        self.assertEqual(self.calls, [])

    def test_native_os_release_family_is_normalized_and_unknown_fails_closed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            os_release = Path(tmp) / "etc" / "os-release"
            os_release.parent.mkdir()
            os_release.write_text('ID=rocky\nID_LIKE="rhel fedora"\n', encoding="utf-8")
            self.assertEqual(mgmt._install_os_family(tmp), "rocky")
            os_release.write_text('ID=unknownos\nID_LIKE=""\n', encoding="utf-8")
            with self.assertRaises(mgmt.MgmtSyncError):
                mgmt._install_os_family(tmp)

    def test_open_without_management_url_makes_no_request(self):
        mgmt.resolve_mgmt_base_url = lambda root=None: ""
        with self.assertRaises(mgmt.MgmtSyncError) as ctx:
            mgmt.open_install_grant_on_server(
                root="/tmp/none", repositories=["archive.ubuntu.com:80"], os_family="ubuntu")
        self.assertIn("No changes were applied.", str(ctx.exception))
        self.assertEqual(self.calls, [])

    def test_open_rejects_non_https_management_origin(self):
        mgmt.resolve_mgmt_base_url = lambda root=None: "http://xyz.example.test:6099"
        with self.assertRaises(mgmt.MgmtSyncError):
            mgmt.open_install_grant_on_server(
                root="/tmp/none", repositories=["archive.ubuntu.com:80"], os_family="ubuntu")

    def test_grant_without_session_credential_fails_closed(self):
        self.response = dict(GRANT)
        self.response.pop("session_secret")
        with self.assertRaises(mgmt.MgmtSyncError):
            mgmt.open_install_grant_on_server(
                root="/tmp/none", repositories=["archive.ubuntu.com:80"], os_family="ubuntu")

    def test_close_posts_grant_id(self):
        self.response = {"grant_id": "ig_abc123", "closed": True}
        out = mgmt.close_install_grant_on_server(root="/tmp/none", grant_id="ig_abc123")
        self.assertTrue(out["closed"])
        self.assertEqual(self.calls, [(
            "POST", self.base + "/v1/install-grant/close", {"grant_id": "ig_abc123"})])

    def test_close_without_grant_id_makes_no_request(self):
        with self.assertRaises(mgmt.MgmtSyncError):
            mgmt.close_install_grant_on_server(root="/tmp/none", grant_id="  ")
        self.assertEqual(self.calls, [])


class AgentPayloadImport(unittest.TestCase):
    """The Agent payload has no Egress engine; mgmt sync must still import."""

    def test_mgmt_sync_imports_without_server_only_modules(self):
        import shutil
        import subprocess
        import tempfile

        payload = __import__("drlink_agent_payload")
        names = set(getattr(payload, "AGENT_PAYLOAD_FILES", ()))
        for attr in dir(payload):
            value = getattr(payload, attr)
            if isinstance(value, (list, tuple, set)) and "drlink_mgmt_sync.py" in value:
                names.update(value)
        names = {n for n in names if isinstance(n, str) and n.endswith(".py")}
        self.assertIn("drlink_mgmt_sync.py", names)
        with tempfile.TemporaryDirectory(prefix="agent-payload-") as tmp:
            for name in names:
                src = ROOT / "lib" / name
                if src.is_file():
                    shutil.copy2(src, Path(tmp) / name)
            self.assertFalse((Path(tmp) / "frp_egress_control.py").exists())
            proc = subprocess.run(
                [sys.executable, "-c", "import drlink_mgmt_sync; print('ok')"],
                cwd=tmp, capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stderr[-800:])


class InstallerProxyEnv(unittest.TestCase):
    def test_env_covers_downloader_processes_only(self):
        env = mgmt.installer_proxy_env(dict(GRANT, proxy_url="http://h.test:18080"))
        self.assertEqual(sorted(env), ["HTTPS_PROXY", "HTTP_PROXY", "http_proxy", "https_proxy"])
        self.assertEqual(set(env.values()), {"http://h.test:18080"})

    def test_credentials_are_never_accepted_in_the_endpoint(self):
        with self.assertRaises(mgmt.MgmtSyncError):
            mgmt.installer_proxy_env({"proxy_url": "http://user:pw@h.test:18080"})

    def test_missing_endpoint_is_refused(self):
        for grant in ({}, {"proxy_url": ""}, {"proxy_url": "ftp://h.test:21"}):
            with self.subTest(grant=grant):
                with self.assertRaises(mgmt.MgmtSyncError):
                    mgmt.installer_proxy_env(grant)


if __name__ == "__main__":
    unittest.main()

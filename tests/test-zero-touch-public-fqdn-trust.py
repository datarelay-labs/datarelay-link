#!/usr/bin/env python3
"""Public FQDN short bootstrap cannot bypass OS TLS or allocator identity proof."""
import importlib.machinery
import importlib.util
import io
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests" / "lib"))
import entry_command  # noqa: E402
_loader = importlib.machinery.SourceFileLoader('zt_public_fqdn_trust', str(ROOT / 'tools/frp-create-client'))
_spec = importlib.util.spec_from_loader(_loader.name, _loader)
CLI = importlib.util.module_from_spec(_spec)
sys.modules[_loader.name] = CLI
_loader.exec_module(CLI)

class PublicFQDNTrustTests(unittest.TestCase):
    def verify(self, authority, code=404, body=b'bootstrap unavailable', *, request_ok=False):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            ca=Path(temp)/"ca.crt"; ca.write_text("fixture")
            cfg={"allocator_public_url":"https://"+authority+"/enroll","tls_ca_cert":str(ca)}
            opener=mock.Mock()
            if request_ok:
                opener.open.return_value=mock.MagicMock()
            else:
                opener.open.side_effect=urllib.error.HTTPError(
                    "https://"+authority+"/ZT000000",code,"fixture",{},io.BytesIO(body))
            with mock.patch.object(CLI,"_test_root",return_value=""), \
                 mock.patch.object(CLI,"fingerprint_from_cert",return_value="a"*64), \
                 mock.patch.object(CLI,"preflight_installer_url") as downstream, \
                 mock.patch("urllib.request.build_opener",return_value=opener) as factory, \
                 mock.patch.object(CLI,"entry_identity",return_value=(mock.sentinel.context,"pin")) as entry:
                result=CLI.validate_zero_touch_prerequisites(cfg,"linux",
                    "https://"+authority+"/fixture/bootstrap-client.sh","a"*64)
            entry.assert_called_once_with(authority,ca)
            self.assertTrue(any(type(arg).__name__=="NoRedirect" for arg in factory.call_args.args))
            opener.open.assert_called_once_with("https://"+authority+"/ZT000000",timeout=5)
            self.assertTrue(downstream.call_args.kwargs["strict_https"])
            self.assertEqual(downstream.call_args.kwargs["ca_file"],ca)
            self.assertEqual(result[1],"pin")
            return result[0]

    def test_public_private_authorities_share_route_probe(self):
        for authority in ("remote.example.test","192.0.2.20:6099","private.example.test"):
            self.assertEqual(self.verify(authority),authority)

    def test_wrong_route_and_redirect_fail_closed(self):
        for code,body in ((404,b"<html>wrong</html>"),(403,b""),(302,b""),(503,b"")):
            with self.subTest(code=code), self.assertRaises(SystemExit):
                self.verify("remote.example.test",code,body)
        with self.assertRaises(SystemExit):
            self.verify("remote.example.test",request_ok=True)

    def test_fqdn_installer_preflight_requires_trusted_https_200_before_ticket(self):
        url = 'https://remote.isoc.ooo/artifacts/agent/bootstrap-client.sh'
        with self.assertRaises(SystemExit):
            CLI.preflight_installer_url('http://remote.isoc.ooo/a', strict_https=True)
        with self.assertRaises(SystemExit):
            CLI.preflight_installer_url('https://user:pass@remote.isoc.ooo/a', strict_https=True)
        for failure in (OSError('untrusted certificate'),
                        urllib.error.HTTPError(url, 404, 'not found', {}, io.BytesIO(b'')),
                        urllib.error.HTTPError(url, 302, 'redirect', {}, io.BytesIO(b'')),
                        urllib.error.HTTPError(url, 503, 'failure', {}, io.BytesIO(b''))):
            with self.subTest(failure=str(failure)):
                opener = mock.Mock()
                opener.open.side_effect = failure
                with mock.patch('urllib.request.build_opener', return_value=opener) as factory:
                    with self.assertRaises(SystemExit):
                        CLI.preflight_installer_url(url, strict_https=True)
                self.assertTrue(any(type(v).__name__ == 'NoRedirect' for v in factory.call_args.args))
                self.assertTrue(any(type(v).__name__ == 'ProxyHandler' for v in factory.call_args.args))
        opener = mock.Mock()
        opener.open.return_value = mock.MagicMock()
        opener.open.return_value.__enter__.return_value.status = 200
        with mock.patch('urllib.request.build_opener', return_value=opener):
            self.assertIsNone(CLI.preflight_installer_url(url, strict_https=True))
        opener.open.assert_called_once()
        request = opener.open.call_args.args[0]
        self.assertEqual(request.get_method(), 'HEAD')
        self.assertEqual(request.full_url, url)

    def test_mixed_public_mcp_and_pinned_allocator_roles(self):
        import frp_frontend as frontend
        # The exact deployed regression: public MCP SNI was also the enrolled
        # allocator authority, even though the latter requires the private CA.
        with self.assertRaisesRegex(ValueError, "ENDPOINT_TLS_ROLE_CONFLICT"):
            frontend.validate_pinned_endpoint_roles(
                allocator_url="https://mcp.link.datarelay.run/enroll",
                control_host="192.0.2.20", frontend_port=443,
                mcp_hostname="MCP.LINK.DATARELAY.RUN.", mcp_mode="AUTO_ACME")
        for mode in ("AUTO_ACME", "USER_CERTIFICATE"):
            with self.subTest(mode=mode):
                frontend.validate_pinned_endpoint_roles(
                    allocator_url="https://remote.datarelay.run/enroll",
                    control_host="192.0.2.20", frontend_port=443,
                    mcp_hostname="mcp.link.datarelay.run", mcp_mode=mode)
        frontend.validate_pinned_endpoint_roles(
            allocator_url="https://remote.datarelay.run/enroll",
            control_host="192.0.2.20", frontend_port=443,
            mcp_hostname="remote.datarelay.run", mcp_mode="PRIVATE_CA")
        frontend.validate_pinned_endpoint_roles(
            allocator_url="https://mcp.link.datarelay.run:6099/enroll",
            control_host="192.0.2.20", frontend_port=443,
            mcp_hostname="mcp.link.datarelay.run", mcp_mode="AUTO_ACME")

    def test_tls_failure_names_pin_and_authority_without_fallback(self):
        import ssl
        import contextlib
        url = "https://mcp.link.datarelay.run/artifacts/agent/bootstrap-client.sh"
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed"))
        stderr = io.StringIO()
        with mock.patch("urllib.request.build_opener", return_value=opener), \
             mock.patch("ssl.create_default_context") as context, \
             contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit):
            CLI.preflight_installer_url(url, strict_https=True, ca_file="/fixture/ca.crt")
        self.assertIn("TLS_CERTIFICATE_VERIFY_FAILED", stderr.getvalue())
        self.assertIn("mcp.link.datarelay.run", stderr.getvalue())
        self.assertIn("Private CA", stderr.getvalue())
        context.assert_called_once_with(cafile="/fixture/ca.crt")
        opener.open.assert_called_once()

    def test_same_fixed_command_for_both_tls_modes(self):
        import frp_zero_touch as zt
        for host in ("remote.example.test","private.example.test","192.0.2.20:6099"):
            public = entry_command.parse(zt.render_entry_command(host,"A3xK9mP2","linux",digest="0"*64))
            pinned = entry_command.parse(zt.render_entry_command(host,"A3xK9mP2","linux",digest="0"*64,pin="A"*43+"="))
            self.assertEqual((public["authority"],public["pin"],pinned["pin"]),(host,None,"A"*43+"="))

if __name__ == '__main__':
    unittest.main(verbosity=2)

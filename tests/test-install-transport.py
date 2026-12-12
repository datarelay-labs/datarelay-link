#!/usr/bin/env python3
"""Deterministic contract tests for the installer-only CONNECT adapter."""
from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_install_transport as transport  # noqa: E402


class InstallTransport(unittest.TestCase):
    def test_authority_accepts_only_explicit_host_and_numeric_port(self):
        self.assertEqual(transport.parse_authority("archive.ubuntu.com:443"),
                         ("archive.ubuntu.com", 443))
        for bad in ("https://archive.ubuntu.com:443", "archive.ubuntu.com", "127.0.0.1:443",
                    "repo.example:0", "repo.example:65536", "a..b.example:443",
                    "repo.example:443/path", "repo.example:+443"):
            with self.subTest(value=bad), self.assertRaises(transport.TransportError):
                transport.parse_authority(bad)

    def test_only_bounded_bodyless_connect_requests_are_accepted(self):
        request = (b"CONNECT repo.example.test:443 HTTP/1.1\r\n"
                   b"Host: repo.example.test:443\r\n\r\n")
        self.assertEqual(transport._parse_connect(request), ("repo.example.test", 443))
        for bad in (
            request.replace(b"CONNECT", b"GET"),
            request[:-2] + b"Content-Length: 1\r\n\r\n",
            request[:-2] + b"Proxy-Authorization: Basic leaked\r\n\r\n",
            request[:-2] + b"Transfer-Encoding: chunked\r\n\r\n",
            request[:-2] + b"Host: duplicate\r\n\r\n",
        ):
            with self.subTest(request=bad), self.assertRaises(transport.TransportError):
                transport._parse_connect(bad)

    def test_scoped_process_environment_removes_proxy_bypass_variables(self):
        env = transport.process_environment({
            "PATH": "/usr/bin", "NO_PROXY": "*", "no_proxy": "repo.example",
            "ALL_PROXY": "http://direct.example:8080", "KEEP": "yes",
        })
        self.assertEqual(env, {"PATH": "/usr/bin", "KEEP": "yes"})

    def test_config_requires_management_tls_identity_and_a_complete_grant(self):
        with tempfile.TemporaryDirectory() as tmp:
            ca = Path(tmp) / "server-ca.pem"
            ca.write_text("test trust anchor placeholder", encoding="ascii")
            config = {
                "server_host": "management.example.test", "server_port": 443,
                "server_ca": str(ca), "grant_id": "ig_0123456789abcdef",
                "session_secret": "one-time-session-secret",
            }
            self.assertIs(transport.validate_config(config), config)
            for field in ("server_host", "server_port", "server_ca", "grant_id", "session_secret"):
                bad = dict(config)
                bad[field] = ""
                with self.subTest(field=field), self.assertRaises(transport.TransportError):
                    transport.validate_config(bad)

    def test_customer_proxy_must_be_complete_and_credential_pairs_match(self):
        base = {"server_host": "management.example.test", "server_port": 443,
                "server_ca": "/unused", "grant_id": "ig_0123456789abcdef",
                "session_secret": "one-time-session-secret"}
        for proxy in (
            {"host": "proxy.example.test", "port": 8080, "username": "u"},
            {"host": "", "port": 8080},
            {"host": "proxy.example.test", "port": 0},
        ):
            with self.subTest(proxy=proxy), self.assertRaises(transport.TransportError):
                transport.validate_config(dict(base, customer_proxy=proxy))

    def test_management_connect_uses_grant_authenticated_upgrade_tunnel(self):
        class FakeTLS:
            def __init__(self):
                self.sent = []
                self.response = bytearray(
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Connection: Upgrade\r\nUpgrade: drlink-install/1\r\n\r\n"
                )
            def sendall(self, data): self.sent.append(data)
            def recv(self, size):
                chunk = bytes(self.response[:size])
                del self.response[:size]
                return chunk
            def close(self): pass

        config = {
            "server_host": "management.example.test", "server_port": 443,
            "server_ca": "/unused", "grant_id": "ig_0123456789abcdef",
            "session_secret": "one-time-session-secret",
        }
        tls = FakeTLS()
        with mock.patch.object(transport, "_connect_management", return_value=tls):
            self.assertIs(transport._server_connect(
                config, ("archive.ubuntu.com", 80)), tls)
        request = b"".join(tls.sent)
        self.assertIn(b"GET /bootstrap/install-relay HTTP/1.1", request)
        self.assertIn(b"X-DRLink-Install-Target: archive.ubuntu.com:80", request)
        self.assertIn(b"Connection: Upgrade", request)
        self.assertIn(b"Upgrade: drlink-install/1", request)
        self.assertIn(b"Proxy-Authorization: Basic ", request)


if __name__ == "__main__":
    unittest.main()

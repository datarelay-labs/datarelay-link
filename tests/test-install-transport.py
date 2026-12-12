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
        self.assertEqual(transport._parse_proxy_request(request),
                         ("repo.example.test", 443, True, None))
        for bad in (
            request.replace(b"CONNECT", b"GET"),
            request[:-2] + b"Content-Length: 1\r\n\r\n",
            request[:-2] + b"Proxy-Authorization: Basic leaked\r\n\r\n",
            request[:-2] + b"Transfer-Encoding: chunked\r\n\r\n",
            request[:-2] + b"Host: duplicate\r\n\r\n",
        ):
            with self.subTest(request=bad), self.assertRaises(transport.TransportError):
                transport._parse_proxy_request(bad)

    def test_http_repository_request_is_tunneled_and_rewritten_to_origin_form(self):
        request = (b"GET http://archive.ubuntu.com/ubuntu/dists/noble/InRelease?x=1 HTTP/1.1\r\n"
                   b"Host: archive.ubuntu.com\r\n"
                   b"User-Agent: apt/2.4\r\nProxy-Connection: Keep-Alive\r\n\r\n")
        host, port, is_connect, forwarded = transport._parse_proxy_request(request)
        self.assertEqual((host, port, is_connect), ("archive.ubuntu.com", 80, False))
        self.assertEqual(forwarded, b"GET /ubuntu/dists/noble/InRelease?x=1 HTTP/1.1\r\n"
                                    b"Host: archive.ubuntu.com\r\n"
                                    b"User-Agent: apt/2.4\r\nConnection: close\r\n\r\n")

    def test_http_repository_request_rejects_host_mismatch_and_non_http_authority(self):
        requests = (
            b"GET http://archive.ubuntu.com/p HTTP/1.1\r\nHost: attacker.example\r\n\r\n",
            b"GET http://user@archive.ubuntu.com/p HTTP/1.1\r\nHost: archive.ubuntu.com\r\n\r\n",
            b"GET https://archive.ubuntu.com/p HTTP/1.1\r\nHost: archive.ubuntu.com\r\n\r\n",
        )
        for request in requests:
            with self.subTest(request=request), self.assertRaises(transport.TransportError):
                transport._parse_proxy_request(request)

    def test_http_repository_host_must_match_nondefault_port_and_method_is_read_only(self):
        valid = (b"GET http://repo.example.test:8080/pkg HTTP/1.1\r\n"
                 b"Host: repo.example.test:8080\r\n\r\n")
        self.assertEqual(transport._parse_proxy_request(valid)[:3],
                         ("repo.example.test", 8080, False))
        invalid = (
            valid.replace(b"Host: repo.example.test:8080\r\n", b"Host: repo.example.test\r\n"),
            valid.replace(b"GET ", b"POST "),
        )
        for request in invalid:
            with self.subTest(request=request), self.assertRaises(transport.TransportError):
                transport._parse_proxy_request(request)

    def test_scoped_process_environment_removes_proxy_bypass_variables(self):
        env = transport.process_environment({
            "PATH": "/usr/bin", "NO_PROXY": "*", "no_proxy": "repo.example",
            "ALL_PROXY": "http://direct.example:8080", "KEEP": "yes",
            "APT_CONFIG": "/tmp/untrusted-apt.conf",
        })
        self.assertEqual(env, {"PATH": "/usr/bin", "KEEP": "yes"})

    def test_supported_package_managers_receive_process_scoped_proxy_overrides(self):
        endpoint = "http://127.0.0.1:43127"
        self.assertEqual(
            transport.scoped_command(["/usr/bin/apt-get", "install", "curl"], endpoint),
            ["/usr/bin/apt-get", "-o", "Acquire::http::Proxy=" + endpoint,
             "-o", "Acquire::https::Proxy=" + endpoint, "install", "curl"],
        )
        for manager in ("dnf", "yum"):
            with self.subTest(manager=manager):
                self.assertEqual(
                    transport.scoped_command([manager, "install", "curl"], endpoint),
                    [manager, "--setopt=*.proxy=" + endpoint, "install", "curl"],
                )
        self.assertEqual(transport.scoped_command(["/bin/true"], endpoint), ["/bin/true"])

    def test_package_manager_arguments_cannot_override_the_grant_proxy(self):
        endpoint = "http://127.0.0.1:43127"
        commands = (
            ["apt-get", "-o", "Acquire::http::Proxy=http://attacker.example"],
            ["apt", "-oAcquire::https::Proxy=direct"],
            ["apt-get", "-c", "/tmp/attacker.conf", "install", "curl"],
            ["apt-get", "-o", "Dir::Etc::sourcelist=/tmp/attacker.list"],
            ["dnf", "--setopt=*.proxy=http://attacker.example"],
            ["yum", "--setopt", "repo.proxy=direct"],
            ["dnf", "--config", "/tmp/attacker.conf", "install", "curl"],
            ["yum", "--repofrompath=attacker,http://attacker.example/repo"],
        )
        for command in commands:
            with self.subTest(command=command), self.assertRaises(transport.TransportError):
                transport.scoped_command(command, endpoint)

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

    def test_customer_connect_is_first_hop_with_basic_auth_and_no_direct_fallback(self):
        class ProxySocket:
            def __init__(self, status=b"HTTP/1.1 200 Connection Established\r\n\r\n"):
                self.sent = []
                self.response = bytearray(status)
                self.closed = False
            def sendall(self, data): self.sent.append(data)
            def recv(self, size):
                chunk = bytes(self.response[:size])
                del self.response[:size]
                return chunk
            def close(self): self.closed = True

        with tempfile.TemporaryDirectory() as temp:
            ca = Path(temp) / "server-ca.crt"
            ca.write_text("fixture CA")
            config = {
                "server_host": "management.example.test", "server_port": 443,
                "server_ca": str(ca), "grant_id": "ig_0123456789abcdef",
                "session_secret": "one-time-session-secret",
                "customer_proxy": {"host": "proxy.example.test", "port": 8080,
                                   "username": "agent-user", "password": "proxy-secret"},
            }
            proxy_sock = ProxySocket()
            wrapped = object()
            with mock.patch.object(transport.socket, "create_connection", return_value=proxy_sock) as connect, \
                 mock.patch.object(transport.ssl, "create_default_context") as context_factory:
                context_factory.return_value.wrap_socket.return_value = wrapped
                self.assertIs(transport._connect_management(config), wrapped)
            connect.assert_called_once_with(("proxy.example.test", 8080), timeout=transport.CONNECT_TIMEOUT)
            context_factory.assert_called_once_with(cafile=str(ca))
            context_factory.return_value.wrap_socket.assert_called_once_with(
                proxy_sock, server_hostname="management.example.test")
            request = b"".join(proxy_sock.sent)
            self.assertIn(b"CONNECT management.example.test:443 HTTP/1.1", request)
            self.assertIn(b"Proxy-Authorization: Basic ", request)
            self.assertNotIn(b"proxy-secret", request)

            denied = ProxySocket(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            with mock.patch.object(transport.socket, "create_connection", return_value=denied) as connect, \
                 mock.patch.object(transport.ssl, "create_default_context") as context_factory:
                with self.assertRaises(transport.TransportError):
                    transport._connect_management(config)
            connect.assert_called_once()
            context_factory.assert_not_called()
            self.assertTrue(denied.closed)

    def test_management_artifact_tunnel_is_pinned_to_server_and_chains_customer_proxy(self):
        class ProxySocket:
            def __init__(self, status=b"HTTP/1.1 200 Connection Established\r\n\r\n"):
                self.sent = []
                self.response = bytearray(status)
                self.closed = False
            def sendall(self, data): self.sent.append(data)
            def recv(self, size):
                chunk = bytes(self.response[:size])
                del self.response[:size]
                return chunk
            def close(self): self.closed = True

        with tempfile.TemporaryDirectory() as temp:
            ca = Path(temp) / "server-ca.crt"
            ca.write_text("fixture CA")
            config = {
                "management_only": True, "server_host": "management.example.test",
                "server_port": 443, "server_ca": str(ca),
                "customer_proxy": {"host": "proxy.example.test", "port": 8080,
                                   "username": "agent-user", "password": "proxy-secret"},
            }
            self.assertIs(transport.validate_config(config), config)
            proxy_sock = ProxySocket()
            with mock.patch.object(transport.socket, "create_connection", return_value=proxy_sock) as connect:
                self.assertIs(transport._management_tunnel_connect(
                    config, ("management.example.test", 443)), proxy_sock)
            connect.assert_called_once_with(("proxy.example.test", 8080), timeout=transport.CONNECT_TIMEOUT)
            request = b"".join(proxy_sock.sent)
            self.assertIn(b"CONNECT management.example.test:443 HTTP/1.1", request)
            self.assertIn(b"Proxy-Authorization: Basic ", request)
            self.assertNotIn(b"proxy-secret", request)

            with mock.patch.object(transport.socket, "create_connection") as connect:
                with self.assertRaises(transport.TransportError):
                    transport._management_tunnel_connect(
                        config, ("updates.example.test", 443))
            connect.assert_not_called()

            direct = ProxySocket()
            no_proxy = dict(config, customer_proxy=None)
            with mock.patch.object(transport.socket, "create_connection", return_value=direct) as connect:
                self.assertIs(transport._management_tunnel_connect(
                    no_proxy, ("management.example.test", 443)), direct)
            connect.assert_called_once_with(("management.example.test", 443),
                                            timeout=transport.CONNECT_TIMEOUT)

            denied = ProxySocket(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            with mock.patch.object(transport.socket, "create_connection", return_value=denied) as connect:
                with self.assertRaises(transport.TransportError):
                    transport._management_tunnel_connect(
                        config, ("management.example.test", 443))
            connect.assert_called_once()
            self.assertTrue(denied.closed)


if __name__ == "__main__":
    unittest.main()

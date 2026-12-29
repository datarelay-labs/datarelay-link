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

    def test_a_server_with_an_ipv6_address_is_reached(self):
        with tempfile.NamedTemporaryFile() as ca:
            config = {"management_only": True, "server_host": "2001:db8::1", "server_port": 6099, "server_ca": ca.name}
            transport.validate_config(config)
            target = transport.parse_authority("[2001:DB8:0::1]:6099", allow_ip=True)
            with mock.patch.object(transport.socket, "create_connection", return_value="socket") as dial:
                self.assertEqual(transport._management_tunnel_connect(config, target), "socket")
                self.assertEqual(dial.call_args[0][0][1], 6099)
            with self.assertRaises(transport.TransportError):
                transport._management_tunnel_connect(config, ("2001:db8::2", 6099))
            for bad in ("[2001:db8::1]", "[::1", "[abc]:443", "2001:db8::1:443"):
                with self.subTest(bad), self.assertRaises(transport.TransportError):
                    transport.parse_authority(bad, allow_ip=True)
            with self.assertRaises(transport.TransportError):  # a repository is always a name
                transport.parse_authority("[2001:db8::1]:443")
            sent = []
            proxied = dict(config, customer_proxy={"host": "proxy.example", "port": 3128})
            sock = mock.Mock(sendall=sent.append)
            with mock.patch.object(transport.socket, "create_connection", return_value=sock), \
                    mock.patch.object(transport, "_read_headers", return_value=b"HTTP/1.1 200 OK\r\n\r\n"):
                transport._management_tunnel_connect(proxied, target)
            self.assertIn(b"\r\nHost: [2001:db8::1]:6099\r\n", sent[0].replace(b"db8:0::1", b"db8::1"))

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
            ["/usr/bin/apt-get", "-o", "Acquire::Queue-Mode=access", "-o", "Acquire::Retries=3",
             "-o", "Acquire::http::Proxy=" + endpoint,
             "-o", "Acquire::https::Proxy=" + endpoint, "install", "curl"],
        )
        for manager in ("dnf", "yum"):
            with self.subTest(manager=manager):
                self.assertEqual(
                    transport.scoped_command([manager, "install", "curl"], endpoint),
                    [manager, "--setopt=*.proxy=" + endpoint, "--setopt=max_parallel_downloads=2", "install", "curl"],
                )
        self.assertEqual(transport.scoped_command(["/bin/true"], endpoint), ["/bin/true"])

    def test_official_lists_of_mirrors_are_read_from_the_origin(self):
        rocky = ("[baseos]\nname=Rocky Linux $releasever - BaseOS\n"
                 "mirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=BaseOS-$releasever$rltype\n"
                 "#baseurl=http://dl.rockylinux.org/$contentdir/$releasever/BaseOS/$basearch/os/\n"
                 "gpgcheck=1\nenabled=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9\n\n")
        fedora = ("[fedora]\nname=Fedora\n#baseurl=http://download.example/pub/fedora/linux/releases/$releasever/Everything/$basearch/os/\n"
                  "metalink=https://mirrors.fedoraproject.org/metalink?repo=fedora-$releasever&arch=$basearch\ngpgcheck=1\n")
        alma = ("[appstream]\nname=AlmaLinux\nmirrorlist=https://mirrors.almalinux.org/mirrorlist/$releasever/appstream\n"
                "# baseurl=https://repo.almalinux.org/almalinux/$releasever/AppStream/$basearch/os/\nenabled=1\n")
        own = "[own]\nname=Own\nbaseurl=https://mirror.example.test/9/\n"
        other = "[epel]\nmetalink=https://mirrors.fedoraproject.org/metalink?repo=epel-9\n#baseurl=https://elsewhere.example/epel/\n"
        import configparser

        def section(text, name):
            parsed = configparser.ConfigParser(interpolation=None)
            parsed.read_string(text)
            return dict(parsed[name])

        for text, name, url in (
                (rocky, "baseos", "https://dl.rockylinux.org/$contentdir/$releasever/BaseOS/$basearch/os/"),
                (fedora, "fedora", "https://dl.fedoraproject.org/pub/fedora/linux/releases/$releasever/Everything/$basearch/os/"),
                (alma, "appstream", "https://repo.almalinux.org/almalinux/$releasever/AppStream/$basearch/os/")):
            new = section(transport._with_official_origins(own + text + other), name)
            self.assertEqual(new["baseurl"], url)
            self.assertFalse({"mirrorlist", "metalink"} & set(new))
            before = section(text, name)
            self.assertEqual(new.get("gpgcheck"), before.get("gpgcheck"))  # packages are checked as before
            self.assertEqual(new.get("gpgkey"), before.get("gpgkey"))
        self.assertEqual(transport._with_official_origins(own + other), own + other)
        with tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as target, \
                mock.patch.object(transport, "YUM_MORE_REPOSITORIES", (source + "/none", source)):
            Path(source, "own.repo").write_text(own)
            self.assertEqual(transport.official_repositories(target, source), [])
            Path(source, "rocky.repo").write_text(rocky)
            self.assertEqual(transport.official_repositories(target, source), ["--setopt=reposdir=%s,%s" % (target, source)])
            self.assertEqual(Path(target, "own.repo").read_text(), own)
            self.assertEqual(Path(source, "rocky.repo").read_text(), rocky)  # the host keeps its files
        self.assertEqual(transport.official_repositories("/nonexistent", "/nonexistent"), [])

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
        ca = tempfile.NamedTemporaryFile(suffix=".pem")
        self.addCleanup(ca.close)
        base = {"server_host": "management.example.test", "server_port": 443,
                "server_ca": ca.name, "grant_id": "ig_0123456789abcdef",
                "session_secret": "one-time-session-secret"}
        good = {"host": "proxy.example.test", "port": 8080}
        # These pass, so each refusal below is about the one field that it changes.
        for proxy in (good, dict(good, username="u", password="p"), dict(good, host="2001:db8::1")):
            transport.validate_config(dict(base, customer_proxy=proxy))
        endpoint, credentials = "proxy endpoint is invalid", "proxy credentials are incomplete"
        for proxy, message in (
            (dict(good, username="u"), credentials), (dict(good, password="p"), credentials),
            (dict(good, host=""), endpoint), (dict(good, host="u:p@proxy.example.test"), endpoint),
            (dict(good, host="http://proxy.example.test"), endpoint),
            (dict(good, port=0), endpoint), (dict(good, port=65536), endpoint), (dict(good, port="x"), endpoint),
        ):
            with self.subTest(proxy=proxy), self.assertRaisesRegex(transport.TransportError, message):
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

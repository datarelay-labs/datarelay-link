#!/usr/bin/env python3
"""The private Control Plane adapter cannot auto-approve proxied public OAuth."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_mcp_bridge as bridge  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402


class BoundedControlTransportTests(unittest.TestCase):
    def test_worker_pool_refuses_unadmitted_connection_and_reuses_workers(self):
        import socket
        import socketserver
        import tempfile
        import threading
        import time
        from unittest.mock import patch
        import drlink_mcp_control as adapter

        entered = threading.Event()
        release = threading.Event()
        handled = []
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                item = self.rfile.readline()
                handled.append((item, threading.get_ident()))
                if item == b"hold\n":
                    entered.set()
                    if not release.wait(3):
                        return
                self.wfile.write(b"ok\n")

        with tempfile.TemporaryDirectory(prefix="drlink-control-pool-") as root:
            path = str(Path(root)/"control.sock")
            with patch.object(adapter,"CONTROL_WORKERS",1):
                server = adapter.BoundedControlServer(path,Handler)
            thread = threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01})
            thread.start()
            def connect():
                sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
                sock.settimeout(2)
                sock.connect(path)
                return sock
            try:
                with connect() as first:
                    first.sendall(b"hold\n")
                    self.assertTrue(entered.wait(2))
                    with connect() as refused:
                        try:
                            refused.sendall(b"must-not-run\n")
                            self.assertEqual(refused.recv(16),b"")
                        except (BrokenPipeError,ConnectionResetError):
                            pass
                    self.assertEqual([item for item,_ in handled],[b"hold\n"])
                    release.set()
                    self.assertEqual(first.recv(16),b"ok\n")
                # Wait for the first authority worker to release its slot.
                deadline=time.monotonic()+2
                while not server._slots.acquire(blocking=False):
                    self.assertLess(time.monotonic(),deadline)
                    time.sleep(.005)
                server._slots.release()
                with connect() as again:
                    again.sendall(b"next\n")
                    self.assertEqual(again.recv(16),b"ok\n")
                self.assertEqual([item for item,_ in handled],[b"hold\n",b"next\n"])
                self.assertEqual(handled[0][1],handled[1][1])
            finally:
                release.set()
                server.shutdown()
                thread.join(2)
                server.server_close()


class OAuthAdapterSourceBoundaryTests(unittest.TestCase):
    def test_only_a_direct_loopback_client_can_use_auto_approval(self):
        allow = bridge.oauth_auto_approval_allowed
        self.assertTrue(allow("127.0.0.1", "127.0.0.1"))
        self.assertTrue(allow("::1", "::1"))
        self.assertFalse(allow("127.0.0.1", "198.51.100.23"))
        self.assertFalse(allow("::1", "2001:db8::1"))
        self.assertFalse(allow("198.51.100.23", "198.51.100.23"))
        self.assertFalse(allow("invalid-peer", "127.0.0.1"))

    def test_control_adapter_uses_peer_and_resolved_source_not_bind_defaults(self):
        source = (ROOT / "lib/drlink_mcp_control.py").read_text(encoding="utf-8")
        self.assertIn("oauth_auto_approval_allowed(peer, source, forwarded)", source)
        self.assertNotIn("bridge.listen_host in", source)


class SpoofedForwardingTests(unittest.TestCase):
    """A loopback reverse proxy (nginx, cloudflared) appends the real client;
    attacker-supplied leading hops must never choose the source identity."""

    def test_attacker_supplied_loopback_hop_does_not_become_the_source(self):
        headers = {"X-Forwarded-For": "127.0.0.1, 203.0.113.9"}
        self.assertEqual(bridge.trusted_oauth_source("127.0.0.1", headers), "203.0.113.9")

    def test_source_identity_cannot_be_chosen_by_the_client(self):
        a = bridge.trusted_oauth_source("127.0.0.1", {"X-Forwarded-For": "198.51.100.1, 203.0.113.9"})
        b = bridge.trusted_oauth_source("127.0.0.1", {"X-Forwarded-For": "198.51.100.2, 203.0.113.9"})
        self.assertEqual(a, "203.0.113.9")
        self.assertEqual(a, b)

    def test_trusted_loopback_hops_are_skipped_from_the_right(self):
        headers = {"X-Forwarded-For": "198.51.100.7, 203.0.113.9, ::ffff:127.0.0.1, ::1"}
        self.assertEqual(bridge.trusted_oauth_source("::1", headers), "203.0.113.9")

    def test_unparseable_hop_fails_closed_to_the_socket_peer(self):
        headers = {"X-Forwarded-For": "203.0.113.9, garbage"}
        self.assertEqual(bridge.trusted_oauth_source("127.0.0.1", headers), "127.0.0.1")

    def test_all_loopback_chain_resolves_to_the_peer(self):
        headers = {"X-Forwarded-For": "127.0.0.1, ::1"}
        self.assertEqual(bridge.trusted_oauth_source("127.0.0.1", headers), "127.0.0.1")

    def test_non_loopback_peer_ignores_forwarding_headers(self):
        headers = {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}
        self.assertEqual(bridge.trusted_oauth_source("198.51.100.23", headers), "198.51.100.23")

    def test_auto_approval_is_denied_when_any_proxy_header_is_present(self):
        allow = bridge.oauth_auto_approval_allowed
        self.assertTrue(allow("127.0.0.1", "127.0.0.1", {}))
        self.assertTrue(allow("127.0.0.1", "127.0.0.1", None))
        for headers in (
            {"X-Forwarded-For": "127.0.0.1"},
            {"X-Real-IP": "127.0.0.1"},
            {"Forwarded": "for=127.0.0.1"},
            {"CF-Connecting-IP": "127.0.0.1"},
            {"True-Client-IP": "127.0.0.1"},
        ):
            self.assertFalse(allow("127.0.0.1", "127.0.0.1", headers), headers)

    def test_proxy_that_does_not_append_cannot_be_used_to_fake_loopback(self):
        headers = {"X-Forwarded-For": "127.0.0.1"}
        source = bridge.trusted_oauth_source("127.0.0.1", headers)
        self.assertFalse(bridge.oauth_auto_approval_allowed("127.0.0.1", source, headers))


class LoopbackRedirectMatchTests(unittest.TestCase):
    """RFC 8252 lets a native client vary only the port of a loopback redirect."""

    @staticmethod
    def matches(registered: str, requested: str) -> bool:
        helper = type("Helper", (), {"_oauth_loopback_http_host": ControlPlane._oauth_loopback_http_host})()
        return ControlPlane._oauth_redirect_uri_matches(helper, registered, requested)

    def test_exact_match_and_ephemeral_loopback_port_are_accepted(self):
        self.assertTrue(self.matches("http://127.0.0.1/callback", "http://127.0.0.1/callback"))
        self.assertTrue(self.matches("http://127.0.0.1/callback", "http://127.0.0.1:53124/callback"))
        self.assertTrue(self.matches("http://localhost/cb", "http://LOCALHOST:8080/cb"))
        self.assertTrue(self.matches("http://[::1]/cb", "http://[::1]:49152/cb"))

    def test_only_the_port_may_differ(self):
        base = "http://127.0.0.1/callback"
        for requested in (
            "http://127.0.0.1:5000/other",
            "http://127.0.0.1:5000/callback?x=1",
            "http://127.0.0.1:5000/callback#frag",
            "http://127.0.0.1:5000/callback;p",
            "http://localhost:5000/callback",
            "http://127.0.0.2:5000/callback",
            "https://127.0.0.1:5000/callback",
            "http://user:pw@127.0.0.1:5000/callback",
            "http://127.0.0.1.evil.example:5000/callback",
        ):
            self.assertFalse(self.matches(base, requested), requested)

    def test_a_registered_port_or_non_loopback_host_never_varies(self):
        self.assertFalse(self.matches("http://127.0.0.1:5000/cb", "http://127.0.0.1:5001/cb"))
        self.assertFalse(self.matches("http://example.com/cb", "http://example.com:8080/cb"))
        self.assertFalse(self.matches("https://127.0.0.1/cb", "https://127.0.0.1:8443/cb"))

    def test_malformed_ports_are_rejected_not_raised(self):
        self.assertFalse(self.matches("http://127.0.0.1/cb", "http://127.0.0.1:notaport/cb"))
        self.assertFalse(self.matches("http://127.0.0.1/cb", "http://127.0.0.1:99999/cb"))


if __name__ == "__main__":
    unittest.main()

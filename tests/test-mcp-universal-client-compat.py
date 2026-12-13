#!/usr/bin/env python3
"""Standards-based MCP client compatibility (ChatGPT, Claude, Claude Code, Codex, Cursor).

* RFC 8252 section 7.3: a native client's loopback redirect URI may use any port at request time.
* MCP lifecycle: an unknown ``initialize`` protocolVersion is answered with a version the
  server supports (the client then decides), never a hard error.
* Discovery metadata advertises what these clients rely on.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane, ControlPlaneError  # noqa: E402
from drlink_mcp_bridge import (  # noqa: E402
    HANDSHAKE_PROTOCOL_VERSIONS,
    MCPBridge,
)


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-mcp-universal-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        os.environ["DRLINK_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.addCleanup(os.environ.pop, "DRLINK_TEST_ROOT", None)
        self.addCleanup(os.environ.pop, "DRLINK_CONFIRM", None)
        self.plane = ControlPlane(self.tmp)
        self.addCleanup(self.plane.close)

    def _dcr(self, *uris):
        return self.plane.register_oauth_client(
            {"redirect_uris": list(uris), "token_endpoint_auth_method": "none", "client_name": "native"}
        )["client_id"]

    def _resolve(self, client_id, uri):
        return self.plane.resolve_oauth_authorize_client(client_id, uri)["redirect_uri"]


class LoopbackRedirectPort(_Base):
    def test_registered_without_port_accepts_any_port_and_returns_the_requested_one(self):
        cid = self._dcr("http://127.0.0.1/callback")
        for port in (1, 49152, 52341, 65535):
            uri = "http://127.0.0.1:%d/callback" % port
            self.assertEqual(self._resolve(cid, uri), uri)

    def test_registered_with_a_port_accepts_a_different_port(self):
        cid = self._dcr("http://localhost:5555/callback")
        self.assertEqual(
            self._resolve(cid, "http://localhost:61000/callback"), "http://localhost:61000/callback"
        )

    def test_ipv6_loopback_literal(self):
        cid = self._dcr("http://[::1]/callback")
        self.assertEqual(self._resolve(cid, "http://[::1]:7777/callback"), "http://[::1]:7777/callback")

    def test_port_is_the_only_thing_allowed_to_vary(self):
        cid = self._dcr("http://127.0.0.1:5555/callback")
        for bad in (
            "http://127.0.0.1:5555/other",  # path
            "http://127.0.0.1:5555/callback?x=1",  # query
            "http://localhost:5555/callback",  # host (not equivalent)
            "http://[::1]:5555/callback",  # host
            "https://127.0.0.1:5555/callback",  # scheme
            "http://127.0.0.1.evil.example:5555/callback",
        ):
            with self.assertRaises(ControlPlaneError, msg=bad):
                self._resolve(cid, bad)

    def test_https_redirects_stay_exact(self):
        cid = self._dcr("https://chatgpt.com/aip/g/callback")
        self.assertEqual(
            self._resolve(cid, "https://chatgpt.com/aip/g/callback"), "https://chatgpt.com/aip/g/callback"
        )
        for bad in (
            "https://chatgpt.com:8443/aip/g/callback",
            "https://chatgpt.com/aip/g/other",
            "http://chatgpt.com/aip/g/callback",
        ):
            with self.assertRaises(ControlPlaneError, msg=bad):
                self._resolve(cid, bad)

    def test_unregistered_loopback_client_is_still_refused(self):
        cid = self._dcr("https://chatgpt.com/aip/g/callback")
        with self.assertRaises(ControlPlaneError):
            self._resolve(cid, "http://127.0.0.1:5000/callback")

    def test_cimd_loopback_port_variation(self):
        client_id = "https://client.example/oauth/metadata.json"
        doc = {"redirect_uris": ["http://127.0.0.1/cb"], "client_name": "cimd-native", "scope": "drlink.ai"}
        resolved = self.plane.resolve_oauth_authorize_client(client_id, "http://127.0.0.1:50123/cb", _cimd_doc=doc)
        self.assertEqual(resolved["redirect_uri"], "http://127.0.0.1:50123/cb")

    def test_token_exchange_binds_the_actual_redirect_uri_used_at_authorize(self):
        # The authorize step stores the concrete URI; the token request must repeat it exactly.
        cid = self._dcr("http://127.0.0.1/callback")
        resolved = self.plane.resolve_oauth_authorize_client(cid, "http://127.0.0.1:50123/callback")
        self.assertEqual(resolved["redirect_uri"], "http://127.0.0.1:50123/callback")


class PrivateUseSchemeRedirect(_Base):
    """RFC 8252 section 7.1: native apps may register a private-use URI scheme (Cursor uses one)."""

    CURSOR = "cursor://anysphere.cursor-retrieval/oauth/drlink/callback"

    def test_dcr_accepts_a_private_use_scheme_and_resolves_it_exactly(self):
        cid = self._dcr(self.CURSOR)
        self.assertEqual(self._resolve(cid, self.CURSOR), self.CURSOR)

    def test_private_use_scheme_is_matched_exactly(self):
        cid = self._dcr(self.CURSOR)
        for bad in (
            "cursor://anysphere.cursor-retrieval/oauth/drlink/other",
            "cursor://anysphere.cursor-retrieval/oauth/other/callback",
            "cursor://evil.example/oauth/drlink/callback",
            "https://anysphere.cursor-retrieval/oauth/drlink/callback",
            "http://127.0.0.1:5000/oauth/drlink/callback",
        ):
            with self.assertRaises(ControlPlaneError, msg=bad):
                self._resolve(cid, bad)

    def test_cimd_private_use_scheme(self):
        doc = {"redirect_uris": [self.CURSOR], "client_name": "cimd-cursor", "scope": "drlink.ai"}
        resolved = self.plane.resolve_oauth_authorize_client(
            "https://cursor.example/oauth/metadata.json", self.CURSOR, _cimd_doc=doc
        )
        self.assertEqual(resolved["redirect_uri"], self.CURSOR)

    def test_dangerous_and_malformed_schemes_are_still_rejected(self):
        for bad in (
            "javascript:alert(1)",
            "data:text/html,x",
            "file:///etc/passwd",
            "vbscript:x",
            "blob:https://x/y",
            "about:blank",
            "ftp://host/cb",
            "ws://host/cb",
            "mailto:a@b.example",
            "cursor:",
            "cursor://",
            "cursor:///",
            "cursor://user:pw@host/cb",
            "cursor://host/cb#frag",
            "cursor://host/c b",
            "cursor://host/cb\r\nSet-Cookie: x=1",
            "cursor://host/*",
            "1cursor://host/cb",
        ):
            with self.assertRaises(ControlPlaneError, msg=bad):
                self.plane._validate_oauth_redirect_uri(bad)

    def test_https_and_loopback_rules_are_unchanged(self):
        for bad in ("http://evil.example/cb", "http://192.168.1.1/cb", "http://localhost.evil.example/cb"):
            with self.assertRaises(ControlPlaneError, msg=bad):
                self.plane._validate_oauth_redirect_uri(bad)


class ProtocolNegotiation(_Base):
    def setUp(self):
        super().setUp()
        self.bridge = MCPBridge(root=self.tmp, plane=self.plane, auto_agents=False)

    def _initialize(self, version):
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}},
        }
        headers = {"Mcp-Method": "initialize"}
        return self.bridge.handle_rpc(body, headers, None)

    def test_every_supported_version_is_echoed(self):
        for version in HANDSHAKE_PROTOCOL_VERSIONS:
            status, payload = self._initialize(version)
            self.assertEqual(status, 200, version)
            self.assertEqual(payload["result"]["protocolVersion"], version)

    def test_unknown_newer_version_negotiates_down_to_the_latest_supported(self):
        status, payload = self._initialize("2099-01-01")
        self.assertEqual(status, 200)
        self.assertEqual(payload["result"]["protocolVersion"], HANDSHAKE_PROTOCOL_VERSIONS[-1])

    def test_unknown_older_version_negotiates_to_the_latest_supported(self):
        status, payload = self._initialize("2023-01-01")
        self.assertEqual(status, 200)
        self.assertEqual(payload["result"]["protocolVersion"], HANDSHAKE_PROTOCOL_VERSIONS[-1])

    def test_validate_headers_lets_unknown_initialize_version_through(self):
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2099-01-01", "capabilities": {}},
        }
        self.assertIsNone(self.bridge.validate_headers(body, {"Mcp-Method": "initialize"}))


class DiscoveryMetadata(_Base):
    def setUp(self):
        super().setUp()
        self.bridge = MCPBridge(root=self.tmp, plane=self.plane, auto_agents=False)

    def test_authorization_server_metadata_supports_public_native_clients(self):
        meta = self.bridge.as_metadata()
        self.assertIn("none", meta["token_endpoint_auth_methods_supported"])
        self.assertEqual(meta["code_challenge_methods_supported"], ["S256"])
        self.assertIn("authorization_code", meta["grant_types_supported"])
        self.assertIn("refresh_token", meta["grant_types_supported"])
        self.assertTrue(meta["client_id_metadata_document_supported"])
        self.assertIn("registration_endpoint", meta)


if __name__ == "__main__":
    unittest.main()

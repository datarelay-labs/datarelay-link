#!/usr/bin/env python3
"""The private Control Plane adapter cannot auto-approve proxied public OAuth."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_mcp_bridge as bridge  # noqa: E402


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
        self.assertIn("oauth_auto_approval_allowed(peer, source)", source)
        self.assertNotIn("bridge.listen_host in", source)


if __name__ == "__main__":
    unittest.main()

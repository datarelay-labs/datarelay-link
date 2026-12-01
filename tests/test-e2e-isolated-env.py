#!/usr/bin/env python3
"""Isolation invariants of the operator-applied isolated HTTPS E2E environment.

The environment must never share a listener, state directory, control socket or
unit with the live Server, the existing Native MCP preview, nginx or frps, and
the third-party tunnel exposure must need an explicit operator flag.
"""
from __future__ import annotations

import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "operator-native-mcp-e2e-isolated.py"


def load():
    spec = importlib.util.spec_from_file_location("e2e_isolated", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class IsolatedUnitTests(unittest.TestCase):
    def setUp(self):
        self.tool = load()
        self.unit = self.tool.unit_content(Path("/opt/drlink-e2e-isolated/releases/" + "a" * 40))

    def test_unit_listens_on_loopback_only_on_a_private_port(self):
        self.assertIn("Environment=DRLINK_MCP_LISTEN=127.0.0.1\n", self.unit)
        self.assertIn("Environment=DRLINK_MCP_PORT=%d\n" % self.tool.PORT, self.unit)
        for taken in (80, 443, 7000, 16105, 16106):
            self.assertNotEqual(self.tool.PORT, taken)

    def test_unit_state_and_socket_never_touch_the_live_server(self):
        self.assertNotRegex(self.unit, r"/var/lib/drlink(?!-e2e-iso)")
        self.assertNotIn("/run/drlink-mcp-native-preview", self.unit)
        self.assertIn("/run/drlink-e2e-isolated/mcp-control.sock", self.unit)
        self.assertIn("ReadWritePaths=%s" % self.tool.STATE_ROOT, self.unit)
        self.assertNotIn("drlink-server.service", self.unit)

    def test_unit_keeps_dangerous_capabilities_off(self):
        self.assertIn("Environment=DRLINK_MCP_SERVER_SELF_ENABLED=0\n", self.unit)
        self.assertIn("Environment=DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED=0\n", self.unit)
        self.assertNotRegex(self.unit, r"AUTO_APPROVE")

    def test_public_url_comes_from_the_tunnel_env_file_not_the_unit(self):
        self.assertIn("EnvironmentFile=%s\n" % self.tool.ENV_FILE, self.unit)
        self.assertNotIn("access.xdr.ooo", self.unit)


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.tool = load()

    def test_isolation_guard_rejects_live_resources(self):
        for port in (80, 443, 7000, 16106):
            with self.assertRaises(RuntimeError):
                self.tool.validate_isolation(port=port)
        with self.assertRaises(RuntimeError):
            self.tool.validate_isolation(state_root=Path("/var/lib/drlink"))
        with self.assertRaises(RuntimeError):
            self.tool.validate_isolation(service="drlink-server.service")
        with self.assertRaises(RuntimeError):
            self.tool.validate_isolation(service="drlink-mcp-native-preview.service")
        self.tool.validate_isolation()

    def test_tunnel_needs_explicit_third_party_consent(self):
        with self.assertRaises(RuntimeError):
            self.tool.require_consent(False)
        self.tool.require_consent(True)

    def test_tunnel_url_parser_accepts_only_https_trycloudflare(self):
        log = "INF |  https://quiet-river-1234.trycloudflare.com  |\n"
        self.assertEqual(self.tool.parse_tunnel_url(log), "https://quiet-river-1234.trycloudflare.com")
        for bad in ("http://a.trycloudflare.com", "https://evil.example.com", "no url here",
                    "https://a.trycloudflare.com.evil.example"):
            self.assertIsNone(self.tool.parse_tunnel_url(bad), bad)

    def test_public_mcp_url_is_the_tunnel_origin_plus_mcp(self):
        self.assertEqual(
            self.tool.public_mcp_url("https://quiet-river-1234.trycloudflare.com"),
            "https://quiet-river-1234.trycloudflare.com/mcp",
        )
        with self.assertRaises(RuntimeError):
            self.tool.public_mcp_url("http://quiet-river-1234.trycloudflare.com")


class ChecklistTests(unittest.TestCase):
    def test_checklist_covers_the_three_user_clients_without_secrets(self):
        text = load().checklist("https://quiet-river-1234.trycloudflare.com/mcp")
        for client in ("Claude Code", "ChatGPT Web", "Claude Web"):
            self.assertIn(client, text)
        self.assertIn("https://quiet-river-1234.trycloudflare.com/mcp", text)
        self.assertIn("NOT_RUN", text)
        self.assertIsNone(re.search(r"(?i)(secret|token|password)\s*[:=]\s*\S{6,}", text))


if __name__ == "__main__":
    unittest.main(verbosity=2)

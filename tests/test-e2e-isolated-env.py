#!/usr/bin/env python3
"""Isolation invariants of the operator-applied isolated HTTPS E2E environment.

The environment must never share a listener, state directory, control socket or
unit with the live Server, the existing Native MCP preview, nginx or frps, and
the public origin is limited to the owner-designated mcp-link FQDN (no third-party tunnel).
"""
from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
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

    def test_public_url_comes_from_the_env_file_not_the_unit(self):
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

    def test_public_origin_is_limited_to_the_designated_mcp_link_fqdn(self):
        self.assertEqual(self.tool.MCP_LINK_HOST, "mcp.link.datarelay.run")
        for ok in ("https://mcp.link.datarelay.run", "https://mcp.link.datarelay.run/"):
            self.assertEqual(self.tool.public_mcp_url(ok), "https://mcp.link.datarelay.run/mcp", ok)
        for bad in (
            "http://mcp.link.datarelay.run",
            "https://evil.example.com",
            "https://mcp.link.datarelay.run.evil.example",
            "https://evil.example.com/mcp.link.datarelay.run",
            "https://mcp.link.datarelay.run@evil.example.com",
            "https://user:pw@mcp.link.datarelay.run",
            "https://mcp.link.datarelay.run:8443",
            "https://mcp.link.datarelay.run/other",
            "https://mcp.link.datarelay.run/?x=1",
            "https://mcp.link.datarelay.run/#frag",
            "",
        ):
            with self.assertRaises(RuntimeError, msg=bad):
                self.tool.public_mcp_url(bad)

    def test_tool_has_no_third_party_tunnel_surface(self):
        for name in ("tunnel_start", "require_consent", "parse_tunnel_url", "CLOUDFLARED", "TUNNEL_UNIT"):
            self.assertFalse(hasattr(self.tool, name), name)
        source = (ROOT / "tools/operator-native-mcp-e2e-isolated.py").read_text(encoding="utf-8").lower()
        for needle in ("cloudflare", "trycloudflare", "--tunnel-start", "third-party-exposure"):
            self.assertNotIn(needle, source, needle)

    def test_cli_modes_exclude_tunnel_and_reject_a_foreign_public_origin(self):
        script = ROOT / "tools/operator-native-mcp-e2e-isolated.py"
        for argv in (["--tunnel-start"], ["--consent-third-party-exposure", "--status"]):
            result = subprocess.run([sys.executable, "-I", str(script), *argv], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2, argv)  # argparse usage error, nothing executed
            self.assertNotIn("E2E_ISOLATED_ERROR", result.stderr, argv)
            self.assertNotIn("--tunnel-start", result.stderr.split("error:")[0], argv)
        for origin in ("https://evil.example.com", ""):
            result = subprocess.run([sys.executable, "-I", str(script), "--set-public-origin", origin],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, origin)
            self.assertIn("E2E_ISOLATED_ERROR=RuntimeError", result.stderr, origin)


class ChecklistTests(unittest.TestCase):
    def test_checklist_covers_the_three_user_clients_without_secrets(self):
        text = load().checklist("https://mcp.link.datarelay.run/mcp")
        for client in ("Claude Code", "ChatGPT Web", "Claude Web"):
            self.assertIn(client, text)
        self.assertIn("https://mcp.link.datarelay.run/mcp", text)
        self.assertIn("NOT_RUN", text)
        self.assertIsNone(re.search(r"(?i)(secret|token|password)\s*[:=]\s*\S{6,}", text))


if __name__ == "__main__":
    unittest.main(verbosity=2)

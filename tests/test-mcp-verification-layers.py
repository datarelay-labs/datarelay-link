#!/usr/bin/env python3
"""system diagnostics mcp must keep endpoint/TLS, OAuth, AI Access, local execution approval and real
command execution apart.  A stored approval, a Healthy endpoint or TLS result, or exit code 0 never
reads as "command execution verified"; Unknown (unverified) is not "not executable" and carries no
advice to change configuration, only the next read-only query."""
from __future__ import annotations

import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane  # noqa: E402

MCP_OK = {
    "public_url": "https://mcp.example.test/mcp", "frontend_routed": True, "backend": "Healthy",
    "bind": "127.0.0.1:1", "protocol": "MCP", "transport": "HTTP", "authentication": "OAuth",
    "auth_model": "AI Identity", "remote_ready": True, "deployment_mode": "single443", "public_url_known": True,
}


class VerificationLayers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-p14-")
        Path(self.tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        self.plane = ControlPlane(self.tmp)

    def tearDown(self):
        self.plane.close()
        os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)

    def _text(self, readiness, reason, accounts=("aella",)):
        status = {"self": None, "local": None, "full": None, "admin": None,
                  "profile_consistency": "STORED", "readiness": readiness, "reason": reason}
        with mock.patch.object(self.plane, "mcp_endpoint_status", return_value=dict(MCP_OK)), \
                mock.patch.object(self.plane, "native_mcp_runtime_status", return_value=status), \
                mock.patch.object(self.plane, "native_mcp_local_accounts", return_value=list(accounts)), \
                mock.patch.object(self.plane, "native_mcp_account_details", return_value=[]):
            return self.plane.diagnostics_mcp()

    def test_five_layers_are_listed_separately(self):
        text = self._text("Unknown", "Stored approval; live owner/AI operation NOT TESTED")
        for label in ("1 Endpoint / TLS", "2 OAuth / AI Identity", "3 AI Access rules",
                      "4 Local execution approval", "5 Command execution"):
            self.assertIn(label, text)

    def test_stored_approval_with_healthy_endpoint_is_not_execution_verified(self):
        text = self._text("Unknown", "Stored approval; live owner/AI operation NOT TESTED")
        self.assertIn("Healthy", text)
        self.assertIn("5 Command execution       : UNVERIFIED", text)
        self.assertNotIn("VERIFIED;", text.replace("UNVERIFIED;", ""))
        self.assertNotIn("Command execution       : Verified", text)
        self.assertIn("does not prove that a command runs", text)

    def test_unknown_is_not_not_executable_and_advises_no_config_change(self):
        text = self._text("Unknown", "Stored approval; live owner/AI operation NOT TESTED")
        self.assertIn("unverified is not the same as not executable", text)
        self.assertIn("no change is advised", text)
        self.assertNotIn("NOT EXECUTABLE", text)
        self.assertNotIn("system execution configure", text)
        self.assertIn("Next query (read-only)    : test ai-access source", text)

    def test_not_ready_is_not_executable_and_names_the_next_action(self):
        text = self._text("Not ready", "No current approved local execution account", accounts=())
        self.assertIn("NOT EXECUTABLE", text)
        self.assertIn("Next action               : system execution configure", text)
        self.assertNotIn("Next query (read-only)", text)

    def test_an_unknown_public_url_is_not_healthy(self):
        unknown = dict(MCP_OK, public_url="Unable to determine (TLS state unavailable)", public_url_known=False,
                       remote_ready=False)
        with mock.patch.object(self.plane, "mcp_endpoint_status", return_value=unknown):
            text = self.plane.diagnostics_mcp()
        self.assertIn("MCP Public Endpoint : Warning", text)
        self.assertRegex(text, r"1 Endpoint / TLS +: Warning")

    def test_endpoint_failure_does_not_hide_the_other_layers(self):
        broken = dict(MCP_OK, frontend_routed=False)
        status = {"self": None, "local": None, "full": None, "admin": None, "profile_consistency": "STORED",
                  "readiness": "Unknown", "reason": "Stored approval"}
        with mock.patch.object(self.plane, "mcp_endpoint_status", return_value=broken), \
                mock.patch.object(self.plane, "native_mcp_runtime_status", return_value=status), \
                mock.patch.object(self.plane, "native_mcp_local_accounts", return_value=["aella"]), \
                mock.patch.object(self.plane, "native_mcp_account_details", return_value=[]):
            text = self.plane.diagnostics_mcp()
        self.assertIn("1 Endpoint / TLS          : Critical", text)
        self.assertIn("5 Command execution       : UNVERIFIED", text)


class ServiceState(unittest.TestCase):
    """A configured MCP service that does not answer is an outage, not Healthy."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.plane = ControlPlane(self.tmp.name)
        self.addCleanup(self.plane.close)

    def state(self, port):
        with mock.patch.object(self.plane, "root", None):
            return self.plane._mcp_backend_state("127.0.0.1:%d" % port)

    def test_the_service_is_asked(self):
        code = [200]

        class Health(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(code[0])
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Health)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        try:
            self.assertEqual(self.state(port), "Healthy")
            code[0] = 503
            self.assertEqual(self.state(port), "Not ready (HTTP 503)")
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(self.state(port), "Not answering")
        self.assertEqual(self.plane._mcp_backend_state("127.0.0.1:%d" % port), "Configured (not checked)")

    def test_an_outage_is_shown_by_status_and_diagnostics(self):
        down = dict(MCP_OK, backend="Not answering", remote_ready=False)
        with mock.patch.object(self.plane, "mcp_endpoint_status", return_value=down):
            text = self.plane.diagnostics_mcp()
            Path(self.tmp.name, "etc/drlink").mkdir(parents=True, exist_ok=True)
            Path(self.tmp.name, "etc/drlink/config.json").write_text("{}")
            status = self.plane.format_status()
        for shown in (text, status):
            self.assertRegex(shown, r"MCP Public Endpoint : Critical \(the MCP service is not serving")
        self.assertRegex(text, r"1 Endpoint / TLS +: Critical")


if __name__ == "__main__":
    unittest.main(verbosity=1)

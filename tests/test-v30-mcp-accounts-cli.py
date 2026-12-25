#!/usr/bin/env python3
"""MCP accounts and connections through the public CLI."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_cli as CLI  # noqa: E402
import drlink_mcp_accounts as MCP  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import frp_cli_catalog as CATALOG  # noqa: E402
import frp_ctl_grammar as GRAMMAR  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

REDIRECT = "https://client.example/callback"
RESOURCE = "https://mcp.example.com/mcp"


class Cli(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-mcp-cli-")
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        for patcher in (
            mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": self.root, "DRLINK_CONFIRM": ""}),
            mock.patch.object(v24, "detect_cli_role", return_value="server"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.plane = ControlPlane(self.root)
        self.addCleanup(self.plane.close)
        self.client = self.plane.register_oauth_client(
            {"redirect_uris": [REDIRECT], "client_name": "Claude \x1b[31m\nfake", "token_endpoint_auth_method": "none"}
        )["client_id"]

    def run_cli(self, *args):
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO("")):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                try:
                    code = CLI.main(list(args))
                except SystemExit as exc:
                    code = exc.code
        return (0 if code is None else code), out.getvalue()

    def ok(self, *args):
        code, text = self.run_cli(*args)
        self.assertEqual(code, 0, text)
        return text

    def fails(self, *args):
        code, text = self.run_cli(*args)
        self.assertNotEqual(code, 0, text)
        return text

    def request(self):
        verifier = "v" * 50
        digest = hashlib.sha256(verifier.encode()).digest()
        return self.plane.create_oauth_pending(
            client_id=self.client,
            redirect_uri=REDIRECT,
            code_challenge=base64.urlsafe_b64encode(digest).decode().rstrip("="),
            resource=RESOURCE,
            source="198.51.100.9",
        )

    def finish(self, pending):
        code = self.plane.complete_oauth_pending_browser(pending["completion_token"])["code"]
        return self.plane.exchange_authorization_code(
            code=code, verifier="v" * 50, redirect_uri=REDIRECT, resource=RESOURCE, client_id=self.client
        )

    def test_account_from_creation_to_disconnect(self):
        self.assertIn("It has no access yet", self.ok("set", "ai-identity", "alice", "mcp-account"))
        self.assertIn("already exists", self.fails("set", "ai-identity", "alice", "mcp-account"))
        text = self.ok("show", "ai-identity", "alice")
        for part in ("MCP account", "WAITING FOR FIRST SIGN-IN", "every request is denied", "Connections : 0"):
            self.assertIn(part, text)
        self.assertIn("No sign-in is waiting", self.ok("show", "ai-requests"))

        pending = self.request()
        text = self.ok("show", "ai-requests")
        self.assertIn("approve-oauth %s <AI-IDENTITY>" % pending["id"], text)
        for part in ("client.example", "198.51.100.9", "not verified", "Check with the person"):
            self.assertIn(part, text)
        # The internal placeholder of unnamed requests is not an identity to manage.
        self.assertNotIn("__oauth", self.ok("show", "ai-identities"))
        from drlink_management_service import ManagementQueryService

        with ManagementQueryService(self.root) as query:
            self.assertEqual([row["name"] for row in query.list_inventory("ai-identity").items], ["alice"])
            self.assertEqual(query.global_search("oauth_unbound", limit=20)["items"], [])
        # The client chooses its own name: it cannot draw on the terminal.
        self.assertNotIn("\x1b", text)
        self.assertNotIn(pending["completion_token"], text)
        self.fails("system", "credential", "approve-oauth", pending["id"])
        self.ok("system", "credential", "approve-oauth", pending["id"], "alice")
        tokens = self.finish(pending)
        text = self.ok("show", "ai-connections")
        ident = re.search(r"aic_[0-9a-f]+", text).group(0)
        self.assertIn("CONNECTED", text)
        self.assertNotIn(tokens["access_token"], text)
        self.assertIn(ident, self.ok("show", "ai-identity", "alice"))
        self.assertIn("Connection closed", self.ok("unset", "ai-connection", ident))
        self.assertIsNone(self.plane.authenticate_principal(tokens["access_token"], resource=RESOURCE))
        self.assertIn("already closed", self.fails("unset", "ai-connection", ident))
        self.assertIn("No MCP client", self.ok("show", "ai-connections"))

    def test_deny_and_limits(self):
        self.ok("set", "ai-identity", "alice", "mcp-account")
        pending = self.request()
        self.ok("system", "credential", "deny-oauth", pending["id"])
        self.assertEqual(MCP.list_requests(self.plane), [])
        self.ok("set", "ai-identity", "alice", "expires", "2099-01-01T00:00:00Z")
        self.ok("set", "ai-identity", "alice", "command-timeout", "90")
        self.ok("set", "ai-identity", "alice", "disabled")
        text = self.ok("show", "ai-identity", "alice")
        for part in ("2099-01-01T00:00:00Z", "stop after 90 seconds", "DISABLED"):
            self.assertIn(part, text)
        # Opening access again is a decision, not a side effect of a script.
        self.fails("set", "ai-identity", "alice", "enabled")
        self.fails("set", "ai-identity", "alice", "expires", "never")
        with mock.patch.dict(os.environ, {"DRLINK_CONFIRM": "yes"}):
            self.ok("set", "ai-identity", "alice", "enabled")
        for bad in (("expires",), ("expires", "tomorrow"), ("command-timeout", "0"), ("owner",)):
            with self.subTest(bad=bad):
                self.fails("set", "ai-identity", "alice", *bad)
        self.assertIn("was not found", self.fails("set", "ai-identity", "nobody", "disabled"))

    def test_commands_are_public_and_server_only(self):
        for path in ("show ai-requests", "show ai-connections", "unset ai-connection"):
            with self.subTest(path=path):
                command = next(item for item in CATALOG.COMMANDS if " ".join(item["path"]) == path)
                self.assertIn("server", str(command["roles"]))
        self.assertLessEqual({"ai-requests", "ai-connections"}, set(GRAMMAR.CONTROL_PLANE_SHOW))
        self.assertIn("ai-connection", GRAMMAR.CONTROL_PLANE_MUTATE)
        with mock.patch.object(v24, "detect_cli_role", return_value="agent"):
            for args in (("show", "ai-connections"), ("show", "ai-requests"), ("unset", "ai-connection", "aic_1")):
                with self.subTest(args=args):
                    self.fails(*args)
        self.assertIn("show ai-requests", CATALOG.domain_help("ai-identity", "server"))


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""P1-4 (second half): `set mcp-server` separates the endpoint/TLS step from local command execution.

The wizard only configures the public endpoint and certificate. A valid certificate or an
approved account does not mean commands can run, so the wizard says that command execution is a
separate step that it does not perform, and names the read-only commands that show its state.
Fake ``io`` and stubbed ``mcp_tls`` keep this independent of the host's real frontend files.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_cli as cli  # noqa: E402


class FakeIO:
    def __init__(self, answers):
        self.answers = list(answers)
        self.out = []

    def ask(self, prompt):
        self.out.append(prompt)
        return self.answers.pop(0) if self.answers else ""

    def write(self, text):
        self.out.append(text)

    @property
    def text(self):
        return "".join(self.out)


def run_wizard(answers, view=None, tls_ok=True):
    io = FakeIO(answers)
    view = view or {"frontend_available": False}
    tls = cli.mcp_tls
    with mock.patch.object(tls, "require_public_frontend", return_value=None), \
            mock.patch.object(tls, "status_view", return_value=view), \
            mock.patch.object(tls, "load_state", return_value={"hostname": "mcp.example.test"}), \
            mock.patch.object(tls, "format_status", return_value="MCP status\n"), \
            mock.patch.object(tls, "preflight_hostname", return_value={"ok": tls_ok}), \
            mock.patch.object(tls, "configure_intent", return_value={}), \
            mock.patch.object(tls, "issue_and_activate", return_value=None):
        rc = cli._guide_mcp_server(mock.Mock(root="/nonexistent-drlink-root"), io=io)
    return rc, io.text


class WizardSteps(unittest.TestCase):
    def test_starts_by_naming_step_one_as_endpoint_and_tls_only(self):
        rc, text = run_wizard(["", "1", "", "n"])
        self.assertEqual(rc, 0)
        first = text.index("Step 1 of 2")
        self.assertIn("Endpoint and TLS", text[first:first + 120])
        self.assertLess(first, text.index("MCP public hostname"))
        self.assertIn("does not set up command execution", text)

    def test_cancel_applies_nothing_and_does_not_claim_step_two(self):
        rc, text = run_wizard(["", "1", "", "n"])
        self.assertIn("Cancelled. No changes were applied.", text)
        self.assertNotIn("Step 2 of 2", text)

    def test_after_activation_step_two_is_separate_and_unverified(self):
        rc, text = run_wizard(["", "1", "", "y"])
        self.assertEqual(rc, 0)
        step2 = text[text.index("Step 2 of 2"):]
        self.assertIn("Local command execution", step2)
        self.assertIn("not configured or verified by this wizard", step2)
        self.assertIn("A valid certificate does not mean commands can run", step2)
        for command in ("system execution status", "system diagnostics mcp", "test ai-access"):
            self.assertIn(command, step2)
        self.assertIn("stored approval only", step2)

    def test_existing_certificate_path_also_shows_step_two(self):
        view = {"frontend_available": True, "certificate": cli.mcp_tls.STATUS_VALID,
                "url": "https://mcp.example.test/mcp"}
        rc, text = run_wizard([], view=view)
        self.assertEqual(rc, 0)
        self.assertIn("Existing certificate retained.", text)
        self.assertIn("Step 2 of 2", text)
        self.assertIn("A valid certificate does not mean commands can run", text)

    def test_preflight_failure_stays_in_step_one(self):
        rc, text = run_wizard(["", "1", "", "y"], tls_ok=False)
        self.assertEqual(rc, 1)
        self.assertNotIn("Step 2 of 2", text)


if __name__ == "__main__":
    unittest.main(verbosity=1)

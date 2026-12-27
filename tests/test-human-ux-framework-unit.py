#!/usr/bin/env python3
"""Unit tests for Human UX framework helpers (not full scenarios)."""
from __future__ import annotations

import sys
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[0]  # tests/
REPO = Path(__file__).resolve().parents[1]  # repo root
HUX = ROOT / "human-ux-e2e"
sys.path.insert(0, str(REPO / "lib"))
sys.path.insert(0, str(HUX))

from framework.command_validator import classify_line, validate_drlink_command  # noqa: E402
from framework.extractors import extract_drlink_commands, extract_ssh_hints  # noqa: E402
from framework.state_machine import WorkflowState, WorkflowStateMachine, role_matrix  # noqa: E402
from framework.transcript import sanitize  # noqa: E402
from framework.types import ExecutionContext  # noqa: E402
import runner as hux_runner  # noqa: E402
from scenarios.ai_access import _expect_effective_result  # noqa: E402
from framework.assertions import ScenarioFailure  # noqa: E402


class ExtractorTests(unittest.TestCase):
    def test_ssh_hint(self):
        hints = extract_ssh_hints("ssh -p 42022 user@remote.xdr.ooo")
        self.assertEqual(hints[0].port, 42022)
        self.assertEqual(hints[0].host, "remote.xdr.ooo")

    def test_drlink_commands(self):
        text = "Next:\n  sudo drlink system synchronize\nshow remote-services\n"
        cmds = extract_drlink_commands(text)
        self.assertIn("system synchronize", cmds)
        self.assertIn("show remote-services", cmds)


class CommandValidatorTests(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(classify_line("sudo drlink show status").kind.value, "DRLINK_COMMAND")
        self.assertEqual(classify_line("https://remote.xdr.ooo/i/x").kind.value, "URL")
        self.assertEqual(classify_line("ssh -p 22 u@h").kind.value, "CONNECTION_EXAMPLE")

    def test_validate_synchronize(self):
        findings = validate_drlink_command(
            "sudo drlink system synchronize", execution_context="AGENT_HOST"
        )
        self.assertEqual(findings, [])


class StateMachineTests(unittest.TestCase):
    def test_forbidden_on_agent(self):
        sm = WorkflowStateMachine(state=WorkflowState.REMOTE_SERVICE_HEALTHY)
        err = sm.assert_command_legality("set remote-access office", ExecutionContext.AGENT_HOST)
        self.assertIsNotNone(err)

    def test_role_matrix(self):
        m = role_matrix()
        self.assertEqual(m["remote-service"]["owner"], "AGENT_HOST")
        self.assertEqual(m["remote-access"]["owner"], "DRLINK_SERVER")


class SanitizeTests(unittest.TestCase):
    def test_ticket_redacted(self):
        ticket = "bt1." + ("a" * 16) + "." + ("b" * 64)
        out = sanitize("cmd " + ticket)
        self.assertNotIn(ticket, out)
        self.assertIn("bt1.<REDACTED>", out)

    def test_fixed_entry_locator_redacted_in_context(self):
        for raw in ("sudo bash -c 's=$(curl -fsS https://remote.example/A3xK9mP2);if",
                    "$s=(curl.exe -fsS https://remote.example/A3xK9mP2)-join",
                    "FRP_BOOTSTRAP_LOCATOR=A3xK9mP2"):
            self.assertNotIn("A3xK9mP2", sanitize(raw))
        self.assertEqual(sanitize("https://remote.example/enroll"), "https://remote.example/enroll")

    def test_compact_credential_redacted_in_context(self):
        compact = "AbcdEFghij1234_-KLMNOP"
        url_out = sanitize("curl -fsSL https://remote.xdr.ooo/i/%s|sudo bash" % compact)
        env_out = sanitize("$env:FRP_BOOTSTRAP_TICKET = '%s'" % compact)
        self.assertNotIn(compact, url_out)
        self.assertNotIn(compact, env_out)
        self.assertIn("/i/<REDACTED>", url_out)
        self.assertIn("FRP_BOOTSTRAP_TICKET", env_out)


class RunnerSelectionTests(unittest.TestCase):
    def test_empty_filter_selection_fails_without_running_or_reviewing(self):
        stderr = StringIO()
        with patch.object(hux_runner, "all_scenarios", return_value=[]), \
             patch.object(hux_runner, "prepare_review_artifact") as prepare, \
             redirect_stderr(stderr):
            rc = hux_runner.main(["--scenario", "NO-SUCH-SCENARIO"])
        self.assertEqual(rc, 2)
        self.assertIn("no Human UX scenarios matched", stderr.getvalue())
        prepare.assert_not_called()


class ScenarioGateTests(unittest.TestCase):
    def test_ai_access_allow_gate_checks_effective_result_not_rule_name(self):
        _expect_effective_result("Effective Result: ALLOW\nMatched Rules: allow-exec", "ALLOW")
        with self.assertRaises(ScenarioFailure):
            _expect_effective_result("Effective Result: DENY\nMatched Rules: allow-exec", "ALLOW")


if __name__ == "__main__":
    unittest.main()

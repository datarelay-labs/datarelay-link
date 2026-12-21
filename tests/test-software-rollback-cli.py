#!/usr/bin/env python3
"""Public CLI surface of the independent software rollback.

``system update check-rollback`` is the read-only pre-check and
``system update rollback`` applies it after an explicit answer.  Help, ``?`` and
wrong input must never reach the command, and the existing configuration-revision
``system rollback`` keeps its meaning.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import frp_ctl_grammar as grammar  # noqa: E402


class SoftwareRollbackCliTest(unittest.TestCase):
    def test_check_rollback_is_a_read_only_server_command(self):
        cmd = grammar.CATALOG.find(["system", "update", "check-rollback"])
        self.assertIsNotNone(cmd)
        self.assertEqual(cmd["roles"], "server")
        self.assertFalse(cmd["destructive"])
        self.assertEqual(cmd["risk"], "none")
        result = grammar.match(["system", "update", "check-rollback"], "server")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["action"], "update_rollback")
        self.assertEqual(result.get("rollback_check"), "1")
        self.assertEqual(result["passthrough"], [])

    def test_rollback_changes_state_and_asks_for_confirmation(self):
        cmd = grammar.CATALOG.find(["system", "update", "rollback"])
        self.assertIsNotNone(cmd)
        self.assertEqual(cmd["roles"], "server")
        self.assertTrue(cmd["destructive"])
        self.assertEqual(cmd["confirmation"], "y_n")
        result = grammar.match(["system", "update", "rollback"], "server")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["action"], "update_rollback")
        self.assertNotEqual(result.get("rollback_check"), "1")

    def test_agent_role_cannot_use_either_command(self):
        for tail in ("rollback", "check-rollback"):
            result = grammar.match(["system", "update", tail], "client")
            self.assertEqual(result["status"], "role", result)

    def test_options_are_rejected_without_running_anything(self):
        for tokens in (["system", "update", "rollback", "--yes"],
                       ["system", "update", "rollback", "--source", "/tmp/x"],
                       ["system", "update", "check-rollback", "--force"]):
            result = grammar.match(tokens, "server")
            self.assertEqual(result["status"], "error", (tokens, result))
            self.assertNotEqual(result.get("action"), "update_rollback")

    def test_extra_words_are_not_forwarded(self):
        for tokens in (["system", "update", "rollback", "abc1234"],
                       ["system", "update", "check-rollback", "now"]):
            result = grammar.match(tokens, "server")
            self.assertNotEqual(result.get("status"), "ok", (tokens, result))
            self.assertNotEqual(result.get("action"), "update_rollback")

    def test_help_forms_never_dispatch(self):
        for tokens in (["system", "update", "rollback", "?"],
                       ["system", "update", "check-rollback", "?"]):
            result = grammar.match(tokens, "server")
            self.assertNotEqual(result.get("action"), "update_rollback", (tokens, result))
            self.assertEqual(result["status"], "ok", (tokens, result))
            self.assertEqual(result.get("action"), "context_help", (tokens, result))
        # Commands take no --options in this tree: "--help" is rejected like any
        # other option, and it must never reach the command.
        for tokens in (["system", "update", "rollback", "--help"],
                       ["system", "update", "check-rollback", "--help"]):
            result = grammar.match(tokens, "server")
            self.assertEqual(result["status"], "error", (tokens, result))
            self.assertNotEqual(result.get("action"), "update_rollback", (tokens, result))

    def test_rollback_help_describes_pre_check_and_approval(self):
        text = grammar.match(["system", "update", "rollback", "?"], "server")["message"]
        self.assertIn("system update check-rollback", text)
        self.assertIn("previous", text.lower())
        self.assertIn("y/N", text)
        self.assertNotIn("--", text)

    def test_update_help_lists_both_commands_for_server_only(self):
        server = grammar._update_help("server")
        agent = grammar._update_help("client")
        self.assertIn("system update rollback", server)
        self.assertIn("system update check-rollback", server)
        self.assertNotIn("rollback", agent)
        listing = grammar.help_text(["system", "update"], "server")
        self.assertIn("rollback", listing)
        self.assertIn("check-rollback", listing)

    def test_tab_completion_offers_both(self):
        hits = grammar.completion_candidates("system update ", "server", [], {}, [])
        self.assertIn("rollback", hits)
        self.assertIn("check-rollback", hits)
        agent = grammar.completion_candidates("system update ", "client", [], {}, [])
        self.assertNotIn("rollback", agent)

    def test_configuration_revision_rollback_is_unchanged(self):
        cmd = grammar.CATALOG.find(["system", "rollback"])
        self.assertEqual(cmd["summary"], "Rollback configuration to a prior revision")
        self.assertIsNone(cmd["internal"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

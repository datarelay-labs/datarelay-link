#!/usr/bin/env python3
"""CLI-DISC-001: distinguish new Rule selectors from global AI Access toggles."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_cli_catalog as catalog  # noqa: E402
from frp_ctl_grammar import completion_candidates, context_help, format_tab_candidates, match  # noqa: E402


class AiAccessRuleDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.inventory = {catalog.C_AI_RULE: ["existing-rule", "zeta-rule"]}

    def _complete(self, line, *, trailing=True):
        return completion_candidates(
            line, "server", [], {}, [], trailing=trailing, inventory=self.inventory
        )

    def test_root_tab_lists_existing_rules_and_reserved_global_toggles(self):
        self.assertEqual(
            self._complete("set ai-access "),
            ["enabled", "disabled", "existing-rule", "zeta-rule"],
        )

    def test_rule_prefix_completes_existing_rule_case_insensitively(self):
        self.assertEqual(self._complete("set ai-access ex", trailing=False), ["existing-rule"])

    def test_empty_rule_inventory_still_teaches_how_to_type_a_new_name(self):
        candidates = completion_candidates("set ai-access ", "server", [], {}, [], trailing=True)
        self.assertEqual(candidates, ["enabled", "disabled"])
        text = format_tab_candidates("set ai-access ", candidates, "server")
        self.assertIn("Type a new Rule name to create", text)

    def test_arbitrary_new_rule_name_remains_valid_public_grammar(self):
        result = match(
            ["set", "ai-access", "first-custom-rule", "source", "identity",
             "destination", "service", "permission", "read-only", "enabled"],
            "server",
        )
        self.assertEqual(result["status"], "ok")

    def test_agent_tab_finds_role_valid_child_below_server_only_parent(self):
        candidates = completion_candidates(
            "system diff ", "client", [], {}, [], trailing=True
        )
        self.assertEqual(candidates, ["configuration"])

    def test_tab_display_teaches_arbitrary_new_name_without_executing_it(self):
        candidates = self._complete("set ai-access ")
        text = format_tab_candidates("set ai-access ", candidates, "server")
        self.assertIn("<RULE>", text)
        self.assertIn("Type a new Rule name to create", text)
        self.assertIn("existing-rule  Edit this AI Access Rule", text)
        self.assertIn("Global enforcement ON", text)
        self.assertIn("DENY ALL", text)

    def test_help_separates_global_and_rule_local_enabled_state(self):
        for text in (
            catalog.domain_help("ai-access", "server"),
            context_help(["set", "ai-access"], "server"),
            catalog.command_help(catalog.find(["set", "ai-access"])),
        ):
            self.assertIn("global enforcement", text.lower())
            self.assertIn("Rule-local", text)
            self.assertIn("enabled and disabled", text)
            self.assertIn("Rule names", text)


if __name__ == "__main__":
    unittest.main()

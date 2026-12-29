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
        self.inventory = {
            catalog.C_AI_RULE: ["existing-rule", "zeta-rule"],
            catalog.C_REMOTE_RULE: ["remote-existing"],
            catalog.C_INTERNET_RULE: ["internet-existing"],
            "configuration-revisions": ["14", "13", "12"],
        }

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

    def test_ambiguous_rule_prefix_preserves_every_matching_selector(self):
        self.inventory[catalog.C_AI_RULE] = ["shared-alpha", "shared-alpine"]
        self.assertEqual(
            self._complete("set ai-access share", trailing=False),
            ["shared-alpha", "shared-alpine"],
        )

    def test_empty_rule_inventory_still_teaches_how_to_type_a_new_name(self):
        candidates = completion_candidates("set ai-access ", "server", [], {}, [], trailing=True)
        self.assertEqual(candidates, ["enabled", "disabled"])
        text = format_tab_candidates("set ai-access ", candidates, "server")
        self.assertIn("Type a new Rule name to create", text)

    def test_unmatched_new_rule_prefix_still_explains_free_form_creation(self):
        for resource, title in (("remote-access", "Remote Access Rule"),
                                ("internet-access", "Internet Access Rule"),
                                ("ai-access", "AI Access Rule")):
            with self.subTest(resource=resource):
                line = "set %s custom-prefix" % resource
                candidates = self._complete(line, trailing=False)
                self.assertEqual(candidates, [])
                text = format_tab_candidates(line, candidates, "server")
                self.assertIn("No existing %s matches this prefix." % title, text)
                self.assertIn("Type a new Rule name to create it", text)
                self.assertIn("an existing name edits that Rule", text)
                self.assertRegex(text, "enabled(, disabled and enforcement| and disabled)")

    def test_unknown_rule_tail_does_not_masquerade_as_selector_prefix(self):
        for line in ("set ai-access existing-rule unknown-field",
                     "set ai-access custom-prefix "):
            with self.subTest(line=line):
                self.assertEqual(format_tab_candidates(line, [], "server"), "")

    def test_arbitrary_new_rule_name_remains_valid_public_grammar(self):
        result = match(
            ["set", "ai-access", "first-custom-rule", "source", "identity",
             "destination", "service", "permission", "read-only", "enabled"],
            "server",
        )
        self.assertEqual(result["status"], "ok")

    def test_reserved_global_tokens_cannot_be_reinterpreted_as_rule_names(self):
        for resource in ("remote-access", "internet-access", "ai-access"):
            with self.subTest(resource=resource):
                for toggle in ("enabled", "disabled"):
                    global_result = match(["set", resource, toggle], "server")
                    self.assertEqual(global_result["status"], "ok", global_result)
                    reserved_as_rule = match(
                        ["set", resource, toggle, "source", "identity",
                         "destination", "service", "permission", "read-only", "enabled"],
                        "server",
                    )
                    self.assertEqual(reserved_as_rule["status"], "error", reserved_as_rule)

    def test_agent_tab_finds_role_valid_child_below_server_only_parent(self):
        candidates = completion_candidates(
            "system diff ", "client", [], {}, [], trailing=True
        )
        self.assertEqual(candidates, ["configuration"])

    def test_remote_and_internet_rule_completion_teaches_selector_vs_global_toggle(self):
        for resource, rule in (("remote-access", "remote-existing"),
                               ("internet-access", "internet-existing")):
            with self.subTest(resource=resource):
                line = "set %s " % resource
                candidates = self._complete(line)
                self.assertIn(rule, candidates)
                text = format_tab_candidates(line, candidates, "server")
                self.assertIn("<RULE>", text)
                self.assertIn("existing Rule to edit", text)
                self.assertIn("DENY ALL", text)

    def test_unset_completion_separates_single_rule_from_bulk_policy_reset(self):
        for resource, rule in (
            ("remote-access", "remote-existing"),
            ("internet-access", "internet-existing"),
            ("ai-access", "existing-rule"),
        ):
            with self.subTest(resource=resource):
                line = "unset %s " % resource
                candidates = self._complete(line)
                self.assertIn(rule, candidates)
                self.assertIn("policy", candidates)
                text = format_tab_candidates(line, candidates, "server")
                title = {"remote-access": "Remote Access", "internet-access": "Internet Access",
                         "ai-access": "AI Access"}[resource]
                self.assertIn("Delete only this %s Rule" % title, text)
                self.assertIn("DANGER: reset ALL", text)

    def test_server_revision_diff_completion_exposes_both_revision_operands(self):
        candidates = self._complete("system diff ")
        self.assertIn("configuration", candidates)
        self.assertIn("14", candidates)
        text = format_tab_candidates("system diff ", candidates, "server")
        self.assertIn("Use two revision IDs", text)
        self.assertEqual(self._complete("system diff 14 "), ["13", "12"])
        agent_candidates = completion_candidates(
            "system diff ", "client", [], {}, [], trailing=True, inventory=self.inventory
        )
        self.assertEqual(agent_candidates, ["configuration"])

    def test_tab_display_teaches_arbitrary_new_name_without_executing_it(self):
        candidates = self._complete("set ai-access ")
        text = format_tab_candidates("set ai-access ", candidates, "server")
        self.assertIn("<RULE>", text)
        self.assertIn("Type a new Rule name to create", text)
        self.assertIn("existing-rule  Edit this AI Access Rule", text)
        self.assertIn("Start AI Access", text)
        self.assertIn("DENY ALL", text)

    def test_help_separates_global_and_rule_local_enabled_state(self):
        cases = (
            (catalog.domain_help("ai-access", "server"), "starts and stops AI Access"),
            (context_help(["set", "ai-access"], "server"), "starts and stops AI Access"),
            (catalog.command_help(catalog.find(["set", "ai-access"])), "starts and stops AI Access"),
            (catalog.domain_help("remote-access", "server"), "ALLOW ALL"),
            (catalog.domain_help("internet-access", "server"), "DENY ALL"),
        )
        for text, consequence in cases:
            with self.subTest(consequence=consequence):
                self.assertIn(consequence.lower(), text.lower())
                self.assertIn("Rule-local", text)
                self.assertRegex(text, "enabled(, disabled and enforcement| and disabled)")
                self.assertIn("Rule names", text)

    def test_unset_context_help_explains_rule_delete_vs_bulk_reset_impact(self):
        for resource, impact in (
            ("remote-access", "effective access becomes DENY ALL"),
            ("internet-access", "effective access becomes DENY ALL"),
            ("ai-access", "effective access becomes DENY ALL"),
        ):
            with self.subTest(resource=resource):
                text = context_help(["unset", resource], "server")
                self.assertIn("Remove one", text)
                self.assertIn(impact, text)
                self.assertIn("confirmation", text.lower())


if __name__ == "__main__":
    unittest.main()

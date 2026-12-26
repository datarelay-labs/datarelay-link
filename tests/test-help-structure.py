#!/usr/bin/env python3
"""Help order: what it does, what changes, what to run next.  Internal tags carry a plain meaning and
the decision-relevant Impact comes before the argument tables.  unset enrollment separates
withdrawing an active enrollment from deleting retained history; system execution separates the
stored-approval query from configure and withdraw; system restore names its read-only pre-check."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_cli_catalog as catalog  # noqa: E402
import frp_ctl_grammar as g  # noqa: E402


def help_text(*path):
    return catalog.command_help(g.CATALOG.find(list(path)))


class HelpStructure(unittest.TestCase):
    def test_impact_comes_before_arguments_and_examples(self):
        for path in (("system", "restore"), ("unset", "enrollment"), ("system", "update", "product"),
                     ("system", "execution")):
            with self.subTest(path=path):
                text = help_text(*path)
                self.assertIn("Impact:", text)
                for later in ("Arguments:", "Examples:", "Risk:", "Confirmation:"):
                    if later in text:
                        self.assertLess(text.index("Impact:"), text.index(later), (path, later))

    def test_internal_tags_have_a_plain_meaning(self):
        text = help_text("unset", "enrollment")
        self.assertIn("Risk: irreversible (cannot be undone)", text)
        self.assertIn("Confirmation: y_n (asks y/N before it applies)", text)
        seen = set()
        for cmd in g.CATALOG.COMMANDS:
            for key, table in (("risk", catalog._RISK_PLAIN), ("confirmation", catalog._CONFIRM_PLAIN)):
                value = str(cmd.get(key) or "none")
                if value != "none" and not cmd.get("hidden"):
                    seen.add((key, value))
                    self.assertIn(value, table, (cmd["path"], key, value))
        self.assertTrue(seen)

    def test_unset_enrollment_separates_withdraw_from_delete_and_rerun(self):
        text = help_text("unset", "enrollment")
        self.assertIn("withdraws its approval", text)
        self.assertIn("this is not deleting history", text)
        self.assertIn("removes only the retained record", text)
        self.assertIn("Running it again after it succeeded", text)
        self.assertIn("show enrollments", text)

    def test_system_execution_status_is_not_a_verification(self):
        text = help_text("system", "execution")
        self.assertIn("status only reads the stored approval and does not verify", text)
        self.assertIn("configure approves", text)
        self.assertIn("withdraw removes that approval", text)

    def test_restore_names_the_read_only_precheck_first(self):
        text = help_text("system", "restore")
        impact = text[text.index("Impact:"):]
        self.assertTrue(impact.startswith("Impact: Check the archive first with: system backup validate"), impact[:120])
        self.assertIn("restarts services", impact)
        self.assertIn("Credentials, access settings and the local execution approval", impact)
        # the pre-check command really exists in the public catalog
        self.assertIsNotNone(g.CATALOG.find(["system", "backup", "validate"]))

    def test_referenced_next_commands_exist(self):
        for path in (("show", "enrollments"), ("test", "ai-access"), ("system", "backup", "validate")):
            self.assertIsNotNone(g.CATALOG.find(list(path)), path)


if __name__ == "__main__":
    unittest.main(verbosity=1)

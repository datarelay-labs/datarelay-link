#!/usr/bin/env python3
"""UX-06: the existing Access Rule Wizards show Rule expiry without adding a prompt."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_rule_expiry as rx  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_v24_wizard as wiz  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)


class _Cancel(Exception):
    pass


def _capture_review(runner):
    """Run a Wizard with prompts stubbed; return the Review lines and the prompt count."""
    seen = {"lines": None, "prompts": 0}

    def review(io, session, lines):
        seen["lines"] = list(lines)
        return "cancel"

    def count(value):
        def inner(*a, **k):
            seen["prompts"] += 1
            return value
        return inner

    with mock.patch.object(wiz, "_review_menu", side_effect=review), \
            mock.patch.object(wiz, "_select_network_selector", side_effect=lambda *a, **k: (count("office"))()), \
            mock.patch.object(wiz, "_select_service", side_effect=lambda *a, **k: (count("ssh"))()), \
            mock.patch.object(wiz, "_ask_yes_no", side_effect=lambda *a, **k: (count(True))()), \
            mock.patch.object(wiz, "_ask_choice", side_effect=lambda *a, **k: (count("whitelist"))()), \
            mock.patch.object(wiz, "_ask_expires", side_effect=lambda *a, **k: seen.__setitem__("expires_asked", seen.get("expires_asked", 0) + 1) or ""), \
            mock.patch.object(wiz, "_io", return_value=wiz.ScriptedIO([])), \
            mock.patch.object(rx, "utcnow", return_value=T0):
        with mock.patch("sys.stdout"):
            runner()
    return seen


class WizardExpiryReview(unittest.TestCase):
    def setUp(self):
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.tmp = tempfile.mkdtemp(prefix="drlink-ux06-wiz-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plane = ControlPlane(self.tmp)
        self.addCleanup(self.plane.close)
        self.addCleanup(os.environ.pop, "DRLINK_CONFIRM", None)
        v24.ensure_v2_schema(self.plane.conn)
        p = self.plane
        v24.set_network_object(p, "office", type="ip", value="198.51.100.9", oneshot=True)
        v24.set_network_object(p, "lan", type="ip", value="192.0.2.77", oneshot=True)
        v24.set_service_object(p, "ssh", type="tcp", port=22, oneshot=True)
        with mock.patch.object(rx, "utcnow", return_value=T0):
            v24.set_access_rule(p, "remote", "temp", mode="whitelist", source="office",
                                destination="lan", service="ssh", enabled=True, oneshot=True,
                                expires="24h")
            v24.set_access_rule(p, "remote", "perm", mode="whitelist", source="office",
                                destination="lan", service="ssh", enabled=True, oneshot=True)

    def _review(self, name):
        return _capture_review(lambda: wiz.run_access_rule_wizard(self.plane, "remote-access", name))

    def test_review_shows_remaining_time_and_admission_only_note_for_a_limited_rule(self):
        text = "\n".join(self._review("temp")["lines"])
        self.assertIn("Expires", text)
        self.assertIn("2026-12-02T12:00:00Z", text)
        self.assertIn("1d 0h 0m remaining", text)
        self.assertIn("already admitted", text)
        self.assertIn("expires 24h", text)  # the existing one-shot grammar, not a new command

    def test_edit_asks_the_optional_expires_field_only_for_a_rule_that_has_an_expiry(self):
        # Enter keeps the stored expiry; a rule without one is not asked (create stays unchanged).
        self.assertEqual(self._review("temp").get("expires_asked"), 1)
        self.assertIsNone(self._review("perm").get("expires_asked"))

    def test_review_shows_permanent_for_a_rule_without_expiry(self):
        text = "\n".join(self._review("perm")["lines"])
        self.assertIn("Expires     : permanent", text)

    def test_new_rule_review_says_permanent_by_default(self):
        text = "\n".join(self._review("brand-new")["lines"])
        self.assertIn("Expires     : permanent", text)

    def test_wizard_adds_no_prompt_for_expiry(self):
        # source, destination, service, enabled = 4 prompts on the common path (mode already set).
        self.assertEqual(self._review("perm")["prompts"], 4)

    def test_blacklist_policy_shows_no_expiry_lines(self):
        p = self.plane
        with mock.patch.object(wiz.v24, "get_access_policy", return_value={"mode": "blacklist", "enforcement": "enabled"}):
            lines = _capture_review(lambda: wiz.run_access_rule_wizard(p, "remote-access", "perm"))["lines"]
        self.assertNotIn("Expires", "\n".join(lines))

    def test_expired_rule_is_marked_expired_not_disabled(self):
        later = datetime(2026, 12, 5, 0, 0, 0, tzinfo=timezone.utc)
        lines = wiz._expiry_review_lines("2026-12-02T12:00:00Z", "whitelist", "set remote-access temp", now=later)
        text = "\n".join(lines)
        self.assertIn("EXPIRED", text)
        self.assertNotIn("disabled", text.lower())


if __name__ == "__main__":
    unittest.main()

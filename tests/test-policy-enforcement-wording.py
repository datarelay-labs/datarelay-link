#!/usr/bin/env python3
"""Disabling global policy enforcement must say what it does, before and at confirmation.

Remote Access: disabling enforcement means ALLOW ALL (access is widened).
Internet Access / AI Access: disabling enforcement means DENY ALL (access is narrowed).
Turning off ONE Rule is a different, Rule-local action.  Wording only: behavior and
defaults are not changed here.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_cli_catalog as catalog
from drlink_control_plane import ConfirmationRequired, ControlPlane
import drlink_v24 as v24

PLANES = (
    # menu key, entry id, plane, consequence, label marker, other consequence that must NOT appear
    ("server.remote", "server_ra_disable", "remote", "ALLOW ALL", "DENY ALL"),
    ("server.internet", "server_ia_disable", "internet", "DENY ALL", "ALLOW ALL"),
    ("server.ai", "server_ai_disable", "ai", "DENY ALL", "ALLOW ALL"),
)


class MenuWording(unittest.TestCase):
    def _entry(self, menu, action):
        for entry in catalog.navigation_entries(menu):
            if entry[0] == action:
                return entry
        self.fail("%s has no %s" % (menu, action))

    def test_disable_entry_shows_the_consequence_in_the_label(self):
        for menu, action, _plane, consequence, other in PLANES:
            with self.subTest(menu=menu):
                _a, label, description, kind, target = self._entry(menu, action)
                self.assertIn("Disable Enforcement", label)
                self.assertIn("(%s)" % consequence, label)
                self.assertNotIn(other, label)
                self.assertNotIn(other, description)
                self.assertEqual(kind, "command")
                self.assertTrue(target.endswith(" disabled"), target)

    def test_disable_description_explains_rules_are_kept_but_ignored(self):
        for menu, action, plane, consequence, _other in PLANES:
            with self.subTest(menu=menu):
                description = self._entry(menu, action)[2]
                self.assertIn("this means %s" % consequence, description)
                self.assertIn("kept but ignored", description)

    def test_disable_description_separates_one_rule_from_the_whole_policy(self):
        for menu, action, plane, _consequence, _other in PLANES:
            with self.subTest(menu=menu):
                description = self._entry(menu, action)[2]
                self.assertIn("one Rule only: set %s-access <RULE> disabled" % plane, description)
                # That Rule-local form really is a public command spelling.
                text = catalog.render_navigation_menu(menu)
                self.assertIn("Disable Enforcement (", text)

    def test_enable_entry_says_rules_are_evaluated_again(self):
        for menu, enable in (("server.remote", "server_ra_enable"), ("server.internet", "server_ia_enable")):
            with self.subTest(menu=menu):
                self.assertIn("saved Rules", self._entry(menu, enable)[2])


class ConfirmationWording(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-p03-")
        Path(self.tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ.pop("DRLINK_CONFIRM", None)
        self.plane = ControlPlane(self.tmp)
        v24.set_network_object(self.plane, "src", type="ip", value="198.51.100.10", oneshot=True)
        v24.set_network_object(self.plane, "dst", type="ip", value="198.51.100.20", oneshot=True)
        v24.set_network_object(self.plane, "web", type="fqdn", value="example.com", oneshot=True)
        v24.set_service_object(self.plane, "ssh", type="tcp", port=22, oneshot=True)
        v24.set_access_rule(self.plane, "remote", "allow-ssh", mode="whitelist", source="src",
                            destination="dst", service="ssh", enabled=True, oneshot=True)
        v24.set_access_rule(self.plane, "internet", "allow-ssh", mode="whitelist", source="src",
                            destination="web", service="ssh", enabled=True, oneshot=True)

    def tearDown(self):
        self.plane.close()
        os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)
        os.environ.pop("DRLINK_CONFIRM", None)

    def _impact(self, plane):
        with self.assertRaises(ConfirmationRequired) as ctx:
            v24.set_policy_enforcement(self.plane, plane, False)
        return ctx.exception.impact

    def test_confirmation_shows_before_after_and_the_rule_local_alternative(self):
        for plane, consequence, widened in (("remote", "ALLOW ALL", True), ("internet", "DENY ALL", False)):
            with self.subTest(plane=plane):
                impact = self._impact(plane)
                self.assertEqual(impact["access_broadened"], widened)
                self.assertEqual(impact["access_narrowed"], not widened)
                self.assertIn("Enforcement ENABLED", impact["before"])
                self.assertIn("Enforcement DISABLED", impact["after"])
                self.assertIn(consequence, impact["after"])
                self.assertIn(consequence if plane == "internet" else "reachable", impact["warning"])
                self.assertIn("kept but ignored", impact["warning"])
                self.assertIn("set %s-access <RULE> disabled" % plane, impact["warning"])

    def test_declined_confirmation_changes_nothing(self):
        for plane in ("remote", "internet"):
            with self.subTest(plane=plane):
                before = v24.get_access_policy(self.plane, plane)["enforcement"]
                self._impact(plane)
                after = v24.get_access_policy(self.plane, plane)["enforcement"]
                self.assertEqual(str(before).lower(), str(after).lower())
                self.assertEqual(str(after).lower(), "enabled")


if __name__ == "__main__":
    unittest.main(verbosity=1)

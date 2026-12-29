#!/usr/bin/env python3
"""Changing or removing an enabled Internet Access Rule asks first (section 13).

Runs the public program without a terminal, as another program would: no answer means no change,
and --yes is the only thing that gives one.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402


class EnabledRuleMutationConfirmTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        config = Path(self.root, "etc/drlink/config.json")
        config.parent.mkdir(parents=True)
        config.write_text('{"role":"server"}\n', encoding="utf-8")
        plane = ControlPlane(self.root)
        try:
            for name, value in (("office", "10.0.0.0/24"), ("lab", "10.1.0.0/16")):
                v24.set_network_object(plane, name, type="cidr", value=value, oneshot=True)
            v24.set_network_object(plane, "vendor", type="fqdn", value="api.example.com", oneshot=True)
            v24.set_service_object(plane, "https", type="tcp", port=443, oneshot=True)
            for name, enabled in (("live", True), ("off", False)):
                v24.set_access_rule(plane, "internet", name, mode="whitelist", source="office",
                                    destination="vendor", service="https", enabled=enabled, oneshot=True, confirm=True)
        finally:
            plane.close()

    def rule(self, name):
        """(source, enabled) as stored, or None."""
        plane = ControlPlane(self.root, read_only=True)
        try:
            found = [rule for rule in plane.list_rules("internet") if rule["name"] == name]
            return (found[0]["sources"], bool(found[0]["enabled"])) if found else None
        finally:
            plane.close()

    def run_cli(self, *words, **env):
        env = {**os.environ, "FRP_CTL_TEST_ROOT": self.root, "FRP_DEPLOY_TEST_ROOT": self.root,
               "FRP_SKIP_SYSTEMD": "1", "FRP_CTL_BIN_DIR": str(ROOT / "tools"), **env}
        return subprocess.run([str(ROOT / "tools/drlink"), *words], env=env, stdin=subprocess.DEVNULL,
                              text=True, capture_output=True, timeout=120)

    def test_without_an_answer_an_enabled_rule_stays(self):
        for words in (("unset", "internet-access", "live"),
                      ("set", "internet-access", "live", "source", "lab"),
                      ("set", "internet-access", "live", "disabled")):
            for env in ({}, {"DRLINK_CONFIRM": "yes"}):
                with self.subTest(words=words, env=env):
                    done = self.run_cli(*words, **env)
                    self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
                    self.assertIn("No changes were applied.", done.stdout + done.stderr)
                    self.assertEqual(self.rule("live"), (["office"], True))

    def test_yes_changes_and_removes_an_enabled_rule(self):
        done = self.run_cli("set", "internet-access", "live", "source", "lab", "--yes")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.rule("live"), (["lab"], True))
        done = self.run_cli("unset", "internet-access", "live", "--yes")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIsNone(self.rule("live"))
        self.assertEqual(self.rule("off"), (["office"], False))


if __name__ == "__main__":
    unittest.main()

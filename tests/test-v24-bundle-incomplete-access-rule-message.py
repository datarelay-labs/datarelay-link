#!/usr/bin/env python3
"""OBS-016: a Configuration Bundle with an Access rule but no policy mode must
name the bundle key (`internetAccess.mode`), not the CLI wizard wording.

The CLI path keeps its existing wording; a bundle that sets the mode applies.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_db import ControlPlaneError
from drlink_control_plane import ControlPlane
import drlink_v24 as v24
from drlink_v24_bundle import apply_v24_plan, prepare_v24_plan

RULE = """      - name: allow-web
        source: lan
        destination: web
        service: https
"""


class BundleIncompleteAccessRuleMessage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-obs016-")
        Path(self.tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        self.plane = ControlPlane(self.tmp)
        v24.set_network_object(self.plane, "lan", type="ip", value="10.10.10.20", oneshot=True)
        v24.set_network_object(self.plane, "web", type="fqdn", value="example.com", oneshot=True)
        v24.set_service_object(self.plane, "https", type="tcp", port=443, oneshot=True)

    def tearDown(self):
        self.plane.close()
        for key in ("FRP_DEPLOY_TEST_ROOT", "DRLINK_CONFIRM", "DRLINK_SKIP_ACTIVATION"):
            os.environ.pop(key, None)

    def _bundle_error(self, section: str, rules: str) -> str:
        text = "configurationBundle:\n  context: server\n  %s:\n    rules:\n%s" % (section, rules)
        with self.assertRaises(ControlPlaneError) as ctx:
            apply_v24_plan(self.plane, prepare_v24_plan(self.plane, text))
        return str(ctx.exception)

    def test_internet_bundle_names_the_bundle_key(self):
        msg = self._bundle_error("internetAccess", RULE)
        self.assertIn("internetAccess.mode", msg)
        self.assertIn("whitelist", msg)
        self.assertIn("No changes were applied", msg)
        self.assertNotIn("\n  mode whitelist\n", msg)

    def test_remote_bundle_names_the_bundle_key(self):
        msg = self._bundle_error("remoteAccess", RULE)
        self.assertIn("remoteAccess.mode", msg)
        self.assertIn("blacklist", msg)
        self.assertIn("whitelist", msg)

    def test_other_missing_fields_are_still_reported(self):
        msg = self._bundle_error(
            "internetAccess",
            "      - name: allow-web\n        source: lan\n        destination: web\n",
        )
        # The bundle parser already reports a missing rule field in bundle terms.
        self.assertIn("missing required field 'service'", msg)

    def test_cli_wording_is_unchanged(self):
        with self.assertRaises(ControlPlaneError) as ctx:
            v24.set_access_rule(
                self.plane, "internet", "allow-web",
                source="lan", destination="web", service="https",
                enabled=True, oneshot=True,
            )
        msg = str(ctx.exception)
        self.assertIn("mode whitelist", msg)
        self.assertNotIn("internetAccess.mode", msg)

    def test_bundle_with_mode_still_applies(self):
        text = (
            "configurationBundle:\n  context: server\n  internetAccess:\n"
            "    mode: whitelist\n    rules:\n" + RULE
        )
        apply_v24_plan(self.plane, prepare_v24_plan(self.plane, text))
        self.assertIsNotNone(self.plane._get_rule("internet", "allow-web"))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Configuration Bundle flow is export -> review once -> apply.

The review separates "VALID" (syntax and schema) from "Applicable".  A stale revision with a
change says at the top that the Bundle is not applicable and to export the latest configuration
again; the revision guards themselves are untouched.  test configuration and
system diff configuration share the same review renderer."""
from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_v24_bundle import export_configuration_v24, format_v24_plan, prepare_v24_plan  # noqa: E402


class BundleReview(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-p15-")
        root = Path(self.tmp.name)
        (root / "etc/drlink").mkdir(parents=True)
        (root / "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        self.plane = ControlPlane(self.tmp.name)
        v24.ensure_v2_schema(self.plane.conn)
        v24.set_network_object(self.plane, "obj", type="ip", value="192.0.2.10", oneshot=True)
        self.snapshot = export_configuration_v24(self.plane)

    def tearDown(self):
        self.plane.close()
        self.tmp.cleanup()

    def _review(self):
        return format_v24_plan(prepare_v24_plan(self.plane, self.snapshot, role="server"))

    def test_fresh_bundle_is_valid_and_applicable(self):
        text = self._review()
        self.assertIn("Review result: VALID (syntax and schema only", text)
        self.assertIn("Applicable   : YES", text)
        self.assertNotIn("not applicable", text)

    def test_stale_bundle_with_changes_is_not_applicable_at_the_top(self):
        v24.set_network_object(self.plane, "obj", value="192.0.2.20", oneshot=True)
        text = self._review()
        head = text.splitlines()[:5]
        self.assertTrue(any("not applicable: export the latest configuration again" in l for l in head), head)
        self.assertIn("Applicable   : NO", text)
        # Review success is still reported on its own line, never as applicability.
        self.assertIn("Review result: VALID", text)
        self.assertIn("STALE_CONFIGURATION_REVISION", text)
        self.assertLess(text.index("Applicable   : NO"), text.index("Planned changes:"))

    def test_test_and_diff_configuration_share_one_review_renderer(self):
        source = (ROOT / "lib/drlink_control_cli.py").read_text()
        for name in ("_test_configuration", "_diff_configuration"):
            match = re.search(r"def %s\(.*?\n(?=def )" % name, source, re.S)
            if match:
                self.assertIn("format_v24_plan", match.group(0), name)
        self.assertGreaterEqual(source.count("format_v24_plan(plan)"), 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)

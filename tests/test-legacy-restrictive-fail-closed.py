#!/usr/bin/env python3
"""Legacy policy lookup failures must never disable the restrictive latch."""

import builtins
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane


class LegacyRestrictiveFailClosedTests(unittest.TestCase):
    def test_reconciliation_import_failure_keeps_restrictive_latch(self):
        with tempfile.TemporaryDirectory(prefix="legacy-latch-") as root:
            plane = ControlPlane(str(Path(root) / "control.db"))
            try:
                original_import = builtins.__import__

                def fail_reconciler(name, *args, **kwargs):
                    if name == "drlink_upgrade_reconcile":
                        raise ImportError("injected reconciliation load failure")
                    return original_import(name, *args, **kwargs)

                with mock.patch("builtins.__import__", side_effect=fail_reconciler):
                    self.assertTrue(plane._legacy_unmigrated("internet"))
            finally:
                plane.close()


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unreadable /proc entries must keep worktree process visibility unknown."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import importlib.util

spec = importlib.util.spec_from_file_location("worktree_audit", ROOT / "tools/drlink-worktree-audit.py")
audit = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(audit)


class ProcessVisibilityTests(unittest.TestCase):
    def _proc_fixture(self):
        return [Path("/proc/4242")]

    def test_permission_denied_is_unknown_not_empty(self):
        with patch.object(Path, "exists", return_value=True), \
                patch.object(Path, "iterdir", return_value=self._proc_fixture()), \
                patch("os.readlink", side_effect=PermissionError("denied")):
            self.assertIsNone(audit.active_process_refs(["/worktree"]),
                              "inaccessible process state must not look like no references")

    def test_process_disappearing_during_scan_is_a_benign_race(self):
        with patch.object(Path, "exists", return_value=True), \
                patch.object(Path, "iterdir", return_value=self._proc_fixture()), \
                patch("os.readlink", side_effect=ProcessLookupError("exited")):
            self.assertEqual(audit.active_process_refs(["/worktree"]), {"/worktree": []})


if __name__ == "__main__":
    unittest.main()

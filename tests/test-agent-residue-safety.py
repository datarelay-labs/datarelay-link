#!/usr/bin/env python3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_agent_residue as residue  # noqa: E402


class AgentResidueSafetyTests(unittest.TestCase):
    def test_unreadable_process_executable_aborts_cleanup(self):
        with tempfile.TemporaryDirectory(prefix="agent-residue-") as root:
            paths = [Path(root) / str(index) for index in range(20)]
            expected = {"files": [], "dirs": [], "units": [], "identities": {}}
            with mock.patch.object(residue, "plan", return_value=expected), \
                    mock.patch.object(Path, "glob", return_value=[Path("/proc/123/exe")]), \
                    mock.patch.object(residue.os, "readlink", side_effect=PermissionError("denied")), \
                    mock.patch.object(residue.subprocess, "run") as run:
                with self.assertRaises(residue.Protected):
                    residue.apply(paths, expected, sandbox=False)
            run.assert_not_called()

    def test_vanished_process_is_ignored_during_cleanup_scan(self):
        with tempfile.TemporaryDirectory(prefix="agent-residue-") as root:
            paths = [Path(root) / str(index) for index in range(20)]
            expected = {"files": [], "dirs": [], "units": [], "identities": {}}
            with mock.patch.object(residue, "plan", return_value=expected), \
                    mock.patch.object(Path, "glob", return_value=[Path("/proc/123/exe")]), \
                    mock.patch.object(residue.os, "readlink", side_effect=FileNotFoundError()), \
                    mock.patch.object(residue.subprocess, "run") as run:
                residue.apply(paths, expected, sandbox=False)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()

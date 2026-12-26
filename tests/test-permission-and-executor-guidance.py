#!/usr/bin/env python3
"""P2-8: guidance text for two failures seen during the real MCP setup (wording only).

* `set ai-access ... permission <atom>`: an unknown name says that `permission` takes a Permission
  Object or Group NAME (not a permission atom) and gives the read-only listing commands.
* Diagnosis stage "Executor readiness" with an Unknown profile says it is not verified and points
  at the read-only MCP diagnostics, instead of repeating the command that produced it.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_service_diagnosis as diag  # noqa: E402
import drlink_v24 as v24  # noqa: E402


def executor_stage(readiness):
    stages = diag.ai_access_stages(mode="whitelist", enforcement="enabled",
                                   enabled_rules=1, executor_readiness=readiness)
    return [s for s in stages if s.name == "Executor readiness"][0]


class PermissionNotFound(unittest.TestCase):
    def test_unknown_permission_name_explains_object_or_group(self):
        with mock.patch.object(v24, "get_permission_object", return_value=None), \
                mock.patch.object(v24, "get_permission_group", return_value=None):
            with self.assertRaises(Exception) as ctx:
                v24.resolve_permission_ref(object(), "command-exec")
        message = str(ctx.exception)
        self.assertIn("Permission 'command-exec' was not found.", message)
        self.assertIn("Permission Object", message)
        self.assertIn("Permission Group", message)
        self.assertIn("show permission-objects", message)
        self.assertIn("show permission-groups", message)
        self.assertIn("No changes were applied.", message)


class ExecutorReadiness(unittest.TestCase):
    def test_unknown_profile_points_at_read_only_mcp_diagnostics(self):
        stage = executor_stage("Unknown")
        self.assertEqual(stage.state, diag.NOT_TESTED)
        self.assertIn("not verified", stage.detail)
        self.assertEqual(stage.action, "system diagnostics mcp")

    def test_configured_ok_and_other_values_keep_failing(self):
        self.assertEqual(executor_stage("Configured").state, diag.OK)
        other = executor_stage("Not configured")
        self.assertEqual(other.state, diag.FAILED)
        self.assertIn("Not configured", other.detail)
        self.assertEqual(other.action, "system diagnostics")


if __name__ == "__main__":
    unittest.main(verbosity=1)

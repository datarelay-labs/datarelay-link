#!/usr/bin/env python3
"""A Permission Object with the name of a base permission must not change what other rules allow."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
from drlink_control_plane import ControlPlane, ControlPlaneError  # noqa: E402
import product_fixtures  # noqa: E402,F401
import drlink_v24 as v24  # noqa: E402


class PermissionNames(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="drlink-perm-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.plane = ControlPlane(self.dir)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        self.plane.upsert_client("a" * 32, label="agent-a", hostname="agent-a")
        self.plane.set_ai_principal("viewer", enabled=True)
        self.plane.conn.execute("UPDATE ai_principals SET credential_status='active', enabled=1")
        self.plane.conn.commit()
        v24.set_permission_object(self.plane, "look", permissions=["host-info"], oneshot=True)
        v24.set_ai_access_rule(self.plane, "viewer-look", mode="whitelist", source="viewer", destination="agent-a",
                               permission="look", enabled=True, oneshot=True)

    def stored_by_an_earlier_version(self, name, permissions):
        v24.set_permission_object(self.plane, "temporary", permissions=permissions, oneshot=True)
        self.plane.conn.execute("UPDATE permission_objects SET name=? WHERE name='temporary'", (name,))
        self.plane.conn.commit()

    def ask(self, permission, test=v24.evaluate_ai_access_v24):
        return test(self.plane, identity="viewer", destination="agent-a", permission=permission)["result"]

    def test_a_base_permission_means_itself(self):
        self.assertEqual((self.ask("command-exec"), self.ask("host-info")), ("DENY", "ALLOW"))
        self.stored_by_an_earlier_version("command-exec", ["command-exec", "host-info"])
        self.assertEqual((self.ask("command-exec"), self.ask("host-info")), ("DENY", "ALLOW"))
        self.assertEqual(self.ask("Command-Exec"), "DENY")
        self.assertEqual(self.ask("command-exec", v24.test_ai_access_v24), "DENY")
        self.assertEqual(v24.misleading_permission_names(self.plane), ["command-exec"])

    def test_a_file_permission_stays_one(self):
        self.stored_by_an_earlier_version("file-read", ["host-info"])
        self.assertTrue(v24.permission_includes_file_capability(self.plane, "file-read"))
        self.assertEqual(self.ask("file-read", v24.test_ai_access_v24), "DENY")

    def test_the_name_is_only_for_an_object_that_holds_exactly_that(self):
        for name in ("command-exec", "Command-Exec"):
            with self.assertRaisesRegex(ControlPlaneError, "name of a permission"):
                v24.set_permission_object(self.plane, name, permissions=["command-exec", "host-info"], oneshot=True)
        with self.assertRaisesRegex(ControlPlaneError, "name of a permission"):
            v24.set_permission_group(self.plane, "file-read", members=["look"], oneshot=True)
        v24.set_permission_object(self.plane, "command-exec", permissions=["command-exec"], oneshot=True)
        self.assertEqual(self.ask("command-exec"), "DENY")
        self.assertEqual(v24.misleading_permission_names(self.plane), [])


if __name__ == "__main__":
    unittest.main()

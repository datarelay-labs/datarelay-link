#!/usr/bin/env python3
"""Root adjusts the access of a service's log file and never of what a link in its place points to."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import frp_egress_control as egress  # noqa: E402


class LogLinks(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="drlink-log-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.secret = self.dir / "secret"
        self.secret.write_text("secret")
        self.secret.chmod(0o600)
        self.log = self.dir / "connections.jsonl"
        self.owners = []
        for name in ("chown", "fchown"):  # the test does not run as root
            patch = mock.patch.object(os, name, lambda target, uid, gid, **_: self.owners.append((os.stat(target).st_ino, gid)))
            patch.start()
            self.addCleanup(patch.stop)

    def grant(self, state_group):
        """The product's own entry, with the log as the only existing path."""
        with mock.patch.object(os, "geteuid", return_value=0), \
                mock.patch.object(egress, "_egress_uid_gid", return_value=(12345, 23456)), \
                mock.patch.object(egress, "state_gid", return_value=34567 if state_group == "state" else None), \
                mock.patch.object(egress, "_setfacl_user", return_value=state_group == "acl"), \
                mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": str(self.dir / "tree")}):
            egress.reapply_egress_runtime_permissions(conn_log_path=self.log)

    def test_a_link_in_place_of_the_log_changes_nothing(self):
        makers = {"symlink": lambda: self.log.symlink_to(self.secret), "hard link": lambda: os.link(self.secret, self.log),
                  "dangling": lambda: self.log.symlink_to(self.dir / "new"), "pipe": lambda: os.mkfifo(self.log)}
        for group in ("state", "acl", "group"):
            for kind, make in makers.items():
                with self.subTest(group=group, kind=kind):
                    self.log.unlink(missing_ok=True)
                    make()
                    self.owners.clear()
                    self.grant(group)
                    self.assertEqual(self.secret.stat().st_mode & 0o777, 0o600)
                    self.assertNotIn(self.secret.stat().st_ino, [inode for inode, _gid in self.owners])
                    self.assertFalse((self.dir / "new").exists())

    def test_the_log_itself_is_shared_with_the_service(self):
        for group in ("state", "acl", "group"):
            for existing in (False, True):
                with self.subTest(group=group, existing=existing):
                    self.log.unlink(missing_ok=True)
                    if existing:
                        self.log.write_text("{}\n")
                    self.grant(group)
                    self.assertEqual(self.log.stat().st_mode & 0o777, 0o660)
                    self.assertIn((self.log.stat().st_ino, 23456), self.owners)
                    self.assertEqual(self.log.read_text(), "{}\n" if existing else "")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""A change and its runtime artifacts are one transaction.

A failed change must leave the database file in place, with everything that other
processes wrote, and must not cost more when the audit history is long.
"""
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_v24 as v24  # noqa: E402
import drlink_v24_bundle as BUNDLE  # noqa: E402
from drlink_control_db import ControlPlaneError, db_path  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

FAULTS = ("DRLINK_FAULT_ACTIVATION", "DRLINK_FAULT_ROLLBACK", "DRLINK_SKIP_ACTIVATION")


class ApplyTransaction(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        clean = {key: value for key, value in os.environ.items() if key not in FAULTS}
        env = mock.patch.dict(os.environ, clean, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.root = tmp.name
        self.plane = ControlPlane(root=self.root)
        self.addCleanup(lambda: self.plane.close())
        self.add("first")

    def add(self, name):
        return v24.set_network_object(self.plane, name, type="ip", value="192.0.2.7", oneshot=True)

    def names(self):
        with sqlite3.connect(str(db_path(self.root))) as conn:
            return {row[0] for row in conn.execute("SELECT name FROM objects WHERE origin <> 'builtin'")}

    def files(self):
        return {path.name: path.read_bytes() for path in Path(self.plane.runtime).iterdir()}

    def assertHealthy(self):
        status = self.plane.status()
        self.assertFalse(status["mismatch"], status)
        self.assertTrue(all(row["generation"] == status["revision"] for row in status["generations"].values()
                            if row["status"] == "active"))

    def test_change_and_generation_are_committed_together(self):
        seen = []
        other = sqlite3.connect(str(db_path(self.root)))
        self.addCleanup(other.close)
        real = ControlPlane.compile_runtime

        def compile_runtime(plane, **kwargs):
            result = real(plane, **kwargs)
            seen.append(other.execute("SELECT COUNT(*) FROM objects WHERE name='second'").fetchone()[0])
            return result

        with mock.patch.object(ControlPlane, "compile_runtime", compile_runtime):
            self.add("second")
        self.assertEqual(seen, [0])
        self.assertIn("second", self.names())
        self.assertHealthy()

    def test_failed_activation_keeps_what_others_wrote(self):
        before, files = self.plane.status(), self.files()
        inode = os.stat(db_path(self.root)).st_ino
        other = sqlite3.connect(str(db_path(self.root)), isolation_level=None)
        self.addCleanup(other.close)
        real = ControlPlane._runtime_files

        def written_meanwhile(plane):
            found = real(plane)
            # Another process appends to the history as soon as it gets the lock.
            other.execute("PRAGMA busy_timeout=0")
            with self.assertRaises(sqlite3.OperationalError):
                other.execute("INSERT INTO system_meta(key,value) VALUES('other','x')")
            return found

        other.execute("INSERT INTO system_meta(key,value) VALUES('earlier','x')")
        for run in (lambda: self.add("second"),
                    lambda: self.apply_bundle("second"),
                    lambda: v24.set_network_group(self.plane, "group", members=["first"], oneshot=True)):
            with mock.patch.dict(os.environ, DRLINK_FAULT_ACTIVATION="1"), \
                    mock.patch.object(ControlPlane, "_runtime_files", written_meanwhile):
                with self.assertRaisesRegex(ControlPlaneError, "Previous configuration was restored"):
                    run()
            self.assertEqual(self.names(), {"first"})
            self.assertEqual(self.files(), files)
            self.assertEqual(self.plane.current_revision(), before["revision"])
            self.assertHealthy()
        self.assertEqual(os.stat(db_path(self.root)).st_ino, inode)
        self.assertEqual(other.execute("SELECT value FROM system_meta WHERE key='earlier'").fetchone(), ("x",))
        self.add("second")
        self.assertHealthy()

    def apply_bundle(self, name):
        text = BUNDLE.export_configuration_v24(self.plane).replace(
            "  networkObjects:\n", "  networkObjects:\n  - name: %s\n    type: ip\n    value: 192.0.2.8\n" % name)
        self.assertIn(name, text)
        return BUNDLE.apply_v24_plan(self.plane, BUNDLE.prepare_v24_plan(self.plane, text), confirm=True)

    def test_partly_written_artifacts_are_put_back(self):
        files = self.files()

        def broken(plane, **_kwargs):
            (Path(plane.runtime) / "remote-access.json").write_text("{}")
            (Path(plane.runtime) / "new.json").write_text("{}")
            raise OSError("no space left")

        with mock.patch.object(ControlPlane, "compile_runtime", broken):
            with self.assertRaisesRegex(ControlPlaneError, "Previous configuration was restored"):
                self.add("second")
        self.assertEqual(self.files(), files)
        self.assertEqual(self.names(), {"first"})

    def test_failed_commit_puts_the_artifacts_back(self):
        files = self.files()
        with mock.patch.object(ControlPlane, "_commit_open_transaction",
                               side_effect=sqlite3.OperationalError("disk I/O error")):
            with self.assertRaisesRegex(ControlPlaneError, "No changes were applied"):
                self.add("second")
        self.assertEqual(self.files(), files)
        self.assertEqual(self.names(), {"first"})
        self.assertHealthy()

    def test_incomplete_rollback_fails_closed_and_is_reported(self):
        with mock.patch.dict(os.environ, DRLINK_FAULT_ACTIVATION="1", DRLINK_FAULT_ROLLBACK="1"):
            with self.assertRaisesRegex(ControlPlaneError, "not fully successful"):
                self.add("second")
        self.assertEqual(self.names(), {"first"})
        self.assertTrue(self.plane.status()["mismatch"])

    def test_a_change_does_not_copy_the_database(self):
        with mock.patch.object(ControlPlane, "backup", side_effect=AssertionError("copied the database")):
            self.add("second")
            self.apply_bundle("third")
        self.assertEqual(self.names(), {"first", "second", "third"})


if __name__ == "__main__":
    unittest.main()

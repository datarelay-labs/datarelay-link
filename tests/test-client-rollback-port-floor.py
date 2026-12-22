#!/usr/bin/env python3
"""Client update rollback vs the Port transition floor.

A failed upgrade must be able to roll back on a host that had no control database
before the upgrade (legacy Agent): nothing could have been lost. The fail-closed rule
stays for every case where history may have existed: a database that existed before the
upgrade and is now gone, a backup without the marker, and any database holding Port
transition authority.
"""
import os
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMON = ROOT / "lib/frp-client-common.sh"
FLOORED_MODULE = "PORT_TRANSITION_RESTORE_FLOOR = 26\n"
OLD_MODULE = "# previous payload: no Port transition floor\n"


class ClientRollbackPortFloor(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        installed = self.root / "usr/local/lib/drlink/frp_frontend.py"
        installed.parent.mkdir(parents=True)
        installed.write_text(FLOORED_MODULE)            # the failed candidate is what is installed
        self.backup = self.root / "backup"
        old = self.backup / "files/usr/local/lib/drlink/frp_frontend.py"
        old.parent.mkdir(parents=True)
        old.write_text(OLD_MODULE)                      # rolling back to a payload without the floor
        (self.root / "etc/frp").mkdir(parents=True)
        self.db = self.root / "var/lib/drlink/drlink.db"
        self.db.parent.mkdir(parents=True)

    def make_db(self, *, port_history=False):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("CREATE TABLE system_meta(key TEXT PRIMARY KEY,value TEXT)")
            if port_history:
                conn.execute("INSERT INTO system_meta VALUES ('port_web_example','{}')")
            conn.commit()

    def check(self, *, with_backup_arg=True):
        args = '"$1" "$2"' if with_backup_arg else '"$1"'
        env = dict(os.environ, FRP_CLIENT_TEST_ROOT=str(self.root), PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run(
            ["bash", "-c", 'source "%s"; frp_client_assert_execution_payload_compatible %s' % (COMMON, args),
             "x", str(self.backup / "files"), str(self.backup)],
            env=env, capture_output=True, text=True, timeout=60)

    def test_legacy_host_without_database_can_roll_back(self):
        (self.backup / "port-db.absent").touch()
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_database_deleted_since_the_backup_stays_refused(self):
        (self.backup / "port-db.present").touch()
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PORT_TRANSITION_FLOOR", result.stderr + result.stdout)

    def test_backup_without_marker_stays_refused(self):
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PORT_TRANSITION_FLOOR", result.stderr + result.stdout)

    def test_no_backup_argument_keeps_the_original_check(self):
        (self.backup / "port-db.absent").touch()
        result = self.check(with_backup_arg=False)
        self.assertNotEqual(result.returncode, 0)

    def test_database_created_after_the_backup_with_port_authority_stays_refused(self):
        (self.backup / "port-db.absent").touch()
        self.make_db(port_history=True)
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PORT_TRANSITION_FLOOR", result.stderr + result.stdout)


if __name__ == "__main__":
    unittest.main()

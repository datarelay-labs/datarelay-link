#!/usr/bin/env python3
"""A failed upgrade returns the control database, not only the program files.

The earlier version refuses a newer schema. Without this, a Server whose upgrade
failed after the migration had neither a working old nor a working new version.
"""
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_control_db as DB  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import frp_install_txn as TXN  # noqa: E402


def make_v2_database(path, names=("web",)):
    """The schema of 2.4, in write-ahead mode as a running Server has it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(DB.SCHEMA_SQL)
    v24.ensure_v2_schema(conn)
    now = DB.utc_now_iso()
    conn.executemany("INSERT INTO schema_migrations(version,name,applied_at) VALUES(?,?,?)",
                     [(1, "initial_control_plane", now), (2, "v24_canonical_objects_policy", now)])
    for name in names:
        conn.execute("INSERT INTO objects(id,name,type,origin,status,created_at,updated_at) VALUES(?,?,'ip','manual','active',?,?)",
                     (name, name, now, now))
    return conn


def content(path):
    conn = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
    try:
        return "\n".join(conn.iterdump())
    finally:
        conn.close()


class CopyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "root"
        self.snap = Path(tmp.name) / "snap"
        self.snap.mkdir(mode=0o700)
        self.db = self.root / TXN.CONTROL_DB_REL

    def migrate(self):
        conn = DB.connect(self.db)
        DB.initialize(conn)
        self.assertEqual(DB.current_schema_version(conn), DB.SCHEMA_VERSION)
        return conn

    def test_a_running_database_is_copied_whole_and_comes_back(self):
        running = make_v2_database(self.db, ("web", "db"))
        self.assertTrue(self.db.with_name("drlink.db-wal").exists())
        os.chmod(str(self.db), 0o640)
        before = content(self.db)
        TXN.snapshot(self.root, self.snap)
        self.assertEqual((self.snap / TXN.CONTROL_DB_COPY).stat().st_mode & 0o777, 0o600)
        self.assertFalse(TXN.control_db_changed(self.root, self.snap))
        running.close()
        new = self.migrate()
        new.execute("DELETE FROM objects")
        new.close()
        self.assertTrue(TXN.control_db_changed(self.root, self.snap))
        TXN.restore_control_db(self.root, self.snap)
        self.assertEqual([p.name for p in self.db.parent.iterdir()], ["drlink.db"])
        # Bytes 18 and 19 are 2 in write-ahead mode, which a reader without write access needs.
        self.assertEqual(self.db.read_bytes()[18:20], b"\x02\x02")
        self.assertFalse(TXN.control_db_changed(self.root, self.snap))
        self.assertEqual(content(self.db), before)
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o640)

    def test_a_database_in_use_is_not_replaced(self):
        make_v2_database(self.db).close()
        TXN.snapshot(self.root, self.snap)
        user = self.migrate()
        user.execute("BEGIN")
        user.execute("SELECT COUNT(*) FROM objects").fetchone()
        open_db = TXN._open_db
        TXN._open_db = lambda path, mode="ro": sqlite3.connect(
            "%s?mode=%s" % (Path(path).resolve().as_uri(), mode), uri=True, timeout=0.1)
        self.addCleanup(setattr, TXN, "_open_db", open_db)
        with self.assertRaises(sqlite3.OperationalError):
            TXN.restore_control_db(self.root, self.snap)
        self.assertEqual(user.execute("SELECT name FROM objects").fetchone()[0], "web")
        user.execute("ROLLBACK")
        self.assertEqual(DB.current_schema_version(user), DB.SCHEMA_VERSION)
        user.close()

    def test_a_host_without_a_database_has_nothing_to_restore(self):
        self.root.mkdir()
        self.assertIsNone(TXN.snapshot(self.root, self.snap)["control_db"])
        self.assertFalse(TXN.control_db_changed(self.root, self.snap))

    def test_a_damaged_new_database_is_replaced(self):
        make_v2_database(self.db).close()
        TXN.snapshot(self.root, self.snap)
        self.db.write_bytes(b"not a database" * 100)
        self.assertTrue(TXN.control_db_changed(self.root, self.snap))
        TXN.restore_control_db(self.root, self.snap)
        self.assertEqual(TXN._db_schema(self.db), 2)


class UpdateTests(unittest.TestCase):
    """The shell path, with recorded systemctl calls."""

    def run_restore(self, active, schema_changed=True):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        root, snap = base / "root", base / "snap"
        snap.mkdir()
        make_v2_database(root / TXN.CONTROL_DB_REL).close()
        units = root / "etc/systemd/system"
        units.mkdir(parents=True)
        (units / "drlink-automation.service").write_text("[Unit]\n")
        TXN.snapshot(root, snap)
        if schema_changed:
            conn = DB.connect(root / TXN.CONTROL_DB_REL)
            DB.initialize(conn)
            conn.close()
        script = r'''
set -euo pipefail
source "$ROOT/lib/frp-common.sh"; source "$ROOT/lib/frp-server-upgrade.sh"
frp_server_fs() { printf '%s' "$TREE$1"; }
frp_server_snapshot_root() { printf '%s' "$TREE"; }
frp_server_skip_systemd() { return 1; }
frp_server_test_mode() { return 1; }
systemctl() { [[ " $ACTIVE " == *" ${@: -1} "* ]]; }
frp_server_systemctl() { echo "$*"; }
frp_server_upgrade_restore_control_db "$SNAP" "$ROOT/lib/frp_install_txn.py"
'''
        done = subprocess.run(["bash", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                              env=dict(os.environ, ROOT=str(ROOT), TREE=str(root), SNAP=str(snap), ACTIVE=" ".join(active)))
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.split("\n")[:-1], TXN._db_schema(root / TXN.CONTROL_DB_REL)

    def test_users_of_the_database_stop_first(self):
        active = ["drlink-access.service", "drlink-automation.service", "drlink-audit-ingest.timer"]
        lines, schema = self.run_restore(active)
        self.assertEqual(schema, 2)
        self.assertEqual(lines, [
            "stop drlink-audit-ingest.timer", "stop drlink-automation.service", "stop drlink-access.service",
            "CONTROL_DB_RESTORED=YES", "start drlink-automation.service"])

    def test_an_unchanged_schema_keeps_the_live_database(self):
        self.assertEqual(self.run_restore(["drlink-access.service"], schema_changed=False), ([], 2))


if __name__ == "__main__":
    unittest.main()

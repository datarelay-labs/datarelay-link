#!/usr/bin/env python3
"""An access decision verifies all that it reads, only that, and only for its own Access Plane."""
import importlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
DB = importlib.import_module("drlink_control_db")
CP = importlib.import_module("drlink_control_plane")
RP = importlib.import_module("drlink_runtime_policy")
V24 = importlib.import_module("drlink_v24")
SCOPED = sqlite3.sqlite_version_info >= (3, 33, 0)


class DecisionVerification(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.saved = os.environ.get("FRP_DEPLOY_TEST_ROOT")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = str(self.root)
        self.cfg = self.root / "etc/drlink/config.json"
        self.cfg.parent.mkdir(parents=True)
        self.cfg.write_text(json.dumps({"egress_listen_addr": "127.0.0.1", "egress_listen_port": 6102}))
        plane = CP.ControlPlane(str(self.root))
        try:
            for plane_name in ("remote", "internet"):
                V24.ensure_policy_mode(plane, plane_name, "whitelist", oneshot=True)
            V24.set_network_object(plane, "office", type="ip", value="198.51.100.9", oneshot=True)
            plane.compile_runtime()
            self.db = plane.db_file
            plane.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            plane.close()

    def tearDown(self):
        if self.saved is None:
            os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)
        else:
            os.environ["FRP_DEPLOY_TEST_ROOT"] = self.saved
        self.tmp.cleanup()

    def write(self, *statements):
        conn = sqlite3.connect(str(self.db))
        try:
            conn.execute("PRAGMA foreign_keys=OFF")
            for sql in statements:
                conn.execute(sql)
            conn.commit()
        finally:
            conn.close()

    def health(self, plane_name="remote"):
        plane = CP.ControlPlane(str(self.root), read_only=True)
        try:
            return RP.generation_status(plane, plane_name)["healthy"]
        finally:
            plane.close()

    def damage(self, table):
        conn = sqlite3.connect(str(self.db))
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            size = conn.execute("PRAGMA page_size").fetchone()[0]
            page = conn.execute("SELECT rootpage FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()[0]
        finally:
            conn.close()
        for suffix in ("-wal", "-shm"):
            Path(str(self.db) + suffix).unlink(missing_ok=True)
        with open(self.db, "r+b") as handle:
            handle.seek((page - 1) * size)
            handle.write(b"\xff" * 64)

    def test_every_table_is_verified_unless_deliberately_listed_as_history(self):
        conn = sqlite3.connect(str(self.db))
        try:
            names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        finally:
            conn.close()
        self.assertLessEqual(DB.HISTORY_TABLES, names, "a renamed history table must not be skipped silently")

    def test_no_decision_reads_history(self):
        """SQLite itself refuses the read, so a new dependency on history fails here."""
        plane = CP.ControlPlane(str(self.root), read_only=True)
        refused = []

        def authorizer(action, first, *_):
            if action == sqlite3.SQLITE_READ and first in DB.HISTORY_TABLES:
                refused.append(first)
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        try:
            plane.conn.set_authorizer(authorizer)
            RP.authorize_remote(plane, proxy_name="none", source_ip="198.51.100.9")
            result = RP.authorize_internet(
                plane, source_ip="198.51.100.9", hostname="example.com", port=443, protocol="https",
                candidate_ips=["203.0.113.1"])
            self.assertEqual(result["decision"], "DENY")
        finally:
            plane.close()
        self.assertEqual(refused, [])

    def test_damaged_policy_denies_and_damaged_history_does_not(self):
        for table, healthy in (("audit_events", True), ("ai_jobs", True), ("policy_rules", False), ("objects", False)):
            with self.subTest(table=table):
                keep = str(self.db) + ".keep"
                shutil.copyfile(self.db, keep)
                try:
                    self.damage(table)
                    self.assertEqual(self.health(), healthy and SCOPED)
                    plane = CP.ControlPlane(str(self.root), read_only=True)
                    try:
                        self.assertFalse(plane.status()["db_healthy"], "diagnostics still report all damage")
                    finally:
                        plane.close()
                finally:
                    shutil.copyfile(keep, self.db)

    def test_orphaned_rule_reference_denies(self):
        self.assertTrue(self.health())
        self.write("INSERT INTO rule_sources(rule_id,ref_kind,ref_id) VALUES('gone','object','x')")
        self.assertFalse(self.health())

    def test_another_planes_failure_does_not_stop_this_one(self):
        plane = CP.ControlPlane(str(self.root))
        try:
            plane.force_generation_mismatch("internet")
        finally:
            plane.close()
        self.assertTrue(self.health("remote"))
        self.assertFalse(self.health("internet"))
        self.assertIsNone(RP.ControlPlaneCache(self.cfg, access_plane="remote").load_error)
        self.assertEqual(RP.ControlPlaneCache(self.cfg, access_plane="internet").load_error, "runtime generation mismatch")
        self.assertEqual(RP.ControlPlaneCache(self.cfg).load_error, "runtime generation mismatch")

    def test_unconfirmed_activation_stops_every_plane(self):
        plane = CP.ControlPlane(str(self.root))
        try:
            plane._mark_generation_failed("activation failed; rollback incomplete")
        finally:
            plane.close()
        self.assertFalse(self.health("remote"))
        self.assertFalse(self.health("internet"))

    def test_revision_without_activation_stops_every_plane(self):
        self.write("INSERT INTO config_revisions SELECT MAX(revision)+1,actor,command,created_at,summary FROM config_revisions")
        self.assertFalse(self.health("remote"))
        self.assertFalse(self.health("internet"))


if __name__ == "__main__":
    unittest.main()

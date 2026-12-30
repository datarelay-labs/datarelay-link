#!/usr/bin/env python3
"""Schema upgrade helpers must preserve and join caller-owned transactions."""
from __future__ import annotations

import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_db as cdb  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402


class SchemaTransactionBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-schema-txn-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plane = ControlPlane(self.tmp)
        self.addCleanup(self.plane.close)

    def _assert_upgrade_joins_transaction(self, helper, table):
        conn = self.plane.conn
        conn.execute("DROP TABLE %s" % table)
        conn.commit()
        marker = "schema-sentinel-" + table
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT INTO system_meta(key,value) VALUES(?, 'rollback-me')", (marker,))
        helper(conn)
        self.assertTrue(conn.in_transaction, "%s committed the caller transaction" % helper.__name__)
        self.assertIsNotNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone())
        conn.execute("ROLLBACK")
        self.assertIsNone(conn.execute("SELECT 1 FROM system_meta WHERE key=?", (marker,)).fetchone())
        self.assertIsNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone())

    def test_ai_auth_schema_preserves_outer_transaction_and_rolls_back_ddl(self):
        self._assert_upgrade_joins_transaction(cdb.ensure_ai_auth_schema, "ai_oauth_clients")

    def test_enrollment_plan_schema_preserves_outer_transaction_and_rolls_back_ddl(self):
        self._assert_upgrade_joins_transaction(cdb.ensure_enrollment_plans_schema, "enrollment_plans")

    def test_v24_schema_preserves_outer_transaction_and_rolls_back_ddl(self):
        self._assert_upgrade_joins_transaction(v24.ensure_v2_schema, "server_epoch")

    def test_remote_service_hostname_migration_is_additive_and_transactional(self):
        conn = self.plane.conn
        conn.execute("DROP INDEX published_services_public_hostname_unique")
        # Reconstruct the pre-HSI schema in reverse dependency order:
        # publication_mode's CHECK refers to public_hostname.
        conn.execute("ALTER TABLE published_services DROP COLUMN publication_intent_json")
        conn.execute("ALTER TABLE published_services DROP COLUMN publication_mode")
        conn.execute("ALTER TABLE published_services DROP COLUMN public_hostname")
        conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        v24.ensure_v2_schema(conn)
        cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(published_services)")}
        self.assertTrue({"public_hostname","publication_mode","publication_intent_json"} <= cols)
        self.assertIsNotNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='index' AND name=?",
            ("published_services_public_hostname_unique",),
        ).fetchone())
        conn.execute("ROLLBACK")
        cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(published_services)")}
        self.assertFalse({"public_hostname","publication_mode","publication_intent_json"} & cols)
        self.assertIsNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='index' AND name=?",
            ("published_services_public_hostname_unique",),
        ).fetchone())

    def test_initial_schema_migration_preserves_outer_transaction(self):
        conn = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(conn.close)
        conn.execute("CREATE TABLE sentinel(key TEXT PRIMARY KEY)")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT INTO sentinel(key) VALUES('rollback-me')")
        cdb.initialize(conn)
        self.assertTrue(conn.in_transaction)
        self.assertIsNotNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_jobs'"
        ).fetchone())
        conn.execute("ROLLBACK")
        self.assertIsNone(conn.execute("SELECT 1 FROM sentinel WHERE key='rollback-me'").fetchone())
        self.assertIsNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_jobs'"
        ).fetchone())


if __name__ == "__main__":
    unittest.main(verbosity=2)

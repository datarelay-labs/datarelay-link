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
        conn.execute("ALTER TABLE published_services DROP COLUMN public_hostname")
        conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        v24.ensure_v2_schema(conn)
        cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(published_services)")}
        self.assertIn("public_hostname", cols)
        self.assertIsNotNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='index' AND name=?",
            ("published_services_public_hostname_unique",),
        ).fetchone())
        conn.execute("ROLLBACK")
        cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(published_services)")}
        self.assertNotIn("public_hostname", cols)
        self.assertIsNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='index' AND name=?",
            ("published_services_public_hostname_unique",),
        ).fetchone())

    def test_current_schema_initialization_uses_fresh_read_snapshot_and_keeps_integrity(self):
        from unittest import mock
        conn = cdb.connect(root=self.tmp)
        self.addCleanup(conn.close)
        statements = []
        conn.set_trace_callback(statements.append)
        with mock.patch.object(cdb,"integrity_check",wraps=cdb.integrity_check) as check:
            cdb.initialize(conn)
            check.assert_called_once_with(conn)
        self.assertEqual(statements.count("BEGIN IMMEDIATE"),0)
        self.assertIn("BEGIN",statements)
        self.assertIn("ROLLBACK",statements)
        self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0],0)
        self.assertIn("PRAGMA integrity_check",statements)
        self.assertIn("PRAGMA foreign_key_check",statements)
        self.assertFalse(conn.in_transaction)
        statements.clear()
        cdb.ensure_ai_jobs_safety_schema_once(conn)
        self.assertFalse(any("table_info(ai_jobs)" in sql for sql in statements))
        conn.execute("DROP INDEX idx_ai_jobs_claim")
        cdb.ensure_ai_jobs_safety_schema_once(conn)
        self.assertIsNotNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE name='idx_ai_jobs_claim'").fetchone())

    def test_current_schema_init_does_not_block_on_another_writer(self):
        conn = cdb.connect(root=self.tmp)
        self.addCleanup(conn.close)
        conn.execute("PRAGMA busy_timeout = 50")
        self.plane.conn.execute("BEGIN IMMEDIATE")
        self.plane.conn.execute("INSERT INTO system_meta(key,value) VALUES('schema-writer-fixture','pending')")
        try:
            cdb.initialize(conn)
            self.assertTrue(self.plane.conn.in_transaction)
            self.assertFalse(conn.in_transaction)
            self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0], 0)
            self.assertIsNone(conn.execute(
                "SELECT 1 FROM system_meta WHERE key='schema-writer-fixture'").fetchone())
        finally:
            self.plane.conn.execute("ROLLBACK")

    def test_current_schema_missing_index_falls_back_to_one_writer(self):
        conn = cdb.connect(root=self.tmp)
        self.addCleanup(conn.close)
        conn.execute("DROP INDEX idx_ai_jobs_claim")
        trace = []
        conn.set_trace_callback(trace.append)
        cdb.initialize(conn)
        self.assertEqual(trace.count("BEGIN IMMEDIATE"), 1)
        self.assertEqual(trace.count("COMMIT"), 1)
        self.assertIsNotNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE name='idx_ai_jobs_claim'").fetchone())
        self.assertFalse(conn.in_transaction)
        self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0], 0)

    def test_current_schema_seed_repair_is_not_skipped(self):
        conn = cdb.connect(root=self.tmp)
        self.addCleanup(conn.close)
        conn.execute("DELETE FROM access_policies WHERE plane='ai'")
        trace = []
        conn.set_trace_callback(trace.append)
        cdb.initialize(conn)
        self.assertEqual(trace.count("BEGIN IMMEDIATE"), 1)
        self.assertIsNotNone(conn.execute(
            "SELECT 1 FROM access_policies WHERE plane='ai'").fetchone())
        self.assertFalse(conn.in_transaction)
        self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0], 0)

    def test_current_schema_snapshot_integrity_failure_is_not_a_repair_signal(self):
        from unittest import mock
        conn = cdb.connect(root=self.tmp)
        self.addCleanup(conn.close)
        trace = []
        conn.set_trace_callback(trace.append)
        with mock.patch.object(cdb, "integrity_check",
                side_effect=cdb.DatabaseCorruptError("fixture")) as check:
            with self.assertRaises(cdb.DatabaseCorruptError):
                cdb.initialize(conn)
            check.assert_called_once_with(conn)
        self.assertEqual(trace.count("BEGIN IMMEDIATE"),0)
        self.assertFalse(conn.in_transaction)
        self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0],0)
        self.assertIsNone(getattr(conn,cdb._AI_JOBS_SCHEMA_MARK,None))

    def test_unavailable_snapshot_guard_retains_original_writer(self):
        from unittest import mock
        conn = cdb.connect(root=self.tmp)
        self.addCleanup(conn.close)
        trace = []
        conn.set_trace_callback(trace.append)
        with mock.patch.object(cdb, "_query_only", return_value=None):
            cdb.initialize(conn)
        self.assertEqual(trace.count("BEGIN IMMEDIATE"), 1)
        self.assertEqual(trace.count("COMMIT"), 1)
        self.assertFalse(conn.in_transaction)

    def test_newer_schema_between_snapshot_and_writer_is_rejected(self):
        from unittest import mock
        conn = cdb.connect(root=self.tmp)
        self.addCleanup(conn.close)
        conn.execute("DROP INDEX idx_ai_jobs_claim")
        original = cdb._inspect_current_schema
        def inspect_then_upgrade(*args):
            result = original(*args)
            self.assertEqual(result, (False, None))
            self.plane.conn.execute(
                "INSERT INTO schema_migrations(version,name,applied_at) VALUES(?,?,?)",
                (cdb.SCHEMA_VERSION+1, "fixture", "2026-12-14"))
            return result
        with mock.patch.object(cdb, "_inspect_current_schema",
                               side_effect=inspect_then_upgrade):
            with self.assertRaises(cdb.SchemaTooNewError):
                cdb.initialize(conn)
        self.assertFalse(conn.in_transaction)
        self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0], 0)
        self.assertIsNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE name='idx_ai_jobs_claim'").fetchone())
        self.assertIsNone(getattr(conn,cdb._AI_JOBS_SCHEMA_MARK,None))

    def test_current_schema_init_failure_rolls_back_earlier_repairs(self):
        from unittest import mock
        conn = cdb.connect(root=self.tmp)
        self.addCleanup(conn.close)
        conn.execute("DROP INDEX idx_ai_jobs_claim")
        with mock.patch.object(v24,"ensure_v2_schema",side_effect=sqlite3.OperationalError("fixture")):
            with self.assertRaisesRegex(sqlite3.OperationalError,"fixture"):
                cdb.initialize(conn)
        self.assertFalse(conn.in_transaction)
        self.assertIsNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE name='idx_ai_jobs_claim'").fetchone())
        self.assertIsNone(getattr(conn,cdb._AI_JOBS_SCHEMA_MARK,None))
        cdb.initialize(conn)
        self.assertIsNotNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE name='idx_ai_jobs_claim'").fetchone())

    def test_current_schema_init_joins_outer_transaction_without_mark(self):
        conn = cdb.connect(root=self.tmp)
        self.addCleanup(conn.close)
        conn.execute("DROP INDEX idx_ai_jobs_claim")
        conn.execute("BEGIN IMMEDIATE")
        cdb.initialize(conn)
        self.assertTrue(conn.in_transaction)
        self.assertIsNone(getattr(conn,cdb._AI_JOBS_SCHEMA_MARK,None))
        conn.execute("ROLLBACK")
        self.assertIsNone(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE name='idx_ai_jobs_claim'").fetchone())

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

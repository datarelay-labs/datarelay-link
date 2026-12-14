#!/usr/bin/env python3
import os
import sqlite3
import tempfile
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_db as cdb  # noqa: E402


class RecordingConnection:
    def __init__(self, fail_on):
        self.fail_on = fail_on
        self.statements = []

    def execute(self, statement):
        self.statements.append(statement)
        if self.fail_on and self.fail_on in statement:
            raise sqlite3.OperationalError("injected pragma failure")


class ControlDbPragmaTests(unittest.TestCase):
    def test_current_sqlite_trusted_schema_failure_is_not_suppressed(self):
        conn = RecordingConnection("trusted_schema")
        with mock.patch.object(cdb.sqlite3, "sqlite_version_info", (3, 40, 0)):
            with self.assertRaises(sqlite3.OperationalError):
                cdb._apply_pragmas(conn)

    def test_old_sqlite_skips_only_unsupported_trusted_schema_pragma(self):
        conn = RecordingConnection(None)
        with mock.patch.object(cdb.sqlite3, "sqlite_version_info", (3, 30, 0)):
            cdb._apply_pragmas(conn)
        self.assertFalse(any("trusted_schema" in stmt for stmt in conn.statements))

    def test_application_id_failure_aborts_connection_pragma_setup(self):
        conn = RecordingConnection("application_id")
        with self.assertRaises(sqlite3.OperationalError):
            cdb._apply_pragmas(conn)


class RequestDbInitializerTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory(prefix="drlink-request-db-")
        self.addCleanup(self.root.cleanup)
        self.path = Path(self.root.name) / "drlink.db"
        self.initializer = cdb.RequestDbInitializer()
        conn = cdb.connect(path=self.path)
        try:
            cdb.initialize(conn)
        finally:
            conn.close()

    def open_request(self):
        conn = self.initializer.open(self.path)
        self.addCleanup(conn.close)
        return conn

    def test_hot_requests_use_distinct_connections_full_integrity_and_no_ddl(self):
        with mock.patch.object(cdb,"initialize",wraps=cdb.initialize) as init, \
             mock.patch.object(cdb,"integrity_check",wraps=cdb.integrity_check) as check:
            first = self.open_request()
            second = self.open_request()
            third = self.open_request()
            self.assertIsNot(first,second)
            self.assertIsNot(second,third)
            self.assertEqual(init.call_count,1)
            self.assertEqual(check.call_count,3)
            for conn in (second,third):
                self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0],1)
                self.assertEqual(conn.execute("PRAGMA synchronous").fetchone()[0],2)
                self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0],"wal")
                self.assertFalse(conn.in_transaction)
                with mock.patch.object(cdb,"ensure_ai_jobs_safety_schema",wraps=cdb.ensure_ai_jobs_safety_schema) as ensure:
                    cdb.ensure_ai_jobs_safety_schema_once(conn)
                    ensure.assert_not_called()

    def test_cookie_reset_cannot_hide_schema_drift_and_repair(self):
        self.open_request().close()
        conn = cdb.connect_worker(path=self.path)
        try:
            cookie=conn.execute("PRAGMA schema_version").fetchone()[0]
            conn.execute("DROP INDEX idx_ai_jobs_claim")
            conn.execute("PRAGMA schema_version = %d" % cookie)
        finally:
            conn.close()
        with mock.patch.object(cdb,"initialize",wraps=cdb.initialize) as init:
            repaired=self.open_request()
            self.assertEqual(init.call_count,1)
            self.assertIsNotNone(repaired.execute("SELECT 1 FROM sqlite_master WHERE name='idx_ai_jobs_claim'").fetchone())

    def test_legacy_backfill_and_missing_seed_force_full_initialization(self):
        conn=self.open_request()
        conn.execute("DELETE FROM access_policies WHERE plane='ai'")
        conn.execute("INSERT INTO ai_jobs(id,principal_id,endpoint_object_id,capability,payload_json,status,created_at,updated_at,timeout_seconds) VALUES ('legacy',NULL,'e','host-info',?,'queued','now','now',30)", ('{"client_id":"legacy-host"}',))
        conn.close()
        with mock.patch.object(cdb,"initialize",wraps=cdb.initialize) as init:
            repaired=self.open_request()
            self.assertEqual(init.call_count,1)
            self.assertEqual(repaired.execute("SELECT client_id FROM ai_jobs WHERE id='legacy'").fetchone()[0],"legacy-host")
            self.assertIsNotNone(repaired.execute("SELECT 1 FROM access_policies WHERE plane='ai'").fetchone())

    def test_replaced_database_cannot_reuse_receipt(self):
        self.open_request().close()
        other=self.path.with_name("other.db")
        conn=cdb.connect(path=other)
        try:
            cdb.initialize(conn)
        finally:
            conn.close()
        os.replace(other,self.path)
        with mock.patch.object(cdb,"initialize",wraps=cdb.initialize) as init:
            self.open_request()
            self.assertEqual(init.call_count,1)

    def test_hot_integrity_failure_is_not_retried_or_bypassed(self):
        self.open_request().close()
        with mock.patch.object(cdb,"integrity_check",side_effect=cdb.DatabaseCorruptError("fixture")), \
             mock.patch.object(cdb,"initialize",wraps=cdb.initialize) as init:
            with self.assertRaises(cdb.DatabaseCorruptError):
                self.initializer.open(self.path)
            init.assert_not_called()

    def test_actual_foreign_key_violation_fails_hot_validation(self):
        conn=cdb.connect_worker(path=self.path)
        try:
            conn.execute("CREATE TABLE fixture_fk(parent TEXT REFERENCES clients(id))")
        finally:
            conn.close()
        self.open_request().close()
        conn=cdb.connect_worker(path=self.path)
        try:
            conn.execute("PRAGMA foreign_keys=OFF")
            conn.execute("INSERT INTO fixture_fk VALUES ('missing')")
        finally:
            conn.close()
        with mock.patch.object(cdb,"initialize",wraps=cdb.initialize) as init:
            with self.assertRaises(cdb.DatabaseCorruptError):
                self.initializer.open(self.path)
            init.assert_not_called()

    def test_missing_file_during_restore_is_not_recreated(self):
        self.open_request().close()
        self.path.unlink()
        with self.assertRaises(cdb.ControlPlaneError):
            self.initializer.open(self.path)
        self.assertFalse(self.path.exists())


if __name__ == "__main__":
    unittest.main()

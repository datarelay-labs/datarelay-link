#!/usr/bin/env python3
import sqlite3
import sys
import tempfile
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
        self.application_id = cdb.APPLICATION_ID

    def execute(self, statement):
        self.statements.append(statement)
        if self.fail_on and self.fail_on in statement:
            raise sqlite3.OperationalError("injected pragma failure")
        if statement == "PRAGMA application_id":
            return self
        return None

    def fetchone(self):
        return (self.application_id,)

    def close(self):
        pass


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
        conn = RecordingConnection("application_id =")
        conn.application_id = 0
        with self.assertRaises(sqlite3.OperationalError):
            cdb._apply_pragmas(conn)


class ApplicationIdWriterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-app-id-")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "control.db"
        self.writer = cdb.connect(path=self.path)
        self.addCleanup(self.writer.close)
        cdb.initialize(self.writer)
        self.reader = sqlite3.connect(str(self.path), isolation_level=None, timeout=.05)
        self.addCleanup(self.reader.close)

    def test_current_id_does_not_wait_for_unrelated_writer(self):
        self.writer.execute("BEGIN IMMEDIATE")
        self.writer.execute("INSERT INTO system_meta(key,value) VALUES('app-id-fixture','pending')")
        statements = []
        self.reader.set_trace_callback(statements.append)
        try:
            with mock.patch.object(cdb, "BUSY_TIMEOUT_MS", 50):
                cdb._apply_pragmas(self.reader)
            self.assertIn("PRAGMA application_id", statements)
            self.assertFalse(any("application_id =" in sql for sql in statements))
            self.assertEqual(self.reader.execute("PRAGMA application_id").fetchone()[0],
                             cdb.APPLICATION_ID)
            self.assertIsNone(self.reader.execute(
                "SELECT 1 FROM system_meta WHERE key='app-id-fixture'").fetchone())
            self.assertTrue(self.writer.in_transaction)
            self.assertFalse(self.reader.in_transaction)
        finally:
            self.writer.execute("ROLLBACK")

    def test_fresh_and_mismatched_ids_still_repair(self):
        for initial in (0, 42):
            with self.subTest(initial=initial):
                self.reader.execute("PRAGMA application_id = %s" % initial)
                statements = []
                self.reader.set_trace_callback(statements.append)
                cdb._apply_pragmas(self.reader)
                self.assertIn("PRAGMA application_id = %s" % cdb.APPLICATION_ID, statements)
                self.assertEqual(self.reader.execute("PRAGMA application_id").fetchone()[0],
                                 cdb.APPLICATION_ID)

    def test_required_repair_still_fails_when_writer_is_busy(self):
        self.reader.execute("PRAGMA application_id = 42")
        self.writer.execute("BEGIN IMMEDIATE")
        try:
            with mock.patch.object(cdb, "BUSY_TIMEOUT_MS", 50):
                with self.assertRaises(sqlite3.OperationalError):
                    cdb._apply_pragmas(self.reader)
            self.assertEqual(self.reader.execute("PRAGMA application_id").fetchone()[0], 42)
        finally:
            self.writer.execute("ROLLBACK")


class ConnectionSetupCleanupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-db-cleanup-")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"control.db"
        with cdb.closing(cdb.connect(path=self.path)) as conn:
            cdb.initialize(conn)

    def test_failed_pragma_setup_closes_all_connection_kinds(self):
        original = sqlite3.connect
        for opener, pragma in ((cdb.connect,"_apply_pragmas"),
                               (cdb.connect_read_only,"_apply_trusted_schema_off"),
                               (cdb.connect_worker,"_apply_trusted_schema_off")):
            with self.subTest(opener=opener.__name__):
                opened = []
                def capture(*args,**kwargs):
                    conn = original(*args,**kwargs)
                    opened.append(conn)
                    return conn
                error = sqlite3.OperationalError("fixture setup failure")
                with mock.patch.object(cdb.sqlite3,"connect",side_effect=capture), \
                        mock.patch.object(cdb,pragma,side_effect=error):
                    with self.assertRaises(sqlite3.OperationalError) as caught:
                        opener(path=self.path)
                    self.assertIs(caught.exception,error)
                self.assertEqual(len(opened),1)
                self.addCleanup(opened[0].close)
                with self.assertRaises(sqlite3.ProgrammingError):
                    opened[0].execute("SELECT 1")

    def test_failed_initialize_closes_and_releases_writer_transaction(self):
        conn = cdb.connect(path=self.path)
        self.addCleanup(conn.close)
        error = sqlite3.OperationalError("fixture initialize failure")
        def initialize(opened):
            opened.execute("BEGIN IMMEDIATE")
            opened.execute("INSERT INTO system_meta(key,value) VALUES('fixture-pending','bad')")
            raise error
        with mock.patch.object(cdb,"connect",return_value=conn), \
                mock.patch.object(cdb,"initialize",side_effect=initialize):
            with self.assertRaises(sqlite3.OperationalError) as caught:
                cdb.open_control_db()
            self.assertIs(caught.exception,error)
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        with cdb.closing(cdb.connect(path=self.path)) as reopened:
            reopened.execute("BEGIN IMMEDIATE")
            self.assertIsNone(reopened.execute(
                "SELECT 1 FROM system_meta WHERE key='fixture-pending'").fetchone())
            reopened.execute("ROLLBACK")


if __name__ == "__main__":
    unittest.main()

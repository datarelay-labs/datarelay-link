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

    def execute(self, statement):
        self.statements.append(statement)
        if self.fail_on and self.fail_on in statement:
            raise sqlite3.OperationalError("injected pragma failure")
        return self

    def fetchone(self):
        if self.statements[-1] == "PRAGMA journal_mode":
            return ("delete",)
        if self.statements[-1] == "PRAGMA application_id":
            return (0,)
        raise AssertionError(self.statements[-1])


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

    def test_existing_persistent_pragmas_do_not_acquire_writer(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "control.db"
            seed = cdb.connect(path=path)
            probe = sqlite3.connect(str(path), isolation_level=None, timeout=.1)
            try:
                cdb.initialize(seed)
                seed.execute("BEGIN IMMEDIATE")
                statements = []
                probe.set_trace_callback(statements.append)
                cdb._apply_pragmas(probe)
                self.assertIn("PRAGMA journal_mode", statements)
                self.assertIn("PRAGMA application_id", statements)
                self.assertFalse(any("journal_mode =" in s or "application_id =" in s
                                     for s in statements))
                self.assertEqual(probe.execute("PRAGMA journal_mode").fetchone()[0],"wal")
                self.assertEqual(probe.execute("PRAGMA application_id").fetchone()[0],cdb.APPLICATION_ID)
                self.assertEqual(probe.execute("PRAGMA synchronous").fetchone()[0],2)
                self.assertEqual(probe.execute("PRAGMA foreign_keys").fetchone()[0],1)
            finally:
                if seed.in_transaction:
                    seed.execute("ROLLBACK")
                probe.close()
                seed.close()

    def test_persistent_pragma_mismatch_is_repaired(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "control.db"
            conn = sqlite3.connect(str(path), isolation_level=None)
            try:
                conn.execute("PRAGMA journal_mode=DELETE")
                conn.execute("PRAGMA application_id=0")
                cdb._apply_pragmas(conn)
                self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0],"wal")
                self.assertEqual(conn.execute("PRAGMA application_id").fetchone()[0],cdb.APPLICATION_ID)
                conn.execute("PRAGMA application_id=123")
                cdb._apply_pragmas(conn)
                self.assertEqual(conn.execute("PRAGMA application_id").fetchone()[0],cdb.APPLICATION_ID)
            finally:
                conn.close()

    def test_application_id_failure_aborts_connection_pragma_setup(self):
        conn = RecordingConnection("application_id")
        with self.assertRaises(sqlite3.OperationalError):
            cdb._apply_pragmas(conn)


if __name__ == "__main__":
    unittest.main()

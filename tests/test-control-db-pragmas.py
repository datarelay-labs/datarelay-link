#!/usr/bin/env python3
import sqlite3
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


if __name__ == "__main__":
    unittest.main()

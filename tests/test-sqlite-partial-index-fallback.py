#!/usr/bin/env python3
"""Partial UNIQUE indexes must also hold on SQLite older than 3.8.0.

Amazon Linux 2 ships SQLite 3.7.17, which cannot parse CREATE INDEX ... WHERE. The Control
Database therefore enforces the same uniqueness rules with triggers there. This test runs the
native index and the trigger fallback side by side so both enforce identical behaviour.
"""
from __future__ import annotations

import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_db as cdb  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

PENDING = ("one_pending", "reqs", (("client_id", None), ("name", None)), "{r}status = 'PENDING'")
HOSTNAME = (
    "hostname_unique",
    "svcs",
    (("public_hostname", "NOCASE"),),
    "{r}public_hostname IS NOT NULL AND {r}released = 0",
)


def make_db(native: bool) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE reqs (id INTEGER PRIMARY KEY, client_id TEXT, name TEXT, status TEXT, note TEXT)")
    conn.execute("CREATE TABLE svcs (id INTEGER PRIMARY KEY, public_hostname TEXT, released INTEGER NOT NULL DEFAULT 0)")
    mode_a = cdb.ensure_partial_unique_index(conn, *PENDING, native=native)
    mode_b = cdb.ensure_partial_unique_index(conn, *HOSTNAME, native=native)
    assert mode_a == mode_b == ("index" if native else "triggers")
    return conn


class PartialUniqueSemantics:
    native = True

    def setUp(self):
        self.conn = make_db(self.native)
        self.addCleanup(self.conn.close)

    def insert_req(self, client, name, status):
        self.conn.execute("INSERT INTO reqs(client_id,name,status) VALUES (?,?,?)", (client, name, status))

    def insert_svc(self, host, released=0):
        self.conn.execute("INSERT INTO svcs(public_hostname,released) VALUES (?,?)", (host, released))

    def test_second_pending_request_for_same_service_is_rejected(self):
        self.insert_req("c1", "https", "PENDING")
        with self.assertRaises(sqlite3.IntegrityError):
            self.insert_req("c1", "https", "PENDING")

    def test_other_service_client_or_finished_requests_are_allowed(self):
        self.insert_req("c1", "https", "PENDING")
        self.insert_req("c1", "ssh", "PENDING")
        self.insert_req("c2", "https", "PENDING")
        self.insert_req("c1", "https", "APPLIED")
        self.insert_req("c1", "https", "FAILED")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM reqs").fetchone()[0], 5)

    def test_update_into_a_duplicate_pending_request_is_rejected(self):
        self.insert_req("c1", "https", "PENDING")
        self.insert_req("c1", "https", "APPLIED")
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("UPDATE reqs SET status='PENDING' WHERE status='APPLIED'")

    def test_unrelated_update_of_the_pending_row_is_allowed(self):
        self.insert_req("c1", "https", "PENDING")
        self.conn.execute("UPDATE reqs SET note='retry' WHERE status='PENDING'")
        self.conn.execute("UPDATE reqs SET status='APPLIED' WHERE status='PENDING'")
        self.insert_req("c1", "https", "PENDING")

    def test_public_hostname_is_unique_ignoring_case_among_live_services(self):
        self.insert_svc("App.Example.com")
        with self.assertRaises(sqlite3.IntegrityError):
            self.insert_svc("app.example.COM")

    def test_released_or_unset_hostnames_do_not_conflict(self):
        self.insert_svc("app.example.com")
        self.insert_svc("app.example.com", released=1)
        self.insert_svc("app.example.com", released=1)
        self.insert_svc(None)
        self.insert_svc(None)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM svcs").fetchone()[0], 5)

    def test_reviving_a_released_service_onto_a_live_hostname_is_rejected(self):
        self.insert_svc("app.example.com")
        self.insert_svc("app.example.com", released=1)
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("UPDATE svcs SET released=0 WHERE released=1")


NATIVE_OK = sqlite3.sqlite_version_info >= (3, 8, 0)


@unittest.skipUnless(NATIVE_OK, "linked SQLite predates partial indexes; the fallback class is the proof")
class NativePartialIndex(PartialUniqueSemantics, unittest.TestCase):
    native = True


class TriggerFallback(PartialUniqueSemantics, unittest.TestCase):
    native = False


class ControlPlaneSchema(unittest.TestCase):
    def schema_objects(self, supported: bool):
        tmp = tempfile.mkdtemp(prefix="drlink-partial-index-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        with mock.patch.object(cdb, "partial_indexes_supported", return_value=supported):
            plane = ControlPlane(tmp)
        self.addCleanup(plane.close)
        rows = plane.conn.execute(
            "SELECT type, name FROM sqlite_master WHERE name LIKE 'one_pending_managed_remote_service%' "
            "OR name LIKE 'published_services_public_hostname_unique%'"
        ).fetchall()
        return {(str(t), str(n)) for t, n in rows}

    def test_old_sqlite_gets_trigger_pairs_instead_of_partial_indexes(self):
        found = self.schema_objects(False)
        self.assertEqual(
            found,
            {
                ("trigger", "one_pending_managed_remote_service_insert"),
                ("trigger", "one_pending_managed_remote_service_update"),
                ("trigger", "published_services_public_hostname_unique_insert"),
                ("trigger", "published_services_public_hostname_unique_update"),
            },
        )

    @unittest.skipUnless(NATIVE_OK, "linked SQLite predates partial indexes")
    def test_modern_sqlite_keeps_the_native_partial_indexes(self):
        found = self.schema_objects(True)
        self.assertEqual(
            found,
            {
                ("index", "one_pending_managed_remote_service"),
                ("index", "published_services_public_hostname_unique"),
            },
        )

    def test_partial_index_support_gate_matches_the_linked_sqlite(self):
        self.assertEqual(cdb.partial_indexes_supported(), sqlite3.sqlite_version_info >= (3, 8, 0))


if __name__ == "__main__":
    unittest.main()

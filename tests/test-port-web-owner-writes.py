#!/usr/bin/env python3
"""Owner write layer for the Port/Web transition rows (drlink_control_plane).

frp_frontend's rollback/finalization helpers write through these functions. They
must refuse to run outside a caller-owned write transaction, keep the exact CAS
row counts the callers rely on, and move remote_service_meta status only through
the transition table.
"""
import sqlite3
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_control_plane as cp  # noqa: E402
from drlink_transitions import IllegalTransition  # noqa: E402

DDL = """
CREATE TABLE system_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE port_reservations (public_port INTEGER PRIMARY KEY, client_id TEXT, service_id TEXT,
  service_name TEXT, released INTEGER NOT NULL DEFAULT 0, created_at TEXT);
CREATE TABLE published_services (id TEXT PRIMARY KEY, client_id TEXT, name TEXT, service_type TEXT,
  publication_mode TEXT, public_port INTEGER, public_hostname TEXT, publication_intent_json TEXT,
  enabled INTEGER NOT NULL DEFAULT 0, row_version INTEGER NOT NULL DEFAULT 1,
  released INTEGER NOT NULL DEFAULT 0, updated_at TEXT);
CREATE TABLE remote_service_meta (service_id TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'HEALTHY',
  pending_allocation INTEGER NOT NULL DEFAULT 0, delete_pending INTEGER NOT NULL DEFAULT 0,
  reason TEXT NOT NULL DEFAULT '', runtime_verified INTEGER NOT NULL DEFAULT 0);
"""


class OwnerWriteLayer(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(DDL)
        self.addCleanup(self.conn.close)

    def begin(self):
        self.conn.execute("BEGIN IMMEDIATE")
        self.addCleanup(lambda: self.conn.in_transaction and self.conn.execute("ROLLBACK"))

    def test_every_writer_refuses_to_run_outside_a_write_transaction(self):
        calls = (
            lambda: cp.port_web_meta_insert(self.conn, "k", "v"),
            lambda: cp.port_web_meta_upsert(self.conn, "k", "v"),
            lambda: cp.port_web_meta_delete(self.conn, "k"),
            lambda: cp.port_web_meta_swap(self.conn, "k", "new", "old"),
            lambda: cp.port_reservation_release(self.conn, 6001, "c", "s", "n"),
            lambda: cp.port_reservation_reclaim(self.conn, 6001, "c", "s", "n", "t"),
            lambda: cp.published_service_port_to_hostname(self.conn, "s", "c", 1, 6001, "h", "{}", "t"),
            lambda: cp.published_service_restore_hostname(self.conn, "s", "c", 1, 6001, "tcp", "fqdn", "h", "{}", 2, "t"),
            lambda: cp.published_service_project_port(self.conn, "s", "c", "n", 1, "tcp", 6001, 2),
            lambda: cp.published_service_set_serving(self.conn, "s", "c", 1, 6001, enabled=True),
            lambda: cp.remote_service_meta_transition(
                self.conn, "s", status="DEGRADED", pending_allocation=1, runtime_verified=0, reason="x"),
        )
        for call in calls:
            with self.assertRaises(IllegalTransition):
                call()
        self.assertEqual(self.conn.execute("SELECT count(*) FROM system_meta").fetchone()[0], 0)

    def test_system_meta_insert_upsert_delete_and_compare_and_swap(self):
        self.begin()
        self.assertEqual(cp.port_web_meta_insert(self.conn, "k", "a"), 1)
        with self.assertRaises(sqlite3.IntegrityError):
            cp.port_web_meta_insert(self.conn, "k", "b")  # a plain insert never overwrites
        self.assertEqual(cp.port_web_meta_upsert(self.conn, "k", "b"), 1)
        self.assertEqual(cp.port_web_meta_swap(self.conn, "k", "c", "stale"), 0)
        self.assertEqual(cp.port_web_meta_swap(self.conn, "k", "c", "b"), 1)
        self.assertEqual(self.conn.execute("SELECT value FROM system_meta WHERE key='k'").fetchone()[0], "c")
        self.assertEqual(cp.port_web_meta_delete(self.conn, "k"), 1)
        self.assertEqual(cp.port_web_meta_delete(self.conn, "k"), 0)

    def test_port_reservation_release_and_reclaim_keep_exact_ownership(self):
        self.begin()
        self.assertEqual(cp.port_reservation_reclaim(self.conn, 6001, "c1", "s1", "web", "t1"), 1)
        # A live claim by another owner is not taken over.
        self.assertEqual(cp.port_reservation_reclaim(self.conn, 6001, "c2", "s2", "other", "t2"), 0)
        self.assertEqual(cp.port_reservation_release(self.conn, 6001, "c2", "s1", "web"), 0)
        self.assertEqual(cp.port_reservation_release(self.conn, 6001, "c1", "s1", "web"), 1)
        self.assertEqual(cp.port_reservation_release(self.conn, 6001, "c1", "s1", "web"), 0)
        self.assertEqual(cp.port_reservation_reclaim(self.conn, 6001, "c2", "s2", "other", "t2"), 1)
        row = self.conn.execute("SELECT client_id,service_id,released FROM port_reservations").fetchone()
        self.assertEqual(tuple(row), ("c2", "s2", 0))

    def test_published_service_projection_is_a_version_cas(self):
        self.begin()
        self.conn.execute("INSERT INTO published_services(id,client_id,name,service_type,publication_mode,"
                          "public_port,enabled,row_version) VALUES('s','c','web','tcp','port',6001,1,3)")
        self.assertEqual(cp.published_service_port_to_hostname(self.conn, "s", "c", 2, 6001, "h.example", "{}", "t"), 0)
        self.assertEqual(cp.published_service_port_to_hostname(self.conn, "s", "c", 3, 6001, "h.example", "{}", "t"), 1)
        row = self.conn.execute("SELECT publication_mode,public_port,enabled,row_version FROM published_services").fetchone()
        self.assertEqual(tuple(row), ("fqdn", None, 0, 4))
        # The hostname-only projection runs only from exactly that disabled hostname state.
        self.assertEqual(cp.published_service_project_port(
            self.conn, "s", "c", "web", 4, "tcp", 6001, 5, from_hostname_only=True), 1)
        self.assertEqual(cp.published_service_project_port(
            self.conn, "s", "c", "web", 4, "tcp", 6001, 6, from_hostname_only=True), 0)
        self.assertEqual(cp.published_service_set_serving(self.conn, "s", "c", 5, 6001, enabled=False), 0)
        self.assertEqual(cp.published_service_set_serving(self.conn, "s", "c", 5, 6001, enabled=True), 1)
        self.assertEqual(cp.published_service_set_serving(self.conn, "s", "c", 5, 6001, enabled=True), 0)
        self.assertEqual(cp.published_service_set_serving(self.conn, "s", "c", 5, 6001, enabled=False), 1)

    def test_remote_service_meta_moves_only_through_the_transition_table(self):
        self.begin()
        self.conn.execute("INSERT INTO remote_service_meta(service_id,status) VALUES('s','HEALTHY')")
        self.conn.execute("INSERT INTO remote_service_meta(service_id,status,delete_pending) VALUES('gone','HEALTHY',1)")
        self.assertEqual(cp.remote_service_meta_transition(
            self.conn, "s", status="DEGRADED", pending_allocation=1, runtime_verified=0, reason="why"), 1)
        row = self.conn.execute("SELECT status,pending_allocation,runtime_verified,reason FROM remote_service_meta "
                                "WHERE service_id='s'").fetchone()
        self.assertEqual(tuple(row), ("DEGRADED", 1, 0, "why"))
        # Missing and delete-pending rows are not written.
        self.assertEqual(cp.remote_service_meta_transition(
            self.conn, "none", status="DEGRADED", pending_allocation=1, runtime_verified=0, reason="x"), 0)
        self.assertEqual(cp.remote_service_meta_transition(
            self.conn, "gone", status="DEGRADED", pending_allocation=1, runtime_verified=0, reason="x"), 0)
        self.assertEqual(self.conn.execute("SELECT status FROM remote_service_meta WHERE service_id='gone'")
                         .fetchone()[0], "HEALTHY")
        # A status outside the registered edges is refused, not written.
        with self.assertRaises(IllegalTransition):
            cp.remote_service_meta_transition(
                self.conn, "s", status="BOGUS", pending_allocation=0, runtime_verified=0, reason="x")
        self.assertEqual(self.conn.execute("SELECT status FROM remote_service_meta WHERE service_id='s'")
                         .fetchone()[0], "DEGRADED")

    def test_every_status_an_earlier_version_stored_is_accepted_and_rolls_back(self):
        # Rows written by public-preview-2.4.0 and later use only these three statuses
        # (drlink_transitions registers every pairwise edge); none may be rejected by the guard.
        statuses = ("HEALTHY", "DEGRADED", "DISABLED")
        for frm in statuses:
            for to in statuses:
                sid = "s-%s-%s" % (frm, to)
                self.conn.execute("INSERT INTO remote_service_meta(service_id,status,reason) VALUES(?,?,'')", (sid, frm))
                self.begin()
                self.assertEqual(cp.remote_service_meta_transition(
                    self.conn, sid, status=to, pending_allocation=1, runtime_verified=0, reason="r"), 1, (frm, to))
                self.conn.execute("ROLLBACK")
                self.assertEqual(self.conn.execute("SELECT status,reason FROM remote_service_meta WHERE service_id=?",
                                                   (sid,)).fetchone()[:], (frm, ""), "rollback must restore (%s,%s)" % (frm, to))


if __name__ == "__main__":
    unittest.main()

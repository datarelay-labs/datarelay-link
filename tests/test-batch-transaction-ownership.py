#!/usr/bin/env python3
"""plane.batch() owns the transaction when no outer scope does (design v2 common part 2).

F-17: a failure inside a batch must leave nothing behind.
F-18: a batch that changes Configuration records exactly one Revision.
Both were defects of the same root: batch() only flipped a flag, so every write inside it
committed on its own.
"""
from __future__ import annotations

import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane, ControlPlaneError  # noqa: E402


class Boom(RuntimeError):
    pass


class BatchTransactionOwnership(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.addCleanup(os.environ.pop, "DRLINK_CONFIRM", None)
        self.plane = ControlPlane(self._tmp.name)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)

    def _service_names(self):
        return [r[0] for r in self.plane.conn.execute("SELECT name FROM service_objects ORDER BY name")]

    def _revision_count(self):
        return self.plane.conn.execute("SELECT COUNT(*) FROM config_revisions").fetchone()[0]

    def _create(self, name):
        v24.set_service_object(self.plane, name, type="tcp", port=2200, oneshot=True)

    def test_concurrent_request_does_not_inherit_another_batch(self):
        import concurrent.futures
        import threading

        outer_ready = threading.Event()
        other_done = threading.Event()

        def outer():
            with self.plane.request_scope(), self.plane.batch(transactional=False) as results:
                outer_ready.set()
                self.assertTrue(other_done.wait(5), "other request did not finish")
                self.assertTrue(self.plane._batch_mode)
                self.assertIs(self.plane._batch_results, results)
                self.assertEqual(results, [])

        def other():
            self.assertTrue(outer_ready.wait(5))
            try:
                with self.plane.request_scope():
                    self.assertFalse(self.plane._batch_mode,
                                     "a different connection inherited batch state")
                    with self.assertRaises(Boom):
                        with self.plane.batch():
                            self.assertTrue(self.plane.conn.in_transaction)
                            self.plane.conn.execute(
                                "INSERT INTO system_meta(key,value) VALUES ('concurrent-rollback','bad')")
                            raise Boom()
                    self.assertFalse(self.plane.conn.in_transaction)
                    self.assertIsNone(self.plane.conn.execute(
                        "SELECT value FROM system_meta WHERE key='concurrent-rollback'").fetchone())
            finally:
                other_done.set()

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(outer)
            b = pool.submit(other)
            b.result(timeout=10)
            a.result(timeout=10)
        self.assertFalse(self.plane._batch_mode)

    def test_pending_refresh_is_request_local_and_rollback_discards_it(self):
        from unittest import mock
        import concurrent.futures

        with mock.patch.object(self.plane, "_refresh_service_sni_routes") as refresh:
            with self.assertRaises(Boom):
                with self.plane.request_scope(), self.plane.batch():
                    self.plane._service_sni_refresh_pending = True
                    def other():
                        with self.plane.request_scope():
                            self.assertFalse(self.plane._service_sni_refresh_pending)
                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                        pool.submit(other).result(timeout=5)
                    raise Boom()
            with self.plane.request_scope():
                self.plane.commit_if_autonomous()
                self.assertFalse(self.plane._service_sni_refresh_pending)
            refresh.assert_not_called()

    def test_committed_refresh_failure_is_retried_in_next_request(self):
        from unittest import mock

        with mock.patch.object(self.plane, "_refresh_service_sni_routes",
                               side_effect=[Boom(), None]) as refresh:
            with self.assertRaises(Boom):
                with self.plane.request_scope(), self.plane.batch():
                    self.plane._service_sni_refresh_pending = True
            self.assertTrue(self.plane._sni_refresh_retry.is_set())
            with self.plane.request_scope():
                self.plane.commit_if_autonomous()
            self.assertFalse(self.plane._sni_refresh_retry.is_set())
            self.assertEqual(refresh.call_count, 2)

    def test_failure_inside_batch_leaves_nothing_behind(self):
        revisions = self._revision_count()
        with self.assertRaises(Boom):
            with self.plane.batch():
                self._create("orphan")
                raise Boom()
        self.assertNotIn("orphan", self._service_names())
        self.assertEqual(self._revision_count(), revisions)
        self.assertFalse(self.plane.conn.in_transaction)

    def test_overlapping_requests_each_own_their_transaction(self):
        """Two Agent commands timing out together: neither may join, or end, the other's batch."""
        inside, second_started, seen = threading.Event(), threading.Event(), []

        def first():
            with self.plane.request_scope(), self.plane.batch():
                inside.set()
                second_started.wait(10)
                threading.Event().wait(0.3)

        def second():
            inside.wait(10)
            with self.plane.request_scope():
                second_started.set()
                with self.plane.batch():
                    seen.append(self.plane.conn.in_transaction)

        for _ in range(2):  # a flag left behind by the first round breaks the second one
            inside.clear(), second_started.clear()
            threads = [threading.Thread(target=f) for f in (first, second)]
            [t.start() for t in threads]
            [t.join(30) for t in threads]
        self.assertEqual(seen, [True, True])
        self.assertFalse(self.plane._batch_mode)
        with self.plane.batch():
            self.assertTrue(self.plane.conn.in_transaction)

    def test_failure_after_a_nested_batch_rolls_back_the_nested_writes_too(self):
        with self.assertRaises(Boom):
            with self.plane.batch():
                with self.plane.batch():
                    self._create("inner")
                raise Boom()
        self.assertNotIn("inner", self._service_names())

    def test_caught_mutation_failure_inside_batch_does_not_leave_partial_configuration(self):
        v24.set_permission_object(self.plane, "read-only", permissions=["host-info"], oneshot=True)
        v24.set_permission_object(self.plane, "operator", permissions=["command-exec"], oneshot=True)
        v24.set_permission_group(self.plane, "ops", members=["read-only"], oneshot=True)
        group = v24.get_permission_group(self.plane, "ops")
        original_version = group["row_version"]
        revisions = self._revision_count()
        with self.plane.batch():
            with self.assertRaises(ControlPlaneError):
                v24.set_permission_group(
                    self.plane, "ops", members=["operator", "missing-object"], oneshot=True
                )
            v24.set_permission_group(self.plane, "ops-after-failure", members=["read-only"], oneshot=True)
        members = [row[0] for row in self.plane.conn.execute(
            "SELECT p.name FROM permission_group_members m "
            "JOIN permission_objects p ON p.id=m.permission_object_id "
            "WHERE m.group_id=? ORDER BY p.name", (group["id"],)
        )]
        self.assertEqual(members, ["read-only"])
        self.assertEqual(v24.get_permission_group(self.plane, "ops")["row_version"], original_version)
        self.assertIsNotNone(v24.get_permission_group(self.plane, "ops-after-failure"))
        self.assertEqual(self._revision_count(), revisions + 1)

    def test_caught_nested_batch_failure_rolls_back_only_the_nested_scope(self):
        with self.plane.batch():
            try:
                with self.plane.batch():
                    self._create("partial-inner")
                    raise Boom()
            except Boom:
                pass
            self._create("outer-survives")
        names = set(self._service_names())
        self.assertNotIn("partial-inner", names)
        self.assertIn("outer-survives", names)
        self.assertFalse(self.plane.conn.in_transaction)

    def test_connection_writer_nested_failure_rolls_back_only_its_savepoint(self):
        from drlink_control_db import ConnectionWriter

        conn = self.plane.conn
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT INTO system_meta(key, value) VALUES ('outer-sentinel', 'kept')")
        try:
            with self.assertRaises(Boom):
                with ConnectionWriter(conn).batch():
                    conn.execute("INSERT INTO system_meta(key, value) VALUES ('inner-sentinel', 'removed')")
                    raise Boom("injected nested writer failure")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        self.assertTrue(conn.in_transaction)
        self.assertEqual(conn.execute("SELECT value FROM system_meta WHERE key='outer-sentinel'").fetchone()[0], "kept")
        self.assertIsNone(conn.execute("SELECT value FROM system_meta WHERE key='inner-sentinel'").fetchone())
        conn.execute("COMMIT")

    def test_connection_writer_surfaces_unconfirmed_savepoint_rollback(self):
        import sqlite3
        from drlink_control_db import ConnectionWriter

        class RollbackFailureConnection:
            in_transaction = True

            def execute(self, statement):
                if statement.startswith("ROLLBACK TO SAVEPOINT"):
                    raise sqlite3.OperationalError("injected savepoint rollback failure")

        with self.assertRaisesRegex(sqlite3.OperationalError, "rollback could not be confirmed") as ctx:
            with ConnectionWriter(RollbackFailureConnection()).batch():
                raise Boom("original writer operation failed")
        self.assertIsInstance(ctx.exception.__context__, Boom)

    def test_operation_write_and_audit_roll_back_together_inside_outer_transaction(self):
        self.plane.conn.execute("BEGIN IMMEDIATE")
        original_audit = self.plane._audit

        def fail_audit(**_kwargs):
            raise Boom("audit unavailable")

        self.plane._audit = fail_audit
        try:
            with self.assertRaises(Boom):
                self.plane.operate(
                    "test-operation", "test", lambda: (
                        self.plane.conn.execute(
                            "INSERT INTO system_meta(key, value) VALUES (?, ?)",
                            ("atomic-operation-test", "written"),
                        ) or {"entity": {"type": "test", "id": "atomic"}}
                    ),
                )
        finally:
            self.plane._audit = original_audit
        self.assertTrue(self.plane.conn.in_transaction)
        self.assertIsNone(self.plane.conn.execute(
            "SELECT value FROM system_meta WHERE key=?", ("atomic-operation-test",)
        ).fetchone())
        self.plane.conn.execute("ROLLBACK")

    def test_operation_audit_does_not_create_configuration_revision(self):
        revisions = self._revision_count()
        self.plane.conn.execute("BEGIN IMMEDIATE")
        self.plane.operate(
            "test-operation", "operational state",
            lambda: self.plane.conn.execute(
                "INSERT INTO system_meta(key, value) VALUES (?, ?)",
                ("operation-projection-test", "observed"),
            ),
        )
        self.assertTrue(self.plane.conn.in_transaction)
        self.assertEqual(self._revision_count(), revisions)
        audit = self.plane.conn.execute(
            "SELECT revision FROM audit_events WHERE action=? ORDER BY rowid DESC LIMIT 1",
            ("test-operation",),
        ).fetchone()
        self.assertIsNotNone(audit)
        self.assertIsNone(audit[0])
        self.plane.conn.execute("ROLLBACK")
        self.assertIsNone(self.plane.conn.execute(
            "SELECT value FROM system_meta WHERE key=?", ("operation-projection-test",)
        ).fetchone())

    def test_configuration_change_in_a_batch_records_one_revision(self):
        revisions = self._revision_count()
        with self.plane.batch():
            self._create("alpha")
            self._create("beta")
        self.assertTrue({"alpha", "beta"} <= set(self._service_names()))
        self.assertEqual(self._revision_count(), revisions + 1)
        self.assertFalse(self.plane.conn.in_transaction)

    def test_batch_without_configuration_change_records_no_revision(self):
        revisions = self._revision_count()
        with self.plane.batch():
            pass
        self.assertEqual(self._revision_count(), revisions)
        self.assertFalse(self.plane.conn.in_transaction)

    def test_batch_inside_an_outer_transaction_leaves_ownership_to_the_outer_scope(self):
        revisions = self._revision_count()
        self.plane.conn.execute("BEGIN IMMEDIATE")
        with self.plane.batch():
            self._create("outer-owned")
        self.assertTrue(self.plane.conn.in_transaction)
        self.plane.conn.execute("ROLLBACK")
        self.assertNotIn("outer-owned", self._service_names())
        self.assertEqual(self._revision_count(), revisions)

    def test_mode_and_results_are_restored_after_a_failed_batch(self):
        with self.assertRaises(Boom):
            with self.plane.batch():
                raise Boom()
        self.assertFalse(self.plane._batch_mode)
        self.assertEqual(self.plane._batch_results, [])


if __name__ == "__main__":
    unittest.main()

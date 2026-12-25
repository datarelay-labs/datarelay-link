#!/usr/bin/env python3
"""The full database check must not run for each connection.

The audit history may hold millions of events and integrity_check reads all of them.
Access decisions therefore reuse the last good result, and still fail closed.
"""
import contextlib
import io
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_control_db as DB  # noqa: E402
import drlink_mcp_bridge as BRIDGE  # noqa: E402
import drlink_runtime_policy as RP  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402


class IntegrityCost(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        config = self.root / "etc/drlink/config.json"
        config.parent.mkdir(parents=True)
        config.write_text("{}\n")
        self.config = config
        env = mock.patch.dict(os.environ, FRP_DEPLOY_TEST_ROOT=str(self.root), FRP_SERVER_TEST_ROOT=str(self.root))
        env.start()
        self.addCleanup(env.stop)
        plane = ControlPlane(root=str(self.root))
        plane.compile_runtime()
        plane.close()
        self.path = DB.db_path(str(self.root))
        DB._integrity_state.clear()
        self.checks = 0
        real = DB.integrity_check

        def counted(conn):
            self.checks += 1
            return real(conn)

        patcher = mock.patch.object(DB, "integrity_check", counted)
        patcher.start()
        self.addCleanup(patcher.stop)

    def drop_stamp(self):
        with contextlib.closing(sqlite3.connect(str(self.path))) as conn, conn:
            conn.execute("DELETE FROM system_meta WHERE key=?", (DB.INTEGRITY_STAMP_KEY,))

    def wait_for(self, condition):
        for _ in range(100):
            if condition():
                return
            time.sleep(0.05)
        self.fail("the background check did not finish")

    def test_connections_share_one_check(self):
        self.drop_stamp()
        cache = RP.ControlPlaneCache(self.config)
        for _ in range(25):
            plane, error, _cfg = cache.snapshot()
            self.assertIsNone(error)
            isolated, error, _cfg = cache.open_isolated()
            self.assertIsNone(error)
            self.assertTrue(RP.generation_status(isolated, "internet")["healthy"])
            isolated.close()
        self.assertEqual(self.checks, 1)

    def test_a_checked_database_is_not_checked_again_by_the_next_command(self):
        for _ in range(3):
            DB._integrity_state.clear()  # as a new process
            ControlPlane(root=str(self.root)).close()
        self.assertEqual(self.checks, 0)
        self.drop_stamp()
        for _ in range(3):
            DB._integrity_state.clear()
            ControlPlane(root=str(self.root)).close()
        self.assertEqual(self.checks, 1)

    def test_check_is_repeated_in_the_background(self):
        plane = ControlPlane(root=str(self.root))
        self.addCleanup(plane.close)
        state = next(iter(DB._integrity_state.values()))
        state["at"] -= DB.INTEGRITY_RECHECK_SECONDS + 1
        self.assertTrue(plane.status()["db_healthy"])
        self.wait_for(lambda: self.checks == 1 and not next(iter(DB._integrity_state.values()))["running"])
        self.assertTrue(plane.status()["db_healthy"])
        self.assertEqual(self.checks, 1)

    def test_a_failed_check_fails_closed_until_it_passes(self):
        plane = ControlPlane(root=str(self.root))
        self.addCleanup(plane.close)
        self.drop_stamp()
        broken = mock.patch.object(DB, "integrity_check", side_effect=DB.DatabaseCorruptError("page 7"))
        with broken, contextlib.redirect_stderr(io.StringIO()):
            next(iter(DB._integrity_state.values()))["at"] -= DB.INTEGRITY_RECHECK_SECONDS + 1
            plane.status()
            self.wait_for(lambda: not DB._integrity_state)
            for _ in range(2):
                self.assertFalse(plane.status()["db_healthy"])
            with self.assertRaises(DB.DatabaseCorruptError):
                ControlPlane(root=str(self.root))
            self.assertFalse(RP.generation_status(plane, "internet")["healthy"])
        self.assertTrue(plane.status()["db_healthy"])

    def test_a_replaced_file_is_checked_at_once(self):
        ControlPlane(root=str(self.root)).close()
        self.drop_stamp()
        copy = self.path.with_suffix(".new")
        copy.write_bytes(self.path.read_bytes())
        os.replace(str(copy), str(self.path))
        ControlPlane(root=str(self.root)).close()
        self.assertEqual(self.checks, 1)

    def test_diagnostics_always_check_in_full(self):
        import drlink_control_plane as CP

        plane = ControlPlane(root=str(self.root))
        self.addCleanup(plane.close)
        with mock.patch.object(CP, "integrity_check", side_effect=DB.DatabaseCorruptError("page 7")):
            self.assertIn("SQLite integrity : FAIL", plane.diagnostics_control_plane())
            self.assertFalse(plane.status(full_check=True)["db_healthy"])


class OpenCost(unittest.TestCase):
    """Opening the database must not read or rewrite the history."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        plane = ControlPlane(root=self.root)
        with contextlib.closing(plane.conn) as conn:
            conn.execute("BEGIN")
            conn.executemany(
                "INSERT INTO audit_events(timestamp,actor,action,operation,entity_type,entity_id,result) "
                "VALUES(?,?,?,?,?,?,?)",
                (("2026-01-01T00:%02d:%02dZ" % (i // 60 % 60, i % 60), "kim", "ai exec", "exec", "ai", "h", "ALLOW")
                 for i in range(3000)))
            conn.executemany(
                "INSERT INTO ai_activity(timestamp,principal_name,endpoint_name,capability,result) VALUES(?,?,?,?,?)",
                (("2026-01-01T00:%02d:%02dZ" % (i // 60 % 60, i % 60), "kim", "h", "exec", "ALLOW")
                 for i in range(3000)))
            conn.execute("COMMIT")

    def statements(self, conn, run):
        """Row changes and the plans of the statements that run() executes."""
        seen = []
        before = conn.total_changes
        conn.set_trace_callback(seen.append)
        run()
        conn.set_trace_callback(None)
        return conn.total_changes - before, seen

    def test_history_is_taken_over_once_and_then_left_alone(self):
        plane = ControlPlane(root=self.root)
        self.addCleanup(plane.close)
        count = plane.conn.execute(
            "SELECT COUNT(*), COUNT(DISTINCT event_id), SUM(category='ACCESS_DECISION') FROM audit_events").fetchone()
        self.assertEqual(tuple(count), (3000, 3000, 3000))
        changes, _seen = self.statements(plane.conn, lambda: (
            DB.initialize(plane.conn), DB.converge_legacy_ai_activity(plane.conn)))
        self.assertLess(changes, 20)

    def test_each_batch_continues_below_the_last_one(self):
        real = DB.converge_legacy_ai_activity
        calls = []

        def batch(conn, **position):
            calls.append(position.get("before"))
            if len(calls) == 3:  # another process still writes
                conn.execute(
                    "INSERT INTO ai_activity(timestamp,principal_name,endpoint_name,capability,result) "
                    "VALUES('2026-01-02T00:00:00Z','late','h','exec','ALLOW')")
            return real(conn, **position)

        with mock.patch.object(DB, "converge_legacy_ai_activity", batch):
            plane = ControlPlane(root=self.root)
        self.addCleanup(plane.close)
        passes = [[]]
        for before in calls:
            if before is None:
                passes.append([])
            else:
                passes[-1].append(before)
        self.assertEqual(len(passes[1]), 3000 // DB.LEGACY_AI_ACTIVITY_CONVERGENCE_BATCH)
        self.assertEqual(passes[1], sorted(passes[1], reverse=True))
        self.assertEqual(plane.conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE source='legacy-ai_activity'").fetchone()[0], 3001)
        self.assertEqual(plane.conn.execute(
            "SELECT value FROM system_meta WHERE key='v30_ai_activity_convergence'").fetchone()[0], "complete")

    def test_a_takeover_without_progress_stops(self):
        with mock.patch.object(
            DB, "converge_legacy_ai_activity",
            side_effect=lambda conn, before=None, remaining=None: (
                {"processed": 200, "remaining": 0, "before": 1} if before is None else {"processed": 0, "remaining": 0}),
        ), self.assertRaisesRegex(DB.ControlPlaneError, "no progress"):
            ControlPlane(root=self.root)

    def test_the_lookups_use_an_index(self):
        plane = ControlPlane(root=self.root)
        self.addCleanup(plane.close)
        for sql in (
            "UPDATE audit_events SET schema_version=1 WHERE " + DB.AUDIT_INCOMPLETE_SQL,
            "SELECT 1 FROM audit_events e WHERE e.source='legacy-ai_activity' AND e.source_sequence=5",
            "SELECT id FROM audit_events WHERE event_id IS NULL AND timestamp='x' AND actor='y' "
            "AND action='a' AND operation='o' AND result='r' ORDER BY id DESC LIMIT 1",
        ):
            plan = " ".join(str(row[3]) for row in plane.conn.execute("EXPLAIN QUERY PLAN " + sql))
            self.assertIn("idx_audit_events_", plan, sql)

    def test_events_removed_by_retention_do_not_come_back(self):
        ControlPlane(root=self.root).close()
        plane = ControlPlane(root=self.root)
        plane.conn.execute("DELETE FROM audit_events WHERE source='legacy-ai_activity'")
        plane.close()
        plane = ControlPlane(root=self.root)
        self.addCleanup(plane.close)
        self.assertEqual(plane.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0], 0)


class ManyHosts(unittest.TestCase):
    """Work done for a decision must not grow with each member of a group."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.plane = ControlPlane(root=self.root)
        self.addCleanup(self.plane.close)

    def hosts(self, prefix, count):
        names = ["%s-%02d" % (prefix, index) for index in range(count)]
        for name in names:
            self.plane.upsert_client("client-" + name, label=name)
        v24.set_network_group(self.plane, prefix, members=names, oneshot=True)
        return names

    def expand(self, group):
        ident = self.plane.conn.execute("SELECT id FROM object_groups WHERE name=?", (group,)).fetchone()[0]
        statements = []
        self.plane.conn.set_trace_callback(statements.append)
        try:
            members = self.plane._expand_group_members(ident)
        finally:
            self.plane.conn.set_trace_callback(None)
        return [row["name"] for row in members], len(statements)

    def test_group_expansion_reads_the_members_at_once(self):
        small, large = self.hosts("small", 2), self.hosts("large", 40)
        self.assertEqual(self.expand("small")[0], small)
        names, statements = self.expand("large")
        self.assertEqual(names, large)
        self.assertEqual(statements, self.expand("small")[1])

    def test_host_inventory_lets_other_users_in_between_hosts(self):
        names = self.hosts("fleet", 5)
        v24.set_permission_object(self.plane, "look", permissions=["host-info"], oneshot=True)
        bridge = BRIDGE.MCPBridge.__new__(BRIDGE.MCPBridge)
        bridge.plane = self.plane
        free = []

        class Lock:
            depth = 0

            def __enter__(self):
                self.depth += 1

            def __exit__(self, *exc):
                self.depth -= 1
                free.append(self.depth == 0)

        bridge._lock = Lock()
        allow = {"action": "ALLOW", "winner": {"name": "r"}}
        with mock.patch.object(v24, "authorize_ai_capability_v24", return_value=allow), mock.patch.object(
            self.plane, "record_ai_activity"
        ):
            result = bridge.call_tool({"name": "u"}, "list_hosts", {})
        self.assertEqual([host["name"] for host in result["structuredContent"]["hosts"]], names)
        self.assertGreaterEqual(sum(free), len(names))


if __name__ == "__main__":
    unittest.main()

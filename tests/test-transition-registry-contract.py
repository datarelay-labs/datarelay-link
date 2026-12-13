#!/usr/bin/env python3
"""Exercise every persisted state edge and the transition writer's safety boundary."""
from __future__ import annotations

import sqlite3
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_transitions as transitions


class TransitionRegistryContract(unittest.TestCase):
    def connection_for(self, table: str) -> sqlite3.Connection:
        conn = sqlite3.connect(":memory:")
        key = transitions.ROW_KEY.get(table, "id")
        columns = [f"{key} TEXT PRIMARY KEY", "status TEXT NOT NULL", "reason TEXT"]
        if table == "objects":
            columns += ["orphan_reason TEXT", "updated_at TEXT"]
        if table in {"managed_remote_service_requests", "agent_remote_service_request_receipts"}:
            columns += ["completed_at TEXT"]
        conn.execute(f"CREATE TABLE {table} ({', '.join(columns)})")
        return conn

    def test_every_registered_edge_is_executable_and_conditional(self):
        self.assertEqual(set(transitions.EDGES), set(transitions.TRANSITION_COLUMNS))
        self.assertTrue(set(transitions.NO_COMPLETED_AT).issubset(transitions.EDGES))
        self.assertTrue(set(transitions.NO_REASON).issubset(transitions.NO_COMPLETED_AT))
        self.assertTrue(set(transitions.ROW_KEY).issubset(transitions.EDGES))

        count = 0
        for table, edges in transitions.EDGES.items():
            for frm, frm_reason, to in sorted(edges):
                count += 1
                with self.subTest(table=table, frm=frm, reason=frm_reason, to=to):
                    conn = self.connection_for(table)
                    key = transitions.ROW_KEY.get(table, "id")
                    start_reason = "why" if frm_reason == "*" else frm_reason
                    if table == "objects":
                        conn.execute(
                            f"INSERT INTO {table} ({key}, status, orphan_reason) VALUES (?, ?, ?)",
                            ("row", frm, start_reason),
                        )
                    else:
                        conn.execute(
                            f"INSERT INTO {table} ({key}, status, reason) VALUES (?, ?, ?)",
                            ("row", frm, start_reason),
                        )
                    conn.commit()
                    conn.execute("BEGIN")
                    transitions.transition(
                        conn, table, "row", frm=frm,
                        frm_reason=(start_reason if table == "objects" and frm_reason == "*"
                                    else None if frm_reason == "*" else frm_reason),
                        to=to, reason="updated",
                    )
                    row = conn.execute(f"SELECT status FROM {table} WHERE {key}='row'").fetchone()
                    self.assertEqual(row[0], to)
                    conn.rollback()

                    conn.execute("BEGIN")
                    with self.assertRaises(transitions.TransitionLost):
                        transitions.transition(conn, table, "missing", frm=frm,
                                               frm_reason=(start_reason if table == "objects" and frm_reason == "*"
                                                           else None if frm_reason == "*" else frm_reason),
                                               to=to)
                    conn.rollback()
                    conn.close()
        self.assertGreater(count, 0)

    def test_registry_rejects_unregistered_state_tables_and_missing_transactions(self):
        conn = sqlite3.connect(":memory:")
        with self.assertRaisesRegex(transitions.IllegalTransition, "write transaction"):
            transitions.transition(conn, "ai_jobs", "x", frm="queued", to="running")
        conn.execute("BEGIN")
        with self.assertRaisesRegex(transitions.IllegalTransition, "No transition table"):
            transitions.transition(conn, "unregistered_state", "x", frm="a", to="b")
        with self.assertRaises(transitions.IllegalTransition):
            transitions.transition(conn, "ai_jobs", "x", frm="queued", to="done")
        conn.rollback()


if __name__ == "__main__":
    unittest.main(verbosity=2)

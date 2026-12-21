#!/usr/bin/env python3
"""system synchronize must say, before it applies anything, what it is about to apply:
pending endpoint allocations, earlier requested deletes and the possible interruption.
The preview is read-only, goes to stderr (stdout keeps its one-line result contract) and is
printed before the apply call."""
from __future__ import annotations

import contextlib
import io
import sqlite3
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_v24 as v24  # noqa: E402
import drlink_control_cli as cli  # noqa: E402


def _plane(pending_alloc=0, pending_delete=0, active=0):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE agent_remote_services (name TEXT PRIMARY KEY, enabled INTEGER, "
        "pending_allocation INTEGER, delete_pending INTEGER)"
    )
    n = 0
    for _ in range(pending_alloc):
        n += 1
        conn.execute("INSERT INTO agent_remote_services VALUES (?,1,1,0)", ("a%d" % n,))
    for _ in range(pending_delete):
        n += 1
        conn.execute("INSERT INTO agent_remote_services VALUES (?,1,0,1)", ("d%d" % n,))
    for _ in range(active):
        n += 1
        conn.execute("INSERT INTO agent_remote_services VALUES (?,1,0,0)", ("s%d" % n,))
    return types.SimpleNamespace(conn=conn, root="/nonexistent")


class SynchronizePreview(unittest.TestCase):
    def test_preview_counts_pending_work_without_writing(self):
        plane = _plane(pending_alloc=1, pending_delete=2, active=3)
        before = plane.conn.total_changes
        preview = v24.agent_synchronize_preview(plane)
        self.assertEqual(
            (preview["pending_allocations"], preview["pending_deletes"], preview["in_use"]), (1, 2, 3)
        )
        self.assertEqual(plane.conn.total_changes, before)

    def test_preview_text_names_deletes_and_interruption(self):
        text = v24.format_synchronize_preview(
            {"pending_allocations": 1, "pending_deletes": 2, "in_use": 3}
        )
        self.assertIn("Before applying: system synchronize", text)
        self.assertIn("Pending endpoint allocations : 1", text)
        self.assertIn("Earlier requested deletes    : 2", text)
        self.assertIn("removed from this Agent Host now", text)
        self.assertIn("may interrupt active connections", text)
        self.assertIn("show remote-services", text)

    def test_empty_preview_still_warns_about_reactivation(self):
        text = v24.format_synchronize_preview(
            {"pending_allocations": 0, "pending_deletes": 0, "in_use": 0}
        )
        self.assertIn("No pending allocations or deletes are recorded", text)
        self.assertIn("may interrupt active connections", text)

    def test_unreadable_state_gives_empty_preview_not_a_crash(self):
        broken = types.SimpleNamespace(conn=sqlite3.connect(":memory:"), root="/nonexistent")
        self.assertEqual(v24.agent_synchronize_preview(broken), {})
        self.assertEqual(v24.format_synchronize_preview({}), "")

    def test_handler_prints_preview_to_stderr_before_applying(self):
        plane = _plane(pending_delete=1, active=1)
        seen = {}
        err = io.StringIO()

        def fake_sync(plane_db, root=None):
            seen["stderr_at_apply"] = err.getvalue()
            return {"status": "SYNCHRONIZED", "updated": 0}

        out = io.StringIO()
        originals = (v24.detect_cli_role, v24.synchronize_agent_remote_services)
        v24.detect_cli_role = lambda root: "agent"
        v24.synchronize_agent_remote_services = fake_sync
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli._system(plane, ["synchronize"])
        finally:
            v24.detect_cli_role, v24.synchronize_agent_remote_services = originals
        self.assertEqual(rc, 0)
        self.assertIn("Before applying: system synchronize", seen["stderr_at_apply"])
        self.assertIn("Earlier requested deletes    : 1", seen["stderr_at_apply"])
        # stdout contract unchanged: only the result line
        self.assertEqual(out.getvalue(), "Synchronization SYNCHRONIZED (0 Remote Service(s) updated).\n")

    def test_server_role_is_refused_without_a_preview(self):
        plane = _plane()
        err = io.StringIO()
        original = v24.detect_cli_role
        v24.detect_cli_role = lambda root: "server"
        try:
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
                cli._system(plane, ["synchronize"])
        finally:
            v24.detect_cli_role = original
        self.assertNotIn("Before applying", err.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=1)

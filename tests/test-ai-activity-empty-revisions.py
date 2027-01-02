#!/usr/bin/env python3
"""Regression: the first MCP audit write on a fresh install (no config_revisions rows yet).

A fresh server has an empty ``config_revisions`` ledger: OAuth identity creation/approval and ``set mcp-server ...``
do not write a revision.  ``ControlPlane.current_revision()`` returns 0 there, and ``audit_events.revision`` is
``REFERENCES config_revisions(revision)`` with ``PRAGMA foreign_keys=ON``, so the first MCP ``tools/call`` audit row
failed with ``sqlite3.IntegrityError: FOREIGN KEY constraint failed`` and the caller saw ``internal error``.

"No revision yet" is stored as NULL (the column is nullable and ``_audit(revision=None)`` already writes it); FK and
audit recording stay enabled, and once a revision exists the audit row still references it.
"""
from __future__ import annotations

import contextlib
import io
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_cli as cli  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

PRINCIPAL = "fresh-install-identity"
ENDPOINT = "server:self"


def _server_root(tmp: str) -> None:
    Path(tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
    Path(tmp, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")


class AiActivityEmptyRevisions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-aiact-emptyrev-")
        _server_root(self.tmp)
        self.saved = {k: os.environ.get(k) for k in ("FRP_DEPLOY_TEST_ROOT", "DRLINK_SKIP_ACTIVATION")}
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        self.plane = ControlPlane(self.tmp)
        self.conn = self.plane.conn
        # An identity created the way OAuth does it: a row in ai_principals and no config revision.
        with self.conn:
            self.conn.execute(
                "INSERT INTO ai_principals(id, name, description, provider, enabled, credential_status, "
                "auth_mode, oauth_issuer, oauth_subject, row_version, created_at, updated_at) "
                "VALUES ('aip_fresh', ?, '', '', 1, 'verified', 'oauth', '', '', 1, '2026-12-21T00:00:00Z', "
                "'2026-12-21T00:00:00Z')",
                (PRINCIPAL,),
            )

    def tearDown(self):
        self.plane.close()
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def _record(self, **extra):
        with self.conn:
            self.plane.record_ai_activity(
                principal=PRINCIPAL, endpoint=ENDPOINT, capability="get_server", result="ALLOW", **extra
            )

    def _ledger(self):
        return self.conn.execute("SELECT COUNT(*) FROM config_revisions").fetchone()[0]

    def test_precondition_matches_fresh_install(self):
        self.assertEqual(self._ledger(), 0)
        self.assertEqual(self.plane.current_revision(), 0)
        self.assertEqual(self.conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)

    def test_first_audit_write_succeeds_with_empty_ledger(self):
        self._record(correlation_id="mcp-fresh-1")
        act = self.conn.execute("SELECT principal_id, revision, result FROM ai_activity").fetchall()
        self.assertEqual(len(act), 1)
        self.assertEqual(act[0]["principal_id"], "aip_fresh")
        self.assertIsNone(act[0]["revision"])
        audit = self.conn.execute(
            "SELECT revision, action, entity_id, result FROM audit_events WHERE action = 'ai get_server'"
        ).fetchall()
        self.assertEqual(len(audit), 1)
        self.assertIsNone(audit[0]["revision"])
        self.assertEqual(audit[0]["entity_id"], PRINCIPAL)
        # No phantom revision was invented to satisfy the reference.
        self.assertEqual(self._ledger(), 0)
        self.assertEqual(self.conn.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_empty_ledger_rows_are_readable_and_render_as_no_revision(self):
        self._record()
        self.assertEqual(len(self.plane.list_ai_activity(principal=PRINCIPAL)), 1)
        self.assertIn("Revision  : -", self.plane.format_ai_activity(self.plane.list_ai_activity()))
        self.assertEqual(len(self.plane.list_audit(principal=PRINCIPAL)), 1)
        # A revision filter never matches the "no revision yet" rows.
        self.assertEqual(self.plane.list_audit(revision=0), [])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli._system(self.plane, ["audit", "ai-identity", PRINCIPAL]), 0)
        self.assertIn("rev=-", out.getvalue())
        self.assertNotIn("rev=None", out.getvalue())

    def test_existing_revision_is_still_referenced(self):
        with self.conn:
            rev = self.plane._write_revision("test", "first revision")
        self._record()
        self.assertEqual(self.plane.current_revision(), rev)
        act = self.conn.execute("SELECT revision FROM ai_activity").fetchone()
        audit = self.conn.execute("SELECT revision FROM audit_events WHERE action = 'ai get_server'").fetchone()
        self.assertEqual(act["revision"], rev)
        self.assertEqual(audit["revision"], rev)
        self.assertEqual(len(self.plane.list_audit(revision=rev)), 1)
        self.assertEqual(self.conn.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_foreign_key_still_enforced_for_unknown_revision(self):
        with self.assertRaises(sqlite3.IntegrityError):
            with self.conn:
                self.conn.execute(
                    "INSERT INTO audit_events(timestamp, revision, actor, action, entity_type, entity_id, "
                    "operation, result) VALUES ('2026-12-21T00:00:00Z', 424242, 'x', 'a', 'e', 'i', 'o', 'ok')"
                )

    def test_unknown_principal_is_audited_without_revision_too(self):
        with self.conn:
            self.plane.record_ai_activity(
                principal="never-registered", endpoint=ENDPOINT, capability="list_hosts", result="DENY"
            )
        row = self.conn.execute(
            "SELECT principal_id, revision FROM ai_activity WHERE principal_name = 'never-registered'"
        ).fetchone()
        self.assertIsNone(row["principal_id"])
        self.assertIsNone(row["revision"])


if __name__ == "__main__":
    unittest.main()

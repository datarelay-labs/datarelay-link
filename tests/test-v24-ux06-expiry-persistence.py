#!/usr/bin/env python3
"""UX-06: expiry survives restart and backup/restore unchanged; no authorization outlives expiry."""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_rule_expiry as rx  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
import product_fixtures  # noqa: E402,F401

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
HOST = "host-ai"


def _prepare(plane):
    v24.ensure_v2_schema(plane.conn)
    plane.upsert_client("m-ai", label=HOST, hostname=HOST)
    plane.set_ai_principal("ops", enabled=True)
    plane.conn.execute("UPDATE ai_principals SET credential_status='active', enabled=1 WHERE name='ops'")
    plane.commit_if_autonomous()
    v24.set_permission_object(plane, "run", permissions=["command-exec"], oneshot=True)


def _decision(plane):
    return v24.evaluate_ai_access_v24(plane, identity="ops", destination=HOST, permission="run")["result"]


def _expiry(plane, name):
    row = plane.conn.execute("SELECT expires_at FROM ai_policy_rules WHERE name=?", (name,)).fetchone()
    return row["expires_at"] if row else "MISSING"


class ExpiryPersistence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ux06-persist-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plane = ControlPlane(self.tmp)
        self.addCleanup(lambda: self.plane.close())
        _prepare(self.plane)
        patcher = mock.patch.object(ControlPlane, "client_effectively_connected", return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _rule(self, name, expires=None):
        v24.set_ai_access_rule(self.plane, name, mode="whitelist", source="ops", destination=HOST,
                               permission="run", enabled=True, oneshot=True, expires=expires,
                               confirm=True)  # a longer life widens access

    def test_restart_keeps_the_absolute_time_and_does_not_re_resolve_the_duration(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="24h")
        stored = _expiry(self.plane, "temp")
        self.assertEqual(stored, "2026-12-02T12:00:00Z")
        self.plane.close()
        # A restart three days later must neither extend nor re-resolve the stored instant.
        with mock.patch.object(rx, "utcnow", return_value=T0 + timedelta(days=3)):
            reopened = ControlPlane(self.tmp)
            self.addCleanup(reopened.close)
            v24.ensure_v2_schema(reopened.conn)
            self.assertEqual(_expiry(reopened, "temp"), stored)
            with mock.patch.object(ControlPlane, "client_effectively_connected", return_value=True):
                self.assertEqual(_decision(reopened), "DENY")
        self.plane = reopened

    def test_backup_and_restore_round_trip_preserves_expiry_and_state(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="48h")
            self._rule("perm")
        archive = self.plane.backup(str(Path(self.tmp) / "snapshot.tar"))
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="never")
        self.assertIsNone(_expiry(self.plane, "temp"))
        self.plane.restore(archive)
        self.assertEqual(_expiry(self.plane, "temp"), "2026-12-03T12:00:00Z")
        self.assertIsNone(_expiry(self.plane, "perm"))

    def test_restoring_a_snapshot_whose_rule_already_expired_stays_denied(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="1h")
        archive = self.plane.backup(str(Path(self.tmp) / "snapshot.tar"))
        self.plane.restore(archive)
        with mock.patch.object(rx, "utcnow", return_value=T0 + timedelta(hours=2)):
            self.assertEqual(_decision(self.plane), "DENY")
        self.assertEqual(_expiry(self.plane, "temp"), "2026-12-01T13:00:00Z")  # retained, not deleted

    def test_no_decision_is_reused_across_the_expiry_boundary(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="1h")
        # Same plane object, same inputs: only the clock moves.
        with mock.patch.object(rx, "utcnow", return_value=T0 + timedelta(minutes=59, seconds=59)):
            self.assertEqual(_decision(self.plane), "ALLOW")
        with mock.patch.object(rx, "utcnow", return_value=T0 + timedelta(hours=1)):
            self.assertEqual(_decision(self.plane), "DENY")
        with mock.patch.object(rx, "utcnow", return_value=T0 + timedelta(minutes=59)):
            # A clock moved back is honoured too: evaluation reads the clock every call.
            self.assertEqual(_decision(self.plane), "ALLOW")

    def test_valid_until_never_exceeds_the_rules_expiry(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="1h")
            decision = v24.evaluate_ai_access_v24(self.plane, identity="ops", destination=HOST, permission="run")
            self.assertEqual(v24.ai_authorization_valid_until(self.plane, decision), "2026-12-01T13:00:00Z")


if __name__ == "__main__":
    unittest.main()

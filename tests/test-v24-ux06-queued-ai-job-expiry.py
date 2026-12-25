#!/usr/bin/env python3
"""UX-06: a queued AI job is re-evaluated for Rule expiry before it starts (admission only)."""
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
MACHINE, HOST = "m-ai", "host-ai"


class QueuedJobExpiry(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ux06-job-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        p = self.plane = ControlPlane(self.tmp)
        self.addCleanup(p.close)
        v24.ensure_v2_schema(p.conn)
        p.upsert_client(MACHINE, label=HOST, hostname=HOST)
        p.set_ai_principal("ops", enabled=True)
        p.conn.execute("UPDATE ai_principals SET credential_status='active', enabled=1 WHERE name='ops'")
        p.commit_if_autonomous()
        v24.set_permission_object(p, "run", permissions=["command-exec"], oneshot=True)
        ready = mock.patch.object(ControlPlane, "client_effectively_connected", return_value=True)
        ready.start()
        self.addCleanup(ready.stop)

    def _rule(self, name, expires=None):
        v24.set_ai_access_rule(self.plane, name, mode="whitelist", source="ops", destination=HOST,
                               permission="run", enabled=True, oneshot=True, expires=expires)

    def _decision(self):
        return v24.authorize_ai_capability_v24(self.plane, identity="ops", destination=HOST,
                                               capability="exec")

    def _enqueue(self, valid_until):
        principal = self.plane.get_principal("ops")
        ep = self.plane.conn.execute(
            "SELECT o.id FROM objects o WHERE o.type='managed_endpoint' AND o.name=?", (HOST,)
        ).fetchone()
        return self.plane.enqueue_ai_job(
            principal_id=principal["id"], endpoint_object_id=ep["id"] if ep else "ep-test",
            client_id=MACHINE, capability="exec", arguments={"command": "true"},
            patterns=[], timeout=30, authz_valid_until=valid_until,
        )

    def _status(self, job_id):
        return self.plane.conn.execute("SELECT status FROM ai_jobs WHERE id=?", (job_id,)).fetchone()[0]

    def _claim(self, at):
        with mock.patch.object(rx, "utcnow", return_value=at):
            return self.plane.claim_ai_jobs(MACHINE)

    def test_valid_until_is_the_expiry_of_the_only_matching_rule(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="1h")
            got = v24.ai_authorization_valid_until(self.plane, self._decision())
        self.assertEqual(got, "2026-12-01T13:00:00Z")

    def test_permanent_overlapping_rule_means_no_valid_until(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="1h")
            self._rule("perm")
            got = v24.ai_authorization_valid_until(self.plane, self._decision())
        self.assertIsNone(got)

    def test_permanent_rule_has_no_valid_until(self):
        self._rule("perm")
        self.assertIsNone(v24.ai_authorization_valid_until(self.plane, self._decision()))

    def test_queued_job_runs_when_claimed_before_expiry(self):
        job = self._enqueue("2026-12-01T13:00:00Z")
        claimed = self._claim(T0 + timedelta(minutes=30))
        self.assertEqual([c["id"] for c in claimed], [job])

    def test_queued_job_is_not_started_after_expiry(self):
        job = self._enqueue("2026-12-01T13:00:00Z")
        claimed = self._claim(T0 + timedelta(hours=1))  # boundary: now >= valid_until
        self.assertEqual(claimed, [])
        self.assertNotIn(self._status(job), ("queued", "running"))

    def test_job_without_valid_until_is_unchanged(self):
        job = self._enqueue(None)
        self.assertEqual([c["id"] for c in self._claim(T0 + timedelta(days=30))], [job])

    def test_already_running_job_is_not_terminated_by_expiry(self):
        job = self._enqueue("2026-12-01T13:00:00Z")
        self._claim(T0 + timedelta(minutes=1))
        self._claim(T0 + timedelta(hours=2))
        self.assertEqual(self._status(job), "running")


if __name__ == "__main__":
    unittest.main()

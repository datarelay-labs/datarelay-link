#!/usr/bin/env python3
"""UX-06: Rule expiry creation, change and observation are audited without flooding."""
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

import drlink_mcp_bridge as br  # noqa: E402
import drlink_rule_expiry as rx  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
import product_fixtures  # noqa: E402,F401

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
LATER = T0 + timedelta(days=3)
MACHINE, HOST = "m-ai", "host-ai"


class ExpiryAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ux06-audit-")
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
                               permission="run", enabled=True, oneshot=True, expires=expires,
                               confirm=True)  # a longer life widens access

    def _audit_text(self, needle=None):
        rows = self.plane.conn.execute(
            "SELECT action, entity_id, before_summary, after_summary, impact_summary FROM audit_events"
        ).fetchall()
        joined = ["|".join(str(c) for c in r) for r in rows]
        return [j for j in joined if needle is None or needle in j]

    def _observations(self):
        return self._audit_text("rule-expiry-observed")

    def test_creation_with_expiry_is_audited_with_the_absolute_time(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="24h")
        hits = [t for t in self._audit_text("temp") if "2026-12-02T12:00:00Z" in t]
        self.assertTrue(hits, self._audit_text("temp"))

    def test_extension_is_audited_with_the_new_absolute_time(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="24h")
            self._rule("temp", expires="48h")
        self.assertTrue([t for t in self._audit_text("temp") if "2026-12-03T12:00:00Z" in t])

    def test_recording_an_observation_is_deduplicated(self):
        first = self.plane.record_rule_expiry_observed("ai-access", "temp", "2026-12-02T12:00:00Z")
        for _ in range(50):
            self.plane.record_rule_expiry_observed("ai-access", "temp", "2026-12-02T12:00:00Z")
        self.assertTrue(first)
        self.assertEqual(len(self._observations()), 1)

    def test_extending_then_expiring_again_is_a_new_observation(self):
        self.plane.record_rule_expiry_observed("ai-access", "temp", "2026-12-02T12:00:00Z")
        self.plane.record_rule_expiry_observed("ai-access", "temp", "2026-12-03T12:00:00Z")
        self.assertEqual(len(self._observations()), 2)

    def test_evaluator_alone_never_writes(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="24h")
        before = len(self._audit_text())
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            for _ in range(5):
                v24.authorize_ai_capability_v24(self.plane, identity="ops", destination=HOST, capability="exec")
        self.assertEqual(len(self._audit_text()), before)

    def test_lapsed_rules_are_reported_for_the_matching_destination_only(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="24h")
            self._rule("perm")
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            lapsed = v24.lapsed_ai_rules(self.plane, "ops", HOST)
            other = v24.lapsed_ai_rules(self.plane, "ops", "some-other-host")
        self.assertEqual([name for name, _ in lapsed], ["temp"])
        self.assertEqual(other, [])

    def test_bridge_denial_after_expiry_audits_once_not_per_call(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="24h")
        cls = next(c for c in vars(br).values() if isinstance(c, type) and "_authorize" in vars(c))
        bridge = object.__new__(cls)
        bridge.plane = self.plane
        principal = self.plane.get_principal("ops")
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            for _ in range(20):
                decision = bridge._authorize(principal, HOST, "exec")
                self.assertEqual(decision["result"], "DENY")
        self.assertEqual(len(self._observations()), 1)

    def test_bridge_allow_before_expiry_records_no_observation(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="24h")
        cls = next(c for c in vars(br).values() if isinstance(c, type) and "_authorize" in vars(c))
        bridge = object.__new__(cls)
        bridge.plane = self.plane
        with mock.patch.object(rx, "utcnow", return_value=T0):
            decision = bridge._authorize(self.plane.get_principal("ops"), HOST, "exec")
        self.assertEqual(decision["result"], "ALLOW")
        self.assertEqual(self._observations(), [])

    def test_queued_job_that_lapses_is_audited_once(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp", expires="1h")
            principal = self.plane.get_principal("ops")
            ep = self.plane.conn.execute(
                "SELECT o.id FROM objects o WHERE o.type='managed_endpoint' AND o.name=?", (HOST,)
            ).fetchone()
            self.plane.enqueue_ai_job(
                principal_id=principal["id"], endpoint_object_id=ep["id"] if ep else "ep-test",
                client_id=MACHINE, capability="exec", arguments={"command": "true"},
                patterns=[], timeout=30, authz_valid_until="2026-12-01T13:00:00Z",
            )
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            self.plane.claim_ai_jobs(MACHINE)
            self.plane.claim_ai_jobs(MACHINE)
        self.assertEqual(len(self._observations()), 1)


if __name__ == "__main__":
    unittest.main()

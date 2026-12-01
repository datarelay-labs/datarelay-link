#!/usr/bin/env python3
"""UX-06: a Remote/Internet denial caused by a lapsed Rule is audited once, accurately."""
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
import drlink_runtime_policy as rp  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
LATER = T0 + timedelta(days=2)


class PolicyExpiryAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ux06-pol-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plane = ControlPlane(self.tmp)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        for name, ip in (("office", "198.51.100.9"), ("lan", "192.0.2.77"), ("pub", "8.8.8.8"),
                         ("other", "203.0.113.5")):
            v24.set_network_object(self.plane, name, type="ip", value=ip, oneshot=True)
        v24.set_service_object(self.plane, "ssh", type="tcp", port=22, oneshot=True)

    def _rule(self, family, name, dest, expires=None):
        v24.set_access_rule(self.plane, family, name, mode="whitelist", source="office", destination=dest,
                            service="ssh", enabled=True, oneshot=True, expires=expires)

    def _observations(self):
        return [r[0] for r in self.plane.conn.execute(
            "SELECT entity_type || ':' || entity_id || ':' || after_summary FROM audit_events "
            "WHERE action = 'rule-expiry-observed'")]

    def test_remote_denial_by_a_lapsed_rule_is_audited_once(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("remote", "temp", "lan", expires="24h")
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            for _ in range(10):
                got = self.plane.evaluate_remote_access("198.51.100.9", "lan", "tcp", 22)
                self.assertEqual(got["action"], "DENY")
                self.plane.observe_lapsed_remote_denial("198.51.100.9", "lan", "tcp", 22)
        self.assertEqual(self._observations(), ["remote-access:temp:expires_at=2026-12-02T12:00:00Z"])

    def test_internet_denial_by_a_lapsed_rule_is_audited_once(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("internet", "temp", "pub", expires="24h")
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            for _ in range(10):
                self.plane.observe_lapsed_internet_denial("198.51.100.9", "8.8.8.8", 22, "tcp")
        self.assertEqual(self._observations(), ["internet-access:temp:expires_at=2026-12-02T12:00:00Z"])

    def test_an_unrelated_denial_is_not_attributed_to_a_lapsed_rule(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("remote", "temp", "lan", expires="24h")
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            # Traffic the lapsed Rule never covered (different destination) is denied for another reason.
            self.plane.observe_lapsed_remote_denial("198.51.100.9", "other", "tcp", 22)
        self.assertEqual(self._observations(), [])

    def test_an_allowed_request_records_nothing(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("remote", "temp", "lan", expires="24h")
            self.plane.observe_lapsed_remote_denial("198.51.100.9", "lan", "tcp", 22)
        self.assertEqual(self._observations(), [])

    def test_a_permanent_overlapping_rule_means_no_denial_and_no_observation(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("remote", "temp", "lan", expires="1h")
            self._rule("remote", "perm", "lan")
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            self.plane.observe_lapsed_remote_denial("198.51.100.9", "lan", "tcp", 22)
        self.assertEqual(self._observations(), [])

    def test_observation_never_changes_the_decision(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("remote", "temp", "lan", expires="1h")
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            before = self.plane.evaluate_remote_access("198.51.100.9", "lan", "tcp", 22)["action"]
            self.plane.observe_lapsed_remote_denial("198.51.100.9", "lan", "tcp", 22)
            after = self.plane.evaluate_remote_access("198.51.100.9", "lan", "tcp", 22)["action"]
        self.assertEqual((before, after), ("DENY", "DENY"))

    def test_runtime_authorize_internet_records_the_observation(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("internet", "temp", "pub", expires="24h")
        with mock.patch.object(rx, "utcnow", return_value=LATER), \
                mock.patch.object(rp, "generation_status", return_value={"healthy": True, "mismatch": False,
                                                                          "generation": 1, "revision": 1}):
            out = rp.authorize_internet(self.plane, source_ip="198.51.100.9", hostname="8.8.8.8",
                                        port=22, protocol="tcp")
        self.assertEqual(out["decision"], "DENY")
        self.assertEqual(self._observations(), ["internet-access:temp:expires_at=2026-12-02T12:00:00Z"])

class ProductionReadOnlyWiring(unittest.TestCase):
    """The access plugin and egress evaluate on ControlPlane(read_only=True) and observe via _observe_lapsed."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ux06-ro-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.writer = ControlPlane(self.tmp)
        self.addCleanup(self.writer.close)
        v24.ensure_v2_schema(self.writer.conn)
        for name, ip in (("office", "198.51.100.9"), ("lan", "192.0.2.77"), ("pub", "8.8.8.8")):
            v24.set_network_object(self.writer, name, type="ip", value=ip, oneshot=True)
        v24.set_service_object(self.writer, "ssh", type="tcp", port=22, oneshot=True)
        for family, dest in (("remote", "lan"), ("internet", "pub")):
            with mock.patch.object(rx, "utcnow", return_value=T0):
                v24.set_access_rule(self.writer, family, "temp", mode="whitelist", source="office",
                                    destination=dest, service="ssh", enabled=True, oneshot=True, expires="24h")
        self.ro = ControlPlane(self.tmp, read_only=True)
        self.addCleanup(self.ro.close)

    def _observations(self):
        check = ControlPlane(self.tmp, read_only=True)
        try:
            return [r[0] for r in check.conn.execute(
                "SELECT entity_type || ':' || entity_id || ':' || after_summary FROM audit_events "
                "WHERE action = 'rule-expiry-observed'")]
        finally:
            check.close()

    def test_remote_denial_on_a_read_only_plane_is_audited_once(self):
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            for _ in range(5):
                rp._observe_lapsed(lambda: self.ro.observe_lapsed_remote_denial("198.51.100.9", "lan", "tcp", 22))
        self.assertEqual(self._observations(), ["remote-access:temp:expires_at=2026-12-02T12:00:00Z"])

    def test_internet_denial_on_a_read_only_plane_is_audited_once(self):
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            for _ in range(5):
                rp._observe_lapsed(
                    lambda: self.ro.observe_lapsed_internet_denial("198.51.100.9", "8.8.8.8", 22, "tcp"))
        self.assertEqual(self._observations(), ["internet-access:temp:expires_at=2026-12-02T12:00:00Z"])

    def test_a_failed_observation_is_logged_not_silently_dropped(self):
        def boom():
            raise OSError("db is not writable")
        with self.assertLogs("drlink.runtime_policy", level="WARNING") as logs:
            rp._observe_lapsed(boom)
        self.assertIn("db is not writable", "\n".join(logs.output))

    def test_a_failed_observation_never_changes_the_decision(self):
        def boom():
            raise OSError("db is not writable")
        with self.assertLogs("drlink.runtime_policy", level="WARNING"):
            self.assertIsNone(rp._observe_lapsed(boom))


if __name__ == "__main__":
    unittest.main()

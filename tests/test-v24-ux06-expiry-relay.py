#!/usr/bin/env python3
"""UX-06: an unprivileged egress records a lapsed-Rule denial through the root relay, never by writing the DB.

Internet enforcement runs as drlink-egress on a read-only plane. The first observation of a lapsed Rule must
reach the audit trail through a root-owned Unix socket that re-validates the Rule server-side. Real DB, real
Unix socket, real read-only plane; nothing about the egress account's DB permissions is relaxed.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_expiry_relay as relay  # noqa: E402
import drlink_rule_expiry as rx  # noqa: E402
import drlink_runtime_policy as rp  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
LATER = T0 + timedelta(days=2)
EXPIRES = "2026-12-02T12:00:00Z"


class ExpiryRelay(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drl-rly-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        os.makedirs(os.path.join(self.tmp, "run", "drlink"))
        self.sock = relay.socket_path(self.tmp)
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
        self.server = relay.serve(self.tmp)
        self.addCleanup(self._stop)

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()

    def _ro(self, sock=None):
        plane = ControlPlane(self.tmp, read_only=True, expiry_relay=sock or self.sock)
        self.addCleanup(plane.close)
        return plane

    def _events(self):
        check = ControlPlane(self.tmp, read_only=True)
        try:
            return [r[0] for r in check.conn.execute(
                "SELECT entity_type || ':' || entity_id || ':' || after_summary FROM audit_events "
                "WHERE action = 'rule-expiry-observed'")]
        finally:
            check.close()

    def test_internet_denial_reaches_the_audit_trail_once_through_the_relay(self):
        ro = self._ro()
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            for _ in range(5):
                rp._observe_lapsed(lambda: ro.observe_lapsed_internet_denial("198.51.100.9", "8.8.8.8", 22, "tcp"))
        self.assertEqual(self._events(), ["internet-access:temp:expires_at=" + EXPIRES])

    def test_an_unreachable_relay_is_reported_and_the_egress_plane_never_writes_locally(self):
        ro = self._ro(os.path.join(self.tmp, "run", "drlink", "absent.sock"))
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            with self.assertLogs("drlink.runtime_policy", level="WARNING"):
                rp._observe_lapsed(lambda: ro.observe_lapsed_internet_denial("198.51.100.9", "8.8.8.8", 22, "tcp"))
        self.assertEqual(self._events(), [])

    def test_the_relay_refuses_a_rule_that_has_not_lapsed(self):
        with mock.patch.object(rx, "utcnow", return_value=T0 + timedelta(hours=1)):
            self.assertFalse(relay.observe(self.sock, "internet-access", "temp", EXPIRES))
        self.assertEqual(self._events(), [])

    def test_the_relay_refuses_forged_or_unknown_observations(self):
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            self.assertFalse(relay.observe(self.sock, "internet-access", "temp", "2099-01-01T00:00:00Z"))
            self.assertFalse(relay.observe(self.sock, "internet-access", "no-such-rule", EXPIRES))
            self.assertFalse(relay.observe(self.sock, "ai-access", "temp", EXPIRES))
        self.assertEqual(self._events(), [])

    def test_the_relay_refuses_a_peer_that_is_not_an_allowed_account(self):
        self._stop()
        self.server = relay.serve(self.tmp, allowed_uids={os.geteuid() + 1})
        with mock.patch.object(rx, "utcnow", return_value=LATER):
            with self.assertRaises(relay.RelayUnavailable):
                relay.observe(self.sock, "internet-access", "temp", EXPIRES)
        self.assertEqual(self._events(), [])

    def test_the_socket_is_owner_and_group_only(self):
        self.assertEqual(os.stat(self.sock).st_mode & 0o777, 0o660)


if __name__ == "__main__":
    unittest.main()

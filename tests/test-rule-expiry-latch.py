#!/usr/bin/env python3
"""WP3: a Rule that has expired stays expired until an operator renews it, whatever the clock does.

Real Control DB, real evaluators, real read-only enforcement plane. Only the clock is replaced.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_expiry_relay as relay  # noqa: E402
import drlink_rule_expiry as rx  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_db import ControlPlaneError  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
AFTER = T0 + timedelta(hours=25)
BACK = T0 + timedelta(hours=1)
FIRST = "2026-12-02T12:00:00Z"


def at(moment):
    return mock.patch.object(rx, "utcnow", return_value=moment)


class ExpiryLatch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drl-latch-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        os.makedirs(os.path.join(self.tmp, "run", "drlink"))
        self.plane = ControlPlane(self.tmp)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        for name, ip in (("office", "198.51.100.9"), ("lan", "192.0.2.77"), ("pub", "8.8.8.8")):
            v24.set_network_object(self.plane, name, type="ip", value=ip, oneshot=True)
        v24.set_service_object(self.plane, "ssh", type="tcp", port=22, oneshot=True)
        with at(T0):
            for family, dest in (("remote", "lan"), ("internet", "pub")):
                self.rule(family, dest, expires="24h")
        self.keeper = relay.ExpiryKeeper(self.tmp)

    def rule(self, family, dest, **kw):
        v24.set_access_rule(self.plane, family, "temp", mode="whitelist", source="office", destination=dest,
                            service="ssh", enabled=True, oneshot=True, confirm=True, **kw)

    def allowed(self, family, moment):
        reader = ControlPlane(self.tmp, read_only=True)
        try:
            with at(moment):
                if family == "remote":
                    out = reader.evaluate_remote_access("198.51.100.9", "192.0.2.77", "tcp", 22)
                else:
                    out = reader.evaluate_internet_access("198.51.100.9", "8.8.8.8", 22, "tcp")
            return str(out["action"]).upper() == "ALLOW"
        finally:
            reader.close()

    def tick(self, moment, mono):
        with at(moment):
            self.keeper.tick(monotonic=mono)

    def audits(self):
        return self.plane.conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE action='rule-expiry-observed'").fetchone()[0]

    def test_an_expired_rule_stays_expired_when_the_clock_goes_back(self):
        for family in ("remote", "internet"):
            self.assertTrue(self.allowed(family, BACK), family)
        self.tick(T0, 0)
        self.tick(AFTER, 25 * 3600)
        for family in ("remote", "internet"):
            self.assertFalse(self.allowed(family, AFTER), family)
            self.assertFalse(self.allowed(family, BACK), "%s access came back with the clock" % family)

    def test_the_latch_survives_a_new_keeper_and_is_audited_once(self):
        self.tick(AFTER, 0)
        self.assertEqual(self.audits(), 2)
        self.keeper = relay.ExpiryKeeper(self.tmp)
        self.tick(BACK, 0)
        self.tick(AFTER, 24 * 3600)
        self.assertEqual(self.audits(), 2)
        self.assertFalse(self.allowed("remote", BACK))

    def test_a_clock_that_goes_back_just_before_the_expiry_does_not_prolong_it(self):
        self.tick(T0 + timedelta(hours=23, minutes=59, seconds=59), 0)
        # Two seconds pass, but the wall clock now shows an hour after the start.
        self.tick(BACK, 5)
        self.assertFalse(self.allowed("remote", BACK))

    def test_a_correction_of_a_clock_that_ran_ahead_does_not_end_a_rule_made_afterwards(self):
        self.tick(T0 + timedelta(days=300), 0)
        with at(BACK):
            self.rule("remote", "lan", expires="30m")
        self.tick(BACK, 1)
        self.assertTrue(self.allowed("remote", BACK + timedelta(minutes=1)))
        self.assertFalse(self.allowed("remote", BACK + timedelta(minutes=31)))

    def test_only_an_explicit_renewal_brings_access_back(self):
        self.tick(AFTER, 0)
        with at(BACK):
            v24.set_access_rule(self.plane, "remote", "temp", enabled=False, oneshot=True,
                                confirm=True)
            v24.set_access_rule(self.plane, "remote", "temp", enabled=True, oneshot=True,
                                confirm=True)
        self.assertFalse(self.allowed("remote", BACK), "enabling a Rule is not a renewal")
        with at(BACK):
            self.rule("remote", "lan", expires="2h")
        self.assertTrue(self.allowed("remote", BACK))

    def test_the_same_past_instant_is_not_a_renewal(self):
        self.tick(AFTER, 0)
        with at(BACK), self.assertRaisesRegex(ControlPlaneError, "already passed"):
            self.rule("remote", "lan", expires=FIRST)
        self.assertFalse(self.allowed("remote", BACK))

    def test_a_rule_that_is_made_again_with_its_old_expiry_is_still_expired(self):
        text = self.plane.export_text() if hasattr(self.plane, "export_text") else None
        if text is None:
            from drlink_v24_bundle import export_configuration_v24
            text = export_configuration_v24(self.plane)
        self.assertIn(FIRST, text)
        self.tick(AFTER, 0)
        with self.plane.batch():
            table = self.plane.conn.execute("SELECT id FROM policy_rules WHERE plane='remote'").fetchone()[0]
            self.plane.conn.execute("UPDATE policy_rules SET expires_at=NULL, expiry_lapsed_for=NULL WHERE id=?", (table,))
            v24._apply_rule_expiry(self.plane, "policy_rules", table, FIRST, allow_past=True)
        self.assertFalse(self.allowed("remote", BACK))

    def test_the_lists_say_expired_after_the_clock_went_back(self):
        self.tick(AFTER, 0)
        row = self.plane.conn.execute("SELECT * FROM policy_rules WHERE plane='remote'").fetchone()
        self.assertIn("EXPIRED", rx.row_status(row, now=BACK))
        self.assertIn("EXPIRED", rx.row_detail_lines(row, now=BACK)[0])

    def test_a_latch_that_cannot_be_written_is_tried_again(self):
        self.tick(T0 + timedelta(hours=23, minutes=59, seconds=59), 0)
        with mock.patch.object(ControlPlane, "latch_lapsed_rules", side_effect=OSError("disk full")):
            self.tick(BACK, 5)
        self.assertIn("disk full", self.keeper.error)
        self.tick(BACK + timedelta(seconds=1), 6)
        self.assertEqual(self.keeper.error, "")
        self.assertFalse(self.allowed("remote", BACK))



class KeeperIsVisible(unittest.TestCase):
    def test_diagnostics_reads_what_the_keeper_did(self):
        import frp_doctor as doctor
        with tempfile.TemporaryDirectory(prefix="drl-keeper-") as root:
            Path(root, "run/drlink").mkdir(parents=True)
            path = str(Path(root, "run/drlink/rule-expiry.json"))
            self.assertEqual(doctor.rule_expiry_check(path)[0], "WARN", "no keeper")
            keeper = relay.ExpiryKeeper(root)
            keeper.publish()
            self.assertEqual(doctor.rule_expiry_check(path)[0], "PASS")
            self.assertEqual(doctor.rule_expiry_check(path, now=time.time() + 600)[0], "WARN", "a keeper that stopped")
            keeper.error = "disk full"
            keeper.publish()
            status, _message, detail, _action = doctor.rule_expiry_check(path)
            self.assertEqual((status, detail), ("WARN", "disk full"))


if __name__ == "__main__":
    unittest.main()

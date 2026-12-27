#!/usr/bin/env python3
"""UX-06: optional expiry of WHITELIST allow Rules (admission-only, fail closed)."""
from __future__ import annotations

import contextlib
import io
import shutil
import sqlite3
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
import drlink_v24_cli as cli  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
import product_fixtures  # noqa: E402,F401

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)


class ParseTests(unittest.TestCase):
    def test_relative_duration_resolved_once_to_utc_absolute(self):
        self.assertEqual(rx.parse_expires("24h", now=T0), "2026-12-02T12:00:00Z")
        self.assertEqual(rx.parse_expires("30m", now=T0), "2026-12-01T12:30:00Z")
        self.assertEqual(rx.parse_expires("7d", now=T0), "2026-12-08T12:00:00Z")

    def test_rfc3339_with_offset_is_converted_to_utc(self):
        self.assertEqual(
            rx.parse_expires("2026-12-02T21:00:00+09:00", now=T0), "2026-12-02T12:00:00Z"
        )
        self.assertEqual(rx.parse_expires("2026-12-02T12:00:00Z", now=T0), "2026-12-02T12:00:00Z")

    def test_never_clears(self):
        self.assertIsNone(rx.parse_expires("never", now=T0))

    def test_invalid_values_fail_closed(self):
        for bad in ("", "tomorrow", "24", "0h", "-1h", "2026-12-02T12:00:00",  # no offset
                    "2026-12-02", "2026-13-40T00:00:00Z", "1h30m", "24H "):
            with self.assertRaises(ValueError, msg=bad):
                rx.parse_expires(bad, now=T0)

    def test_past_absolute_time_is_rejected_on_set(self):
        with self.assertRaises(ValueError):
            rx.parse_expires("2026-11-30T00:00:00Z", now=T0)

    def test_unparseable_stored_value_counts_as_expired(self):
        self.assertTrue(rx.is_expired("garbage", now=T0))
        self.assertFalse(rx.is_expired(None, now=T0))
        self.assertFalse(rx.is_expired("2026-12-02T12:00:00Z", now=T0))
        self.assertTrue(rx.is_expired("2026-12-01T12:00:00Z", now=T0))  # boundary: not after now

    def test_format_distinguishes_permanent_remaining_and_expired(self):
        self.assertEqual(rx.format_expiry(None, now=T0), "permanent")
        self.assertIn("remaining", rx.format_expiry("2026-12-02T12:00:00Z", now=T0))
        self.assertIn("2026-12-02T12:00:00Z", rx.format_expiry("2026-12-02T12:00:00Z", now=T0))
        self.assertIn("EXPIRED", rx.format_expiry("2026-12-01T11:00:00Z", now=T0))


class RulePlaneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ux06-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plane = ControlPlane(self.tmp)
        p = self.plane
        p.set_object_type("office", "network")
        p.set_object_value("office", "198.51.100.9")
        p.set_object_type("lan-target", "network")
        p.set_object_value("lan-target", "192.0.2.77")
        v24.ensure_policy_mode(p, "remote", "whitelist", oneshot=True)
        p.set_rule("remote", "allow-lan")
        p.set_rule_source("remote", "allow-lan", "office")
        p.set_rule_destination("remote", "allow-lan", "lan-target")
        p.set_rule_service("remote", "allow-lan", "tcp", 22)
        p.set_rule_action("remote", "allow-lan", "allow")
        p.set_rule_enabled("remote", "allow-lan", True)

    def _verdict(self, at):
        with mock.patch.object(rx, "utcnow", return_value=at):
            return self.plane.evaluate_remote_access("198.51.100.9", "lan-target", "tcp", 22)

    def _col(self, table):
        return [r[1] for r in self.plane.conn.execute("PRAGMA table_info(%s)" % table)]

    def test_schema_has_nullable_expiry_columns_and_rules_default_permanent(self):
        self.assertIn("expires_at", self._col("policy_rules"))
        self.assertIn("expires_at", self._col("ai_policy_rules"))
        row = self.plane._get_rule("remote", "allow-lan")
        self.assertIsNone(row["expires_at"])

    def test_migration_adds_column_and_keeps_existing_rows_permanent(self):
        self.plane.conn.execute("ALTER TABLE policy_rules DROP COLUMN expires_at")
        self.assertNotIn("expires_at", self._col("policy_rules"))
        rx.ensure_expiry_schema(self.plane.conn)
        rx.ensure_expiry_schema(self.plane.conn)  # idempotent
        self.assertIn("expires_at", self._col("policy_rules"))
        self.assertIsNone(self.plane._get_rule("remote", "allow-lan")["expires_at"])

    def test_permanent_rule_unchanged_behaviour(self):
        self.assertEqual(self._verdict(T0)["action"], "ALLOW")
        self.assertEqual(self._verdict(T0 + timedelta(days=3650))["action"], "ALLOW")

    def test_set_expiry_then_deny_after_expiry_without_deleting_or_disabling(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self.plane.set_rule_expires("remote", "allow-lan", "24h")
        row = self.plane._get_rule("remote", "allow-lan")
        self.assertEqual(row["expires_at"], "2026-12-02T12:00:00Z")
        self.assertEqual(self._verdict(T0 + timedelta(hours=23))["action"], "ALLOW")
        after = self._verdict(T0 + timedelta(hours=24))
        self.assertEqual(after["action"], "DENY")          # no fallback to no-policy ALLOW
        row = self.plane._get_rule("remote", "allow-lan")  # retained for inspection/audit
        self.assertEqual(int(row["enabled"]), 1)
        self.assertEqual(row["expires_at"], "2026-12-02T12:00:00Z")

    def test_edit_without_expiry_preserves_it_and_never_clears_it(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self.plane.set_rule_expires("remote", "allow-lan", "24h")
        self.plane.set_rule_description("remote", "allow-lan", "changed")
        self.assertEqual(
            self.plane._get_rule("remote", "allow-lan")["expires_at"], "2026-12-02T12:00:00Z"
        )
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self.plane.set_rule_expires("remote", "allow-lan", "never")
        self.assertIsNone(self.plane._get_rule("remote", "allow-lan")["expires_at"])
        self.assertEqual(self._verdict(T0 + timedelta(days=400))["action"], "ALLOW")

    def test_extension_reactivates_enabled_expired_rule(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self.plane.set_rule_expires("remote", "allow-lan", "1h")
        self.assertEqual(self._verdict(T0 + timedelta(hours=2))["action"], "DENY")
        later = T0 + timedelta(hours=2)
        with mock.patch.object(rx, "utcnow", return_value=later):
            self.plane.set_rule_expires("remote", "allow-lan", "1h")
        self.assertEqual(self._verdict(later + timedelta(minutes=30))["action"], "ALLOW")

    def test_invalid_expiry_is_rejected_and_nothing_changes(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            with self.assertRaises(Exception):
                self.plane.set_rule_expires("remote", "allow-lan", "soon")
        self.assertIsNone(self.plane._get_rule("remote", "allow-lan")["expires_at"])

    def test_corrupt_stored_expiry_fails_closed(self):
        self.plane.conn.execute("UPDATE policy_rules SET expires_at = 'not-a-time'")
        self.assertEqual(self._verdict(T0)["action"], "DENY")

    def test_clock_moving_backwards_does_not_extend_beyond_absolute_time(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self.plane.set_rule_expires("remote", "allow-lan", "1h")
        # absolute time is stored: evaluating at an earlier wall clock is still bounded
        self.assertEqual(self._verdict(T0 - timedelta(hours=5))["action"], "ALLOW")
        self.assertEqual(self._verdict(T0 + timedelta(hours=1))["action"], "DENY")

    def test_expired_and_disabled_are_distinguished_in_view(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self.plane.set_rule_expires("remote", "allow-lan", "1h")
        with mock.patch.object(rx, "utcnow", return_value=T0 + timedelta(hours=2)):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.handle_show(self.plane, ["remote-access", "allow-lan"]), 0)
            text = out.getvalue()
        self.assertIn("EXPIRED", text)
        self.assertIn("2026-12-01T13:00:00Z", text)


if __name__ == "__main__":
    unittest.main()

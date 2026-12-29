#!/usr/bin/env python3
"""UX-06: optional expiry through the existing one-shot / CLI `set` path for all three planes."""
from __future__ import annotations

import io
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_rule_expiry as rx  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_v24_cli as v24cli  # noqa: E402
from drlink_control_plane import ControlPlane, ControlPlaneError  # noqa: E402
import product_fixtures  # noqa: E402,F401

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
EXP = "2026-12-02T12:00:00Z"


def _eval_at(at, fn, *a, **k):
    with mock.patch.object(rx, "utcnow", return_value=at):
        return fn(*a, **k)


class OneShotExpiryBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ux06-os-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.plane.conn)
        self.addCleanup(self.plane.close)
        v24.set_network_object(self.plane, "office", type="ip", value="198.51.100.9", oneshot=True)
        v24.set_network_object(self.plane, "lan", type="ip", value="192.0.2.77", oneshot=True)
        v24.set_network_object(self.plane, "pub", type="ip", value="8.8.8.8", oneshot=True)
        v24.set_service_object(self.plane, "ssh", type="tcp", port=22, oneshot=True)

    def _row(self, table, name):
        return self.plane.conn.execute(
            "SELECT * FROM %s WHERE name = ? COLLATE NOCASE" % table, (name,)
        ).fetchone()


class RemoteInternetOneShot(OneShotExpiryBase):
    def _make(self, family, name="grant", **kw):
        return v24.set_access_rule(
            self.plane, family, name, mode="whitelist", source="office",
            destination="pub" if family == "internet" else "lan",
            service="ssh", enabled=True, oneshot=True, **kw
        )

    def test_create_with_relative_expiry_stores_utc_absolute(self):
        for family in ("remote", "internet"):
            with self.subTest(family=family):
                with mock.patch.object(rx, "utcnow", return_value=T0):
                    self._make(family, family + "-g", expires="24h")
                self.assertEqual(self._row("policy_rules", family + "-g")["expires_at"], EXP)

    def test_omitting_expiry_on_edit_preserves_it_and_never_clears(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._make("remote", expires="24h")
            v24.set_access_rule(self.plane, "remote", "grant", enabled=True, oneshot=True)
        self.assertEqual(self._row("policy_rules", "grant")["expires_at"], EXP)
        with mock.patch.object(rx, "utcnow", return_value=T0):
            v24.set_access_rule(self.plane, "remote", "grant", expires="never", oneshot=True, confirm=True)
        self.assertIsNone(self._row("policy_rules", "grant")["expires_at"])

    def test_invalid_expiry_changes_nothing(self):
        self._make("remote")
        for bad in ("0h", "yesterday", "2026-12-02T12:00:00", "-5h", "24 h"):
            with self.subTest(bad=bad), self.assertRaises((ValueError, ControlPlaneError)):
                v24.set_access_rule(self.plane, "remote", "grant", expires=bad, oneshot=True)
        self.assertIsNone(self._row("policy_rules", "grant")["expires_at"])

    def test_blacklist_rule_cannot_expire(self):
        # Remote Access only: Internet Access refuses every BLACKLIST, with or without an expiry.
        def block(name, **expiry):
            v24.set_access_rule(self.plane, "remote", name, mode="blacklist", source="office",
                                destination="lan", service="ssh", enabled=True, oneshot=True, confirm=True, **expiry)

        with self.assertRaisesRegex(ControlPlaneError, "Only a WHITELIST allow Rule can expire"):
            block("blk", expires="1h")
        self.assertIsNone(self._row("policy_rules", "blk"))
        block("blk")
        with self.assertRaisesRegex(ControlPlaneError, "Only a WHITELIST allow Rule can expire"):
            v24.set_access_rule(self.plane, "remote", "blk", expires="1h", oneshot=True)
        self.assertIsNone(self._row("policy_rules", "blk")["expires_at"])

    def test_remote_expiry_denies_at_boundary_and_never_falls_back_to_allow(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._make("remote", expires="24h")
        ev = lambda at: _eval_at(at, self.plane.evaluate_remote_access, "198.51.100.9", "lan", "tcp", 22)
        self.assertEqual(ev(T0 + timedelta(hours=23, minutes=59))["action"], "ALLOW")
        self.assertEqual(ev(T0 + timedelta(hours=24))["action"], "DENY")
        self.assertEqual(self._row("policy_rules", "grant")["enabled"], 1)  # retained, not disabled

    def test_internet_expiry_denies_after_expiry(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._make("internet", expires="24h")
        ev = lambda at: _eval_at(at, self.plane.evaluate_internet_access, "198.51.100.9", "8.8.8.8", 22, "tcp")
        self.assertEqual(ev(T0 + timedelta(hours=1))["action"], "ALLOW")
        self.assertEqual(ev(T0 + timedelta(hours=25))["action"], "DENY")

    def test_overlapping_grants_permanent_rule_still_allows(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._make("remote", "temp", expires="1h")
            self._make("remote", "perm")
        got = _eval_at(T0 + timedelta(hours=2), self.plane.evaluate_remote_access,
                       "198.51.100.9", "lan", "tcp", 22)
        self.assertEqual(got["action"], "ALLOW")

    def test_extension_reactivates_expired_rule(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._make("remote", expires="1h")
        later = T0 + timedelta(hours=3)
        with mock.patch.object(rx, "utcnow", return_value=later):
            v24.set_access_rule(self.plane, "remote", "grant", expires="2h", oneshot=True, confirm=True)
            got = self.plane.evaluate_remote_access("198.51.100.9", "lan", "tcp", 22)
        self.assertEqual(got["action"], "ALLOW")


class CliGrammar(OneShotExpiryBase):
    def _set(self, *tokens):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = v24cli.handle_set(self.plane, list(tokens))
        return rc, out.getvalue() + err.getvalue()

    def test_cli_set_expires_for_remote_and_internet(self):
        for res in ("remote-access", "internet-access"):
            with self.subTest(res=res):
                name = res + "-cli"
                with mock.patch.object(rx, "utcnow", return_value=T0):
                    rc, text = self._set(res, name, "mode", "whitelist", "source", "office",
                                         "destination", "pub" if res == "internet-access" else "lan",
                                         "service", "ssh", "enabled", "expires", "24h")
                self.assertEqual(rc, 0, text)
                self.assertEqual(self._row("policy_rules", name)["expires_at"], EXP)

    def test_cli_expires_never_clears_and_rfc3339_offset_roundtrips(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._set("remote-access", "r1", "mode", "whitelist", "source", "office",
                      "destination", "lan", "service", "ssh", "enabled",
                      "expires", "2026-12-02T21:00:00+09:00")
        self.assertEqual(self._row("policy_rules", "r1")["expires_at"], EXP)
        with mock.patch.object(rx, "utcnow", return_value=T0):
            with mock.patch.object(v24cli, "_confirmed", return_value=True), \
                    mock.patch("drlink_control_cli._confirm_from_stdin", return_value=True):
                rc, text = self._set("remote-access", "r1", "expires", "never")
        self.assertEqual(rc, 0, text)
        self.assertIsNone(self._row("policy_rules", "r1")["expires_at"])


class AiOneShot(OneShotExpiryBase):
    def setUp(self):
        super().setUp()
        p = self.plane
        p.upsert_client("m-ai", label="host-ai", hostname="host-ai")
        p.set_ai_principal("ops", enabled=True)
        p.conn.execute("UPDATE ai_principals SET credential_status='active', enabled=1 WHERE name='ops'")
        p.commit_if_autonomous()
        v24.set_permission_object(p, "run", permissions=["command-exec"], oneshot=True)
        ready = mock.patch.object(ControlPlane, "client_effectively_connected", return_value=True)
        ready.start()
        self.addCleanup(ready.stop)

    def _make(self, name="ai-grant", **kw):
        return v24.set_ai_access_rule(
            self.plane, name, mode="whitelist", source="ops", destination="host-ai",
            permission="run", enabled=True, oneshot=True, **kw
        )

    def _ev(self, at):
        return _eval_at(at, v24.evaluate_ai_access_v24, self.plane,
                        identity="ops", destination="host-ai", permission="run")

    def test_ai_rule_expiry_is_stored_and_denies_new_authorization(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._make(expires="24h")
        self.assertEqual(self._row("ai_policy_rules", "ai-grant")["expires_at"], EXP)
        self.assertEqual(self._ev(T0 + timedelta(hours=1))["result"], "ALLOW")
        self.assertEqual(self._ev(T0 + timedelta(hours=24))["result"], "DENY")
        self.assertEqual(self._row("ai_policy_rules", "ai-grant")["enabled"], 1)

    def test_ai_edit_without_expiry_preserves_and_never_clears(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._make(expires="24h")
            v24.set_ai_access_rule(self.plane, "ai-grant", enabled=True, oneshot=True)
        self.assertEqual(self._row("ai_policy_rules", "ai-grant")["expires_at"], EXP)
        with mock.patch.object(rx, "utcnow", return_value=T0):
            v24.set_ai_access_rule(self.plane, "ai-grant", expires="never", oneshot=True, confirm=True)
        self.assertIsNone(self._row("ai_policy_rules", "ai-grant")["expires_at"])

    def test_ai_invalid_expiry_rejected(self):
        self._make()
        with self.assertRaises((ValueError, ControlPlaneError)):
            v24.set_ai_access_rule(self.plane, "ai-grant", expires="soon", oneshot=True)
        self.assertIsNone(self._row("ai_policy_rules", "ai-grant")["expires_at"])

    def test_authorize_capability_allows_then_denies_after_expiry(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._make(expires="1h")
        auth = lambda at: _eval_at(at, v24.authorize_ai_capability_v24, self.plane,
                                   identity="ops", destination="host-ai", capability="exec")
        before = auth(T0 + timedelta(minutes=30))
        self.assertEqual(before["result"], "ALLOW", before.get("reason"))  # not a vacuous deny
        after = auth(T0 + timedelta(hours=2))
        self.assertEqual(after["result"], "DENY")
        self.assertNotIn("unknown capability", str(after.get("reason")))


if __name__ == "__main__":
    unittest.main()

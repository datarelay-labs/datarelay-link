#!/usr/bin/env python3
"""UX-06: existing show views report Rule expiry; disabled and expired stay distinct."""
from __future__ import annotations

import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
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
LATER = datetime(2026, 12, 5, 0, 0, 0, tzinfo=timezone.utc)


def _out(fn, *args, now=T0):
    buf = io.StringIO()
    with mock.patch.object(rx, "utcnow", return_value=now), contextlib.redirect_stdout(buf):
        fn(*args)
    return buf.getvalue()


class ShowExpiryBase(unittest.TestCase):
    def setUp(self):
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.tmp = tempfile.mkdtemp(prefix="drlink-ux06-show-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plane = ControlPlane(self.tmp)
        self.addCleanup(self.plane.close)
        self.addCleanup(os.environ.pop, "DRLINK_CONFIRM", None)
        v24.ensure_v2_schema(self.plane.conn)


class RemoteShow(ShowExpiryBase):
    def setUp(self):
        super().setUp()
        p = self.plane
        v24.set_network_object(p, "office", type="ip", value="198.51.100.9", oneshot=True)
        v24.set_network_object(p, "lan", type="ip", value="192.0.2.77", oneshot=True)
        v24.set_service_object(p, "ssh", type="tcp", port=22, oneshot=True)
        with mock.patch.object(rx, "utcnow", return_value=T0):
            for name, kw in (("temp", {"expires": "24h"}), ("perm", {}), ("off", {"expires": "24h"})):
                v24.set_access_rule(p, "remote", name, mode="whitelist", source="office",
                                    destination="lan", service="ssh", enabled=(name != "off"),
                                    oneshot=True, **kw)

    def test_list_shows_expiry_and_leaves_permanent_rules_unchanged(self):
        text = _out(cli._show_policy, self.plane, "remote", ["remote-access"])
        self.assertIn("  perm (enabled)\n", text)
        self.assertIn("temp (enabled, expires 2026-12-02T12:00:00Z)", text)

    def test_list_marks_expired_and_keeps_disabled_distinct(self):
        text = _out(cli._show_policy, self.plane, "remote", ["remote-access"], now=LATER)
        self.assertIn("temp (enabled, EXPIRED)", text)
        self.assertIn("off (disabled, EXPIRED)", text)
        self.assertIn("  perm (enabled)\n", text)

    def test_detail_shows_expiry_remaining_and_admission_only_note(self):
        text = _out(cli._show_policy, self.plane, "remote", ["remote-access", "temp"])
        self.assertIn("Expires: expires 2026-12-02T12:00:00Z (1d 0h 0m remaining)", text)
        self.assertIn("already admitted", text)

    def test_detail_of_a_permanent_rule_is_unchanged(self):
        text = _out(cli._show_policy, self.plane, "remote", ["remote-access", "perm"])
        self.assertNotIn("Expires", text)

    def test_detail_of_an_expired_rule_says_expired_and_retained(self):
        text = _out(cli._show_policy, self.plane, "remote", ["remote-access", "temp"], now=LATER)
        self.assertIn("EXPIRED", text)
        self.assertIn("retained", text.lower())


class AiShow(ShowExpiryBase):
    def setUp(self):
        super().setUp()
        p = self.plane
        p.upsert_client("m-ai", label="host-ai", hostname="host-ai")
        p.set_ai_principal("ops", enabled=True)
        p.conn.execute("UPDATE ai_principals SET credential_status='active', enabled=1 WHERE name='ops'")
        p.commit_if_autonomous()
        v24.set_permission_object(p, "run", permissions=["command-exec"], oneshot=True)
        with mock.patch.object(rx, "utcnow", return_value=T0):
            v24.set_ai_access_rule(p, "ops-temp", mode="whitelist", source="ops", destination="host-ai",
                                   permission="run", enabled=True, oneshot=True, expires="24h")
            v24.set_ai_access_rule(p, "ops-perm", mode="whitelist", source="ops", destination="host-ai",
                                   permission="run", enabled=True, oneshot=True)

    def test_list_and_detail_show_expiry(self):
        text = _out(cli._show_ai_policy, self.plane, ["ai-access"])
        self.assertIn("ops-temp (enabled, expires 2026-12-02T12:00:00Z)", text)
        self.assertIn("  ops-perm (enabled) inherits job cap\n", text)
        detail = _out(cli._show_ai_policy, self.plane, ["ai-access", "ops-temp"])
        self.assertIn("Expires     : expires 2026-12-02T12:00:00Z (1d 0h 0m remaining)", detail)
        self.assertIn("already admitted", detail)

    def test_expired_ai_rule_is_marked_expired(self):
        text = _out(cli._show_ai_policy, self.plane, ["ai-access"], now=LATER)
        self.assertIn("ops-temp (enabled, EXPIRED)", text)

    def test_permanent_ai_detail_is_unchanged(self):
        detail = _out(cli._show_ai_policy, self.plane, ["ai-access", "ops-perm"])
        self.assertNotIn("Expires", detail)


if __name__ == "__main__":
    unittest.main()

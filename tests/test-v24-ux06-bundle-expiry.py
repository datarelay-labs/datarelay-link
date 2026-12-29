#!/usr/bin/env python3
"""UX-06: ConfigurationBundle carries Rule expiry with the same semantics as the one-shot CLI."""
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

import yaml  # noqa: E402

import drlink_rule_expiry as rx  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
import product_fixtures  # noqa: E402,F401
from drlink_v24_bundle import apply_v24_plan, export_configuration_v24, prepare_v24_plan  # noqa: E402

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
EXP = "2026-12-02T12:00:00Z"


def _plane(tmp_prefix):
    tmp = tempfile.mkdtemp(prefix=tmp_prefix)
    plane = ControlPlane(tmp)
    v24.ensure_v2_schema(plane.conn)
    return tmp, plane


class BundleExpiry(unittest.TestCase):
    def setUp(self):
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.tmp, self.plane = _plane("drlink-ux06-bundle-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(self.plane.close)
        self.addCleanup(os.environ.pop, "DRLINK_CONFIRM", None)
        p = self.plane
        v24.set_network_object(p, "office", type="ip", value="198.51.100.9", oneshot=True)
        v24.set_network_object(p, "lan", type="ip", value="192.0.2.77", oneshot=True)
        v24.set_service_object(p, "ssh", type="tcp", port=22, oneshot=True)
        with mock.patch.object(rx, "utcnow", return_value=T0):
            v24.set_access_rule(p, "remote", "temp", mode="whitelist", source="office",
                                destination="lan", service="ssh", enabled=True, oneshot=True,
                                expires="24h")
            v24.set_access_rule(p, "remote", "perm", source="office", destination="lan",
                                service="ssh", enabled=True, oneshot=True)

    def _doc(self):
        return yaml.safe_load(export_configuration_v24(self.plane))

    def _rules(self, doc):
        spec = doc["configurationBundle"]
        key = next(k for k in spec if k.lower().replace("-", "") == "remoteaccess")
        return {r["name"]: r for r in spec[key]["rules"]}

    def _apply(self, plane, doc):
        plan = prepare_v24_plan(plane, yaml.safe_dump(doc, sort_keys=False))
        return plan, apply_v24_plan(plane, plan, confirm=True)

    def _expires(self, plane, name):
        return plane._get_rule("remote", name)["expires_at"]

    def test_export_includes_absolute_utc_expiry_only_for_limited_rules(self):
        rules = self._rules(self._doc())
        self.assertEqual(rules["temp"]["expires"], EXP)
        self.assertNotIn("expires", rules["perm"])  # permanent rules export unchanged

    def test_same_state_reimport_is_no_change(self):
        plan = prepare_v24_plan(self.plane, export_configuration_v24(self.plane))
        self.assertTrue(plan.no_change)

    def test_export_import_roundtrip_to_a_fresh_plane(self):
        doc = yaml.safe_load(export_configuration_v24(self.plane))
        doc["configurationBundle"].pop("sourceRevision", None)  # a fresh plane has its own revision
        text = yaml.safe_dump(doc, sort_keys=False)
        tmp2, fresh = _plane("drlink-ux06-bundle2-")
        self.addCleanup(shutil.rmtree, tmp2, ignore_errors=True)
        self.addCleanup(fresh.close)
        plan = prepare_v24_plan(fresh, text)
        result = apply_v24_plan(fresh, plan, confirm=True)
        self.assertEqual(result["status"], "APPLIED")
        self.assertEqual(self._expires(fresh, "temp"), EXP)
        self.assertIsNone(self._expires(fresh, "perm"))

    def test_omitted_expires_preserves_existing_expiry(self):
        doc = self._doc()
        self._rules(doc)["temp"].pop("expires")
        plan = prepare_v24_plan(self.plane, yaml.safe_dump(doc, sort_keys=False))
        self.assertTrue(plan.no_change)
        self._apply(self.plane, doc)
        self.assertEqual(self._expires(self.plane, "temp"), EXP)

    def test_never_clears_expiry(self):
        doc = self._doc()
        self._rules(doc)["temp"]["expires"] = "never"
        plan, _ = self._apply(self.plane, doc)
        self.assertFalse(plan.no_change)
        self.assertIsNone(self._expires(self.plane, "temp"))

    def test_rfc3339_offset_is_stored_as_utc(self):
        doc = self._doc()
        self._rules(doc)["perm"]["expires"] = "2027-01-01T09:00:00+09:00"
        self._apply(self.plane, doc)
        self.assertEqual(self._expires(self.plane, "perm"), "2027-01-01T00:00:00Z")

    def test_relative_duration_resolves_once_at_apply(self):
        doc = self._doc()
        self._rules(doc)["perm"]["expires"] = "2h"
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._apply(self.plane, doc)
        self.assertEqual(self._expires(self.plane, "perm"), "2026-12-01T14:00:00Z")

    def test_past_absolute_time_is_restored_as_expired_not_rejected(self):
        doc = self._doc()
        self._rules(doc)["perm"]["expires"] = "2020-01-01T00:00:00Z"
        plan, _ = self._apply(self.plane, doc)
        self.assertEqual(self._expires(self.plane, "perm"), "2020-01-01T00:00:00Z")
        self.assertTrue(rx.is_expired(self._expires(self.plane, "perm"), now=T0))

    def test_invalid_expires_rejected_before_any_change(self):
        for bad in ("soon", "2026-12-02T12:00:00", 5, ""):
            with self.subTest(bad=bad):
                doc = self._doc()
                self._rules(doc)["perm"]["expires"] = bad
                with self.assertRaises(Exception):
                    prepare_v24_plan(self.plane, yaml.safe_dump(doc, sort_keys=False))
        self.assertIsNone(self._expires(self.plane, "perm"))


class BundleAiExpiry(unittest.TestCase):
    def setUp(self):
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.tmp, self.plane = _plane("drlink-ux06-bundle-ai-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(self.plane.close)
        self.addCleanup(os.environ.pop, "DRLINK_CONFIRM", None)
        p = self.plane
        p.upsert_client("m-ai", label="host-ai", hostname="host-ai")
        p.set_ai_principal("ops", enabled=True)
        p.conn.execute("UPDATE ai_principals SET credential_status='active', enabled=1 WHERE name='ops'")
        p.commit_if_autonomous()
        v24.set_permission_object(p, "run", permissions=["command-exec"], oneshot=True)
        with mock.patch.object(rx, "utcnow", return_value=T0):
            v24.set_ai_access_rule(p, "ops-run", mode="whitelist", source="ops",
                                   destination="host-ai", permission="run", enabled=True,
                                   oneshot=True, expires="24h")

    def test_ai_rule_expiry_exports_and_is_no_change_on_reimport(self):
        text = export_configuration_v24(self.plane)
        doc = yaml.safe_load(text)
        rules = {r["name"]: r for r in doc["configurationBundle"]["aiAccess"]["rules"]}
        self.assertEqual(rules["ops-run"]["expires"], EXP)
        self.assertTrue(prepare_v24_plan(self.plane, text).no_change)

    def test_ai_never_clears_expiry(self):
        doc = yaml.safe_load(export_configuration_v24(self.plane))
        doc["configurationBundle"]["aiAccess"]["rules"][0]["expires"] = "never"
        plan = prepare_v24_plan(self.plane, yaml.safe_dump(doc, sort_keys=False))
        apply_v24_plan(self.plane, plan, confirm=True)
        row = self.plane.conn.execute("SELECT expires_at FROM ai_policy_rules WHERE name='ops-run'").fetchone()
        self.assertIsNone(row[0])


if __name__ == "__main__":
    unittest.main()

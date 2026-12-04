#!/usr/bin/env python3
"""IA-24 (AUD-10): Rule expiry is admission-only; explicit revocation still cuts.

Product contract (CLI/AI Master, drlink_rule_expiry): expiry stops NEW
connections and never terminates one that was already admitted. Re-authorizing
a live session must therefore ignore a lapsed expiry, while an explicit policy
change (Rule disabled, destination changed) must still revoke the session.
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

import drlink_rule_expiry as rx  # noqa: E402
import drlink_runtime_policy as rp  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import frp_egress_runtime as RT  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
LATER = T0 + timedelta(days=2)
GEN_OK = {"healthy": True, "mismatch": False, "generation": 1, "revision": 1}


class AdmittedSessionExpiry(unittest.TestCase):
    def setUp(self):
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.addCleanup(os.environ.pop, "DRLINK_CONFIRM", None)
        self.tmp = tempfile.mkdtemp(prefix="drlink-ia24-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plane = ControlPlane(self.tmp)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        for name, ip in (("office", "198.51.100.9"), ("pub", "8.8.8.8"), ("elsewhere", "1.1.1.1")):
            v24.set_network_object(self.plane, name, type="ip", value=ip, oneshot=True)
        v24.set_service_object(self.plane, "ssh", type="tcp", port=22, oneshot=True)
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule(destination="pub", expires="24h")

    def _rule(self, **kw):
        args = dict(mode="whitelist", source="office", destination="pub", service="ssh",
                    enabled=True, oneshot=True)
        args.update(kw)
        v24.set_access_rule(self.plane, "internet", "temp", **args)

    def _authorize(self, now, **extra):
        with mock.patch.object(rx, "utcnow", return_value=now), \
                mock.patch.object(rp, "generation_status", return_value=GEN_OK):
            return rp.authorize_internet(
                self.plane, source_ip="198.51.100.9", hostname="8.8.8.8", port=22,
                protocol="tcp", candidate_ips=["8.8.8.8"], **extra,
            )

    def test_new_admission_is_denied_after_the_rule_expired(self):
        self.assertEqual(self._authorize(T0)["decision"], "ALLOW")
        self.assertEqual(self._authorize(LATER)["decision"], "DENY")

    def test_admitted_session_survives_expiry(self):
        out = self._authorize(LATER, admitted=True)
        self.assertEqual(out["decision"], "ALLOW", out)
        self.assertEqual(out["authorized_candidates"], ["8.8.8.8"])

    def test_admitted_reauthorization_does_not_audit_a_lapsed_denial(self):
        self._authorize(LATER, admitted=True)
        rows = self.plane.conn.execute(
            "SELECT 1 FROM audit_events WHERE action = 'rule-expiry-observed'"
        ).fetchall()
        self.assertEqual(rows, [])

    def test_explicit_disable_revokes_an_admitted_session(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule(enabled=False)
        self.assertEqual(self._authorize(LATER, admitted=True)["decision"], "DENY")

    def test_explicit_destination_change_revokes_an_admitted_session(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule(destination="elsewhere")
        self.assertEqual(self._authorize(LATER, admitted=True)["decision"], "DENY")

    def test_session_reauthorization_asks_for_admitted_evaluation(self):
        seen = {}

        class Cache:
            def authorize(self, **kwargs):
                seen.update(kwargs)
                return {"decision": RT.EG.DECISION_ALLOW,
                        "authorized_candidates": ["8.8.8.8"], "policy_generation": 3}

        session = {
            "session_id": "s", "source_ip": "198.51.100.9", "hostname": "8.8.8.8",
            "port": 22, "protocol": "tcp", "method": "CONNECT", "connected_ip": "8.8.8.8",
        }
        self.assertTrue(RT.session_still_authorized(cache=Cache(), session=session))
        self.assertIs(seen.get("admitted"), True)


if __name__ == "__main__":
    unittest.main()

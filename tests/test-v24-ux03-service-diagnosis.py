#!/usr/bin/env python3
"""UX-03: service-level diagnosis on the existing show views (no new command)."""
from __future__ import annotations

import io
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_service_diagnosis as diag  # noqa: E402
import drlink_v24_cli as v24cli  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402


def _row(**kw):
    base = {"name": "web", "enabled": 1, "pending_allocation": 0, "endpoint_port": 6001}
    base.update(kw)
    return base


class StageLogicTests(unittest.TestCase):
    def _remote(self, **kw):
        args = dict(runtime_level="Healthy", management_verified=True,
                    effective_status="HEALTHY", paused=False)
        row_kw = kw.pop("row", {})
        args.update(kw)
        return diag.remote_service_stages(_row(**row_kw), **args)

    def test_remote_pending_allocation_is_first_failing_stage(self):
        stages = self._remote(row={"pending_allocation": 1, "endpoint_port": None})
        self.assertEqual(diag.first_failing(stages).name, "Reservation")
        self.assertEqual(diag.first_failing(stages).action, "system synchronize")

    def test_remote_tunnel_failure_localised(self):
        stages = self._remote(runtime_level="Critical", effective_status="DEGRADED")
        self.assertEqual(diag.first_failing(stages).name, "Tunnel/Agent")

    def test_remote_management_identity_failure_localised(self):
        stages = self._remote(management_verified=False, effective_status="DEGRADED")
        f = diag.first_failing(stages)
        self.assertEqual(f.name, "Tunnel/Agent")
        self.assertIn("management identity", f.detail)

    def test_remote_healthy_never_claims_target_reachable(self):
        stages = self._remote()
        self.assertIsNone(diag.first_failing(stages))
        by = {s.name: s for s in stages}
        self.assertEqual(by["Target reachability"].state, diag.NOT_TESTED)
        self.assertEqual(by["Policy for source"].state, diag.NOT_TESTED)
        text = diag.render_diagnosis(stages)
        self.assertIn("not evidence of external connectivity", text)

    def test_remote_disabled_service_is_not_tested_not_failed(self):
        stages = self._remote(row={"enabled": 0})
        self.assertIsNone(diag.first_failing(stages))
        self.assertEqual(stages[0].state, diag.NOT_TESTED)

    def test_internet_stages(self):
        s = diag.internet_access_stages(mode="whitelist", enforcement="enabled",
                                        enabled_rules=0, proxy_error=None)
        self.assertEqual(diag.first_failing(s).name, "Source/destination policy")
        s = diag.internet_access_stages(mode="whitelist", enforcement="enabled",
                                        enabled_rules=1, proxy_error="bind failed")
        self.assertEqual(diag.first_failing(s).name, "Proxy")
        s = diag.internet_access_stages(mode="whitelist", enforcement="enabled",
                                        enabled_rules=1, proxy_error=None)
        self.assertIsNone(diag.first_failing(s))
        self.assertEqual({x.name: x.state for x in s}["DNS"], diag.NOT_TESTED)
        self.assertEqual({x.name: x.state for x in s}["Upstream connection"], diag.NOT_TESTED)

    def test_ai_stages(self):
        s = diag.ai_access_stages(mode="whitelist", enforcement="enabled",
                                  enabled_rules=1, executor_readiness="Configured")
        self.assertIsNone(diag.first_failing(s))
        self.assertEqual({x.name: x.state for x in s}["Endpoint/TLS"], diag.NOT_TESTED)
        s = diag.ai_access_stages(mode="whitelist", enforcement="enabled",
                                  enabled_rules=1, executor_readiness="Not configured")
        self.assertEqual(diag.first_failing(s).name, "Executor readiness")
        s = diag.ai_access_stages(mode=None, enforcement="enabled",
                                  enabled_rules=0, executor_readiness=None)
        self.assertEqual(diag.first_failing(s).name, "Effective permission")

    def test_rules_whose_time_is_over_do_not_count(self):
        class Plane:
            class conn:
                @staticmethod
                def execute(_sql):
                    return [{"enabled": 1, "expires_at": when, "expiry_lapsed_for": None} for when in ("2020-01-01T00:00:00Z", rest)] + [
                        {"enabled": 0, "expires_at": None}]

        for rest, count, state in (("2020-01-02T00:00:00Z", 0, diag.FAILED), (None, 1, diag.OK)):
            self.assertEqual(diag.enabled_rule_count(Plane(), "ai_policy_rules"), count)
            stages = diag.ai_access_stages(mode="whitelist", enforcement="enabled", enabled_rules=count,
                                           executor_readiness="Configured")
            self.assertEqual({x.name: x.state for x in stages}["Effective permission"], state)

    def test_unreadable_rule_count_is_unknown_not_zero(self):
        class BrokenConnection:
            def execute(self, _sql):
                raise OSError("database unavailable")

        class BrokenPlane:
            conn = BrokenConnection()

        self.assertIsNone(diag.enabled_rule_count(BrokenPlane(), "ai_policy_rules"))
        stages = diag.ai_access_stages(mode="whitelist", enforcement="enabled",
                                       enabled_rules=None, executor_readiness="Configured")
        permission = next(stage for stage in stages if stage.name == "Effective permission")
        self.assertEqual(permission.state, diag.NOT_TESTED)
        self.assertEqual(permission.detail, "enabled rules could not be read")


class ShowViewIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ux03-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plane = ControlPlane(self.tmp)

    def _capture(self, fn, *a):
        buf = io.StringIO()
        with redirect_stdout(buf):
            fn(*a)
        return buf.getvalue()

    def test_show_internet_includes_diagnosis_without_new_command(self):
        text = self._capture(v24cli.handle_show, self.plane, ["internet-access"])
        self.assertIn("Diagnosis:", text)
        self.assertIn("First failing stage: Proxy", text)
        self.assertIn("DNS=NOT TESTED", text)

    def test_show_ai_access_includes_diagnosis(self):
        text = self._capture(v24cli.handle_show, self.plane, ["ai-access"])
        self.assertIn("Diagnosis:", text)
        self.assertIn("Endpoint/TLS=NOT TESTED", text)

    def test_existing_internet_status_lines_preserved(self):
        text = self._capture(v24cli.handle_show, self.plane, ["internet-access"])
        for key in ("Policy readiness", "Mode", "Proxy endpoint"):
            self.assertIn(key, text)


if __name__ == "__main__":
    unittest.main()

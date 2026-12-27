from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("hux_runner_under_test", ROOT / "tests/human-ux-e2e/runner.py")
runner = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(runner)


def run_scenario(scenario_id: str):
    spec = next(s for s in runner.all_scenarios() if s.scenario_id == scenario_id)
    with tempfile.TemporaryDirectory(prefix="hux-finding-test-") as temp:
        return runner.run_one(spec, Path(temp), verbose=False)


class HumanUxBehavioralFindingRegressions(unittest.TestCase):
    def test_remote_service_disable_and_delete_verify_server_state(self):
        import drlink_mgmt_sync as mgmt

        self.assertEqual(run_scenario("HUX-RS-003").status.value, "PASS")
        original_upsert = mgmt.upsert_remote_service_on_server

        def ignore_disable(**kwargs):
            if kwargs.get("enabled") is False:
                kwargs["enabled"] = True
            return original_upsert(**kwargs)

        with patch.object(mgmt, "upsert_remote_service_on_server", side_effect=ignore_disable):
            self.assertEqual(run_scenario("HUX-RS-003").status.value, "FAIL")

        self.assertEqual(run_scenario("HUX-RS-006").status.value, "PASS")
        with patch.object(mgmt, "delete_remote_service_on_server", return_value={"deleted": True}):
            self.assertEqual(run_scenario("HUX-RS-006").status.value, "FAIL")

    def test_bundle_stdin_reader_failure_is_reported_by_runner(self):
        import drlink_v24_bundle as bundle

        self.assertEqual(run_scenario("HUX-BUNDLE-006").status.value, "PASS")
        with patch.object(bundle, "read_bundle_stdin_with_end", side_effect=RuntimeError("reader failed")):
            self.assertEqual(run_scenario("HUX-BUNDLE-006").status.value, "FAIL")

    def test_internet_access_requires_allow_for_enabled_whitelist(self):
        from framework.session import CliSession

        self.assertEqual(run_scenario("HUX-IA-003").status.value, "PASS")
        original_run = CliSession.run

        def deny_test(self, *args, **kwargs):
            result = original_run(self, *args, **kwargs)
            if args[:2] == ("test", "internet-access"):
                result.combined = "DENY\n"
                result.rc = 0
            return result

        with patch.object(CliSession, "run", deny_test):
            self.assertEqual(run_scenario("HUX-IA-003").status.value, "FAIL")


if __name__ == "__main__":
    unittest.main()

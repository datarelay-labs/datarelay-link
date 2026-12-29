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

    def test_access_scenarios_fail_when_the_product_ignores_enabled(self):
        """The product answers `set ... enabled|disabled` with success and changes nothing."""
        from framework.session import CliSession, CommandResult

        scenarios = ("HUX-IA-004", "HUX-IA-005", "HUX-RA-003", "HUX-RA-004", "HUX-RA-005")
        for scenario in scenarios:
            self.assertEqual(run_scenario(scenario).status.value, "PASS", scenario)
        original = CliSession.run

        def ignore_switch(session, *args, **kwargs):
            if args[0] == "set" and len(args) == 4 and args[-1] in ("enabled", "disabled"):
                return CommandResult(0, "Rule %s: allow-exec DENY ALLOW\n" % args[-1], "", session.context, " ".join(args))
            return original(session, *args, **kwargs)

        with patch.object(CliSession, "run", ignore_switch):
            for scenario in scenarios:
                self.assertEqual(run_scenario(scenario).status.value, "FAIL", scenario)

    def test_an_access_test_that_denies_the_enabled_rule_is_reported(self):
        from framework.session import CliSession
        from scenarios import remote_access

        self.assertEqual(run_scenario("HUX-IA-003").status.value, "PASS")
        original = CliSession.run

        def stored_disabled(session, *args, **kwargs):
            if args[:2] == ("set", "internet-access") and args[-1] == "enabled":
                args = args[:-1] + ("disabled",)
            return original(session, *args, **kwargs)

        with patch.object(CliSession, "run", stored_disabled):
            self.assertEqual(run_scenario("HUX-IA-003").status.value, "FAIL")

        self.assertEqual(run_scenario("HUX-RA-002").status.value, "PASS")
        create = remote_access._create_rule
        with patch.object(remote_access, "_create_rule", lambda plane, name="office-ssh", enabled=True: create(plane, name, False)):
            self.assertEqual(run_scenario("HUX-RA-002").status.value, "FAIL")

    def test_fixed_tcp_stored_as_tcp_is_reported(self):
        import drlink_v24_wizard as wizard

        self.assertEqual(run_scenario("HUX-SVC-006").status.value, "PASS")
        original = wizard.v24.set_service_object

        def as_tcp(plane, name, **kwargs):
            return original(plane, name, **dict(kwargs, type="tcp"))

        with patch.object(wizard.v24, "set_service_object", side_effect=as_tcp):
            self.assertEqual(run_scenario("HUX-SVC-006").status.value, "FAIL")

    def test_a_healthy_claim_beside_failed_diagnostics_is_reported(self):
        from framework.session import CliSession

        self.assertEqual(run_scenario("HUX-CONS-005").status.value, "PASS")
        original = CliSession.run

        def contradicting(session, *args, **kwargs):
            result = original(session, *args, **kwargs)
            if args[:2] == ("show", "status"):
                result.rc, result.stdout = 0, "Agent Runtime   : Healthy\nServer          : Connected\n"
            if args[:2] == ("system", "diagnostics"):
                result.rc, result.stdout = 1, "FAIL configuration drift\n"
            return result

        with patch.object(CliSession, "run", contradicting):
            self.assertEqual(run_scenario("HUX-CONS-005").status.value, "FAIL")


if __name__ == "__main__":
    unittest.main()

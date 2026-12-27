#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests" / "lib"))
import entry_command  # noqa: E402

ENTRY = ("""sudo bash -c 's=$(curl -fsS https://server.example.test/A3xK9mP2);if [[ $(sha256sum <<<"$s") == %s* ]];"""
         """then bash<<<"$s";else echo "ERROR: this is not the installation script the Server issued. Nothing was run. """
         """Create a new command." >&2;exit 1;fi'""" % entry_command.DIGEST)
assert entry_command.parse(ENTRY)
SPEC = importlib.util.spec_from_file_location("ieap_harness", ROOT / "tests/e2e/install-egress-agent-proxy.py")
HARNESS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HARNESS)


class HarnessPlanTests(unittest.TestCase):
    def test_plan_contains_both_modes_variants_and_cleanup(self):
        result = HARNESS.plan()
        self.assertEqual(result["modes"], ["direct", "single443"])
        self.assertEqual(result["hosts"], ["frp-e2e-ubuntu24", "frp-e2e-rocky9"])
        self.assertEqual(len(result["proxy_variants"]), 3)
        self.assertEqual(result["server_internet_access_rules"], "read-only; never changed")
        self.assertEqual(result["protected_hosts_touched"], [])
        self.assertIn("delete run-owned nft table", result["cleanup"])
        self.assertNotIn("fresh-install", result["scenarios"])
        self.assertIn("NOT_RUN", result["fresh_install"])
        self.assertIn("multiplexed", result["ssh"])

    def test_fresh_install_requires_explicit_reenroll_and_checks_new_identity(self):
        with self.assertRaisesRegex(ValueError, "--allow-reenroll"):
            HARNESS.guest_script("192.0.2.10", "server.example.test", 443,
                                 "", None, "https://repo.example.test/",
                                 "ieap-obj-0123456789abcdef", "ieap-rs-0123456789abcdef",
                                 "IEAP-0123456789abcdef", scenarios=("fresh-install",))
        script = HARNESS.guest_script(
            "192.0.2.10", "server.example.test", 443,
            ENTRY,
            None, "https://repo.example.test/", "ieap-obj-0123456789abcdef",
            "ieap-rs-0123456789abcdef", "IEAP-0123456789abcdef",
            scenarios=("fresh-install",), allow_reenroll=True)
        self.assertIn("/usr/local/lib/drlink/uninstall-client.sh", script)
        self.assertNotIn("drlink system uninstall --yes", script)
        self.assertIn('test "$new_machine_id" != "$old_machine_id"', script)
        self.assertIn("already installed", script)
        self.assertIn("printf '%s' \"$BOOTSTRAP_COMMAND\"", script)
        checked = subprocess.run(["bash", "-n"], input=script, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_agent_proxy_uses_cli_and_restores_only_run_added_setting(self):
        script = HARNESS.guest_script(
            "192.0.2.10", "server.example.test", 443,
            ENTRY,
            "http://221.139.249.108:6104", "https://repo.example.test/",
            "ieap-obj-0123456789abcdef", "ieap-rs-0123456789abcdef",
            "IEAP-0123456789abcdef")
        self.assertIn("drlink show proxy", script)
        self.assertIn("drlink set proxy", script)
        self.assertIn("drlink unset proxy", script)
        self.assertIn("existing Agent proxy is preserved", script)
        self.assertLess(script.index("nft delete table inet drlink_ieap"),
                        script.index("drlink unset proxy"))
        with self.assertRaisesRegex(ValueError, "credentials must not be embedded"):
            HARNESS.guest_script("192.0.2.10", "server.example.test", 443,
                                 ENTRY,
                                 "http://user:secret@221.139.249.108:6104", None,
                                 "ieap-obj-0123456789abcdef", "ieap-rs-0123456789abcdef",
                                 "IEAP-0123456789abcdef")

    def test_ssh_retries_only_setup_failures_and_redacts_output(self):
        failed = subprocess.CompletedProcess([], 255, "", "ssh: connect to host failed")
        passed = subprocess.CompletedProcess([], 0, "remote output", "")
        with mock.patch.object(HARNESS.subprocess, "run", side_effect=[failed, passed]) as run, \
             mock.patch.object(HARNESS.time, "sleep") as sleep, \
             mock.patch("builtins.print") as printed:
            result = HARNESS.ssh("frp-e2e-ubuntu24", "true")
        self.assertEqual(result.stdout, "remote output")
        self.assertEqual(run.call_count, 2)
        sleep.assert_called_once()
        self.assertTrue(any("CONNECT_RETRY" in str(c) for c in printed.call_args_list))
        remote_failure = subprocess.CompletedProcess([], 1, "", "bad remote command")
        with mock.patch.object(HARNESS.subprocess, "run", return_value=remote_failure) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                HARNESS.ssh("frp-e2e-ubuntu24", "false")
        self.assertEqual(run.call_count, 1)
        mid_command_disconnect = subprocess.CompletedProcess([], 255, "", "Connection closed by remote host")
        with mock.patch.object(HARNESS.subprocess, "run", return_value=mid_command_disconnect) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                HARNESS.ssh("frp-e2e-ubuntu24", "false")
        self.assertEqual(run.call_count, 1)
        control = Path("/tmp/ieap-test/cm-%C")
        with mock.patch.object(HARNESS.subprocess, "run", return_value=passed) as run:
            HARNESS.ssh("frp-e2e-ubuntu24", "true", control_path=control)
        self.assertIn("ControlPersist=15m", run.call_args.args[0])
        self.assertIn("ControlPath=/tmp/ieap-test/cm-%C", run.call_args.args[0])
        safe = HARNESS.redact("registration_code=abcd https://host/i/abcd Authorization: Bearer xyz")
        self.assertNotIn("abcd", safe)
        self.assertNotIn("Bearer xyz", safe)

    def test_dry_run_does_not_invoke_ssh(self):
        with mock.patch.object(sys, "argv", ["harness", "--dry-run"]), \
             mock.patch.object(HARNESS.subprocess, "run", side_effect=AssertionError("SSH invoked")):
            self.assertEqual(HARNESS.main(), 0)

    def test_scenario_selection_gates_fresh_install_and_remote_traffic(self):
        script = HARNESS.guest_script(
            "192.0.2.10", "server.example.test", 443, "", None,
            "https://repo.example.test/", "ieap-obj-0123456789abcdef",
            "ieap-rs-0123456789abcdef", "IEAP-0123456789abcdef",
            scenarios=("server-local-update",))
        self.assertIn(": # re-enrollment scenario not selected", script)
        self.assertIn("drlink system update product", script)
        self.assertIn("if [ no = yes ]; then", script)
        self.assertNotIn("IEAP_REMOTE_ENDPOINT=$endpoint", script.split("if [ no = yes ]; then", 1)[1].split("fi", 1)[1])

    def test_guest_script_is_valid_and_fails_closed_on_external_egress(self):
        script = HARNESS.guest_script(
            "192.0.2.10", "server.example.test", 443,
            ENTRY,
            None, "https://repo.example.test/packages/", "ieap-obj-0123456789abcdef",
            "ieap-rs-0123456789abcdef", "IEAP-0123456789abcdef",
        )
        checked = subprocess.run(["bash", "-n"], input=script, text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertIn("policy drop", script)
        self.assertIn("CONTROL_FAIL external HTTPS unexpectedly succeeded", script)
        self.assertIn("CONTROL_FAIL repository HTTPS unexpectedly succeeded", script)
        self.assertIn("--on-active=45min", script)
        self.assertIn("nft delete table inet drlink_ieap", script)
        self.assertIn("drlink set remote-service ieap-rs-0123456789abcdef", script)
        self.assertIn("IEAP_REMOTE_ENDPOINT=", script)
        self.assertIn("IEAP-0123456789abcdef", script)
        self.assertIn("printf '%s\\n'", script)
        self.assertIn("sed -n 's/^Endpoint[[:space:]]*: .*:\\([0-9][0-9]*\\)$/\\1/p'", script)
        self.assertNotIn("\\\\([0-9]", script)
        self.assertNotIn("drlink unset remote-service", script)

    def test_server_authority_and_proxy_validation_fail_closed(self):
        command = ENTRY
        with self.assertRaises(ValueError):
            HARNESS.guest_script("192.0.2.10", "server.example.test;touch", 443,
                                 command, None, "https://repo.example.test/",
                                 "ieap-obj-0123456789abcdef", "ieap-rs-0123456789abcdef",
                                 "IEAP-0123456789abcdef")
        with self.assertRaises(ValueError):
            HARNESS.guest_script("192.0.2.10", "server.example.test", 443,
                                 command, "https://proxy.example.test:8080",
                                 "https://repo.example.test/", "ieap-obj-0123456789abcdef",
                                 "ieap-rs-0123456789abcdef", "IEAP-0123456789abcdef")

    def test_bootstrap_file_rejects_additional_shell_lines(self):
        with self.assertRaisesRegex(ValueError, "expected Zero-Touch command"):
            HARNESS.guest_script(
                "192.0.2.10", "server.example.test", 443,
                ENTRY + "\n"
                "touch /tmp/unexpected",
                None, "https://repo.example.test/",
                "ieap-obj-0123456789abcdef", "ieap-rs-0123456789abcdef",
                "IEAP-0123456789abcdef")

    def test_remote_service_probe_is_real_and_run_owned(self):
        setup = HARNESS.server_service_object_script("ieap-obj-0123456789abcdef")
        probe = HARNESS.server_probe_script(40123, "IEAP-0123456789abcdef")
        cleanup = HARNESS.agent_service_cleanup_script("ieap-rs-0123456789abcdef")
        server_cleanup = HARNESS.server_service_cleanup_script("ieap-obj-0123456789abcdef")
        self.assertIn("drlink set service-object ieap-obj-0123456789abcdef type tcp port 18080", setup)
        self.assertIn("curl --connect-timeout 5", probe)
        self.assertIn("http://127.0.0.1:40123/", probe)
        self.assertIn("grep -Fq IEAP-0123456789abcdef", probe)
        self.assertIn("drlink unset remote-service ieap-rs-0123456789abcdef", cleanup)
        self.assertIn("SERVICE_OBJECT_CLEANUP_FAILED", server_cleanup)
        with self.assertRaises(ValueError):
            HARNESS.server_probe_script(0, "IEAP-0123456789abcdef")

    def test_customer_proxy_variant_blocks_direct_server_and_forces_scoped_proxy(self):
        script = HARNESS.guest_script(
            "192.0.2.10", "server.example.test", 443,
            ENTRY,
            "http://221.139.249.108:6104", "https://repo.example.test/packages/",
            "ieap-obj-0123456789abcdef", "ieap-rs-0123456789abcdef",
            "IEAP-0123456789abcdef")
        firewall = script.split("nft add rule inet drlink_ieap output ct state", 1)[1].split(
            "nft add rule inet drlink_ieap output counter drop", 1)[0]
        self.assertIn("ip daddr 221.139.249.108 tcp dport 6104 accept", firewall)
        self.assertNotIn("ip daddr 192.0.2.10 tcp dport 443 accept", firewall)
        self.assertIn("export DRLINK_CUSTOMER_PROXY=", script)
        self.assertIn("https_proxy=", script)
        self.assertIn("--noproxy '*'", script)
        cleanup = HARNESS.agent_service_cleanup_script("ieap-rs-0123456789abcdef")
        server_cleanup = HARNESS.server_service_cleanup_script("ieap-obj-0123456789abcdef")
        for generated in (script, cleanup, server_cleanup):
            checked = subprocess.run(["bash", "-n"], input=generated, text=True,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()

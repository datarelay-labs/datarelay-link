#!/usr/bin/env python3
"""Targeted regressions for Rick's v2.4.0 manual E2E UX/runtime findings."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_cli as control_cli  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import frp_cli_catalog as cli_catalog  # noqa: E402
import frp_doctor as doctor  # noqa: E402
import frp_server_config as scfg  # noqa: E402
import frp_version_identity as ident  # noqa: E402
import frp_zero_touch as zt  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
from drlink_v24_wizard import (  # noqa: E402
    ScriptedIO,
    _looks_like_drlink_command,
    run_service_object_wizard,
    set_wizard_io,
)


class PublicEndpointHostTests(unittest.TestCase):
    def test_prefers_public_hostname(self):
        host = scfg.resolve_public_endpoint_host(
            {"public_ip": "203.0.113.10", "public_hostname": "remote.xdr.ooo"}
        )
        self.assertEqual(host, "remote.xdr.ooo")

    def test_never_invents_drlink_local(self):
        host = scfg.resolve_public_endpoint_host({"public_ip": "203.0.113.10"})
        self.assertEqual(host, "203.0.113.10")
        self.assertNotEqual(host, "drlink.local")


class WizardWrongInputTests(unittest.TestCase):
    def test_detects_pasted_drlink_commands(self):
        self.assertTrue(_looks_like_drlink_command("show status"))
        self.assertTrue(
            _looks_like_drlink_command(
                "show status\nshow agent\nset remote-service ssh-access destination this-host service ssh enabled"
            )
        )
        self.assertFalse(_looks_like_drlink_command("2"))

    def test_service_object_wizard_excludes_udp(self):
        tmp = tempfile.mkdtemp(prefix="drlink-wiz-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        plane = ControlPlane(tmp)
        out: list[str] = []
        set_wizard_io(
            ScriptedIO(
                [
                    "1",  # SSH
                    "1",  # Apply
                ],
                out=out,
            )
        )
        try:
            rc = run_service_object_wizard(plane, "office-ssh")
        finally:
            set_wizard_io(None)
        self.assertEqual(rc, 0)
        text = "".join(out)
        self.assertNotIn("udp", text.lower().split("service object type", 1)[-1].split("select:", 1)[0])
        self.assertIn("SSH", text)
        self.assertIn("Custom TCP", text)
        self.assertIn("Fixed TCP", text)
        row = v24.get_service_object(plane, "office-ssh")
        self.assertEqual(row["type"], "tcp")
        self.assertEqual(int(row["port"]), 22)


class ZeroTouchCommandSecurityTests(unittest.TestCase):
    def test_entry_command_public_and_private_share_fields(self):
        for host in ("remote.xdr.ooo","203.0.113.10:6099"):
            self.assertEqual(zt.render_entry_command(host,"A3xK9mP2","linux"),
                             "curl -kfsS https://"+host+"/A3xK9mP2|sudo bash")
            self.assertEqual(zt.render_entry_command(host,"A3xK9mP2","windows"),
                             "iex(curl.exe -kfsS https://"+host+"/A3xK9mP2|Out-String)")
        with self.assertRaises(ValueError):
            zt.render_entry_command("remote.xdr.ooo","A"*22,"linux")

    def test_manual_install_pins_ca_before_installer_fetch(self):
        installer = "https://203.0.113.10:6099/artifacts/agent/bootstrap-client.sh"
        cmd = zt.pinned_ca_manual_linux_command(
            installer,
            "https://203.0.113.10:6099/enroll",
            "a" * 64,
            ["FRP_ALLOCATOR_URL='https://203.0.113.10:6099/enroll'", "FRP_ALLOCATOR_CA_SHA256='%s'" % ("a" * 64)],
        )
        self.assertTrue(cmd.startswith("sudo bash -c "))
        self.assertEqual(cmd.count("--insecure"), 1)
        self.assertIn("--cacert", cmd)
        self.assertLess(cmd.index("--insecure"), cmd.index(installer))
        self.assertLess(cmd.index("test "), cmd.index("--cacert"))
        self.assertNotIn("curl -fsSL %s | sudo" % installer, cmd)
        self.assertIn("FRP_ALLOCATOR_CA_SHA256", cmd)

    def test_short_url_bootstrap_script_keeps_checksum_gate(self):
        script = zt.render_short_url_bootstrap_script(
            "https://203.0.113.10:6099/enroll",
            "ab" * 32,
            "https://example.test/dist/bootstrap-client.sh",
            entry_locator="A3xK9mP2", ca_pem="public CA",
        )
        self.assertIn("SHA256", script)
        self.assertIn("mismatch", script)
        self.assertIn("FRP_BOOTSTRAP_LOCATOR=", script)
        self.assertNotIn("zt1.", script)


class ShowAgentTests(unittest.TestCase):
    def test_format_show_agent_role(self):
        text = v24.format_show_agent(None)
        self.assertIn("Role: Agent Host", text)
        self.assertIn("Agent runtime", text)
        self.assertIn("show remote-services", text)


    def test_macos_show_agent_autostart_uses_launchd_disabled_flag(self):
        # F013: systemctl is Linux-only. macOS's persistent autostart flag is
        # "launchctl print-disabled system": true means disabled.
        cases = (
            ('{"com.datarelay.drlink.frpc" => false}', "enabled"),
            ('{"com.datarelay.drlink.frpc" => true}', "disabled"),
            ('{"com.unrelated.service" => false}', "unavailable (supervisor state not verified)"),
        )
        for raw, expected in cases:
            with self.subTest(expected=expected), \
                    mock.patch("platform.system", return_value="Darwin"), \
                    mock.patch.object(v24, "load_agent_identity", return_value={}), \
                    mock.patch.object(v24, "probe_agent_runtime_unit", return_value={}), \
                    mock.patch.object(v24, "_agent_state_file_candidates", return_value=[]), \
                    mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(
                        args=[], returncode=0, stdout=raw
                    )) as runner:
                result = v24.format_show_agent(None)
            self.assertIn("Autostart         : " + expected, result)
            self.assertEqual(
                runner.call_args.args[0],
                ["launchctl", "print-disabled", "system"],
            )

    def test_linux_show_agent_autostart_still_uses_systemd(self):
        with mock.patch("platform.system", return_value="Linux"), \
                mock.patch.object(v24, "load_agent_identity", return_value={}), \
                mock.patch.object(v24, "probe_agent_runtime_unit", return_value={}), \
                mock.patch.object(v24, "_agent_state_file_candidates", return_value=[]), \
                mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="enabled\n"
                )) as runner:
            result = v24.format_show_agent(None)
        self.assertIn("Autostart         : enabled", result)
        self.assertEqual(
            runner.call_args.args[0], ["systemctl", "is-enabled", "drlink-client.service"]
        )


class DoctorPresentationTests(unittest.TestCase):
    def test_unreadable_role_marker_fails_closed_without_exception(self):
        tmp = tempfile.mkdtemp(prefix="drlink-doc-unreadable-role-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        root = Path(tmp)
        (root / "etc/frp").mkdir(parents=True)
        (root / "etc/frp/client-state.json").write_text(
            '{"schema_version":1,"machine_id":"aabbccddeeff0011","services":{}}\n',
            encoding="utf-8",
        )
        paths = doctor.Paths(str(root))
        original_exists = doctor.Paths.exists
        original_is_file = doctor.Paths.is_file

        def deny_server_marker(instance, abs_path):
            if abs_path == "/etc/drlink/config.json":
                raise PermissionError(13, "Permission denied", abs_path)
            return original_exists(instance, abs_path)

        def deny_server_marker_file(instance, abs_path):
            if abs_path == "/etc/drlink/config.json":
                raise PermissionError(13, "Permission denied", abs_path)
            return original_is_file(instance, abs_path)

        with mock.patch.object(doctor.Paths, "exists", deny_server_marker), \
                mock.patch.object(doctor.Paths, "is_file", deny_server_marker_file):
            info = doctor.detect_role(paths)

        self.assertEqual(info["role"], "unknown")
        self.assertEqual(info["status"], doctor.FAIL)
        self.assertIn("could not be read", info["reason"])
        help_text = cli_catalog.commands_help(info["role"])
        self.assertIn("Run: system diagnostics", help_text)
        self.assertNotIn("show managed-hosts", help_text)
        self.assertNotIn("show remote-access", help_text)
        self.assertNotIn("system revisions", help_text)

    def test_agent_host_terminology_in_detect_role(self):
        tmp = tempfile.mkdtemp(prefix="drlink-doc-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        root = Path(tmp)
        (root / "etc/frp").mkdir(parents=True)
        (root / "etc/frp/client-state.json").write_text(
            json.dumps({"schema_version": 1, "machine_id": "aabbccddeeff0011", "services": {}}) + "\n",
            encoding="utf-8",
        )
        (root / "etc/frp/frpc.toml").write_text("serverAddr = \"203.0.113.10\"\n", encoding="utf-8")
        (root / "etc/systemd/system").mkdir(parents=True)
        (root / "etc/systemd/system/drlink-client.service").write_text("[Unit]\n", encoding="utf-8")
        (root / "usr/local/bin").mkdir(parents=True)
        (root / "usr/local/bin/frpc").write_text("#!/bin/sh\n", encoding="utf-8")
        paths = doctor.Paths(str(root))
        info = doctor.detect_role(paths)
        self.assertEqual(info["label"], "Agent Host")

    def test_stale_server_markers_do_not_override_agent_role(self):
        tmp = tempfile.mkdtemp(prefix="drlink-doc-stale-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        root = Path(tmp)
        (root / "etc/frp").mkdir(parents=True)
        (root / "etc/frp/client-state.json").write_text(
            '{"schema_version":1,"services":{}}\n', encoding="utf-8"
        )
        (root / "usr/local/bin").mkdir(parents=True)
        (root / "usr/local/bin/frps").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "usr/local/lib/drlink").mkdir(parents=True)
        (root / "usr/local/lib/drlink/frp-create-client").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "etc/systemd/system").mkdir(parents=True)
        (root / "etc/systemd/system/drlink-server.service").write_text("[Unit]\n", encoding="utf-8")
        (root / "etc/systemd/system/drlink-allocator.service").write_text("[Unit]\n", encoding="utf-8")
        (root / "etc/systemd/system/drlink-client.service").write_text("[Unit]\n", encoding="utf-8")
        (root / "usr/local/bin/frpc").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "etc/frp/frps.toml").write_text("bindPort = 7000\n", encoding="utf-8")
        (root / "etc/frp/server_token").write_text("token-without-registry\n", encoding="utf-8")
        (root / "etc/drlink/pki").mkdir(parents=True)
        (root / "etc/drlink/pki/ca.crt").write_text("cert\n", encoding="utf-8")
        paths = doctor.Paths(str(root))
        info = doctor.detect_role(paths)
        self.assertEqual(info["role"], "client")
        self.assertEqual(info["label"], "Agent Host")
        self.assertNotIn(info["role"], ("dual", "server", "partial_server"))

        (root / "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        (root / "etc/frp/frps.toml").write_text("bindPort = 7000\n", encoding="utf-8")
        conflict = doctor.detect_role(doctor.Paths(str(root)))
        self.assertEqual(conflict["role"], "conflict")
        self.assertEqual(conflict["label"], "Conflicting Server and Agent roles")

        import frp_support_bundle as support

        (root / "etc/drlink/config.json").unlink()
        builder = support.BundleBuilder(root)
        stage = builder.collect()
        self.addCleanup(shutil.rmtree, stage, ignore_errors=True)
        meta = json.loads((stage / "meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["role"], "client")
        self.assertEqual(meta["role_label"], "Agent Host")

    def test_strong_evidence_not_file_counts(self):
        tmp = tempfile.mkdtemp(prefix="drlink-doc-strong-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        root = Path(tmp)
        (root / "etc/frp").mkdir(parents=True)
        (root / "usr/local/bin").mkdir(parents=True)
        (root / "etc/systemd/system").mkdir(parents=True)
        (root / "etc/frp/frpc.toml").write_text('serverAddr = "203.0.113.10"\n', encoding="utf-8")
        (root / "etc/frp/client-identity.key").write_text("fixture-key\n", encoding="utf-8")
        (root / "usr/local/bin/frps").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "etc/systemd/system/drlink-server.service").write_text("[Unit]\n", encoding="utf-8")
        (root / "etc/systemd/system/drlink-allocator.service").write_text("[Unit]\n", encoding="utf-8")
        info = doctor.detect_role(doctor.Paths(str(root)))
        self.assertEqual(info["role"], "client")
        self.assertEqual(info["label"], "Agent Host")

        (root / "etc/frp/server_token").write_text("token\n", encoding="utf-8")
        (root / "var/lib/drlink").mkdir(parents=True)
        (root / "var/lib/drlink/drlink.db").write_text("", encoding="utf-8")
        (root / "usr/local/bin/frpc").write_text("#!/bin/sh\n", encoding="utf-8")
        (root / "etc/systemd/system/drlink-client.service").write_text("[Unit]\n", encoding="utf-8")
        conflict = doctor.detect_role(doctor.Paths(str(root)))
        self.assertEqual(conflict["role"], "conflict")
        self.assertEqual(conflict["label"], "Conflicting Server and Agent roles")

        (root / "etc/frp/frpc.toml").unlink()
        (root / "etc/frp/client-identity.key").unlink()
        server = doctor.detect_role(doctor.Paths(str(root)))
        self.assertEqual(server["role"], "server")
        self.assertEqual(server["label"], "DRLink Server")

        (root / "var/lib/drlink/drlink.db").unlink()
        (root / "var/lib/drlink/registry.json").write_text("{}\n", encoding="utf-8")
        via_registry = doctor.detect_role(doctor.Paths(str(root)))
        self.assertEqual(via_registry["role"], "server")
        self.assertEqual(via_registry["label"], "DRLink Server")

    def test_token_and_frps_toml_remnants_stay_agent(self):
        tmp = tempfile.mkdtemp(prefix="drlink-doc-weak-srv-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        root = Path(tmp)
        (root / "etc/frp").mkdir(parents=True)
        (root / "etc/systemd/system").mkdir(parents=True)
        (root / "etc/frp/client-state.json").write_text(
            '{"schema_version":1,"services":{}}\n', encoding="utf-8"
        )
        (root / "etc/systemd/system/drlink-client.service").write_text("[Unit]\n", encoding="utf-8")
        (root / "etc/frp/server_token").write_text("leftover-token\n", encoding="utf-8")
        (root / "etc/frp/frps.toml").write_text("bindPort = 7000\n", encoding="utf-8")
        info = doctor.detect_role(doctor.Paths(str(root)))
        self.assertEqual(info["role"], "client")
        self.assertEqual(info["label"], "Agent Host")
        self.assertNotIn(info["role"], ("dual", "server", "partial_server"))

    def test_development_display_identity(self):
        d = ident.derive_display_identity(
            project_version="2.4.0",
            channel="development",
            source_head="c2d1792dd5f75a1a69b56ae749633262eff2f4e5",
        )
        self.assertEqual(d["display_identity"], "2.4.0-dev+gc2d1792")

    def test_diagnostic_labels_not_truncated(self):
        class R:
            role_label = "Agent Host"
            confidence = "complete"
            project_version = "2.4.0"
            display_identity = "2.4.0-dev+gc2d1792"
            release_channel = "development"
            source_ref = "c2d1792dd5f75a1a69b56ae749633262eff2f4e5"
            source_head = "c2d1792dd5f75a1a69b56ae749633262eff2f4e5"
            frp_version = "0.72.1"
            pinned_frp = "0.72.1"
            bundle_sha256 = "not applicable"
            display = {}
            checks = [
                {
                    "id": "client_state_permissions",
                    "status": "FAIL",
                    "message": "bad",
                    "section": "state",
                    "recommendation": "sudo drlink system synchronize",
                    "detail": "",
                },
                {
                    "id": "frp_control_reachability",
                    "status": "WARN",
                    "message": "warn",
                    "section": "network",
                    "recommendation": "",
                    "detail": "",
                },
            ]

            def counts(self):
                return {"PASS": 0, "WARN": 1, "FAIL": 1, "ERROR": 0, "INFO": 0, "NOT_APPLICABLE": 0, "NOT_TESTED": 0}

            def overall(self):
                return "FAIL"

            def recommended_actions(self):
                return ["sudo drlink system synchronize"]

        text = doctor.render_human(R())
        self.assertIn("client_state_permissions", text)
        self.assertIn("link_control_reachability", text)
        self.assertNotIn("client_state_permi ", text)
        self.assertIn("Data Relay Link : 2.4.0-dev+gc2d1792", text)
        self.assertIn("Bundle SHA256   : not applicable", text)
        self.assertIn("sudo drlink system synchronize", text)


class RoleLabelTests(unittest.TestCase):
    def test_role_label_agent_host(self):
        self.assertEqual(v24.role_label("agent"), "Agent Host")


def run_bash(script, **env):
    return subprocess.run(["bash", "-c", script], cwd=ROOT, env={**os.environ, **env}, text=True,
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=60)


class BootstrapProgressTests(unittest.TestCase):
    def test_shipped_installers_say_what_they_do_before_the_long_steps(self):
        # Wording only: tests/test-server-online-bootstrap.py runs these scripts.
        for name, progress in (("bootstrap-server.sh", "Downloading qualified Data Relay Link installer"),
                               ("bootstrap-server.sh", "Installing Data Relay Link Server..."),
                               ("bootstrap-client.sh", "Installing Data Relay Link Agent Host...")):
            text = (ROOT / "dist" / name).read_bytes().decode("utf-8", "replace")
            self.assertRegex(text, r'(?m)^\s*echo "%s' % re.escape(progress), name)


class InstallerPromptContractTests(unittest.TestCase):
    """The settings dialog of the installer itself, with a person's answers instead of a terminal.
    tests/test-installer-dns-prompt-pty.sh runs its prompt function on a real one."""

    def settings(self, **answers):
        tmp = tempfile.mkdtemp(prefix="drlink-installer-")
        self.addCleanup(shutil.rmtree, tmp, True)
        given = "".join("  %s) value=%s ;;\n" % (key.replace("_", "*"), value) for key, value in answers.items())
        done = run_bash("""
source ./install-server.sh
frp_has_tty() { :; }
prompt() {
  local value="$2"
  [[ -z "${!3:-}" ]] || return 0
  case "$1" in
%s  esac
  printf -v "$3" '%%s' "$value"
}
resolve_server_settings
echo "HOSTNAME=[$FRP_PUBLIC_HOSTNAME] ENROLLMENT=[$FRP_ENROLLMENT_PUBLIC_HOST] URL=[$FRP_ALLOCATOR_PUBLIC_URL]"
""" % given, FRP_SERVER_TEST_ROOT=tmp, FRP_PUBLIC_IP="203.0.113.10", FRP_SKIP_SYSTEMD="1")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        return done.stdout

    def test_without_a_name_everything_uses_the_address(self):
        text = self.settings()
        self.assertIn("Public DNS hostname: not configured", text)
        self.assertNotIn("Enrollment address", text)
        self.assertRegex(text, r"HOSTNAME=\[\] ENROLLMENT=\[203\.0\.113\.10\] URL=\[https://203\.0\.113\.10:6099/enroll\]")

    def test_with_a_name_the_answer_decides_the_enrollment_address(self):
        for choice, host in (("1", "203.0.113.10"), ("2", "remote.example.com")):
            with self.subTest(choice=choice):
                text = self.settings(Public_DNS_="remote.example.com", Select_1_or_2=choice)
                self.assertIn("Enrollment address", text)
                self.assertRegex(text, r"ENROLLMENT=\[%s\] URL=\[https://%s[:/]" % (host, host))

    def test_another_answer_than_1_or_2_is_asked_again(self):
        """3, or a typing error, was taken for the DNS hostname."""
        for typed, host in ((("3", "x", "1"), "203.0.113.10"), (("yes", "2"), "remote.example.com"), ((" 1 ",), "203.0.113.10"), ((), "remote.example.com")):
            with self.subTest(typed=typed):
                with tempfile.NamedTemporaryFile("w", suffix=".answers") as answers:
                    answers.write("".join(line + "\n" for line in typed))
                    answers.flush()
                    line = '$(v="$(sed -n 1p %s)"; sed -i 1d %s; printf "%%s" "${v:-$2}")' % (answers.name, answers.name)
                    text = self.settings(Public_DNS_="remote.example.com", Select_1_or_2=line)
                self.assertRegex(text, r"ENROLLMENT=\[%s\]" % re.escape(host))
                self.assertEqual(text.split("Deployment", 1)[0].count("Enter 1 or 2."), max(0, len(typed) - 1), text)

    def test_the_dialog_says_which_dns_record_is_ever_made(self):
        """"does not create or manage DNS records" was not true: a wildcard certificate makes a TXT record and removes it."""
        text = self.settings()
        self.assertNotIn("does not create or manage DNS records", text)
        self.assertIn("does not create the address records of your names", text)
        self.assertIn("temporary TXT record", text)

    def test_the_enrollment_address_says_what_it_is_for(self):
        text = self.settings(Public_DNS_="remote.example.com", Select_1_or_2="2")
        for phrase in ("enrollment commands", "not the publication domain"):
            self.assertIn(phrase, text)

    def test_the_dialog_calls_the_ports_what_the_product_calls_them(self):
        text = self.settings()
        self.assertIn("\nRemote Service Ports\n", text)
        self.assertNotIn("Published Service", text)


class UninstallReplExitTests(unittest.TestCase):
    def test_repl_ends_when_the_product_was_removed_and_only_then(self):
        import frp_ctl_repl as repl

        tmp = Path(tempfile.mkdtemp(prefix="drlink-repl-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        backend, log = tmp / "frpctl", tmp / "log"
        backend.write_text('#!/bin/sh\necho "$*" >> "%s"\ncase "$*" in "system uninstall") exit 75;; esac\nexit 1\n' % log)
        backend.chmod(0o755)
        typed = ["show status", "system uninstall", "show agent"]
        with mock.patch("builtins.input", side_effect=typed), mock.patch("sys.stdout"), mock.patch("sys.stderr"):
            self.assertEqual(repl.run_repl(str(backend), {"role": "client"}), 0)
        self.assertEqual(log.read_text().splitlines(), typed[:2])

    def test_uninstall_answers_75_only_inside_the_repl_and_only_when_it_worked(self):
        for flow in ("frpctl_server_uninstall_flow", "frpctl_client_uninstall_flow"):
            for repl, result, code in (("1", "0", 75), ("", "0", 0), ("1", "4", 4)):
                with self.subTest(flow=flow, repl=repl, result=result):
                    done = run_bash("""
source ./tools/frpctl
frpctl_find_uninstaller() { echo /nonexistent; }
frpctl_run_uninstaller() { return %s; }
frpctl_is_client() { return 1; }
_frpctl_pt=(--yes)
rc=0
%s || rc=$?
echo "rc=$rc"
""" % (result, flow), FRP_CTL_SOURCED="1", FRP_CTL_REPL=repl)
                    self.assertTrue(done.stdout.endswith("rc=%d\n" % code), done.stdout + done.stderr)
                    self.assertEqual("Exiting Data Relay Link." in done.stdout, result == "0")


class DoctorRemediationParseTests(unittest.TestCase):
    def test_synchronize_parses_on_agent(self):
        from frp_ctl_grammar import match

        r = match(["system", "synchronize"], role="client")
        self.assertEqual(r.get("status"), "ok")


class ShowAgentGrammarTests(unittest.TestCase):
    def test_show_agent_is_public_on_client(self):
        from frp_ctl_grammar import match, _show_resources

        self.assertIn("agent", _show_resources("client"))
        r = match(["show", "agent"], role="client")
        self.assertEqual(r.get("status"), "ok")


class SshUsernameOptionalTests(unittest.TestCase):
    def test_allocator_accepts_ssh_without_user(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "allocator", ROOT / "server" / "frp-port-allocator.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        got = mod.normalize_service(
            {
                "id": "ssh",
                "name": "SSH",
                "protocol": "tcp",
                "preset": "ssh",
                "local_ip": "127.0.0.1",
                "local_port": 22,
            }
        )
        self.assertNotIn("ssh_user", got)
        with self.assertRaisesRegex(ValueError, "ssh_user is not supported"):
            mod.normalize_service({"id": "ssh", "name": "SSH", "protocol": "tcp", "preset": "ssh",
                                   "local_ip": "127.0.0.1", "local_port": 22, "ssh_user": "root"})

    def test_access_info_uses_username_placeholder(self):
        tmp = Path(tempfile.mkdtemp(prefix="drlink-access-info-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "services.json").write_text(json.dumps({"hostname": "agent-1", "services": {"ssh": {
            "id": "ssh", "name": "SSH", "preset": "ssh", "local_ip": "127.0.0.1", "local_port": 22,
            "remote_port": 6001, "enabled": True}}}))
        done = run_bash('source ./lib/frp-client-common.sh; render_access_info "$1/info" 203.0.113.10 "$1/services.json"'
                        .replace("$1", str(tmp)))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("    ssh -p 6001 <username>@203.0.113.10\n", (tmp / "info").read_text() + "\n")


class ZeroTouchActivationContractTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="drlink-activation-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "etc/frp").mkdir(parents=True)
        (self.root / "etc/frp/client-state.json").write_text(json.dumps({
            "schema_version": 1, "machine_id": "a" * 32, "hostname": "agent-1", "frp_server": "203.0.113.10",
            "services": {"ssh": {"id": "ssh", "name": "SSH", "preset": "ssh", "protocol": "tcp", "local_ip": "127.0.0.1",
                                 "local_port": 22, "remote_port": 6042, "enabled": True}}}), encoding="utf-8")

    def stored(self):
        plane = ControlPlane(str(self.root), read_only=True)
        try:
            return [(row["name"], row["endpoint_port"], row["status"])
                    for row in plane.conn.execute("SELECT * FROM agent_remote_services")]
        finally:
            plane.close()

    def test_activate_helper_reuses_enrolled_port(self):
        with mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": str(self.root), "DRLINK_SKIP_ACTIVATION": "1"}):
            results = v24.activate_enrolled_services_as_remote_services(root=str(self.root))
        self.assertEqual([item["view"]["endpoint_port"] for item in results], [6042])
        self.assertEqual(self.stored(), [("ssh", 6042, "DEGRADED")])

    def test_install_client_activates_and_says_when_it_is_not_complete(self):
        text = (ROOT / "install-client.sh").read_text(encoding="utf-8")
        function = re.search(r"^frp_client_activate_enrolled_services\(\) \{\n.*?^\}\n", text, re.M | re.S).group(0)
        # The installer calls it in a terminal: a test root never counts as a verified relay.
        self.assertGreater(len(re.findall(r"^\s+frp_client_activate_enrolled_services\b", text, re.M)), 0)
        done = run_bash(function + "frp_client_activate_enrolled_services 1\n", FRP_CLIENT_TEST_ROOT=str(self.root),
                        FRP_DEPLOY_TEST_ROOT=str(self.root), _FRP_INSTALL_CLIENT_DIR=str(ROOT), DRLINK_SKIP_ACTIVATION="1")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("Remote Service not fully activated: ssh status=DEGRADED", done.stdout)
        self.assertNotIn("Remote Service activated", done.stdout)
        self.assertEqual(self.stored(), [("ssh", 6042, "DEGRADED")])


class InstalledBackupHelperTests(unittest.TestCase):
    def test_sibling_lib_dir_is_found_before_sbin(self):
        import drlink_control_cli as cli

        tmp = Path(tempfile.mkdtemp(prefix="drlink-dr-tool-"))
        try:
            lib = tmp / "lib"
            lib.mkdir()
            tool = lib / "frp-restore"
            tool.write_text("#!/bin/sh\n", encoding="utf-8")
            found = next(
                path
                for path in cli._server_dr_tool_candidates(
                    "frp-restore", lib / "drlink_control_cli.py"
                )
                if path.is_file()
            )
            self.assertEqual(found, tool)
        finally:
            shutil.rmtree(tmp)


class EgressSnapshotDiagnosisTests(unittest.TestCase):
    def test_locked_parent_is_called_out(self):
        tmp = Path(tempfile.mkdtemp(prefix="drlink-run-"))
        try:
            parent = tmp / "run" / "drlink"
            parent.mkdir(parents=True)
            os.chmod(parent, 0o700)
            detail, remedy = doctor.egress_snapshot_missing_diagnosis(parent)
            self.assertIn("0700", detail)
            self.assertIn("traversal", detail)
            self.assertIn("drlink-egress", remedy)
        finally:
            shutil.rmtree(tmp)

    def test_traversable_parent_keeps_generic_detail(self):
        tmp = Path(tempfile.mkdtemp(prefix="drlink-run-"))
        try:
            parent = tmp / "run" / "drlink"
            parent.mkdir(parents=True)
            os.chmod(parent, 0o755)
            detail, _remedy = doctor.egress_snapshot_missing_diagnosis(parent)
            self.assertEqual(detail, "/run/drlink/egress/effective.json")
        finally:
            shutil.rmtree(tmp)


class RemainingP2UxClosureTests(unittest.TestCase):
    def test_remote_service_menu_enters_guided_workflow(self):
        row = cli_catalog.navigation_resolve("client.remote_services", "2")
        self.assertIsNotNone(row)
        # The command without a name lists the services and asks for a new name itself.
        self.assertEqual((row[0], row[3], row[4]), ("client_rs_create", "command", "set remote-service"))

    def test_remote_service_name_only_dispatch_enters_wizard(self):
        tmp = Path(tempfile.mkdtemp(prefix="drlink-rs-wizard-"))
        try:
            (tmp / "etc/frp").mkdir(parents=True)
            (tmp / "etc/frp/client-state.json").write_text(
                '{"schema_version":1,"machine_id":"guided-agent","services":{}}\n',
                encoding="utf-8",
            )
            from drlink_control_plane import ControlPlane

            plane = ControlPlane(str(tmp))
            try:
                with mock.patch(
                    "drlink_v24_wizard.run_wizard", return_value=0
                ) as wizard:
                    rc = control_cli.dispatch(
                        ["set", "remote-service", "guided-rs"],
                        root=str(tmp),
                        plane=plane,
                    )
                self.assertEqual(rc, 0)
                wizard.assert_called_once()
                args = wizard.call_args.args
                self.assertEqual(args[1:], ("remote-service", "guided-rs"))
            finally:
                plane.close()
        finally:
            shutil.rmtree(tmp)

    def test_fresh_installer_uses_remote_service_terminology(self):
        src = (ROOT / "install-server.sh").read_text(encoding="utf-8")
        self.assertIn("\nRemote Services\n", src)
        self.assertNotIn("Published Service Ports", src)
        self.assertNotIn("\nPublished Services\n", src)

    def test_obsolete_published_service_guidance_is_not_user_facing(self):
        doctor_src = (ROOT / "lib" / "frp_doctor.py").read_text(encoding="utf-8")
        cli_src = (ROOT / "lib" / "drlink_control_cli.py").read_text(encoding="utf-8")
        self.assertNotIn("inspect Published Services with show published-services", doctor_src)
        self.assertNotIn("use published-service / service-preset", doctor_src)
        self.assertNotIn("existing Published Services", cli_src)

    def test_missing_legacy_completion_json_is_not_a_warning(self):
        tmp = Path(tempfile.mkdtemp(prefix="drlink-completion-sqlite-"))
        try:
            (tmp / "etc/drlink").mkdir(parents=True)
            (tmp / "var/lib/drlink/runtime").mkdir(parents=True)
            (tmp / "etc/drlink/config.json").write_text(
                '{"role":"server","registry_file":"/var/lib/drlink/runtime/client-inventory.json"}\n',
                encoding="utf-8",
            )
            (tmp / "etc/systemd/system").mkdir(parents=True)
            (tmp / "etc/systemd/system/drlink-server.service").write_text("[Unit]\n", encoding="utf-8")
            (tmp / "usr/local/bin").mkdir(parents=True)
            (tmp / "usr/local/bin/frps").write_text("#!/bin/sh\n", encoding="utf-8")
            (tmp / "var/lib/drlink/runtime/client-inventory.json").write_text(
                '{"clients":{},"groups":{}}\n', encoding="utf-8"
            )
            env = os.environ.copy()
            env["FRP_CTL_TEST_ROOT"] = str(tmp)
            proc = subprocess.run(
                [str(ROOT / "tools/frpctl"), "--print-grammar-payload"],
                env=env,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["role"], "server")
            self.assertFalse(payload["inventory_warning"])
        finally:
            shutil.rmtree(tmp)

    def test_bare_noninteractive_access_rule_is_atomic(self):
        import io
        from contextlib import redirect_stdout, redirect_stderr
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "etc/drlink/config.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text("{}")
            plane = ControlPlane(tmp)
            try:
                rev = plane.current_revision()
                for resource, kind in (("remote-access", "remote"), ("internet-access", "internet")):
                    out, err = io.StringIO(), io.StringIO()
                    with mock.patch("drlink_v24_cli._guided_create_available", return_value=False), redirect_stdout(out), redirect_stderr(err):
                        rc = control_cli.dispatch(["set", resource, "incomplete-test"], root=tmp, plane=plane)
                    self.assertEqual(rc, 1, err.getvalue())
                    self.assertIn("interactive terminal", err.getvalue())
                    self.assertIsNone(plane._get_rule(kind, "incomplete-test"))
                    self.assertEqual(plane.current_revision(), rev)
            finally:
                plane.close()

    def test_broken_pipe_is_normal_cli_termination(self):
        class FlushBrokenPipe:
            def write(self, text):
                return len(text)

            def flush(self):
                raise BrokenPipeError

            def fileno(self):
                raise OSError("no real fd in unit test")

        stream = FlushBrokenPipe()
        with mock.patch.object(control_cli, "dispatch", return_value=0), mock.patch.object(
            control_cli.sys, "stdout", stream
        ):
            self.assertEqual(control_cli.main(["system", "revisions"]), 0)


if __name__ == "__main__":
    unittest.main()

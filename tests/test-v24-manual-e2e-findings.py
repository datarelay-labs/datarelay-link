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
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests" / "lib"))
import entry_command  # noqa: E402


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
            for platform in ("linux","macos","windows"):
                fields=entry_command.parse(zt.render_entry_command(host,"A3xK9mP2",platform,digest="0"*64))
                self.assertEqual((fields["authority"],fields["locator"],fields["platform"]),(host,"A3xK9mP2",platform))
        with self.assertRaises(ValueError):
            zt.render_entry_command("remote.xdr.ooo","A"*22,"linux",digest="0"*64)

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
        ticket = "bt1." + ("e" * 16) + "." + ("f" * 64)
        script = zt.render_short_url_bootstrap_script(
            "https://203.0.113.10:6099/enroll",
            "ab" * 32,
            ticket,
            "https://example.test/dist/bootstrap-client.sh",
        )
        self.assertIn("SHA256", script)
        self.assertIn("mismatch", script)
        self.assertIn("FRP_BOOTSTRAP_TICKET=", script)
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
            frp_version = "0.71.0"
            pinned_frp = "0.71.0"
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
        self.assertIn("frp_control_reachability", text)
        self.assertNotIn("client_state_permi ", text)
        self.assertIn("Data Relay Link : 2.4.0-dev+gc2d1792", text)
        self.assertIn("Bundle SHA256   : not applicable", text)
        self.assertIn("sudo drlink system synchronize", text)


class RoleLabelTests(unittest.TestCase):
    def test_role_label_agent_host(self):
        self.assertEqual(v24.role_label("agent"), "Agent Host")


class BootstrapProgressTests(unittest.TestCase):
    def test_build_bundles_emits_progress_echo(self):
        src = (ROOT / "scripts" / "build-bundles.py").read_text(encoding="utf-8")
        self.assertIn('Downloading qualified Data Relay Link installer', src)
        self.assertIn('Installing Data Relay Link Server', src)
        self.assertIn('Installing Data Relay Link Agent Host', src)


class InstallerPromptContractTests(unittest.TestCase):
    def test_prompt_uses_readline_dash_e(self):
        src = (ROOT / "install-server.sh").read_text(encoding="utf-8")
        self.assertIn("read -e -r -p", src)
        self.assertIn("Public DNS hostname: not configured", src)
        self.assertIn("Public URL identity", src)


class UninstallReplExitTests(unittest.TestCase):
    def test_repl_exits_on_code_75(self):
        src = (ROOT / "lib" / "frp_ctl_repl.py").read_text(encoding="utf-8")
        self.assertIn("proc.returncode == 75", src)
        ctl = (ROOT / "tools" / "frpctl").read_text(encoding="utf-8")
        self.assertIn("return 75", ctl)
        self.assertIn("Exiting Data Relay Link.", ctl)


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
        text = (ROOT / "server" / "frp-port-allocator.py").read_text(encoding="utf-8")
        self.assertNotIn("if spec['preset'] == 'ssh':", text)
        self.assertIn("if 'ssh_user' in raw:", text)

    def test_access_info_uses_username_placeholder(self):
        src = (ROOT / "lib" / "frp-client-common.sh").read_text(encoding="utf-8")
        self.assertIn("user = '<username>'", src)
        self.assertNotIn("SSH user (required)", src)
        self.assertNotIn("SSH user (required)", src)


class ZeroTouchActivationContractTests(unittest.TestCase):
    def test_install_client_activates_and_reconciles(self):
        src = (ROOT / "install-client.sh").read_text(encoding="utf-8")
        self.assertIn("activate_enrolled_services_as_remote_services", src)
        self.assertIn("Reconcile frpc.toml from the committed client-state", src)
        self.assertIn("Remote Service not fully activated", src)
        self.assertNotIn("The requested remote service is connected.", src)

    def test_activate_helper_reuses_enrolled_port(self):
        src = (ROOT / "lib" / "drlink_v24.py").read_text(encoding="utf-8")
        self.assertIn("def activate_enrolled_services_as_remote_services", src)
        self.assertIn("enrolled_port", src)
        self.assertIn("Prefer the enrolled public port", src)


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


class EnrollmentHostnameContractTests(unittest.TestCase):
    def test_installer_selects_enrollment_identity(self):
        src = (ROOT / "install-server.sh").read_text(encoding="utf-8")
        self.assertIn("FRP_ENROLLMENT_PUBLIC_HOST", src)
        self.assertIn("Public URL identity", src)
        self.assertIn("frp_format_https_url \"$enrollment_host\"", src)


class RemainingP2UxClosureTests(unittest.TestCase):
    def test_remote_service_menu_enters_guided_workflow(self):
        row = cli_catalog.navigation_resolve("client.remote_services", "2")
        self.assertIsNotNone(row)
        self.assertEqual(row[0], "client_rs_create")
        self.assertEqual(row[3], "workflow")
        self.assertEqual(row[4], "create_remote_service")
        shell = (ROOT / "tools" / "frpctl").read_text(encoding="utf-8")
        self.assertIn('create_remote_service)', shell)
        self.assertIn('frpctl_dispatch set remote-service "$id"', shell)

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
        self.assertIn("Remote Service Ports", src)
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

    def test_fixed_tcp_selector_uses_sqlite_service_objects(self):
        tmp = Path(tempfile.mkdtemp(prefix="drlink-fixed-tcp-sqlite-"))
        try:
            (tmp / "etc/drlink").mkdir(parents=True)
            (tmp / "etc/drlink/config.json").write_text(
                '{"role":"server","egress_control_file":"/var/lib/drlink/egress-control.json"}\n',
                encoding="utf-8",
            )
            legacy = tmp / "var/lib/drlink/egress-control.json"
            legacy.parent.mkdir(parents=True, exist_ok=True)
            legacy.write_text(
                '{"tcp_relays":{"legacy":{"name":"legacy-fixed"}}}\n',
                encoding="utf-8",
            )
            plane = ControlPlane(str(tmp))
            try:
                v24.set_service_object(
                    plane, "current-fixed", type="fixed-tcp", port=8443, oneshot=True
                )
            finally:
                plane.close()
            env = os.environ.copy()
            env["FRP_CTL_TEST_ROOT"] = str(tmp)
            script = (
                'export FRP_CTL_SOURCED=1; . "$1"; '
                'frpctl_read(){ printf "1\\n"; }; '
                'frpctl_select_inventory fixed-tcp "Fixed TCP: "'
            )
            proc = subprocess.run(
                ["bash", "-lc", script, "bash", str(ROOT / "tools/frpctl")],
                env=env,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("current-fixed", proc.stdout)
            self.assertNotIn("legacy-fixed", proc.stdout)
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

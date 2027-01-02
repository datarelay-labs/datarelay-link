#!/usr/bin/env python3
from __future__ import annotations

import io
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import ipaddress
import signal
import pty
import select
import sqlite3
import time
import unittest
from unittest.mock import patch
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "lib"
sys.path.insert(0, str(LIB))

from drlink_control_plane import ControlPlane
import product_fixtures  # noqa: E402,F401
import drlink_control_cli as cli
import drlink_v24 as v24
import frp_ctl_grammar as grammar
import frp_cli_catalog as catalog


class CliFeatureScenarioRemediation(unittest.TestCase):
    def test_public_managed_host_menu_empty_cancel_preserves_revision(self):
        revision = self.plane.current_revision()
        master, slave = pty.openpty()
        proc = subprocess.Popen(
            ["bash", str(ROOT / "tools/drlink"), "menu"],
            stdin=slave, stdout=slave, stderr=slave,
            env=dict(os.environ, FRP_CTL_TEST_ROOT=self.tmp, FRP_CTL_BIN_DIR=str(ROOT / "tools")),
        )
        os.close(slave)
        output = bytearray()
        sent_help = False
        sent_cancel = False
        sent_exit = False
        try:
            os.write(master, b"1\n5\n2\n")
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if select.select([master], [], [], 0.2)[0]:
                    try:
                        output.extend(os.read(master, 65536))
                    except OSError:
                        break
                    prompt = b"New Managed Host Group name (? help, 0 or empty cancels):"
                    if prompt in output and not sent_help:
                        # U-013/F-013: ? shows this step's help and stays on the prompt.
                        os.write(master, b"?\n")
                        sent_help = True
                    elif sent_help and not sent_cancel and b"Input help" in output \
                            and output.count(prompt) >= 2:
                        # 0 cancels like an empty line (consistent with the other menus).
                        os.write(master, b"0\n")
                        sent_cancel = True
                    if b"Cancelled." in output and not sent_exit:
                        # 0 is the stable Back key even when domain menu leaves change.
                        os.write(master, b"0\n0\n9\n")
                        sent_exit = True
                if proc.poll() is not None:
                    break
            proc.wait(timeout=max(1, deadline - time.monotonic()))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            os.close(master)
        text = output.decode("utf-8", "replace")
        self.assertTrue(sent_help and sent_cancel and sent_exit, text)
        self.assertIn("Current step: New Managed Host Group name", text)
        self.assertEqual(proc.returncode, 0, text)
        self.assertNotIn("ERROR", text)
        self.assertEqual(self.plane.current_revision(), revision)

    def test_read_only_manage_steps_accept_empty_cancel_without_required_error(self):
        for command in ("set managed-host-group", "show managed-host-group", "system revision"):
            for value in ("", "   "):
                with self.subTest(command=command, value=value):
                    script = '''source "$1"
frpctl_read() { local value; read -r value; printf '%s' "$value"; }
frpctl_dispatch() { printf 'DISPATCH'; printf ' <%s>' "$@"; printf '\\n'; }
frpctl_nav_dispatch_command "$2"
'''
                    proc = subprocess.run(["bash", "-c", script, "regression", str(ROOT / "tools/frpctl"), command],
                                          env=dict(os.environ, FRP_CTL_SOURCED="1"), input=value + "\n",
                                          text=True, capture_output=True)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertIn("Cancelled.", proc.stdout)
                    self.assertNotIn("ERROR", proc.stderr)
                    self.assertNotIn("DISPATCH", proc.stdout)

    def test_required_menu_identifier_still_rejects_empty_input(self):
        script = '''source "$1"
frpctl_read() { printf '   '; }
frpctl_nav_prompt_id 'Name: '
'''
        proc = subprocess.run(["bash", "-c", script, "regression", str(ROOT / "tools/frpctl")],
                              env=dict(os.environ, FRP_CTL_SOURCED="1"), text=True, capture_output=True)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("value is required", proc.stderr)

    def test_fcs_public_help_explains_safe_workflow_prerequisites(self):
        from drlink_v24_bundle import parse_v24_bundle
        rows = {tuple(r["path"]): r for r in catalog.COMMANDS}
        bulk = rows[("set", "enrollment", "bulk")]["detail"]
        for phrase in ("label,note", "10", "24", "management-only"):
            self.assertIn(phrase, bulk)
        for resource in ("network-object", "network-group", "service-object", "service-group"):
            detail = rows[("unset", resource)]["detail"]
            self.assertIn("references", detail)
            self.assertIn("no change", detail)
        retirement = rows[("unset", "managed-host")]["detail"]
        for phrase in ("trust", "inventory", "reservations", "irreversible"):
            self.assertIn(phrase, retirement)
        internet = grammar.help_text(["internet-access"], "server")
        for phrase in ("TCP", "CONNECT", "UDP"):
            self.assertIn(phrase, internet)
        for role in ("server", "client"):
            bundle = grammar.help_text(["configuration"], role)
            self.assertIn("configurationBundle:", bundle)
            self.assertIn("context:", bundle)
            self.assertIn("omitted", bundle)
            example = bundle.split("configurationBundle:\n", 1)[1].split("\n\n", 1)[0]
            parsed = parse_v24_bundle("configurationBundle:\n" + example + "\n")
            self.assertEqual(parsed["context"], "server" if role == "server" else "agent")
        self.assertIn("sourceRevision", grammar.help_text(["configuration"], "server"))
        backup = rows[("system", "backup")]["detail"]
        self.assertIn("private", backup)
        restore_menu = next(r for r in catalog.NAVIGATION_TREE["server.system.backup"] if r[0] == "server_bak_restore")
        self.assertIn("system backup validate", restore_menu[2])
        for action in ("issue", "import", "renew"):
            self.assertIn("no additional confirmation", rows[("system", "certificate", action)]["detail"])
        for path in (("system", "restore"), ("system", "certificate", "issue"),
                     ("system", "certificate", "import"), ("system", "certificate", "renew")):
            self.assertIn("system diagnostics", rows[path]["detail"])
            self.assertNotIn("system diagnostic.", rows[path]["detail"])
        self.assertEqual(grammar.match(["system", "diagnostics"], "server")["status"], "ok")

    def test_policy_explain_help_identifies_named_selectors_and_empty_state_recovery(self):
        for resource in ("remote-access", "internet-access"):
            for focus in (["test", resource], ["test", resource, "source"]):
                with self.subTest(focus=focus):
                    result = grammar.match(focus + ["?"], "server")
                    self.assertEqual(result["action"], "context_help")
                    text = result["message"]
                    self.assertIn("source <SOURCE> destination <DESTINATION> service <SERVICE>", text)
                    for phrase in ("Network Object", "Network Group", "Service Object", "Service Group",
                                   "show network-objects", "show network-groups", "show service-objects",
                                   "show service-groups", "help network-objects", "help service-objects"):
                        self.assertIn(phrase, text)
                    self.assertIn("not literal IP/CIDR", text)
                    self.assertIn("or a literal IP address", text)
                    self.assertIn("Example names must already exist", text)
                    self.assertIn("without changing configuration", text)
        internet_help = grammar.match(["test", "internet-access", "?"], "server")["message"]
        self.assertIn("Managed Host destination is rejected", internet_help)
        self.assertIn("literal destination hostname", internet_help)

    def test_server_root_help_discovers_remote_service_owner_guidance(self):
        for role in ("server", "client"):
            root_help = catalog.root_command_overview(role, detailed=True)
            self.assertEqual(root_help.count("help remote-services"), 1)
        server_help = grammar.help_text(["remote-services"], "server")
        # The operator of the Server works there first; what an Agent administrator can do is named apart from it.
        self.assertLess(server_help.index("  set managed-host <HOST>\n"), server_help.index("On an Agent Host its own administrator"))
        self.assertIn("show managed-host <HOST> remote-services", server_help)

    def test_version_help_describes_checksum_as_optional(self):
        from frp_version_identity import format_show_version
        text = grammar.help_text(["system", "version"], "server")
        self.assertIn("when available", text)
        args = dict(display_identity="2.4.0-dev+g1234567", channel="development",
                    source_head="1" * 40, frp_version="0.72.1", role="DRLink Server")
        self.assertNotIn("Bundle SHA256:", format_show_version(**args))
        self.assertIn("Bundle SHA256: " + "a" * 64,
                      format_show_version(**args, bundle_sha256="a" * 64))

    def test_noncanonical_show_recovery_identifies_replacement_owner(self):
        replacements = {
            "backups": ("system backup", "DRLink Server"),
            "audit": ("system audit", "DRLink Server"),
            "info": ("system info", "Agent Host"),
        }
        for role in ("client", "server"):
            for resource, (command, owner) in replacements.items():
                for tokens in (["show", resource], ["show", resource, "?"],
                               ["help", "show", resource]):
                    with self.subTest(role=role, tokens=tokens):
                        result = grammar.match(tokens, role)
                        self.assertEqual(result["status"], "error", result)
                        self.assertEqual(result["exit_code"], 2)
                        self.assertIn(command, result["message"])
                        self.assertIn(owner, result["message"])
        with tempfile.TemporaryDirectory(prefix="drlink-backup-role-recovery-") as temp:
            config = Path(temp, "etc/frp/client-state.json")
            config.parent.mkdir(parents=True)
            config.write_text('{"services":{}}\n')
            before = {str(p.relative_to(temp)): p.read_bytes()
                      for p in Path(temp).rglob("*") if p.is_file()}
            env = dict(os.environ, FRP_CTL_TEST_ROOT=temp, FRP_DEPLOY_TEST_ROOT=temp)
            for tokens in (["show", "backups"], ["show", "backups", "?"],
                           ["help", "show", "backups"]):
                proc = subprocess.run(["bash", str(ROOT / "tools/drlink"), *tokens],
                                      env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn("DRLink Server", proc.stdout + proc.stderr)
            after = {str(p.relative_to(temp)): p.read_bytes()
                     for p in Path(temp).rglob("*") if p.is_file()}
            self.assertEqual(after, before)

    def test_retired_nested_help_rejects_like_command_without_state_changes(self):
        paths = (["system", "services"], ["system", "services", "list"],
                 ["show", "service-profile"], ["set", "acl"], ["menu", "clients"])
        for role in ("server", "client"):
            for path in paths:
                for tokens in (list(path), list(path) + ["?"], ["help"] + list(path)):
                    with self.subTest(role=role, tokens=tokens):
                        result = grammar.match(tokens, role)
                        self.assertEqual(result["status"], "error", result)
                        self.assertEqual(result["exit_code"], 2)
                self.assertTrue(grammar.help_text(path, role).startswith("Unknown help topic:"))
            with tempfile.TemporaryDirectory(prefix="drlink-retired-nested-help-") as temp:
                root = Path(temp)
                config = root / ("etc/drlink/config.json" if role == "server" else "etc/frp/client-state.json")
                config.parent.mkdir(parents=True)
                config.write_text('{"role":"server"}\n' if role == "server" else '{"services":{}}\n')
                before = config.read_bytes()
                env = dict(os.environ, FRP_CTL_TEST_ROOT=temp, FRP_DEPLOY_TEST_ROOT=temp)
                proc = subprocess.run(["bash", str(ROOT / "tools/drlink"), "help", "system", "services"],
                                      env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn("system synchronize", proc.stdout + proc.stderr)
                self.assertEqual(config.read_bytes(), before)
        self.assertIn("TCP", grammar.help_text(["remote-services"], "client"))
        self.assertIn("Enrollment", grammar.help_text(["set", "enrollment"], "server"))

    def test_new_and_historical_revision_views_use_public_host_nouns_without_history_rewrite(self):
        self.plane.upsert_client("a" * 32, label="client-labelled-host", hostname="client-hostname")
        revision = self.plane.current_revision()
        current = self.plane.revision_record(revision)
        self.assertIn("managed-host", current["command"])
        self.assertEqual(current["summary"], "upsert Managed Host")
        self.plane.conn.execute(
            "UPDATE config_revisions SET command = ?, summary = ? WHERE revision = ?",
            ("upsert client aaaaaaaa", "upsert client/endpoint", revision),
        )
        self.plane.conn.commit()
        historical = self.plane.revision_record(revision)
        for tokens in (["system", "revisions"], ["system", "revision", str(revision)]):
            rc, out, err = self._dispatch(tokens)
            self.assertEqual(rc, 0, err)
            self.assertIn("upsert managed-host aaaaaaaa", out)
            self.assertNotIn("upsert client", out)
        self.assertEqual(self.plane.revision_record(revision), historical)
        self.assertEqual(self.plane.current_revision(), revision)
        self.assertEqual(cli._public_revision_command("set client client-production label"),
                         "set managed-host client-production label")
        self.assertEqual(cli._public_revision_command("set network-object client-ip"),
                         "set network-object client-ip")

    def test_revision_remote_service_nouns_do_not_rewrite_stored_history(self):
        self.plane.upsert_client("b" * 32, label="revision-agent")
        revision = self.plane.current_revision()
        for action in ("set", "unset"):
            with self.subTest(action=action):
                self.plane.conn.execute(
                    "UPDATE config_revisions SET command = ?, summary = ? WHERE revision = ?",
                    (action + " published-service published-service-target",
                     action + " published service", revision),
                )
                self.plane.conn.commit()
                stored = self.plane.revision_record(revision)
                for tokens in (["system", "revisions"], ["system", "revision", str(revision)]):
                    rc, out, err = self._dispatch(tokens)
                    self.assertEqual(rc, 0, err)
                    self.assertIn(action + " remote-service published-service-target", out)
                    self.assertNotIn(action + " published-service ", out)
                    if tokens[1] == "revision":
                        self.assertIn(action + " Remote Service", out)
                        self.assertNotIn(action + " published service", out)
                self.assertEqual(self.plane.revision_record(revision), stored)
                self.assertEqual(self.plane.current_revision(), revision)
        self.assertEqual(cli._public_revision_command("set network-object published-service-target"),
                         "set network-object published-service-target")

    def test_undeclared_options_reject_question_help_like_direct_commands(self):
        paths = (["system", "update"], ["system", "update", "product"],
                 ["system", "update", "engine"], ["show", "status"],
                 ["test", "configuration", "config.yaml"],
                 ["set", "managed-host-group"], ["set", "network-object"],
                 ["set", "enrollment"])
        for role in ("server", "client"):
            for path in paths:
                for option in ("--check-engine", "--dry-run", "--unknown=value", "-z"):
                    tokens = list(path) + [option]
                    for form in (tokens, tokens + ["?"], ["help"] + tokens):
                        with self.subTest(role=role, form=form):
                            result = grammar.match(form, role)
                            self.assertEqual(result.get("status"), "error", result)
                            self.assertEqual(result.get("exit_code"), 2, result)
                            self.assertIn("commands do not use --options", result["message"])
                    self.assertEqual(grammar.completion_candidates(
                        " ".join(tokens) + " ", role, [], {}, []), [])
            for path in (["test", "configuration", "-"],
                         ["system", "diff", "configuration", "-"],
                         ["system", "apply", "configuration", "-"]):
                self.assertEqual(grammar.match(list(path) + ["?"], role)["status"], "ok")
            self.assertEqual(grammar.match(["system", "diagnostics", "--json", "?"], role)["status"], "ok")

    def test_native_update_unknown_option_help_rejects_without_state_changes(self):
        for role in ("server", "client"):
            with tempfile.TemporaryDirectory(prefix="drlink-update-options-") as temp:
                root = Path(temp)
                config = root / ("etc/drlink/config.json" if role == "server" else "etc/frp/client-state.json")
                config.parent.mkdir(parents=True)
                config.write_text('{"role":"server"}\n' if role == "server" else '{"services":{}}\n')
                before = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob('*') if p.is_file()}
                env = dict(os.environ, FRP_CTL_TEST_ROOT=temp, FRP_DEPLOY_TEST_ROOT=temp)
                for path in (["system", "update", "--check-engine"],
                             ["system", "update", "product", "--dry-run"],
                             ["system", "update", "engine", "--unknown=value"]):
                    for form in (path, path + ["?"], ["help"] + path):
                        with self.subTest(role=role, form=form):
                            proc = subprocess.run(["bash", str(ROOT / "tools/drlink")] + form,
                                                  cwd=temp, env=env, capture_output=True, text=True, timeout=30)
                            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                            self.assertIn("commands do not use --options", proc.stdout + proc.stderr)
                self.assertEqual(before, {str(p.relative_to(root)): p.read_bytes() for p in root.rglob('*') if p.is_file()})

    def test_export_nonpublic_options_reject_all_positions_and_surfaces(self):
        for role in ("server", "client"):
            for option in ("--scope", "--redacted", "--format=json", "--unknown", "--output", "-o", "-"):
                for arguments in ([option, "all"], ["config.yaml", option, "all"]):
                    tokens = ["system", "export", "configuration"] + arguments
                    for form in (tokens, tokens + ["?"], ["help"] + tokens):
                        with self.subTest(role=role, form=form):
                            result = grammar.match(form, role)
                            self.assertEqual(result.get("status"), "error", result)
                            self.assertEqual(result.get("exit_code"), 2, result)
                            self.assertIn("system export configuration <FILE>", result["message"])
                            self.assertNotIn("config.yaml all", result["message"])
                    self.assertEqual(grammar.completion_candidates(
                        " ".join(tokens) + " ", role, [], {}, []), [])
            # Export requires a file; stdin '-' belongs to test/diff/apply.
            # An actual dash-named file can use an explicit relative path.
            for filename in ("config.yaml", "./--scope", "./-"):
                self.assertIn(grammar.match(
                    ["system", "export", "configuration", filename, "?"], role).get("status"), ("ok", "help"))

    def test_native_export_option_questions_reject_without_creating_files(self):
        for role in ("server", "client"):
            with tempfile.TemporaryDirectory(prefix="drlink-export-questions-") as temp:
                root = Path(temp)
                config = root / ("etc/drlink/config.json" if role == "server" else "etc/frp/client-state.json")
                config.parent.mkdir(parents=True)
                config.write_text('{"role":"server"}\n' if role == "server" else '{"services":{}}\n')
                before = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob('*') if p.is_file()}
                env = dict(os.environ, FRP_CTL_TEST_ROOT=temp, FRP_DEPLOY_TEST_ROOT=temp)
                for arguments in (["--scope", "all"], ["config.yaml", "--scope", "all"], ["--redacted"], ["-"]):
                    for prefix, suffix in (([], ["?"]), (["help"], [])):
                        tokens = prefix + ["system", "export", "configuration"] + arguments + suffix
                        with self.subTest(role=role, tokens=tokens):
                            proc = subprocess.run(["bash", str(ROOT / "tools/drlink")] + tokens,
                                                  cwd=temp, env=env, capture_output=True, text=True, timeout=30)
                            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                            self.assertIn("system export configuration <FILE>", proc.stdout + proc.stderr)
                self.assertEqual(before, {str(p.relative_to(root)): p.read_bytes() for p in root.rglob('*') if p.is_file()})

    def test_obsolete_update_check_option_rejects_every_prefix_and_surface(self):
        for role in ("server", "client"):
            for target in ([], ["product"], ["engine"], ["check-engine"]):
                for option in ("--check", "--check=true"):
                    tokens = ["system", "update"] + target + [option]
                    for form in (tokens, tokens + ["?"], ["help"] + tokens):
                        with self.subTest(role=role, form=form):
                            result = grammar.match(form, role)
                            self.assertEqual(result.get("status"), "error", result)
                            self.assertEqual(result.get("exit_code"), 2, result)
                            self.assertIn("system update check-engine", result["message"])
                    self.assertEqual(grammar.completion_candidates(
                        " ".join(tokens) + " ", role, [], {}, []), [])

    def test_retired_client_nouns_reject_all_current_action_surfaces(self):
        for role in ("server", "client"):
            for action in ("show", "set", "unset", "test"):
                for noun in ("client", "clients"):
                    tokens = [action, noun]
                    for form in (tokens, tokens + ["?"], ["help"] + tokens):
                        with self.subTest(role=role, form=form):
                            result = grammar.match(form, role)
                            self.assertEqual(result.get("status"), "error", result)
                            self.assertEqual(result.get("exit_code"), 2, result)
                            if role == "server":
                                self.assertIn("managed-host", result["message"])
                            else:
                                self.assertIn("show agent", result["message"])
                                self.assertIn("DRLink Server", result["message"])
                    self.assertEqual(grammar.completion_candidates(
                        " ".join(tokens) + " ", role, [], {}, []), [])

    def test_native_obsolete_questions_are_typed_failures_without_state_changes(self):
        before = list(self.plane.conn.iterdump())
        for role in ("server", "client"):
            with tempfile.TemporaryDirectory(prefix="drlink-obsolete-question-") as temp:
                root = Path(temp)
                config = root / ("etc/drlink/config.json" if role == "server" else "etc/frp/client-state.json")
                config.parent.mkdir(parents=True)
                config.write_text('{"role":"server"}\n' if role == "server" else '{"services":{}}\n')
                before_files = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob('*') if p.is_file()}
                env = dict(os.environ, FRP_CTL_TEST_ROOT=temp, FRP_DEPLOY_TEST_ROOT=temp)
                for tokens in (["system", "update", "--check", "?"],
                               ["system", "update", "check-engine", "--check=true", "?"],
                               ["set", "clients", "?"], ["unset", "clients", "?"],
                               ["test", "client", "?"], ["test", "clients", "?"]):
                    with self.subTest(role=role, tokens=tokens):
                        proc = subprocess.run(["bash", str(ROOT / "tools/drlink")] + tokens,
                                              cwd=temp, env=env, capture_output=True, text=True, timeout=30)
                        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                        self.assertTrue((proc.stdout + proc.stderr).strip())
                self.assertEqual(before_files, {str(p.relative_to(root)): p.read_bytes()
                                              for p in root.rglob('*') if p.is_file()})
        self.assertEqual(list(self.plane.conn.iterdump()), before)

    def test_master_ai_disabled_scenario_preserves_fail_closed_authorization(self):
        text = (ROOT / "docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md").read_text()
        scenario = text.split('# 89.', 1)[1].split('# 90.', 1)[0]
        self.assertIn('Effective Policy : DENY ALL', scenario)
        self.assertNotIn('ALLOW ALL', scenario)
        self.assertIn('still required', scenario)

    def test_master_invariants_and_first_use_distinguish_policy_planes(self):
        text = (ROOT / "docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md").read_text()
        section = text.split('# 104.', 1)[1].split('# 105.', 1)[0]
        for name in ('No Policy', 'Plane stopped', 'Policy Reset'):
            block = next(b for b in section.split('```text')[1:] if b.lstrip().startswith(name)).split('```', 1)[0]
            self.assertIn('DENY ALL on every plane', block)
        self.assertIn('Remote Access Rules bypassed\n→ ALLOW ALL', section)
        first = text.split('# 105.', 1)[1].split('## Objects', 1)[0]
        self.assertIn('Every plane starts at DENY ALL', first)
        self.assertIn('Internet Access and AI Access', first)

    def test_doctor_obsolete_egress_does_not_claim_current_policy_default(self):
        import frp_doctor as doctor
        root = Path(self.tmp)
        legacy = root / 'var/lib/drlink/egress-control.json'
        legacy.parent.mkdir(parents=True, exist_ok=True)
        legacy.write_text('{"schema_version":1,"egress_profiles":{},"tcp_relays":{}}\n')
        for name in ('egress', 'tcp-egress'):
            path = root / ('run/drlink/' + name + '/effective.json')
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('{"healthy":true,"policy_generation":3}\n')
        # SQLite's -shm file is a volatile WAL coordination map. Opening the
        # database read-only may update it; it is not persisted product state.
        # Keep checking the database, WAL and every other fixture file byte for
        # byte so a doctor write or migration still fails this assertion.
        def persistent_files():
            return {
                str(path.relative_to(root)): path.read_bytes()
                for path in root.rglob('*')
                if path.is_file() and not path.name.endswith('-shm')
            }

        before = persistent_files()
        report = doctor.Report()
        doctor.check_egress_control(report, doctor.Paths(self.tmp), {}, {})
        issues = [c for c in report.checks if c['id'] == 'obsolete_state_file']
        self.assertTrue(issues, report.checks)
        for issue in issues:
            self.assertIn('not used', issue['message'])
            self.assertNotIn('default DENY', issue['message'])
            self.assertIn('show internet-access', issue['recommendation'])
            self.assertNotIn('internet-profiles', issue['recommendation'])
        for name in ('EGRESS_UNIT', 'EGRESS_TCP_UNIT', 'EGRESS_EFFECTIVE_CONFIG', 'EGRESS_TCP_EFFECTIVE'):
            self.assertTrue(any(c['id'] == name for c in report.checks), name)
        self.assertEqual(before, persistent_files())

    def test_hidden_export_and_audit_variants_reject_every_public_surface(self):
        variants = [
            ["system", "export", "configuration", "--output", "out.yaml"],
            ["system", "export", "configuration", "--output=out.yaml"],
            ["system", "export", "configuration", "-o", "out.yaml"],
            ["system", "audit", "revision", "999999"],
            ["system", "audit", "entity", "network-object", "absent"],
            ["system", "audit", "object", "absent"],
        ]
        for role in ("server", "client"):
            for tokens in variants:
                for form in (tokens, tokens + ["?"], ["help"] + tokens):
                    with self.subTest(role=role, form=form):
                        result = grammar.match(form, role)
                        self.assertEqual(result.get("status"), "error", result)
                        self.assertEqual(result.get("exit_code"), 2, result)
                        self.assertIn("system", result.get("message", ""))
                self.assertEqual(grammar.completion_candidates(
                    " ".join(tokens) + " ", role, [], {}, []), [])

    def test_native_hidden_variants_fail_without_export_or_silent_success(self):
        root = Path(self.tmp)
        out = root / "export.yaml"
        env = dict(os.environ, FRP_CTL_TEST_ROOT=self.tmp,
                   FRP_DEPLOY_TEST_ROOT=self.tmp)
        before = list(self.plane.conn.iterdump())
        variants = [
            ["system", "export", "configuration", "--output", str(out)],
            ["system", "export", "configuration", "-o", str(out), "?"],
            ["system", "audit", "revision", "999999"],
            ["system", "audit", "entity", "network-object", "absent"],
            ["system", "audit", "object", "absent"],
        ]
        for tokens in variants:
            with self.subTest(tokens=tokens):
                proc = subprocess.run(["bash", str(ROOT / "tools/drlink")] + tokens,
                                      cwd=self.tmp, env=env, capture_output=True,
                                      text=True, timeout=30)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn("system", proc.stdout + proc.stderr)
                self.assertFalse(out.exists())
        self.assertEqual(list(self.plane.conn.iterdump()), before)
        proc = subprocess.run(
            ["bash", str(ROOT / "tools/drlink"), "system", "export", "configuration", str(out)],
            cwd=self.tmp, env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("configurationBundle:", out.read_text())
        self.assertNotIn("apiVersion:", out.read_text())
        proc = subprocess.run(
            ["bash", str(ROOT / "tools/drlink"), "system", "audit", "last", "5"],
            cwd=self.tmp, env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(proc.stdout.strip(), "Canonical empty audit must be explicit")

    def test_export_error_recovery_only_recommends_positional_file(self):
        for args in ([], ["a.yaml", "b.yaml"]):
            with self.subTest(args=args), self.assertRaises(SystemExit) as error:
                cli._configuration_export(self.plane, args)
            self.assertIn("system export configuration <file>", str(error.exception))
            self.assertNotIn("--output", str(error.exception))

    def test_retired_nested_system_variants_never_dispatch(self):
        retired = [
            ["system", "update", "project"],
            ["system", "update", "frp"],
            ["system", "update", "product", "--check"],
            ["system", "update", "engine", "--check"],
            ["system", "revoke", "example-host"],
            ["system", "revoke", "client", "example-host"],
            ["system", "revoke", "enrollment", "example-id"],
            ["system", "uninstall", "--yes"],
            ["system", "audit", "ai-principal", "example-ai"],
        ]
        for role in ("server", "client"):
            for tokens in retired:
                for form in (tokens, tokens + ["?"], ["help"] + tokens):
                    with self.subTest(role=role, form=form):
                        result = grammar.match(form, role)
                        self.assertEqual(result.get("status"), "error", result)
                        self.assertEqual(result.get("exit_code"), 2, result)
                        self.assertIn("system" if tokens[1] != "revoke" else "unset",
                                      result.get("message", ""))
                self.assertEqual(grammar.completion_candidates(
                    " ".join(tokens) + " ", role, [], {}, []), [])
        for role in ("server", "client"):
            self.assertEqual(grammar.match(["system", "update", "product"], role)["action"],
                             "update_project")
            self.assertEqual(grammar.match(["system", "update", "engine"], role)["action"],
                             "update_frp")
            self.assertEqual(grammar.match(["system", "uninstall"], role)["action"],
                             "system_uninstall")
        self.assertEqual(grammar.match(["system", "update", "check-engine"], "server")["status"], "ok")
        self.assertEqual(grammar.match(["system", "update", "check-engine"], "client")["status"], "role")

    def test_public_uninstall_default_no_preserves_local_state(self):
        root = Path(self.tmp)
        uninstaller = root / "usr/local/lib/drlink/uninstall-server.sh"
        uninstaller.parent.mkdir(parents=True)
        marker = root / "uninstaller-called"
        uninstaller.write_text("#!/bin/sh\n: > '" + str(marker) + "'\n")
        config = root / "etc/drlink/config.json"
        before = config.read_bytes()
        master, slave = pty.openpty()
        proc = subprocess.Popen(
            ["bash", str(ROOT / "tools/drlink"), "system", "uninstall"],
            stdin=slave, stdout=slave, stderr=slave,
            env=dict(os.environ, FRP_CTL_TEST_ROOT=self.tmp),
        )
        os.close(slave)
        output = bytearray()
        try:
            os.write(master, b"\n")
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if select.select([master], [], [], 0.2)[0]:
                    try:
                        data = os.read(master, 65536)
                    except OSError:
                        break
                    output.extend(data)
                if proc.poll() is not None:
                    break
            proc.wait(timeout=max(1, deadline - time.monotonic()))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            os.close(master)
        text = output.decode("utf-8", "replace")
        self.assertEqual(proc.returncode, 0, text)
        self.assertIn("Cancelled.", text)
        self.assertFalse(marker.exists())
        self.assertEqual(config.read_bytes(), before)
        no_tty = subprocess.run(
            ["bash", str(ROOT / "tools/drlink"), "system", "uninstall"],
            input="", capture_output=True, text=True, timeout=30,
            env=dict(os.environ, FRP_CTL_TEST_ROOT=self.tmp),
        )
        self.assertNotEqual(no_tty.returncode, 0)
        self.assertIn("drlink show status", no_tty.stderr)
        self.assertFalse(marker.exists())
        self.assertEqual(config.read_bytes(), before)

    def test_public_bulk_enrollment_bounded_tty_can_review_and_cancel(self):
        master, slave = pty.openpty()
        proc = subprocess.Popen(
            ["bash", str(ROOT / "tools/drlink"), "set", "enrollment", "bulk"],
            stdin=slave, stdout=slave, stderr=slave,
            env=dict(os.environ, FRP_CTL_TEST_ROOT=self.tmp, FRP_CTL_BIN_DIR=str(ROOT / "tools")),
        )
        os.close(slave)
        output = bytearray()
        try:
            os.write(master, b"1\n2\nreview-node\n\n1h\nn\n")
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if select.select([master], [], [], 0.2)[0]:
                    try:
                        part = os.read(master, 65536)
                    except OSError:
                        break
                    if not part:
                        break
                    output.extend(part)
                if proc.poll() is not None:
                    break
            proc.wait(timeout=max(1, deadline - time.monotonic()))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            os.close(master)
        text = output.decode("utf-8", "replace")
        self.assertEqual(proc.returncode, 0, text)
        self.assertIn("Count [1-10]", text)
        self.assertIn("Cancelled.", text)
        self.assertNotIn("--count", text)
        self.assertNotIn("frp-enroll-bulk", text)
        self.assertFalse((Path(self.tmp) / "var/lib/drlink/bootstrap").exists())

    def test_public_bulk_invalid_ttl_rejected_before_review(self):
        """Enforce the exact public 24h bound before accepting the operator's review."""
        for ttl, valid in (
            ("25h", False), ("86401", False), ("2d", False),
            # U-013: `0` cancels the current Wizard step (it is not a lifetime value).
            ("0", "cancel"),
            ("24h", True), ("1d", True),
        ):
            with self.subTest(ttl=ttl):
                master, slave = pty.openpty()
                proc = subprocess.Popen(
                    ["bash", str(ROOT / "tools/drlink"), "set", "enrollment", "bulk"],
                    stdin=slave, stdout=slave, stderr=slave,
                    env=dict(os.environ, FRP_CTL_TEST_ROOT=self.tmp,
                             FRP_CTL_BIN_DIR=str(ROOT / "tools")),
                )
                os.close(slave)
                output = bytearray()
                try:
                    command = "1\\n2\\nreview-node\\n\\n" + ttl + "\\n"
                    if valid:
                        command += "n\\n"
                    os.write(master, command.encode().replace(b"\\n", b"\n"))
                    deadline = time.monotonic() + 25
                    while time.monotonic() < deadline:
                        if select.select([master], [], [], 0.2)[0]:
                            try:
                                data = os.read(master, 65536)
                            except OSError:
                                break
                            if not data:
                                break
                            output.extend(data)
                        if proc.poll() is not None:
                            break
                    proc.wait(timeout=max(1, deadline - time.monotonic()))
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                    os.close(master)
                text = output.decode("utf-8", "replace")
                self.assertEqual(proc.returncode, 2 if valid is False else 0, text)
                if valid == "cancel":
                    self.assertIn("Cancelled. No changes were applied.", text)
                    self.assertNotIn("Review", text)
                elif valid:
                    self.assertIn("Review", text)
                    self.assertIn("Cancelled.", text)
                else:
                    self.assertIn("Lifetime must be between 1 second and 24h", text)
                    self.assertNotIn("Review", text)
                self.assertNotIn("frp-enroll-bulk", text)
                self.assertFalse((Path(self.tmp) / "var/lib/drlink/bootstrap").exists())

    def test_public_help_allows_early_pipeline_close_without_traceback(self):
        root = Path(self.tmp)
        (root / "etc/drlink/config.json").unlink()
        state = root / "etc/frp/client-state.json"
        state.parent.mkdir(parents=True)
        state.write_text('{"services":{}}\n')
        env = dict(os.environ, FRP_CTL_TEST_ROOT=self.tmp)
        for _ in range(3):
            proc = subprocess.run(
                ["bash", "-c", 'bash "$1" help commands | head -n 1',
                 "pipeline-regression", str(ROOT / "tools/drlink")],
                env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("BrokenPipeError", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_server_status_handles_early_pipe_close(self):
        env = dict(os.environ, FRP_CTL_TEST_ROOT=self.tmp)
        for n in (1, 16):
            for _ in range(3):
                proc = subprocess.run(
                    ["bash", "-o", "pipefail", "-c",
                     'bash "$1" system status | head -n "$2"', "status-pipeline",
                     str(ROOT / "tools/drlink"), str(n)],
                    env=env, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotIn("BrokenPipeError", proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)

    def test_generated_enrollment_guidance_uses_agent_nouns(self):
        loader = importlib.machinery.SourceFileLoader(
            "enrollment_guidance_regression", str(ROOT / "tools/frp-create-client")
        )
        spec = importlib.util.spec_from_loader(loader.name, loader)
        enrollment = importlib.util.module_from_spec(spec)
        loader.exec_module(enrollment)
        output = io.StringIO()
        with redirect_stdout(output):
            enrollment.print_manual(
                {}, {"id": "example", "secret": "example", "expires_at_iso": "example"},
                600, "203.0.113.10", 443, "https://203.0.113.10/enroll", "0" * 64,
                "https://203.0.113.10/artifacts/agent/bootstrap-client.sh",
            )
            for platform in ("linux","windows"):
                enrollment.print_entry_command("bootstrap.example.test","A3xK9mP2",platform,600,"a"*16)
        rendered = output.getvalue()
        self.assertIn("Agent install:", rendered)
        self.assertIn("Zero-touch Agent command", rendered)
        self.assertIn("iex(curl.exe -kfsS https://bootstrap.example.test/A3xK9mP2|Out-String)", rendered)
        self.assertNotRegex(rendered, r"(?i)\bclient (install|command|after enrollment)")
        errors = io.StringIO()
        with redirect_stderr(errors), self.assertRaises(SystemExit):
            enrollment.require_onboarding_config({})
        self.assertIn("Agent onboarding", errors.getvalue())
        with patch.object(enrollment, "is_interactive_stdin", return_value=True), \
                patch.object(enrollment, "read_prompt", return_value="n") as prompt, \
                redirect_stdout(io.StringIO()):
            self.assertFalse(enrollment.confirm_client_setup())
        prompt.assert_called_once_with("Create this Agent setup? [Y/n]: ")

    def _completion_payload(self, root_key="FRP_CTL_TEST_ROOT"):
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("FRP_", "DRLINK_"))}
        env[root_key] = self.tmp
        result = subprocess.run(
            ["bash", str(ROOT / "tools/frpctl"), "--print-grammar-payload"],
            env=env, text=True, capture_output=True, check=True,
        )
        return json.loads(result.stdout)

    def test_completion_reads_authoritative_agent_names_without_mutation(self):
        root = Path(self.tmp)
        (root / "etc/drlink/config.json").unlink()
        state = root / "etc/frp/client-state.json"
        state.parent.mkdir(parents=True)
        state.write_text('{"services":{"stale-json-service":{}}}\n')
        v24.ensure_v2_schema(self.plane.conn)
        for name, enabled, deleted in (("http", 1, 0), ("disabled-service", 0, 0),
                                       ("pending-delete", 1, 1)):
            self.plane.conn.execute(
                "INSERT INTO agent_remote_services "
                "(name, destination, service_object, enabled, delete_pending, updated_at) "
                "VALUES (?, 'this-host', 'http', ?, ?, 'now')",
                (name, enabled, deleted),
            )
        before = self.plane.current_revision()
        payload = self._completion_payload("FRP_CLIENT_TEST_ROOT")
        self.assertEqual(payload["local_services"], ["disabled-service", "http"])
        self.assertFalse(payload["inventory_warning"])
        self.assertEqual(grammar.completion_candidates(
            "show remote-service h", "client", [], {}, payload["local_services"],
        ), ["http"])
        self.assertEqual(self.plane.current_revision(), before)
        self.assertEqual(self.plane.conn.execute(
            "SELECT count(*) FROM agent_remote_services").fetchone()[0], 3)

    def test_completion_reads_canonical_hosts_and_unambiguous_selectors(self):
        mids = ["12345678a" + "0" * 23, "12345678b" + "0" * 23]
        for mid, label in zip(mids, ("audit-rocky9", "audit-rocky8")):
            self.plane.upsert_client(mid, label=label, hostname="duplicate-hostname")
        before = self.plane.current_revision()
        payload = self._completion_payload()
        self.assertFalse(payload["inventory_warning"])
        self.assertIn("audit-rocky9", payload["names"])
        self.assertIn("audit-rocky8", payload["names"])
        self.assertIn("12345678a", payload["names"])
        self.assertIn("12345678b", payload["names"])
        self.assertNotIn("12345678", payload["names"])
        self.assertNotIn("duplicate-hostname", payload["names"])
        self.assertEqual(grammar.completion_candidates(
            "show managed-host audit-rocky9", "server", payload["names"], {}, [],
        ), ["audit-rocky9"])
        self.assertEqual(self.plane.current_revision(), before)

    def test_completion_empty_database_wins_over_stale_json_inventory(self):
        root = Path(self.tmp)
        state = root / "etc/frp/client-state.json"
        state.parent.mkdir(parents=True)
        state.write_text('{"services":{"stale-service":{}}}\n')
        v24.ensure_v2_schema(self.plane.conn)
        payload = self._completion_payload()
        self.assertEqual(payload["names"], [])
        self.assertEqual(payload["local_services"], [])
        self.assertFalse(payload["inventory_warning"])

    def test_completion_unreadable_database_does_not_use_stale_json(self):
        root = Path(self.tmp)
        state = root / "etc/frp/client-state.json"
        state.parent.mkdir(parents=True)
        state.write_text('{"services":{"stale-service":{}}}\n')
        self.plane.close()
        db = root / "var/lib/drlink/drlink.db"
        db.write_bytes(b"not a SQLite database")
        payload = self._completion_payload()
        self.assertEqual(payload["names"], [])
        self.assertEqual(payload["local_services"], [])
        self.assertEqual(payload["inventory"], {})
        self.assertTrue(payload["inventory_warning"])
        self.assertEqual(db.read_bytes(), b"not a SQLite database")

    def test_completion_does_not_create_a_missing_database(self):
        self.plane.close()
        db = Path(self.tmp) / "var/lib/drlink/drlink.db"
        db.unlink()
        self._completion_payload()
        self.assertFalse(db.exists())

    def test_private_inventory_rpc_is_not_a_public_frontend_root(self):
        env = dict(os.environ, FRP_CTL_TEST_ROOT=self.tmp)
        result = subprocess.run(
            ["bash", str(ROOT / "tools/drlink"), "--print-grammar-payload"],
            env=env, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("help commands", result.stderr)
        self.assertNotIn('"inventory_warning"', result.stdout)
        self.assertIsInstance(self._completion_payload(), dict)

    def test_guided_menu_identifies_each_host_role(self):
        self.assertIn("DRLink Server", catalog.render_guided_menu("server"))
        self.assertIn("Agent Host", catalog.render_guided_menu("client"))
        for role, title in (("server", "DRLink Server"),
                            ("client", "Agent Host")):
            result = subprocess.run(
                ["bash", "-c", 'source "$1"; frpctl_render_nav_menu "$2"',
                 "menu-renderer-test", str(ROOT / "tools/frpctl"), role],
                env=dict(os.environ, FRP_CTL_TEST_ROOT=self.tmp,
                         FRP_CTL_SOURCED="1"),
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Data Relay Link — " + title, result.stdout)

    def test_membership_help_does_not_claim_retirement_confirmation(self):
        tokens = ["unset", "managed-host", "audit-host", "group", "edge"]
        member = catalog.find(tokens)
        self.assertFalse(member["destructive"])
        self.assertEqual(member["risk"], "none")
        self.assertEqual(member["confirmation"], "none")
        text = grammar.context_help(tokens, "server")
        self.assertIn("explicit command", text)
        self.assertNotIn("Confirmation: y_n", text)
        retirement = catalog.find(tokens[:3])
        self.assertTrue(retirement["destructive"])
        self.assertEqual(retirement["risk"], "irreversible")
        self.assertEqual(retirement["confirmation"], "y_n")
        self.assertEqual(grammar.match(tokens, "server")["action"], "remove_group_member")

    def test_policy_selector_consumes_only_first_host(self):
        class Network:
            network_address = ipaddress.ip_address("198.51.100.0")

            def hosts(self):
                yield ipaddress.ip_address("198.51.100.1")
                raise AssertionError("policy tests must not enumerate the network")

        with patch.object(v24.ipaddress, "ip_network", return_value=Network()):
            self.assertEqual(v24._representative_ip_from_value("198.51.100.0/24"), "198.51.100.1")
        for value, expected in (("198.51.100.0/31", "198.51.100.0"),
                                ("198.51.100.1/32", "198.51.100.1"),
                                ("2001:db8::/127", "2001:db8::"),
                                ("2001:db8::1/128", "2001:db8::1")):
            self.assertEqual(v24._representative_ip_from_value(value), expected)

    def test_public_bundle_rejects_legacy_schema_before_any_effect(self):
        path = Path(self.tmp) / "legacy.yaml"
        path.write_text("apiVersion: drlink.datarelay.run/v1alpha1\nkind: ConfigurationBundle\nspec:\n  objects:\n    - name: legacy-input\n      type: Host\n      values: [198.51.100.3]\n")
        before = self.plane.conn.total_changes
        for tokens in (["test", "configuration"], ["system", "diff", "configuration"],
                       ["system", "apply", "configuration"]):
            with self.subTest(tokens=tokens):
                with self.assertRaises(SystemExit) as exc:
                    self._dispatch(tokens + [str(path)])
                self.assertIn("No changes were applied", str(exc.exception))
            self.assertIsNone(self.plane.get_object("legacy-input"))
        self.assertEqual(self.plane.conn.total_changes, before)

    def test_configuration_export_failure_does_not_emit_legacy_file(self):
        path = Path(self.tmp) / "export.yaml"
        with patch("drlink_v24_bundle.export_configuration_v24", side_effect=RuntimeError("export failed")):
            with self.assertRaises(RuntimeError):
                cli._configuration_export(self.plane, [str(path)])
        self.assertFalse(path.exists())

    def test_configuration_export_reports_oserror_without_traceback(self):
        directory = Path(self.tmp) / "export-directory"
        directory.mkdir()
        with self.assertRaises(SystemExit) as error:
            cli._configuration_export(self.plane, [str(directory)])
        self.assertIn(str(directory), str(error.exception))
        self.assertIn("No changes were applied.", str(error.exception))
        self.assertNotIn("[Errno", str(error.exception))

    def test_configuration_export_does_not_replace_existing_path_or_symlink(self):
        target = Path(self.tmp) / "keep.txt"
        target.write_text("keep me")
        link = Path(self.tmp) / "export-link"
        link.symlink_to(target)
        for path in (target, link):
            with self.subTest(path=str(path)), self.assertRaises(SystemExit) as error:
                cli._configuration_export(self.plane, [str(path)])
            self.assertIn(str(path), str(error.exception))
            self.assertIn("No changes were applied.", str(error.exception))
            self.assertEqual(target.read_text(), "keep me")

    def test_public_configuration_preview_keeps_authority_read_only(self):
        path = Path(self.tmp) / "canonical.yaml"
        path.write_text("configurationBundle:\n  context: server\n  networkObjects:\n    - name: preview-only\n      type: ip\n      value: 198.51.100.3\n")
        before = self.plane.current_revision()
        query = ControlPlane(self.tmp, read_only=True)
        try:
            original = query.conn
            for tokens in (["test", "configuration"], ["system", "diff", "configuration"]):
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.dispatch(tokens + [str(path)], root=self.tmp, plane=query), 0)
                self.assertIs(query.conn, original)
                self.assertTrue(query._read_only)
                self.assertIsNone(query.get_object("preview-only"))
                self.assertEqual(query.current_revision(), before)
                self.assertEqual(query.conn.total_changes, 0)
        finally:
            query.close()

    def test_repl_interrupt_terminates_command_group_and_retains_prompt(self):
        import signal
        import frp_ctl_repl as repl
        backend = unittest.mock.Mock(pid=123456, returncode=-signal.SIGTERM)
        backend.wait.side_effect = [KeyboardInterrupt(), -signal.SIGTERM]
        err = io.StringIO()
        with patch.object(repl.subprocess, "Popen", return_value=backend) as launch, \
                patch.object(repl.os, "killpg") as terminate, patch.object(repl, "RECOVERY_SECONDS", .2), \
                patch("builtins.input", side_effect=["show status", "exit"]), \
                patch.object(repl.LineEditor, "bind"), redirect_stderr(err):
            self.assertEqual(repl.run_repl("drlink", {"role": "server"}), 0)
        self.assertTrue(launch.call_args.kwargs["start_new_session"])
        # Interrupted first; ended by force only when it had time to clean up.
        sent = [call.args for call in terminate.call_args_list]
        self.assertEqual((sent[0], sent[-1]), ((backend.pid, signal.SIGINT), (backend.pid, signal.SIGKILL)))
        self.assertEqual(set(sent[1:-1]), {(backend.pid, 0)})
        self.assertIn("Command interrupted", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        self.assertNotIn("No changes were applied", err.getvalue())

    def test_repl_interrupt_stops_real_backend_and_stubborn_descendant(self):
        backend = Path(self.tmp) / "blocking_backend.py"
        pids = Path(self.tmp) / "command_pids.json"
        backend.write_text('''import json, os, signal, sys, time
signal.signal(signal.SIGINT, signal.SIG_DFL)
ready_read, ready_write = os.pipe()
child = os.fork()
if child == 0:
    os.close(ready_read)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    os.write(ready_write, b"1")
    os.close(ready_write)
    while True:
        time.sleep(1)
os.close(ready_write)
assert os.read(ready_read, 1) == b"1"
os.close(ready_read)
with open(sys.argv[1] + ".tmp", "w") as f:
    json.dump([os.getpid(), child], f)
os.replace(sys.argv[1] + ".tmp", sys.argv[1])
while True:
    time.sleep(1)
''')
        runner = "import sys,os,signal;signal.signal(signal.SIGINT,signal.default_int_handler);sys.path.insert(0,sys.argv[1]);from frp_ctl_repl import _run_backend;assert _run_backend([sys.executable,sys.argv[2],sys.argv[3]],os.environ.copy()) is None;print('PROMPT_RECOVERED')"
        proc = subprocess.Popen([sys.executable, "-c", runner, str(LIB), str(backend), str(pids)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        owned = []
        try:
            deadline = time.monotonic() + 5
            while not pids.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(pids.exists(), "test backend did not start")
            owned = json.loads(pids.read_text())
            # The descendant ignores it; the second one ends every process of the command.
            proc.send_signal(signal.SIGINT)
            time.sleep(.5)
            self.assertIsNone(proc.poll())
            proc.send_signal(signal.SIGINT)
            out, err = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 0, err)
            self.assertIn("PROMPT_RECOVERED", out)
            self.assertIn("Command interrupted", err)
            self.assertNotIn("Traceback", err)
            def active(pid):
                status = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)],
                                        text=True, capture_output=True)
                return status.returncode == 0 and bool(status.stdout.strip()) and not status.stdout.strip().startswith("Z")
            for pid in owned:
                deadline = time.monotonic() + 2
                while active(pid) and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertFalse(active(pid), "command descendant survived")
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            if owned:
                try:
                    os.killpg(owned[0], signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_doctor_checks_endpoint_against_its_own_pool(self):
        import frp_doctor as doctor
        cfg = {"port_start": 6000, "port_end": 6098}
        def registry(*services):
            return {"schema_version": 2, "clients": {"a" * 32: {
                "hostname": "agent", "services": {str(i): s for i, s in enumerate(services)}}}}
        fixed = {"remote_port": 6200, "pool_class": "fixed-tcp"}
        normal = {"remote_port": 6000, "pool_class": "normal"}
        self.assertEqual(doctor.validate_registry(registry(fixed, normal), cfg)[0], doctor.PASS)
        self.assertEqual(doctor.validate_registry(registry({**normal, "remote_port": 6200}), cfg)[0], doctor.WARN)
        self.assertEqual(doctor.validate_registry(registry({**fixed, "remote_port": 6000}), cfg)[0], doctor.WARN)
        cfg.update(tcp_relay_port_start=6300, tcp_relay_port_end=6399)
        self.assertEqual(doctor.validate_registry(registry(fixed), cfg)[0], doctor.WARN)
        self.assertEqual(doctor.validate_registry(registry({**fixed, "remote_port": 6300}), cfg)[0], doctor.PASS)
        self.assertEqual(doctor.validate_registry(registry(fixed, fixed), cfg)[0], doctor.FAIL)

    def test_update_leaves_disclose_outage_without_extra_confirmation(self):
        rows = {tuple(r["path"]): r for r in json.loads((LIB / "frp_cli_final_commands.json").read_text())}
        for target in ("product", "engine"):
            row = rows[("system", "update", target)]
            self.assertTrue(row["destructive"])
            self.assertEqual(row["risk"], "outage")
            self.assertEqual(row["confirmation"], "none")
            self.assertIn("restart", row["detail"])

    def test_remote_service_menu_leads_to_commands_that_choose_and_ask(self):
        rows = {r[0]: r[3:] for r in catalog.NAVIGATION_TREE["client.remote_services"]}
        self.assertEqual(rows["client_rs_create"], ("command", "set remote-service"))
        self.assertEqual(rows["client_rs_delete"], ("command", "unset remote-service"))

    def test_managed_host_selector_help_uses_current_noun(self):
        hosts = [{"id": "abcd1234", "label": "agent", "hostname": "agent"}]
        for text in (grammar.context_help(["unset", "managed-host"], "server", names=["abcd1234"], clients=hosts),
                     grammar.format_tab_candidates("unset managed-host ", ["abcd1234"], "server", clients=hosts)):
            self.assertIn("HOST ID", text)
            self.assertNotIn("CLIENT ID", text)

    def test_manage_host_menu_inspects_selected_host_without_mutating_on_back(self):
        import contextlib, io as streams
        import drlink_v24_wizard as wizard
        from drlink_server_setup import run_managed_host_wizard
        item = next(r for r in catalog.NAVIGATION_TREE["server.hosts"] if r[0] == "server_hosts_manage")
        self.assertEqual(item[3:], ("command", "set managed-host"))
        self.plane.upsert_client("f" * 32, label="audit-agent", hostname="audit-agent", connected=True)
        before, script = self.plane.current_revision(), wizard.ScriptedIO(["audit-agent", "8", "10"])
        out = streams.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(run_managed_host_wizard(self.plane, None, script), 0)
        self.assertIn("Managed Host: audit-agent", "".join(script.out))
        self.assertIn("AI Access:", out.getvalue())
        self.assertEqual(self.plane.current_revision(), before)

    def test_agent_outage_leaves_disclose_effect_and_invocation_approval(self):
        paths = [("system", "pause"), ("system", "restart"), ("system", "autostart", "disable"),
                 ("system", "synchronize"), ("set", "remote-service")]
        rows = {tuple(r["path"]): r for r in catalog.COMMANDS}
        for path in paths:
            with self.subTest(path=path):
                row = rows[path]
                self.assertTrue(row["destructive"])
                self.assertEqual(row["risk"], "outage")
                self.assertEqual(row["confirmation"], "none")
                self.assertIn("explicit", row["detail"].lower())
        self.assertFalse(rows[("system", "autostart")]["destructive"])
        self.assertEqual(rows[("system", "autostart")]["risk"], "none")

    def test_managed_services_global_port_inventory(self):
        v24.ensure_v2_schema(self.plane.conn)
        (Path(self.tmp) / "etc/drlink/config.json").write_text(json.dumps({"role":"server", "public_ip":"203.0.113.10", "public_hostname":"relay.example.test"}))
        before = self.plane.current_revision()
        rc, out, err = self._dispatch(["show", "managed-services"])
        self.assertEqual(rc, 0, err)
        self.assertIn("No Managed Services", out)
        self.assertEqual(self.plane.current_revision(), before)
        self.plane.upsert_client("a" * 32, label="First Host", hostname="first")
        self.plane.upsert_client("b" * 32, label="Second Host", hostname="second")
        for cid, name, port, target, local, enabled in [
            ("a"*32, "HTTPS", 6003, "10.0.0.8", 443, True),
            ("b"*32, "SSH", 6001, "127.0.0.1", 22, False),
            ("a"*32, "Released", 6002, "127.0.0.1", 80, True),
        ]:
            self.plane.set_published_service(cid, name, target_mode="routed", target_host=target, target_port=local, public_port=port, enabled=enabled)
        self.plane.conn.execute("UPDATE published_services SET released=1 WHERE name='Released'")
        self.plane.conn.commit()
        before = self.plane.current_revision()
        rc, out, err = self._dispatch(["show", "managed-services"])
        self.assertEqual(rc, 0, err)
        self.assertIn("First Host", out)
        self.assertIn("Second Host", out)
        self.assertIn("10.0.0.8:443", out)
        self.assertIn("127.0.0.1:22", out)
        self.assertIn("DISABLED", out)
        self.assertIn("DEGRADED", out)
        self.assertIn("ssh -p 6001 <username>@relay.example.test", out)
        self.assertIn("https://relay.example.test:6003", out)
        self.assertNotIn("Released", out)
        self.assertLess(out.index("ssh -p 6001"), out.index(":6003"))
        self.assertEqual(self.plane.current_revision(), before)
        self.assertEqual(grammar.match(["show", "managed-services"], "server")["status"], "ok")
        self.assertNotEqual(grammar.match(["show", "managed-services"], "client")["status"], "ok")
        self.assertNotEqual(grammar.match(["show", "managed-services", "extra"], "server")["status"], "ok")
        self.assertIn("managed-services", grammar.completion_candidates("show managed-s", "server", [], [], []))
        self.assertNotIn("managed-services", grammar.completion_candidates("show managed-s", "client", [], [], []))
        self.assertIn("show managed-services", grammar.help_text(["managed-services"], "server"))
        # Invoke the public shell entrypoint against the same isolated DB.
        result = subprocess.run(["bash", str(ROOT / "tools/drlink"), "show", "managed-services"], env=dict(os.environ, FRP_CTL_TEST_ROOT=self.tmp, FRP_CTL_BIN_DIR=str(ROOT / "tools")), text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ssh -p 6001 <username>@relay.example.test", result.stdout)
        self.assertIn("10.0.0.8:443", result.stdout)
        self.assertEqual(self.plane.current_revision(), before)

    def test_managed_service_connection_format_is_display_only(self):
        import drlink_v24_cli as views
        protocol = views._connection_protocol
        display = views._connection_display
        self.assertEqual(display("remote.isoc.ooo", 6000, protocol(object_name="ssh", object_type="tcp", application="tcp", target_port=22)),
                         "ssh -p 6000 <username>@remote.isoc.ooo")
        self.assertEqual(display("remote.isoc.ooo", 6001, protocol(object_type="tcp", application="http", target_port=8080)),
                         "http://remote.isoc.ooo:6001")
        self.assertEqual(display("remote.isoc.ooo", 6002, protocol(object_type="tcp", target_port=443)),
                         "https://remote.isoc.ooo:6002")
        self.assertEqual(display("remote.isoc.ooo", 6004, protocol(object_name="rdp", object_type="tcp", application="tcp", target_port=3389)),
                         "mstsc /v:remote.isoc.ooo:6004")
        self.assertEqual(display("remote.isoc.ooo", 6005, protocol(object_name="custom", object_type="tcp", application="tcp", target_port=443)),
                         "remote.isoc.ooo:6005")
        self.assertIsNone(protocol(object_type="udp", target_port=443))
        self.assertEqual(display("2001:db8::1", 6002, "https"), "https://[2001:db8::1]:6002")
        self.assertEqual(display("remote.isoc.ooo", 6002, "https", pending=True), "Pending allocation")
        self.assertEqual(display("bad.example.com;command", 6000, "ssh"), "-")
        self.assertEqual(views._fqdn_connection_display("xyz.remote.isoc.ooo",
            {"application":"http", "public_scheme":"https"}), "https://xyz.remote.isoc.ooo")
        self.assertEqual(views._fqdn_connection_display("xyz.remote.isoc.ooo",
            {"application":"https", "public_scheme":"http"}), "http://xyz.remote.isoc.ooo")
        self.assertEqual(views._fqdn_connection_display("xyz.remote.isoc.ooo", "invalid"), "-")

    def test_managed_host_remote_services_empty_state_names_agent_next_action(self):
        v24.ensure_v2_schema(self.plane.conn)
        self.plane.upsert_client("c" * 32, label="empty-agent", hostname="empty-agent")
        before = self.plane.current_revision()
        rc, out, err = self._dispatch(["show", "managed-host", "empty-agent", "remote-services"])
        self.assertEqual(rc, 0, err)
        self.assertIn("No Remote Services", out)
        self.assertIn("Agent Host", out)
        self.assertIn("show remote-services", out)
        self.assertEqual(self.plane.current_revision(), before)

    def test_calculated_policy_and_referenced_edit_confirmation_is_discoverable(self):
        rows = {tuple(r["path"]): r for r in catalog.COMMANDS}
        for res in ("remote-access", "internet-access", "ai-access", "network-object", "network-group",
                    "service-object", "service-group", "permission-object", "permission-group"):
            with self.subTest(resource=res):
                row = rows[("set", res)]
                self.assertTrue(row["destructive"])
                self.assertEqual(row["risk"], "security_change")
                self.assertEqual(row["confirmation"], "conditional_y_n")
                self.assertIn("calculated", row["detail"].lower())

    def test_agent_obsolete_client_error_names_server_owner(self):
        result = grammar.match(["client", "?"], "client")
        self.assertEqual(result["status"], "error")
        self.assertIn("DRLink Server", result["message"])

    def test_generated_enrollment_and_partial_role_use_agent_host_nouns(self):
        proc = subprocess.run(["bash", "-c", 'source "$1"; frp_ux_intro; frp_ux_enrollment_help',
                               "regression", str(LIB / "frp-client-common.sh")], text=True, capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Agent Host", proc.stdout)
        self.assertNotIn("this client", proc.stdout)
        import frp_doctor as doctor
        self.assertIn("Managed Hosts", doctor.validate_registry({"schema_version": 2, "clients": {}})[1])
        partial = Path(self.tmp) / "partial-agent"
        (partial / "etc/frp").mkdir(parents=True)
        (partial / "etc/frp/client-state.json").write_text("{}")
        self.assertIn("Agent Host", doctor.detect_role(doctor.Paths(str(partial)))["label"])
        switch = (ROOT / "install-server.sh").read_text().split("frp_confirm_mode_switch() {", 1)[1].split("\n}", 1)[0]
        self.assertNotIn("client apply", switch)
        self.assertIn("DEPLOYMENT_MODES.md", switch)

    def test_installed_endpoint_fallback_reads_live_default_root(self):
        import frp_server_config as server_config
        import drlink_v24_cli as public_cli
        config = Path(self.tmp) / "etc/drlink/config.json"
        config.write_text(json.dumps({"public_ip": "203.0.113.10"}))
        def fixture_root(value):
            return Path(self.tmp) if str(value) == "/" else Path(value)
        with patch.object(server_config, "Path", side_effect=fixture_root), \
                patch.dict(os.environ, {"DRLINK_HOST": ""}):
            self.assertEqual(server_config.resolve_public_endpoint_host(root=None), "203.0.113.10")
            self.assertEqual(public_cli._public_endpoint_host(unittest.mock.Mock(root=None)), "203.0.113.10")
            config.write_text(json.dumps({"public_ip": "203.0.113.10", "public_hostname": "relay.example.test"}))
            self.assertEqual(server_config.resolve_public_endpoint_host(root=None), "relay.example.test")

    def test_partial_agent_doctor_enrollment_recovery_names_server_owner(self):
        partial = Path(self.tmp) / "partial-agent"
        (partial / "etc/frp").mkdir(parents=True)
        (partial / "etc/frp/client-state.json").write_text('{"schema_version": 1, "services": {}}')
        (partial / "etc/frp/client-identity.key").write_text("disposable-test-identity\n")
        env = dict(os.environ, FRP_CTL_TEST_ROOT=str(partial), FRP_CLIENT_TEST_ROOT=str(partial),
                   FRP_DEPLOY_TEST_ROOT=str(partial), FRP_SKIP_SYSTEMD="1", FRP_DOCTOR_SKIP_NETWORK="1")
        proc = subprocess.run([str(ROOT / "tools/drlink"), "system", "diagnostics", "--json"],
                              env=env, text=True, capture_output=True)
        self.assertNotEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        check = next(c for c in data["checks"] if c["id"] == "client_identity")
        self.assertIn("on the DRLink Server", check["recommendation"])
        self.assertIn("re-enroll this Agent Host", check["recommendation"])

    def test_update_fixture_copy_excludes_audit_evidence_before_reading(self):
        for fallback in (False, True):
            with self.subTest(fallback=fallback):
                source = Path(self.tmp) / ("source-fallback" if fallback else "source-rsync")
                dest = Path(self.tmp) / ("copy-fallback" if fallback else "copy-rsync")
                source.mkdir()
                (source / "release-manifest.json").write_text("{}")
                (source / "VERSION").write_text("VERSION=2.4.0\n")
                bytecode = source / "lib/__pycache__/protected.pyc"
                bytecode.parent.mkdir(parents=True)
                bytecode.write_bytes(b"unreadable disposable bytecode")
                bytecode.chmod(0)
                for name in (".git", "dist", "e2e-reports"):
                    (source / name).mkdir()
                    leaf = source / name / "excluded"
                    leaf.write_text("disposable audit artifact")
                    leaf.chmod(0)
                script = 'source "$1"\n'
                if fallback:
                    script += 'command() { if [[ "${1:-}" == "-v" && "${2:-}" == "rsync" ]]; then return 1; fi; builtin command "$@"; }\n'
                script += 'frp_test_copy_repo_tree "$2" "$3"'
                proc = subprocess.run(["bash", "-c", script, "regression",
                                       str(ROOT / "tests/lib/frp-test-safe-copy.sh"), str(source), str(dest)],
                                      text=True, capture_output=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual((dest / "VERSION").read_text(), "VERSION=2.4.0\n")
                self.assertFalse((dest / "lib/__pycache__").exists())
                for name in (".git", "dist", "e2e-reports"):
                    self.assertFalse((dest / name).exists())

    def test_installers_disable_bytecode_for_privileged_python_children(self):
        for name in ("install-server.sh", "install-client.sh"):
            proc = subprocess.run(
                ["env", "-u", "PYTHONDONTWRITEBYTECODE", "bash", "-c",
                 'source "$1"; [[ "$PYTHONDONTWRITEBYTECODE" == 1 ]]',
                 "installer-env", str(ROOT / name)],
                text=True, capture_output=True,
            )
            self.assertEqual(proc.returncode, 0, name + ": " + proc.stderr)
        for name in ("uninstall-server.sh", "uninstall-client.sh", "tools/frp-update"):
            script = (ROOT / name).read_text()
            self.assertIn("export PYTHONDONTWRITEBYTECODE=1", script, name)
            self.assertLess(script.index("export PYTHONDONTWRITEBYTECODE=1"), script.index("python3"),
                            name + " must suppress bytecode before Python children")
            prefix = script[:script.index("export PYTHONDONTWRITEBYTECODE=1")]
            self.assertNotIn('if [[ "${BASH_SOURCE[0]:-}" == "$0" ]]', prefix,
                             name + " must also export when streamed to bash")
        update_sums = (ROOT / "scripts/update-sha256sums.sh").read_text()
        self.assertIn('if [[ "${BASH_SOURCE[0]:-}" == "$0" ]]; then\n  export PYTHONDONTWRITEBYTECODE=1\nfi',
                      update_sums)
        self.assertLess(update_sums.index("export PYTHONDONTWRITEBYTECODE=1"),
                        update_sums.index("python3"))
        for name in ("install-server.sh", "install-client.sh"):
            script = (ROOT / name).read_text()
            self.assertLess(script.index("export PYTHONDONTWRITEBYTECODE=1"), script.index("python3"),
                            name + " must suppress bytecode before Python children")
        for name in ("scripts/bootstrap-server-online.sh", "scripts/bootstrap-server-stream.sh"):
            script = (ROOT / name).read_text()
            if "python3" in script:
                self.assertIn("PYTHONDONTWRITEBYTECODE=1", script, name)

    def test_remote_service_edit_keeps_disabled_default_until_review(self):
        import drlink_v24_wizard as wizard
        self.plane.conn.execute("INSERT INTO agent_remote_services(name,destination,service_object,enabled,updated_at) VALUES ('http','this-host','http',0,'2026-10-05T00:00:00Z')")
        def answer_prompt(_io, prompt, **_kwargs):
            if prompt.startswith("Destination"):
                return "this-host"
            if prompt.startswith("Public hostname"):
                return "none"
            raise AssertionError("unexpected wizard text prompt: %s" % prompt)

        with patch.object(wizard, "_io"), patch.object(wizard, "_ask_text", side_effect=answer_prompt), \
                patch.object(wizard, "_ask_choice", return_value="http"), \
                patch.object(wizard, "_ask_yes_no", return_value=False) as enabled, \
                patch.object(wizard, "_review_menu", return_value="cancel"), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(wizard.run_remote_service_wizard(self.plane, "http"), 0)
        self.assertFalse(enabled.call_args.kwargs["default"])
        self.assertEqual(self.plane.conn.execute("SELECT enabled FROM agent_remote_services WHERE name='http'").fetchone()[0], 0)

    def test_codex_audit_retired_parser_and_menu_help_routes_fail_closed(self):
        retired = (
            ["set", "access-assign"],
            ["set", "access-public"],
            ["show", "access-lists"],
            ["show", "egress"],
            ["show", "egress-tcp"],
            ["show", "egress-tcp-entry", "audit-item"],
            ["test", "egress", "audit-item", "group", "edge"],
        )
        before = self.plane.current_revision()
        for tokens in retired:
            for form in (tokens, tokens + ["?"]):
                with self.subTest(form=form):
                    result = grammar.match(form, "server")
                    self.assertEqual(result.get("status"), "error", result)
                    self.assertEqual(result.get("exit_code"), 2, result)
            help_text = grammar.help_text(tokens, "server")
            self.assertTrue(help_text.startswith("Unknown help topic:"), help_text)
        for tokens in (["menu", "clients"], ["menu", "services"]):
            for form in (tokens, tokens + ["?"]):
                result = grammar.match(form, "server")
                self.assertEqual(result.get("status"), "error", result)
                self.assertEqual(result.get("exit_code"), 2, result)
                self.assertIn("Guided menu", result.get("message", ""))
        self.assertEqual(self.plane.current_revision(), before)

    def test_codex_audit_nested_help_and_policy_parent_discovery_are_complete(self):
        for tokens in (["set", "enrollment", "zero-touch"],
                       ["set", "enrollment", "manual"],
                       ["system", "certificate", "issue"],
                       ["system", "certificate", "renew"],
                       ["set", "ai-identity", "example-ai", "deny"],
                       ["set", "ai-identity", "example-ai", "approve"]):
            with self.subTest(tokens=tokens):
                text = grammar.help_text(tokens, "server")
                self.assertFalse(text.startswith("Unknown help topic:"), text)
                self.assertIn(" ".join(tokens[:2]), text)
        for resource, example in (
            ("remote-access", "set remote-access block-partner"),
            ("internet-access", "set internet-access github-https"),
            ("ai-access", "set ai-access allow-ops"),
        ):
            result = grammar.match(["set", resource, "?"], "server")
            self.assertEqual(result.get("status"), "ok", result)
            text = result.get("message", "")
            self.assertIn("Create or edit", text)
            self.assertIn(example, text)
            self.assertIn("enabled", text)
            self.assertIn("disabled", text)

    def test_codex_audit_remote_service_help_explains_object_and_endpoint_ownership(self):
        text = grammar.help_text(["remote-services"], "client")
        self.assertIn("Server-defined TCP or Fixed TCP Service Object", text)
        self.assertIn("Server allocates/reserves the public endpoint", text)
        self.assertIn("do not choose a public port", text)
        command = catalog.find(["set", "remote-service"])
        self.assertIsNotNone(command)
        detail = command["detail"]
        self.assertIn("Server-defined TCP or Fixed TCP Service Object", detail)
        self.assertIn("does not choose a public port", detail)

    def test_codex_audit_system_status_exposes_all_server_settings_read_only(self):
        cfg = Path(self.tmp) / "etc/drlink/config.json"
        cfg.write_text(json.dumps({
            "role": "server",
            "public_ip": "203.0.113.10",
            "public_hostname": "access.example.test",
            "allocator_public_url": "https://203.0.113.10:6099/enroll",
            "bootstrap_hostname": "bootstrap.example.test",
            "client_installer_url": "https://install.example.test/install.sh",
            "windows_client_installer_url": "https://install.example.test/install.ps1",
        }) + "\n", encoding="utf-8")
        before = self.plane.current_revision()
        env = dict(os.environ, FRP_CTL_TEST_ROOT=self.tmp, FRP_DEPLOY_TEST_ROOT=self.tmp)
        proc = subprocess.run(
            ["bash", str(ROOT / "tools/frpctl"), "system", "status"],
            env=env, text=True, capture_output=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Server Settings", proc.stdout)
        self.assertIn("access.example.test", proc.stdout)
        self.assertIn("bootstrap.example.test", proc.stdout)
        self.assertIn("https://203.0.113.10:6099/artifacts/agent/bootstrap-client.sh", proc.stdout)
        self.assertNotIn("https://install.example.test/install.sh", proc.stdout)
        self.assertIn("https://203.0.113.10:6099/artifacts/agent/bootstrap-client.ps1", proc.stdout)
        self.assertNotIn("https://install.example.test/install.ps1", proc.stdout)
        self.assertEqual(self.plane.current_revision(), before)
        self.assertIn("Server Settings", catalog.render_navigation_menu("server.system"))

    def test_codex_audit_unprivileged_version_fails_with_canonical_recovery(self):
        with tempfile.TemporaryDirectory(prefix="drlink-version-permission-") as temp:
            root = Path(temp)
            state = root / "etc/drlink"
            state.mkdir(parents=True)
            (state / "config.json").write_text('{"role":"server"}\n', encoding="utf-8")
            state.chmod(0)
            try:
                env = dict(os.environ, FRP_CTL_TEST_ROOT=temp, FRP_DEPLOY_TEST_ROOT=temp)
                run_as = {}
                if hasattr(os, "geteuid") and os.geteuid() == 0:
                    # Root bypasses mode-000; test the intended unprivileged
                    # actor instead of reporting a false failure under root.
                    import pwd
                    # Match the checkout's normal owner so the child can
                    # traverse the repository, but not the mode-000 fixture.
                    parent_uid = ROOT.parent.stat().st_uid
                    unprivileged = (pwd.getpwuid(parent_uid) if parent_uid != 0
                                    else pwd.getpwnam("nobody"))
                    root.chmod(0o755)
                    run_as = {"user": unprivileged.pw_uid,
                              "group": unprivileged.pw_gid, "extra_groups": []}
                # A user launches the canonical public CLI, not its private dispatcher.
                proc = subprocess.run(
                    ["bash", str(ROOT / "tools/drlink"), "system", "version"],
                    env=env, text=True, capture_output=True, timeout=30, **run_as,
                )
            finally:
                state.chmod(0o755)
            self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("cannot read the install state", proc.stderr)
            self.assertIn("Retry with: sudo drlink", proc.stderr)
            self.assertNotIn("Source HEAD: unknown", proc.stdout + proc.stderr)

    def test_codex_audit_generated_guidance_uses_executable_cli_and_current_nouns(self):
        create_client = (ROOT / "tools/frp-create-client").read_text(encoding="utf-8")
        common = (LIB / "frp-common.sh").read_text(encoding="utf-8")
        self.assertIn("sudo drlink system diagnostics", create_client)
        self.assertNotIn("system synchronize", create_client)  # an Agent command; this tool runs on the Server
        self.assertNotIn("apply with:\\n  system synchronize", create_client)
        self.assertIn("Do not re-enroll Agent Hosts", common)
        self.assertNotIn("Do not re-enroll clients", common)
        update_help = grammar.help_text(["update"], "server")
        self.assertIn("does not re-enroll Agent Hosts", update_help)
        self.assertNotIn("does not re-enroll clients", update_help)

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-cli-fcs-remediation-")
        root = Path(self.tmp)
        (root / "etc/drlink").mkdir(parents=True, exist_ok=True)
        (root / "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        self.plane = ControlPlane(self.tmp)

    def tearDown(self):
        self.plane.close()
        os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)
        os.environ.pop("DRLINK_SKIP_ACTIVATION", None)
        shutil.rmtree(self.tmp)

    def _dispatch(self, tokens, stdin_text=""):
        out, err = io.StringIO(), io.StringIO()
        old_stdin = sys.stdin
        sys.stdin = io.StringIO(stdin_text)
        try:
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli.dispatch(tokens, root=self.tmp, plane=self.plane)
        finally:
            sys.stdin = old_stdin
        return rc, out.getvalue(), err.getvalue()

    def _exists(self, table, name):
        return self.plane.conn.execute(
            "SELECT 1 FROM %s WHERE name = ?" % table, (name,)
        ).fetchone() is not None

    def _seed_destructive_resources(self):
        v24.set_network_object(
            self.plane, "netx", type="ip", value="198.51.100.10", oneshot=True
        )
        v24.set_network_object(
            self.plane, "net-member", type="ip", value="198.51.100.11", oneshot=True
        )
        v24.set_network_group(
            self.plane, "netgrp", members=["net-member"], oneshot=True
        )

        v24.set_service_object(
            self.plane, "svcx", type="tcp", port=2201, oneshot=True
        )
        v24.set_service_object(
            self.plane, "svc-member", type="tcp", port=2202, oneshot=True
        )
        v24.set_service_group(
            self.plane, "svcgrp", members=["svc-member"], oneshot=True
        )

        v24.set_permission_object(
            self.plane, "permx", permissions=["host-info"], oneshot=True
        )
        v24.set_permission_object(
            self.plane, "perm-member", permissions=["process-read"], oneshot=True
        )
        v24.set_permission_group(
            self.plane, "permgrp", members=["perm-member"], oneshot=True
        )
        self.plane.set_ai_principal("aix", enabled=True)

    def test_destructive_resource_unset_requires_confirmation(self):
        self._seed_destructive_resources()
        cases = [
            ("network-object", "netx", "objects"),
            ("network-group", "netgrp", "object_groups"),
            ("service-object", "svcx", "service_objects"),
            ("service-group", "svcgrp", "service_groups"),
            ("permission-object", "permx", "permission_objects"),
            ("permission-group", "permgrp", "permission_groups"),
            ("ai-identity", "aix", "ai_principals"),
        ]
        for resource, name, table in cases:
            with self.subTest(resource=resource, phase="cancel"):
                rc, out, err = self._dispatch(["unset", resource, name], "\n")
                self.assertNotEqual(rc, 0, out + err)
                self.assertTrue(self._exists(table, name))
                self.assertIn("Continue? [y/N]", out)
                self.assertIn("No changes were applied.", out)

            with self.subTest(resource=resource, phase="confirm"):
                rc, out, err = self._dispatch(["unset", resource, name], "y\n")
                self.assertEqual(rc, 0, out + err)
                self.assertFalse(self._exists(table, name))
                self.assertIn("deleted", out.lower())

    def test_catalog_has_leaf_accurate_destructive_metadata(self):
        rows = json.loads((LIB / "frp_cli_final_commands.json").read_text(encoding="utf-8"))
        by_path = {tuple(row["path"]): row for row in rows}

        for path in [
            ("unset", "enrollment"),
            ("unset", "network-object"),
            ("unset", "network-group"),
            ("unset", "service-object"),
            ("unset", "service-group"),
            ("unset", "permission-object"),
            ("unset", "permission-group"),
            ("unset", "managed-host"),
            ("unset", "ai-identity"),
        ]:
            row = by_path[path]
            self.assertTrue(row["destructive"], path)
            self.assertEqual(row["risk"], "irreversible", path)
            self.assertEqual(row["confirmation"], "y_n", path)

        for resource in ("remote-access", "internet-access", "ai-access"):
            rule = by_path[("unset", resource)]
            self.assertTrue(rule["destructive"])
            self.assertEqual(rule["risk"], "security_change")
            self.assertEqual(rule["confirmation"], "conditional_y_n")
            reset = by_path[("unset", resource, "policy")]
            self.assertTrue(reset["destructive"])
            self.assertEqual(reset["risk"], "security_change")
            self.assertEqual(reset["confirmation"], "y_n")
            self.assertIn("DENY ALL", reset["detail"])

        for op in ("issue", "import", "renew"):
            row = by_path[("system", "certificate", op)]
            self.assertTrue(row["destructive"])
            self.assertEqual(row["risk"], "outage")
            self.assertEqual(row["confirmation"], "none")
        for op in ("status", "preflight"):
            row = by_path[("system", "certificate", op)]
            self.assertFalse(row["destructive"])
            self.assertEqual(row["risk"], "none")
            self.assertEqual(row["confirmation"], "none")

    def test_access_enforcement_child_metadata_matches_runtime_effects(self):
        rows = json.loads((LIB / "frp_cli_final_commands.json").read_text(encoding="utf-8"))
        by_path = {tuple(row["path"]): row for row in rows}
        expected = {
            ("set", "remote-access", "enabled"): ("security_widening", "conditional_y_n", "saved Rules"),
            ("set", "remote-access", "disabled"): ("outage", "conditional_y_n", "DENY ALL"),
            ("set", "remote-access", "enforcement", "bypass"): ("security_widening", "conditional_y_n", "ALLOW ALL"),
            ("set", "remote-access", "enforcement", "enforce"): ("security_change", "conditional_y_n", "saved Rules"),
            ("set", "internet-access", "enabled"): ("security_widening", "conditional_y_n", "may become ALLOW"),
            ("set", "internet-access", "disabled"): ("outage", "conditional_y_n", "DENY ALL"),
            ("set", "ai-access", "enabled"): ("security_widening", "conditional_y_n", "authorize AI operations"),
            ("set", "ai-access", "disabled"): ("outage", "conditional_y_n", "DENY ALL"),
        }
        for path, (risk, confirmation, marker) in expected.items():
            with self.subTest(path=path):
                row = by_path[path]
                self.assertEqual(row["risk"], risk)
                self.assertEqual(row["confirmation"], confirmation)
                self.assertIn(marker, row["detail"])
                help_result = grammar.match([*path, "?"], role="server")
                self.assertEqual(help_result.get("status"), "ok", help_result)
                text = str(help_result.get("message") or "")
                self.assertIn("Risk: %s" % risk, text)
                if confirmation != "none":
                    self.assertIn("Confirmation: %s" % confirmation, text)

    def test_ai_credential_and_oauth_leaf_risk_metadata_is_truthful(self):
        expected = {
            "rotate": (True, "security_change"),
            "revoke": (True, "outage"),
            "authentication": (True, "security_change"),
            "oauth-redirect": (True, "security_change"),
            "approve": (False, "security_widening"),
            "deny": (False, "security_change"),
        }
        for action, (destructive, risk) in expected.items():
            with self.subTest(action=action):
                path = ["set", "ai-identity", "example-ai", action]
                row = catalog.find(path, role="server")
                self.assertEqual(bool(row["destructive"]), destructive)
                self.assertEqual(row["risk"], risk)
                asks = action in ("rotate", "revoke")
                self.assertEqual(row["confirmation"], "y_n" if asks else "none")
                if not asks:
                    self.assertIn("explicit", row["detail"].lower())
                help_result = grammar.match([*path, "?"], role="server")
                self.assertEqual(help_result.get("status"), "ok", help_result)
                self.assertIn("Risk: %s" % risk, str(help_result.get("message") or ""))

    def test_canonical_docs_cover_current_server_lifecycle_commands(self):
        master = (ROOT / "docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md").read_text(encoding="utf-8")
        reference = (ROOT / "docs/CLI_REFERENCE.md").read_text(encoding="utf-8")
        ai = (ROOT / "docs/AI_ACCESS_MCP.md").read_text(encoding="utf-8")
        required_server = (
            "system backup validate <FILE>",
            "set ai-identity <IDENTITY> rotate",
            "set ai-identity <IDENTITY> revoke",
            "set ai-identity <IDENTITY> authentication <static-bearer|oauth>",
            "set ai-identity <IDENTITY> approve <PENDING-ID>",
            "set ai-identity <IDENTITY> deny <PENDING-ID>",
            "system update check-engine",
        )
        for command in required_server:
            self.assertIn(command, master, command)
            self.assertIn(command, reference, command)
        for command in required_server[1:6]:
            self.assertIn(command, ai, command)

    def test_restricted_plane_help_is_whitelist_only(self):
        internet = catalog.domain_help("internet-access", "server") or ""
        ai = catalog.domain_help("ai-access", "server") or ""
        self.assertIn("WHITELIST-only", internet)
        self.assertIn("deny-by-default", internet)
        self.assertNotIn("BLACKLIST / WHITELIST", internet)
        self.assertIn("WHITELIST-only", ai)
        self.assertIn("deny-by-default", ai)
        self.assertNotIn("mode whitelist", ai)
        self.assertNotIn("blacklist|whitelist", ai)

    def test_wrong_role_context_help_fails_with_ownership_guidance(self):
        cases = (
            (["test", "internet-access", "?"], "client", "DRLink Server"),
            (["set", "network-object", "?"], "client", "DRLink Server"),
            (["set", "remote-service", "?"], "server", "Agent Host"),
            (["system", "autostart", "?"], "server", "Agent Host"),
        )
        for tokens, role, marker in cases:
            with self.subTest(tokens=tokens, role=role):
                result = grammar.match(tokens, role=role)
                self.assertEqual(result.get("status"), "role", result)
                self.assertIn(marker, str(result.get("message") or ""))

    def test_wrong_role_context_help_public_cli_is_nonzero(self):
        def run_cli(root, tokens, *, client=False):
            env = os.environ.copy()
            env.update(
                {
                    "FRP_CTL_TEST_ROOT": str(root),
                    "FRP_CTL_FORCE_DRLINK": "1",
                    "FRP_CTL_CMD_NAME": "drlink",
                    "FRP_CTL_BIN_DIR": str(ROOT / "tools"),
                    "FRP_CLIENT_LIB": str(ROOT / "lib/frp-client-common.sh"),
                    "FRP_SKIP_SYSTEMD": "1",
                }
            )
            if client:
                env["FRP_CLIENT_TEST_ROOT"] = str(root)
                env.pop("FRP_DEPLOY_TEST_ROOT", None)
            else:
                env["FRP_DEPLOY_TEST_ROOT"] = str(root)
                env.pop("FRP_CLIENT_TEST_ROOT", None)
            return subprocess.run(
                [str(ROOT / "tools/frpctl"), *tokens],
                cwd=ROOT,
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )

        server = run_cli(self.tmp, ["set", "remote-service", "?"])
        self.assertEqual(server.returncode, 1, server.stdout + server.stderr)
        self.assertIn("Agent Host", server.stderr)

        client = Path(tempfile.mkdtemp(prefix="drlink-wrong-role-help-client-"))
        (client / "etc/frp").mkdir(parents=True, exist_ok=True)
        (client / "etc/frp/client-state.json").write_text(
            '{"client_id":"audit-agent","hostname":"audit-agent","services":{}}\n',
            encoding="utf-8",
        )
        agent = run_cli(client, ["test", "internet-access", "?"], client=True)
        self.assertEqual(agent.returncode, 1, agent.stdout + agent.stderr)
        self.assertIn("DRLink Server", agent.stderr)

        for scope in ("mcp", "control-plane"):
            scoped = run_cli(
                client, ["system", "diagnostics", scope, "?"], client=True
            )
            self.assertEqual(scoped.returncode, 1, scoped.stdout + scoped.stderr)
            self.assertIn("DRLink Server", scoped.stderr)

    def test_system_help_keeps_check_engine_server_only(self):
        server_help = catalog.domain_help("system", "server") or ""
        agent_help = catalog.domain_help("system", "client") or ""
        self.assertIn("system update check-engine", server_help)
        self.assertNotIn("system update check-engine", agent_help)

        server_update = grammar.context_help(["system", "update"], "server") or ""
        agent_update = grammar.context_help(["system", "update"], "client") or ""
        self.assertIn("check-engine", server_update)
        self.assertNotIn("check-engine", agent_update)

        server_topic = grammar.help_text(["update"], "server") or ""
        agent_topic = grammar.help_text(["update"], "client") or ""
        self.assertIn("system update check-engine", server_topic)
        self.assertNotIn("system update check-engine", agent_topic)

        server_redirect = grammar.context_help(["update"], "server") or ""
        agent_redirect = grammar.context_help(["update"], "client") or ""
        self.assertIn("system update check-engine", server_redirect)
        self.assertNotIn("system update check-engine", agent_redirect)

    def test_context_help_keeps_executable_parent_lifecycle_visible(self):
        cases = (
            (["unset", "remote-access", "?"], "unset remote-access <RULE>", "policy"),
            (["unset", "internet-access", "?"], "unset internet-access <RULE>", "policy"),
            (["unset", "ai-access", "?"], "unset ai-access <RULE>", "policy"),
            (["unset", "mcp-server", "?"], "unset mcp-server", "purge"),
            (["system", "diff", "?"], "system diff <REVISION_A> <REVISION_B>", "configuration"),
            (["system", "backup", "?"], "system backup [<path>]", "validate"),
        )
        for tokens, usage, child in cases:
            result = grammar.match(tokens, role="server")
            self.assertEqual(result.get("status"), "ok", (tokens, result))
            text = result.get("message") or ""
            self.assertIn(usage, text, (tokens, text))
            self.assertIn(child, text, (tokens, text))

        tls = grammar.match(["unset", "mcp-server", "?"], role="server")
        tls_text = tls.get("message") or ""
        self.assertIn("Risk: outage", tls_text)
        self.assertIn("retaining DRLink-owned certificate", tls_text)
        self.assertIn("explicit command is sufficient approval", tls_text)
        self.assertIn("system certificate status", tls_text)
        self.assertIn("Additional forms:", tls_text)

        managed = grammar.match(
            ["unset", "managed-host", "?"], role="server", names=["host-a"]
        )
        self.assertEqual(managed.get("status"), "ok", managed)
        text = managed.get("message") or ""
        self.assertIn("unset managed-host", text)
        self.assertIn("Risk: irreversible", text)
        self.assertIn("Select a Managed Host", text)

        selected = grammar.match(
            ["unset", "managed-host", "host-a", "?"],
            role="server",
            names=["host-a"],
        )
        self.assertEqual(selected.get("status"), "ok", selected)
        selected_text = selected.get("message") or ""
        self.assertIn("unset managed-host", selected_text)
        self.assertIn("Risk: irreversible", selected_text)
        self.assertIn("Additional form", selected_text)
        self.assertIn("group", selected_text)

    def test_membership_help_keeps_retirement_out_of_leaf_examples(self):
        for tokens in (
            ["unset", "managed-host", "host-a", "group", "?"],
            ["unset", "managed-host", "host-a", "group", "edge", "?"],
        ):
            with self.subTest(tokens=tokens):
                result = grammar.match(tokens, role="server")
                self.assertEqual(result.get("status"), "ok", result)
                text = result.get("message") or ""
                self.assertIn("unset managed-host HOST group <GROUP>", text)
                self.assertNotIn("[group]", text)
                examples = text.split("Examples:\n", 1)[1].strip().splitlines()
                self.assertEqual(examples, ["unset managed-host ubuntu-prod group edge"])
                self.assertNotIn("Risk: irreversible", text)
                self.assertNotIn("Confirmation: y_n", text)
                self.assertIn("no additional confirmation", text)

        parent = grammar.match(["unset", "managed-host", "host-a", "?"], role="server")
        self.assertIn("Risk: irreversible", parent["message"])
        self.assertIn("Confirmation: y_n", parent["message"])
        # Help refinement must not change the existing execution routing.
        leaf = grammar.match(["unset", "managed-host", "host-a", "group", "edge"], role="server")
        self.assertEqual(leaf.get("action"), "remove_group_member")
        self.assertEqual(leaf.get("group"), "edge")
        incomplete = grammar.match(["unset", "managed-host", "host-a", "group"], role="server")
        self.assertEqual(incomplete.get("action"), "control_plane")

    def test_mcp_tls_purge_metadata_explains_interactive_only_contract(self):
        rows = json.loads((LIB / "frp_cli_final_commands.json").read_text(encoding="utf-8"))
        by_path = {tuple(row["path"]): row for row in rows}
        purge = by_path[("unset", "mcp-server", "purge")]
        detail = str(purge.get("detail") or "").lower()
        self.assertTrue(purge["destructive"])
        self.assertEqual(purge["risk"], "irreversible")
        self.assertEqual(purge["confirmation"], "y_n")
        self.assertIn("without --yes, interactive use requires y/n confirmation", detail)
        self.assertIn("non-interactive", detail)
        self.assertIn("fails closed", detail)

    def test_diagnostics_and_cli_reference_use_current_public_model(self):
        doctor = (LIB / "frp_doctor.py").read_text(encoding="utf-8")
        self.assertNotIn("published-service/presets are authoritative", doctor)
        reference = (ROOT / "docs/CLI_REFERENCE.md").read_text(encoding="utf-8")
        server = reference.split("## 8. Server system commands", 1)[1].split(
            "## 9. Managed Host as Network Object", 1
        )[0]
        agent = reference.split("## 10. Agent Host commands", 1)[1]
        self.assertIn("system update check-engine", server)
        self.assertNotIn("system update check-engine", agent)
        self.assertIn("system synchronize", agent)

    def test_unset_enrollment_rejects_trailing_input(self):
        for tokens in (
            ["unset", "enrollment", "abc123", "extra"],
            ["unset", "enrollment", "abc123", "another", "value"],
        ):
            with self.subTest(tokens=tokens):
                result = grammar.match(tokens, "server")
                self.assertEqual(result.get("status"), "error", result)
                self.assertIn("unexpected argument", str(result.get("message") or "").lower())

    def test_certificate_internal_flags_do_not_leak_to_public_grammar(self):
        cases = [
            ["system", "certificate", "renew", "--force"],
            ["system", "certificate", "issue", "--directory", "https://example.test"],
            ["system", "certificate", "import", "--cert", "cert.pem", "--key", "key.pem"],
            ["system", "certificate", "status", "extra"],
        ]
        for tokens in cases:
            with self.subTest(tokens=tokens):
                result = grammar.match(tokens, "server")
                self.assertEqual(result.get("status"), "error", result)

    def test_audit_contract_covers_execution_races_and_exact_contract_identity(self):
        text = (ROOT / "docs/CLI_FEATURE_SCENARIO_RECONCILIATION.md").read_text(
            encoding="utf-8"
        )
        for required in (
            "Single-run coordination — hard gate",
            "BLOCKED_CONCURRENT_AUDIT",
            "TEST_CONTRACT_FILE_SHA256=",
            "TEST_CONTRACT_DIRTY=YES|NO",
            "ledger/execution-lanes.tsv",
            "named logical audit lanes",
            "sudo -n drlink system version",
            "conditional_y_n",
            "Do **not** invent a universal TTY-only rule",
            "Retained AI/MCP evidence is required for Permission Objects, AI Identity/Access, MCP TLS/OAuth, and FCS-003/007/008",
            "NOT_APPLICABLE_WITH_REASON",
            "RETAINED_AI_MCP_FEATURE_COVERAGE",
            "PRIMARY_PERSONA_EXECUTOR=OWNER_SELECTED_RUNTIME",
            "FCS_CLI_ONLY",
            "FCS-007/008 `EXCLUDED_AI_MCP`",
            "<!-- CLI_FEATURE_SCENARIO_FINAL_START -->",
            "<!-- CLI_FEATURE_SCENARIO_FINAL_END -->",
        ):
            self.assertIn(required, text, required)

    def _public_cli(self, root, *words):
        env = os.environ.copy()
        env["FRP_CTL_TEST_ROOT"] = str(root)
        env["FRP_DEPLOY_TEST_ROOT"] = str(root)
        return subprocess.run(
            [str(ROOT / "tools/frpctl"), *words],
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_a_host_without_an_installation_fails(self):
        root = Path(tempfile.mkdtemp(prefix="drlink-cli-no-install-"))
        self.addCleanup(shutil.rmtree, root, True)
        (root / "etc/drlink").mkdir(parents=True, exist_ok=True)
        proc = self._public_cli(root, "show", "status")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("ERROR:", proc.stderr)

    def test_canonical_handler_failure_exit_code_is_preserved(self):
        root = Path(tempfile.mkdtemp(prefix="drlink-cli-handler-rc-"))
        self.addCleanup(shutil.rmtree, root, True)
        (root / "etc/drlink").mkdir(parents=True, exist_ok=True)
        (root / "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        # The handler is reached: it answers a command that works, and names the item it lacks.
        # A read does not create the Control DB, so the first command that works is a write.
        for words in (("set", "network-object", "office", "type", "ip", "value", "192.0.2.10"), ("show", "network-objects")):
            proc = self._public_cli(root, *words)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        for words, code in ((("show", "network-object", "nobody"), 1), (("unset", "network-object", "nobody"), 1),
                            (("set", "network-object", "bad", "type", "ip", "value", "not-an-address"), 1)):
            with self.subTest(words=words):
                proc = self._public_cli(root, *words)
                self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
                self.assertRegex(proc.stderr, "nobody|Invalid host value")


    def test_agent_root_discovers_configuration_test(self):
        root_help = catalog.root_help("client")
        self.assertIn("\ntest\n", root_help)
        self.assertIn("Validate ConfigurationBundle without mutation", root_help)
        test_help = grammar.context_help(["test"], "client") or ""
        self.assertIn("configuration", test_help)

    def test_configuration_export_help_is_role_neutral(self):
        cmd = next(
            row
            for row in catalog.COMMANDS
            if tuple(row["path"]) == ("system", "export", "configuration")
        )
        text = catalog.command_help(cmd)
        self.assertNotIn("server-owned configuration", text)
        self.assertIn("this host role", text)

    def test_agent_diagnostics_hides_and_rejects_server_only_scopes(self):
        help_text = grammar.context_help(["system", "diagnostics"], "client") or ""
        self.assertIn("runtime", help_text)
        self.assertNotIn("mcp", help_text.lower())
        self.assertNotIn("control-plane", help_text.lower())

        self.assertEqual(grammar.help_text(["system","diagnostics"], "client"), help_text)
        for scope in ("mcp","control-plane"):
            direct=grammar.help_text(["system","diagnostics",scope], "client")
            self.assertTrue(direct.startswith("Not available on this Agent Host:"), direct)
            self.assertIn("DRLink Server",direct)
        runtime = grammar.match(["system", "diagnostics", "runtime"], "client")
        self.assertEqual(runtime.get("status"), "ok", runtime)
        for scope in ("mcp", "control-plane"):
            with self.subTest(scope=scope):
                result = grammar.match(["system", "diagnostics", scope], "client")
                self.assertEqual(result.get("status"), "role", result)
                self.assertIn("DRLink Server", str(result.get("message") or ""))

    def test_generated_recovery_guidance_uses_current_public_grammar(self):
        surfaces = {
            "doctor": (LIB / "frp_doctor.py").read_text(encoding="utf-8"),
            "agent": (ROOT / "tools/frp-client").read_text(encoding="utf-8"),
            "agent-common": (LIB / "frp-client-common.sh").read_text(encoding="utf-8"),
            "cli": (ROOT / "tools/frpctl").read_text(encoding="utf-8"),
            "installer": (ROOT / "install-client.sh").read_text(encoding="utf-8"),
            "catalog": (LIB / "frp_cli_final_commands.json").read_text(encoding="utf-8"),
            "enrollment-purge": (ROOT / "tools/frp-enrollment-purge").read_text(encoding="utf-8"),
            "enrollment-revoke": (ROOT / "tools/frp-enrollment-revoke").read_text(encoding="utf-8"),
        }
        combined = "\n".join(surfaces.values())
        for retired in (
            "drlink egress tcp",
            "drlink show internet-profiles",
            "drlink enrollment create",
            "drlink enrollment revoke",
            "drlink enrollment list",
            "system services apply",
            "system services discard",
        ):
            self.assertNotIn(retired, combined, retired)
        self.assertNotIn("Published services", surfaces["installer"])
        self.assertNotIn("Published service reservations", surfaces["cli"])
        self.assertNotIn("Show local client connection information", surfaces["catalog"])
        self.assertIn("Data Relay Link Agent setup complete", surfaces["installer"])
        self.assertIn("Remote Services", surfaces["installer"])
        self.assertIn("system synchronize", surfaces["agent-common"])
        self.assertIn("sudo drlink show internet-access", surfaces["doctor"])
        self.assertIn("sudo drlink set enrollment manual", surfaces["agent-common"])
        self.assertIn("drlink unset enrollment", surfaces["enrollment-purge"])
        self.assertIn("drlink show enrollments", surfaces["enrollment-revoke"])

    def test_repl_history_uses_canonical_command_and_rejects_retired_roots(self):
        import frp_ctl_repl as repl

        calls = []

        def backend(argv, **kwargs):
            tokens = argv[1:]
            calls.append(tokens)
            result = grammar.match(tokens, "server")
            if tokens == ["system", "history"]:
                print("(no session history)")
            return subprocess.CompletedProcess(argv, result.get("exit_code", 0))

        out = io.StringIO()
        with patch("builtins.input", side_effect=[
            "show status", "set enrollment --auth-token TEST_SECRET_HISTORY",
            "system history", "history", "q", "quit",
            "exit extra", "system history", "exit",
        ]), patch.object(repl, "_run_backend", side_effect=backend), \
                patch.object(repl.LineEditor, "bind"), redirect_stdout(out):
            self.assertEqual(repl.run_repl("drlink", {"role": "server"}), 0)
        self.assertIn("  show status", out.getvalue())
        self.assertNotIn("(no session history)", out.getvalue())
        self.assertNotIn("TEST_SECRET_HISTORY", out.getvalue())
        self.assertNotIn(["system", "history"], calls)
        for tokens in (["history"], ["q"], ["quit"], ["exit", "extra"]):
            self.assertIn(tokens, calls)

    def test_unreadable_install_state_is_not_reported_as_wrong_role(self):
        env = os.environ.copy()
        preexec = None
        if os.geteuid() == 0:
            import pwd
            account = pwd.getpwnam("nobody")

            def drop_test_privilege():
                os.setgroups([])
                os.setgid(account.pw_gid)
                os.setuid(account.pw_uid)

            preexec = drop_test_privilege
        # Keep the public launcher traversable even when root CI runs from a
        # private home directory and the subprocess drops to nobody.
        with tempfile.TemporaryDirectory(prefix="drlink-unreadable-role-", dir="/tmp") as tmp:
            root = Path(tmp)
            root.chmod(0o755)
            (root / "tools").mkdir()
            for name in ("drlink", "frpctl"):
                shutil.copy2(ROOT / "tools" / name, root / "tools" / name)
            shutil.copytree(LIB, root / "lib")
            state = root / "etc/drlink"
            state.mkdir(parents=True)
            (state / "config.json").write_text('{"role":"server"}\n')
            state.chmod(0)
            env.update(FRP_CTL_TEST_ROOT=tmp, FRP_DEPLOY_TEST_ROOT=tmp, FRP_CTL_DRY_RUN="1")
            try:
                proc = subprocess.run(
                    ["bash", str(root / "tools/drlink"), "show", "managed-hosts"],
                    env=env, text=True, capture_output=True, preexec_fn=preexec,
                )
            finally:
                state.chmod(0o755)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot read the install state", proc.stderr)
        self.assertIn("sudo drlink", proc.stderr)
        self.assertNotIn("Run this command on the DRLink Server", proc.stderr)

    def test_terminal_enrollment_menu_dispatches_canonical_unset(self):
        script = '''source "$1"
frpctl_select_enrollment() { printf '%s' terminal-id; }
frpctl_dispatch() { printf '%s\\n' "$@"; }
frpctl_nav_workflow delete_enrollment
'''
        env = os.environ.copy()
        env["FRP_CTL_SOURCED"] = "1"
        proc = subprocess.run(
            ["bash", "-c", script, "audit-regression", str(ROOT / "tools/frpctl")],
            env=env, text=True, capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), ["unset", "enrollment", "terminal-id"])
        self.assertEqual(grammar.match(proc.stdout.splitlines(), "server")["status"], "ok")

    def test_installer_help_and_cutover_guidance_use_agent_model(self):
        proc = subprocess.run(
            ["bash", str(ROOT / "install-client.sh"), "--help"],
            text=True, capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Agent enrollment", proc.stdout)
        for phrase in ("First-time client", "existing client", "installed client"):
            self.assertNotIn(phrase, proc.stdout)
        deployment = (ROOT / "docs/DEPLOYMENT_MODES.md").read_text()
        current = deployment.split("Recommended sequence:", 1)[1].split("## Firewall notes", 1)[0]
        self.assertIn("sudo drlink system synchronize", current)
        self.assertIn("sudo drlink system uninstall", current)
        self.assertIn("sudo drlink set enrollment manual", current)
        self.assertNotIn("On each client, Apply", current)
        self.assertIn("does not\nchange the configured connection transport", deployment)

    def test_readme_capability_table_keeps_restricted_planes_whitelist_only(self):
        for name in ("README.md", "README.ko.md"):
            text = (ROOT / name).read_text()
            row = next(line for line in text.splitlines() if "**Access Policy**" in line)
            for semantic in ("Remote", "Internet", "AI", "BLACKLIST", "WHITELIST-only", "deny-by-default"):
                self.assertIn(semantic, row, name)
            internet = text.split("### Internet Access", 1)[1].split("### AI Access", 1)[0]
            self.assertIn("WHITELIST-only deny-by-default policy enforcement", internet, name)
            self.assertNotIn("BLACKLIST", internet, name)

    def test_missing_grammar_recovery_names_current_update_command(self):
        script = '''source "$1"
frpctl_lib_candidate() { return 1; }
frpctl_grammar_py
'''
        env = os.environ.copy()
        env.update(FRP_CTL_SOURCED="1", FRP_CTL_CMD_NAME="drlink")
        proc = subprocess.run(
            ["bash", "-c", script, "audit-regression", str(ROOT / "tools/frpctl")],
            env=env, text=True, capture_output=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("drlink system update product", proc.stderr)
        self.assertNotIn("drlink update product", proc.stderr)


class ServerProjectUpdateDbGuard(unittest.TestCase):
    def setUp(self):
        self.fixture = tempfile.TemporaryDirectory(prefix="drlink-update-db-guard-")
        self.root = Path(self.fixture.name)
        self.db = self.root / "var/lib/drlink/drlink.db"
        self.db.parent.mkdir(parents=True)
        with sqlite3.connect(self.db) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("CREATE TABLE retained(value INTEGER)")
            conn.execute("INSERT INTO retained VALUES (1)")
        self.proc = None

    def tearDown(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.kill()
            self.proc.communicate(timeout=5)
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                if stream is not None:
                    stream.close()
        self.fixture.cleanup()

    def start_guard(self):
        script = '. "$1"; frp_server_upgrade_acquire_db_guard; printf "READY\\n"; read -r line; frp_server_upgrade_release_db_guard'
        self.proc = subprocess.Popen(
            ["bash", "-c", script, "update-guard-regression", str(ROOT / "install-server.sh")],
            env=dict(os.environ, FRP_SERVER_TEST_ROOT=str(self.root)),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.assertTrue(select.select([self.proc.stdout], [], [], 15)[0], "Guard readiness timeout")
        self.assertEqual(self.proc.stdout.readline().strip(), "READY")
        self.assertIsNone(self.proc.poll())

    def test_writers_serialize_readers_continue_and_release_preserves_state(self):
        self.start_guard()
        with sqlite3.connect("file:" + str(self.db) + "?mode=ro", uri=True) as conn:
            self.assertEqual(conn.execute("SELECT value FROM retained").fetchall(), [(1,)])
        with sqlite3.connect(self.db, timeout=.1) as conn:
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("INSERT INTO retained VALUES (2)")
        _, err = self.proc.communicate("release\n", timeout=5)
        self.assertEqual(self.proc.returncode, 0, err)
        with sqlite3.connect(self.db, timeout=.1) as conn:
            conn.execute("INSERT INTO retained VALUES (2)")
            self.assertEqual(conn.execute("SELECT value FROM retained").fetchall(), [(1,), (2,)])

    def test_owner_exit_releases_writer_lock_without_orphan(self):
        self.start_guard()
        self.proc.terminate()
        self.proc.wait(timeout=5)
        deadline = time.monotonic() + 5
        while True:
            try:
                with sqlite3.connect(self.db, timeout=.1) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.rollback()
                break
            except sqlite3.OperationalError:
                if time.monotonic() >= deadline:
                    self.fail("Writer guard remained held after its owner exited")
                time.sleep(.05)

    def test_missing_database_is_not_created_by_guard(self):
        self.db.unlink()
        self.start_guard()
        _, err = self.proc.communicate("release\n", timeout=5)
        self.assertEqual(self.proc.returncode, 0, err)
        self.assertFalse(self.db.exists())

    def protected_digest(self):
        proc = subprocess.run(
            ["bash", "-c", '. "$1"; frp_server_upgrade_tree_digest "$2"',
             "digest-regression", str(ROOT / "install-server.sh"), str(self.db)],
            env=dict(os.environ, FRP_SERVER_TEST_ROOT=str(self.root)),
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip()

    def test_checkpoint_does_not_change_preserved_database_state(self):
        writer = sqlite3.connect(self.db)
        try:
            writer.execute("INSERT INTO retained VALUES (2)")
            writer.commit()  # Retain committed rows in WAL before checkpoint.
            self.start_guard()
            before = self.protected_digest()
            writer.execute("PRAGMA wal_checkpoint(PASSIVE)")
            self.assertEqual(self.protected_digest(), before)
            self.proc.communicate("release\n", timeout=5)
        finally:
            writer.close()

    def test_preserved_digest_detects_committed_rows_still_in_wal(self):
        writer = sqlite3.connect(self.db)
        try:
            before = self.protected_digest()
            writer.execute("INSERT INTO retained VALUES (2)")
            writer.commit()
            self.assertNotEqual(self.protected_digest(), before)
        finally:
            writer.close()

    def test_preserved_digest_detects_text_suffix_after_nul(self):
        with sqlite3.connect(self.db) as conn:
            conn.execute("CREATE TABLE notes(value TEXT)")
            conn.execute("INSERT INTO notes VALUES (?)", ("kept\0one",))
        before = self.protected_digest()
        with sqlite3.connect(self.db) as conn:
            conn.execute("UPDATE notes SET value=?", ("kept\0two",))
        self.assertNotEqual(self.protected_digest(), before)

    def test_preserved_digest_retains_blob_storage_type_and_duplicate_rows(self):
        with sqlite3.connect(self.db) as conn:
            conn.execute("CREATE TABLE payload(value)")
            conn.execute("INSERT INTO payload VALUES (?)", (b"kept\0one",))
        previous = self.protected_digest()
        for value in (b"kept\0two", "kept\0two", 7, 7.0):
            with sqlite3.connect(self.db) as conn:
                conn.execute("UPDATE payload SET value=?", (value,))
            current = self.protected_digest()
            self.assertNotEqual(current, previous)
            previous = current
        with sqlite3.connect(self.db) as conn:
            conn.execute("INSERT INTO payload SELECT value FROM payload")
        self.assertNotEqual(self.protected_digest(), previous)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Public enrollment recovery must stay canonical without invoking enrollment."""
import os
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import frp_ctl_grammar as grammar


class EnrollmentPublicGuidance(unittest.TestCase):
    def test_ticket_web_name_race_reports_the_specific_reason(self):
        source = (ROOT / "tools/frp-create-client").read_text(encoding="utf-8")
        start = source.index("alloc_mod.issue_bootstrap_ticket(")
        handler = source.index("    except ValueError as exc:", start)
        generic = source.index("    except Exception as exc:", handler)
        self.assertLess(handler, generic)
        self.assertIn("fail('%s. No enrollment was issued; run the Wizard again' % exc)",
                      source[handler:generic])

    def test_options_cannot_enter_enrollment_backend_or_guided_flow(self):
        for mode in (None, "manual", "zero-touch", "bulk"):
            path = ["set", "enrollment"] + ([mode] if mode else [])
            for option in ("--ttl", "--one-line"):
                for tokens in (path + [option], path + [option, "?"], ["help"] + path + [option]):
                    with self.subTest(tokens=tokens):
                        result = grammar.match(tokens, "server")
                        self.assertEqual(result.get("status"), "error", result)
                        self.assertEqual(result.get("exit_code"), 2, result)
                        self.assertIn("commands do not use --options", result["message"])
                        self.assertNotIn("create zero-touch", result["message"])
                        self.assertNotIn("set client", result["message"])
            # --help / -h is a read-only help request: it shows help and never reaches the backend.
            for option in ("--help", "-h"):
                for tokens in (path + [option], path + [option, "?"], ["help"] + path + [option]):
                    with self.subTest(tokens=tokens):
                        result = grammar.match(tokens, "server")
                        self.assertEqual(result.get("status"), "ok", result)
                        self.assertEqual(result.get("action"), "context_help", result)
                        self.assertNotIn("passthrough", result)
                        self.assertNotIn("set client", result["message"])

    def test_binary_help_flags_show_help_and_never_select_lifecycle_effects(self):
        paths = (["system", "pause"], ["system", "restart"],
                 ["system", "resume"], ["system", "synchronize"],
                 ["unset", "remote-service", "example-service"],
                 ["system", "rollback", "1"], ["unset", "remote-access", "policy"])
        for role in ("client", "server"):
            for path in paths:
                for flag in ("--help", "-h"):
                    for tokens in (list(path) + [flag], list(path) + [flag, "?"], ["help"] + list(path) + [flag]):
                        with self.subTest(role=role, tokens=tokens):
                            result = grammar.match(tokens, role)
                            # Same answer as ``<command> ?``: help, or ownership guidance when the
                            # command belongs to the other role.  Never an executable action.
                            self.assertIn(result.get("status"), ("ok", "role"), result)
                            if result.get("status") == "ok":
                                self.assertEqual(result.get("action"), "context_help", result)
                            else:
                                self.assertNotIn("action", result)
                            self.assertNotIn("passthrough", result)
                            self.assertNotIn("commands do not use --options", result["message"])

    def test_help_of_a_lifecycle_command_has_no_effect(self):
        with tempfile.TemporaryDirectory(prefix="drlink-lifecycle-help-") as temp:
            state = Path(temp, "etc/frp/client-state.json")
            state.parent.mkdir(parents=True)
            state.write_text('{"role":"client"}\n')
            env = dict(os.environ, FRP_CTL_TEST_ROOT=temp, FRP_DEPLOY_TEST_ROOT=temp, FRP_CTL_ROLE="client")
            before = {str(p.relative_to(temp)): p.read_bytes() for p in Path(temp).rglob("*") if p.is_file()}
            for action in ("pause", "restart", "resume", "synchronize"):
                for flag in ("--help", "-h"):
                    with self.subTest(action=action, flag=flag):
                        proc = subprocess.run(["bash", str(ROOT / "tools/drlink"), "system", action, flag],
                                              env=env, capture_output=True, text=True, timeout=30)
                        output = proc.stdout + proc.stderr
                        self.assertEqual(proc.returncode, 0, output)
                        self.assertIn("system %s" % action, output)
                        self.assertIn("Usage:", output)
                        self.assertNotIn("commands do not use --options", output)
            self.assertEqual({str(p.relative_to(temp)): p.read_bytes() for p in Path(temp).rglob("*") if p.is_file()}, before)

    def test_native_enrollment_help_options_show_help_without_state_change(self):
        with tempfile.TemporaryDirectory(prefix="drlink-enrollment-guidance-") as temp:
            config = Path(temp, "etc/drlink/config.json")
            config.parent.mkdir(parents=True)
            config.write_text('{"role":"server"}\n')
            env = dict(os.environ, FRP_CTL_TEST_ROOT=temp, FRP_DEPLOY_TEST_ROOT=temp)
            before = {str(p.relative_to(temp)): p.read_bytes() for p in Path(temp).rglob("*") if p.is_file()}
            for mode in ("manual", "zero-touch", "bulk"):
                for option in ("--help", "-h"):
                    with self.subTest(mode=mode, option=option):
                        proc = subprocess.run(["bash", str(ROOT / "tools/drlink"), "set", "enrollment", mode, option], env=env, capture_output=True, text=True, timeout=20)
                        output = proc.stdout + proc.stderr
                        self.assertEqual(proc.returncode, 0, output)
                        self.assertIn("Usage:", output)
                        self.assertNotIn("commands do not use --options", output)
                        self.assertNotIn("set client", output)
                        self.assertNotIn("frp-create-client", output)
            after = {str(p.relative_to(temp)): p.read_bytes() for p in Path(temp).rglob("*") if p.is_file()}
            self.assertEqual(after, before)

    def test_supported_help_and_unexpected_argument_guidance_are_canonical(self):
        for mode in ("manual", "zero-touch", "bulk"):
            result = grammar.match(["set", "enrollment", mode, "?"], "server")
            self.assertEqual(result.get("action"), "context_help", result)
            self.assertNotIn("set client", result["message"])
        result = grammar.match(["set", "enrollment", "zero-touch", "unexpected"], "server")
        self.assertEqual(result["status"], "incomplete")
        self.assertIn("set enrollment zero-touch", result["message"])
        self.assertNotIn("create zero-touch", result["message"])
        self.assertNotIn("help clients", result["message"])
        for option in ("--help", "-h"):
            self.assertEqual(grammar.match([option], "server")["status"], "unknown")
            result = grammar.match(["system", "uninstall", option], "server")
            self.assertEqual(result.get("action"), "help", result)

    def test_internal_backend_help_recommends_current_public_entry(self):
        proc = subprocess.run([sys.executable, str(ROOT / "tools/frp-create-client"), "--help"], capture_output=True, text=True, timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for mode in ("zero-touch", "manual", "bulk"):
            self.assertIn("set enrollment " + mode, proc.stdout)
        self.assertNotIn("set client", proc.stdout)
        self.assertIn("backend tool still accepts internal flags", proc.stdout)


if __name__ == "__main__":
    unittest.main()

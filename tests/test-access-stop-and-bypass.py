#!/usr/bin/env python3
"""WP3: stopping an access plane and not enforcing its Rules are two different things.

``disabled`` stops the plane: DENY for Remote, Internet and AI Access alike. Only Remote Access can also run
without its Rules (``enforcement bypass``), which has its own command, warning and name everywhere.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_cli_json as cli_json  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_v24_bundle as bundle  # noqa: E402
import drlink_v24_cli as cli  # noqa: E402
import frp_ctl_grammar as grammar  # noqa: E402
from drlink_control_plane import ConfirmationRequired, ControlPlane, ControlPlaneError  # noqa: E402

HEAD = "configurationBundle:\n  context: server\n"
IN, OUT = "198.51.100.10", "203.0.113.99"


class StopAndBypass(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drl-stop-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        Path(self.tmp, "etc/drlink").mkdir(parents=True)
        Path(self.tmp, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        for key in ("DRLINK_CONFIRM",):
            os.environ.pop(key, None)
        self.plane = ControlPlane(self.tmp)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        v24.set_network_object(self.plane, "src", type="ip", value=IN, oneshot=True)
        v24.set_network_object(self.plane, "dst", type="ip", value="198.51.100.20", oneshot=True)
        v24.set_service_object(self.plane, "ssh", type="tcp", port=22, oneshot=True)

    def rule(self):
        v24.set_access_rule(self.plane, "remote", "allow-ssh", mode="whitelist", source="src", destination="dst",
                            service="ssh", enabled=True, oneshot=True, confirm=True)

    def action(self, source):
        out = self.plane.evaluate_remote_access(source, "198.51.100.20", "tcp", 22)
        compiled = self.plane.compile_remote_access("198.51.100.20", "tcp", 22)
        return out["action"], compiled["policy"], bool(compiled["sources"]), out["reason"]

    def run_cli(self, *tokens):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = {"set": cli.handle_set, "show": cli.handle_show}[tokens[0]](self.plane, list(tokens[1:]))
            except ControlPlaneError as exc:
                rc = 1
                err.write(str(exc))
        return rc, out.getvalue(), err.getvalue()

    def test_disabled_denies_on_every_plane(self):
        for plane in ("remote", "internet", "ai"):
            for mode in (None, "whitelist"):
                for matched in (True, False):
                    self.assertEqual(v24.effective_policy_result(mode, "disabled", matched, plane=plane), "DENY",
                                     (plane, mode, matched))

    def test_only_remote_access_can_be_bypassed_and_unknown_states_deny(self):
        self.assertEqual(v24.effective_policy_result("whitelist", "bypassed", False, plane="remote"), "ALLOW")
        for plane in ("internet", "ai"):
            self.assertEqual(v24.effective_policy_result("whitelist", "bypassed", True, plane=plane), "DENY")
            with self.assertRaisesRegex(ControlPlaneError, "Remote Access"):
                v24.set_policy_enforcement(self.plane, plane, "bypassed", confirm=True)
        for state in ("", "off", "DISABLED ", "unknown"):
            if state:
                self.assertEqual(v24.effective_policy_result("blacklist", state, False, plane="remote"), "DENY", state)

    def test_stop_and_bypass_decide_the_same_in_the_evaluator_and_in_the_compiled_view(self):
        self.rule()
        self.assertEqual(self.action(IN)[:3], ("ALLOW", "whitelist", True))
        self.assertEqual(self.action(OUT)[0], "DENY")
        v24.set_policy_enforcement(self.plane, "remote", False, confirm=True)
        for source in (IN, OUT):
            action, policy, sources, reason = self.action(source)
            self.assertEqual((action, policy, sources), ("DENY", "whitelist", False))
            self.assertIn("stopped", reason)
        v24.set_policy_enforcement(self.plane, "remote", "bypassed", confirm=True)
        for source in (IN, OUT):
            action, policy, _sources, reason = self.action(source)
            self.assertEqual((action, policy), ("ALLOW", "open"))
            self.assertIn("bypassed", reason)
        v24.set_policy_enforcement(self.plane, "remote", True, confirm=True)
        self.assertEqual((self.action(IN)[0], self.action(OUT)[0]), ("ALLOW", "DENY"))

    def test_remote_access_can_be_stopped_before_a_policy_exists(self):
        self.assertEqual(self.action(OUT)[0], "DENY")
        v24.set_policy_enforcement(self.plane, "remote", False, confirm=True)
        self.assertEqual(self.action(OUT)[:3], ("DENY", "whitelist", False))
        text = bundle.export_configuration_v24(self.plane)
        self.assertRegex(text, r"enforcement: disabled")

    def test_each_direction_says_what_it_does(self):
        self.rule()

        def impact(state):
            with self.assertRaises(ConfirmationRequired) as seen:
                v24.set_policy_enforcement(self.plane, "remote", state)
            return seen.exception.impact
        stop = impact(False)
        self.assertEqual((stop["access_broadened"], stop["access_narrowed"]), (False, True))
        self.assertIn("DENY ALL", stop["after"])
        self.assertIn("open connections", stop["warning"])
        bypass = impact("bypassed")
        self.assertEqual((bypass["access_broadened"], bypass["access_narrowed"]), (True, False))
        self.assertIn("ALLOW ALL", bypass["after"])
        v24.set_policy_enforcement(self.plane, "remote", False, confirm=True)
        resume = impact(True)
        self.assertEqual((resume["access_broadened"], resume["access_narrowed"]), (True, False))

    def test_the_commands_and_what_they_show(self):
        self.rule()
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.addCleanup(os.environ.pop, "DRLINK_CONFIRM", None)
        self.assertEqual(self.run_cli("set", "remote-access", "disabled")[0], 0)
        _rc, shown, _err = self.run_cli("show", "remote-access")
        self.assertRegex(shown, r"Access\s+: STOPPED")
        self.assertIn("DENY ALL", shown)
        self.assertNotIn("ALLOW ALL", shown)
        self.assertEqual(self.run_cli("set", "remote-access", "enforcement", "bypass")[0], 0)
        _rc, shown, _err = self.run_cli("show", "remote-access")
        self.assertRegex(shown, r"Access\s+: ON")
        self.assertRegex(shown, r"Enforcement\s+: BYPASSED")
        self.assertIn("ALLOW ALL", shown)
        value = cli_json._policy("remote")(self.plane)
        self.assertEqual((value["access"], value["enforcement"]), ("on", "bypassed"))
        self.assertEqual(self.run_cli("set", "remote-access", "enforcement", "enforce")[0], 0)
        self.assertEqual(v24.get_access_policy(self.plane, "remote")["enforcement"], "enabled")
        for plane in ("internet-access", "ai-access"):
            rc, _out, err = self.run_cli("set", plane, "enforcement", "bypass")
            self.assertNotEqual(rc, 0)
            self.assertIn("Remote Access", err)

    def test_the_grammar_knows_the_command_and_keeps_the_word_from_being_a_rule(self):
        for word in ("bypass", "enforce"):
            match = grammar.match(["set", "remote-access", "enforcement", word], "server")
            self.assertEqual(match.get("status"), "ok", match)
        self.assertNotEqual(grammar.match(["set", "remote-access", "enforcement", "off"], "server").get("status"), "ok")
        for family in ("remote", "internet"):
            with self.assertRaisesRegex(ControlPlaneError, "reserved"):
                v24.set_access_rule(self.plane, family, "enforcement", mode="whitelist", source="src",
                                    destination="dst", service="ssh", enabled=True, oneshot=True, confirm=True)

    def test_a_configuration_file_can_say_all_three_and_only_for_remote_access(self):
        self.rule()
        for word in ("disabled", "bypassed", "enabled"):
            plan = bundle.prepare_v24_plan(self.plane, HEAD + "  remoteAccess:\n    enforcement: %s\n" % word,
                                           role="server")
            text = "\n".join(str(item) for item in plan.security_impact)
            self.assertTrue(text, word)
            if word == "disabled":
                self.assertIn("DENY ALL", text)
            if word == "bypassed":
                self.assertIn("ALLOW ALL", text)
            bundle.apply_v24_plan(self.plane, plan, confirm=True)
            self.assertEqual(v24.get_access_policy(self.plane, "remote")["enforcement"], word)
        for key in ("internetAccess", "aiAccess"):
            with self.assertRaisesRegex(ControlPlaneError, "bypassed"):
                bundle.prepare_v24_plan(self.plane, HEAD + "  %s:\n    enforcement: bypassed\n" % key, role="server")

    def test_a_restore_that_bypasses_the_rules_counts_as_broadening(self):
        rank = v24._policy_restrictiveness_rank
        self.assertGreater(rank("whitelist", "disabled", plane="remote", enabled_rules=1),
                           rank("whitelist", "enabled", plane="remote", enabled_rules=1))
        self.assertLess(rank("whitelist", "bypassed", plane="remote", enabled_rules=1),
                        rank("blacklist", "enabled", plane="remote", enabled_rules=1))
        self.assertIn("ALLOW ALL", v24._policy_effective_label("whitelist", "bypassed", 1, plane="remote"))
        self.assertIn("DENY ALL", v24._policy_effective_label(None, "disabled", 0, plane="remote"))

    def test_without_a_policy_nobody_connects_and_everyone_is_an_explicit_choice(self):
        action, compiled, sources, reason = self.action(OUT)
        self.assertEqual((action, compiled, sources), ("DENY", "whitelist", False))
        self.assertIn("No Policy", reason)
        self.assertIn("DENY", v24._policy_effective_label(None, "enabled", 0, plane="remote"))
        v24.set_policy_enforcement(self.plane, "remote", "bypassed", confirm=True)
        self.assertEqual(self.action(OUT)[:2], ("ALLOW", "open"))

    def test_the_first_blacklist_rule_opens_access_and_asks(self):
        with self.assertRaises(ConfirmationRequired) as raised:
            v24.set_access_rule(self.plane, "remote", "block", mode="blacklist", source="src", destination="dst",
                                service="ssh", enabled=True, oneshot=True)
        self.assertTrue(raised.exception.impact["access_broadened"])
        self.assertIsNone(v24.get_access_policy(self.plane, "remote")["mode"])

    def test_a_reset_closes_every_plane(self):
        self.rule()
        self.assertEqual(self.action(IN)[0], "ALLOW")
        v24.reset_access_policy(self.plane, "remote", confirm=True)
        self.assertEqual(self.action(IN)[:2], ("DENY", "whitelist"))

    def test_a_database_from_before_keeps_its_access_once(self):
        conn = self.plane.conn
        for before, after in (((None, "enabled"), "bypassed"), (("whitelist", "disabled"), "bypassed"),
                              (("whitelist", "enabled"), "enabled")):
            conn.execute("DELETE FROM system_meta WHERE key='remote_access_denies_by_default'")
            conn.execute("UPDATE access_policies SET mode=?, enforcement=? WHERE plane='remote'", before)
            v24.ensure_v2_schema(conn)
            self.assertEqual(v24.get_access_policy(self.plane, "remote")["enforcement"], after)
            conn.execute("UPDATE access_policies SET enforcement='disabled' WHERE plane='remote'")
            v24.ensure_v2_schema(conn)
            self.assertEqual(v24.get_access_policy(self.plane, "remote")["enforcement"], "disabled")

    def test_a_rule_that_does_not_decide_now_says_so(self):
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.addCleanup(os.environ.pop, "DRLINK_CONFIRM", None)
        rule = ("set", "remote-access", "office", "mode", "whitelist", "source", "src", "destination", "dst", "service", "ssh", "enabled")
        for state, action, words in (("bypassed", "ALLOW", ("BYPASSED", "ALLOW ALL", "set remote-access enforcement enforce")),
                                     ("disabled", "DENY", ("STOPPED", "DENY ALL", "set remote-access enabled"))):
            v24.set_policy_enforcement(self.plane, "remote", state, confirm=True)
            rc, shown, err = self.run_cli(*rule)
            self.assertEqual(rc, 0, err)
            self.assertEqual(self.action(OUT)[0], action, "the state itself stays the choice of the operator")
            for word in words:
                self.assertIn(word, shown)
        v24.set_policy_enforcement(self.plane, "remote", "enabled", confirm=True)
        _rc, shown, _err = self.run_cli(*rule)
        self.assertNotIn("enforcement", shown)

    def test_a_restore_of_a_database_from_before_is_judged_by_what_it_will_mean(self):
        import sqlite3

        self.rule()
        for mode, enforcement in ((None, "enabled"), ("whitelist", "disabled")):
            before = sqlite3.connect(":memory:")
            self.addCleanup(before.close)
            before.row_factory = sqlite3.Row
            self.plane.conn.backup(before)
            before.execute("DELETE FROM system_meta WHERE key='remote_access_denies_by_default'")
            before.execute("UPDATE access_policies SET mode=?, enforcement=? WHERE plane='remote'", (mode, enforcement))
            impact = v24.restore_access_security_impact(self.plane.conn, before)
            self.assertTrue(impact["access_broadened"], (mode, enforcement, impact))
            self.assertIn("ALLOW ALL", str(impact))
            v24.ensure_v2_schema(before)
            self.assertEqual(before.execute("SELECT enforcement FROM access_policies WHERE plane='remote'").fetchone()[0], "bypassed")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""F-011 regression: concurrent Remote Access rule edits must not silently lose an update.

C-011 (claude-run-20261112) showed two operators editing the same enabled rule
at once: both received "rule set" success and the earlier edit vanished. An
answer now belongs to the state that its question showed, for every kind of
object, rule and policy, and every rule update advances the row_version.
"""
from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane
import drlink_control_cli as cli
import drlink_v24 as v24


class AccessRuleLostUpdateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-rule-lost-update-")
        Path(self.tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/drlink/config.json").write_text(
            '{"role":"server"}\n', encoding="utf-8"
        )
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ.pop("DRLINK_EXPECTED_REVISION", None)
        plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(plane.conn)
        v24.ensure_policy_mode(plane, "remote", "blacklist", oneshot=True)  # the first Rule would ask for it
        plane.close()
        for argv in (
            ["set", "network-object", "src-a", "type", "ip", "value", "198.51.100.1"],
            ["set", "network-object", "src-b", "type", "ip", "value", "198.51.100.2"],
            ["set", "network-object", "dst-c", "type", "ip", "value", "198.51.100.3"],
            ["set", "service-object", "svc-a", "type", "tcp", "port", "18801"],
            ["set", "service-object", "svc-b", "type", "tcp", "port", "18802"],
            [
                "set", "remote-access", "r1", "mode", "blacklist", "source", "src-a",
                "destination", "dst-c", "service", "svc-a", "enabled",
            ],
        ):
            rc, _o, err = self._dispatch(argv)
            self.assertEqual(rc, 0, "%s: %s" % (argv, err))

    def tearDown(self):
        os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)

    def _dispatch(self, argv):
        plane = ControlPlane(self.tmp)
        out, err = io.StringIO(), io.StringIO()
        try:
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli.dispatch(argv, root=self.tmp, plane=plane)
            return rc, out.getvalue(), err.getvalue()
        finally:
            plane.close()

    def _rule_state(self):
        plane = ControlPlane(self.tmp)
        try:
            row = plane._get_rule("remote", "r1")
            src = plane.conn.execute(
                "SELECT o.name FROM rule_sources s JOIN objects o ON o.id = s.ref_id "
                "WHERE s.rule_id = ?",
                (row["id"],),
            ).fetchone()[0]
            svc = plane.conn.execute(
                "SELECT s.name FROM rule_service_refs r JOIN service_objects s ON s.id = r.ref_id "
                "WHERE r.rule_id = ?",
                (row["id"],),
            ).fetchone()[0]
            return src, svc, int(row["row_version"])
        finally:
            plane.close()

    def test_selector_edit_advances_row_version(self):
        _src, _svc, before = self._rule_state()
        with mock.patch.object(cli, "_confirm_from_stdin", return_value=True):
            rc, _o, err = self._dispatch(
                ["set", "remote-access", "r1", "source", "src-b"]
            )
        self.assertEqual(rc, 0, err)
        src, _svc, after = self._rule_state()
        self.assertEqual(src, "src-b")
        self.assertGreater(after, before)

    def test_edit_during_confirmation_prompt_is_rejected(self):
        """Operator B reviews, A commits while B's prompt is open, B answers y."""
        calls = {"n": 0}

        def prompt_b_while_a_commits(_message):
            calls["n"] += 1
            # Operator A commits a different edit during B's prompt window.
            with mock.patch.object(cli, "_confirm_from_stdin", return_value=True):
                rc, _o, err = self._dispatch(
                    ["set", "remote-access", "r1", "source", "src-b"]
                )
            self.assertEqual(rc, 0, err)
            return True

        with mock.patch.object(cli, "_confirm_from_stdin", side_effect=prompt_b_while_a_commits):
            rc, _out, err = self._dispatch(
                ["set", "remote-access", "r1", "service", "svc-b"]
            )
        self.assertEqual(calls["n"], 1)
        self.assertEqual(rc, 1, "stale confirmed edit must fail closed")
        self.assertIn("since you reviewed it", err)
        self.assertIn("No changes were applied", err)
        src, svc, _ver = self._rule_state()
        self.assertEqual(src, "src-b", "A's committed edit must be preserved")
        self.assertEqual(svc, "svc-a", "B's stale edit must not be applied")

    def _confirmed_while(self, meanwhile, *argv):
        """``argv`` asks; before y is answered another administrator runs ``meanwhile``."""
        def prompt(_message):
            with mock.patch.object(cli, "_confirm_from_stdin", return_value=True):
                for other in meanwhile:
                    rc, _o, err = self._dispatch(other.split())
                    self.assertEqual(rc, 0, err)
            return True

        with mock.patch.object(cli, "_confirm_from_stdin", side_effect=prompt) as asked:
            rc, _o, err = self._dispatch(list(argv[0].split()))
        self.assertEqual(asked.call_count, 1, argv)
        return rc, err

    def _ok(self, *commands):
        with mock.patch.object(cli, "_confirm_from_stdin", return_value=True):
            for command in commands:
                rc, _o, err = self._dispatch(command.split())
                self.assertEqual(rc, 0, "%s: %s" % (command, err))

    def _ai_rule(self):
        plane = ControlPlane(self.tmp)
        plane.conn.execute("INSERT INTO ai_principals(id,name,enabled,credential_status,row_version,created_at,updated_at) "
                           "VALUES('aip_1','bot',1,'verified',1,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')")
        plane.close()
        self._ok("set permission-object ro permissions file-read",
                 "set permission-object rw permissions file-read,file-write",
                 "set permission-group team members ro",
                 "set ai-access r1 source bot destination src-a permission ro enabled",
                 "set ai-access r2 source bot destination src-a permission team enabled")

    def test_no_kind_of_change_is_overwritten_by_an_answer_to_an_older_question(self):
        self._ai_rule()
        self._ok("set network-group ng members src-a", "set service-group sg members svc-a", "set service-group spare members svc-a",
                 "set remote-access r3 source ng destination dst-c service sg enabled")
        dump = None
        for meanwhile, command in (
            ("set ai-access r1 destination src-b", "set ai-access r1 permission rw"),
            ("set ai-access r1 permission rw", "unset ai-access r1"),
            ("set permission-object ro permissions file-read,process-read", "set permission-object ro permissions file-write"),
            ("set permission-group team members ro,rw", "set permission-group team members rw"),
            ("set network-object src-a value 198.51.100.77", "set network-object src-a value 198.51.100.78"),
            ("set network-group ng members src-a,src-b", "set network-group ng members src-b"),
            ("set service-object svc-a port 18901", "set service-object svc-a port 18902"),
            ("set service-group sg members svc-a,svc-b", "set service-group sg members svc-b"),
            ("set service-group spare members svc-b", "unset service-group spare"),
            ("set remote-access r1 source src-b", "unset remote-access r1"),
            ("set remote-access r4 source src-a destination dst-c service svc-b enabled", "unset remote-access policy"),
            ("set remote-access r5 source src-a destination dst-c service svc-b enabled", "set remote-access disabled"),
        ):
            with self.subTest(command=command):
                if command == "unset ai-access r1":     # a question comes with the last Rule only
                    self._ok("set ai-access r2 disabled")
                elif meanwhile.startswith("set permission"):
                    self._ok("set ai-access r2 enabled")
                rc, err = self._confirmed_while([meanwhile], command)
                self.assertEqual(rc, 1, err)
                self.assertIn("since you reviewed it", err)
                self.assertIn("No changes were applied", err)
                self.assertNotEqual(dump, self._revision())
                dump = self._revision()
        self.assertEqual(self._summary("ai_policy_rules", "r1"), 1)
        self.assertEqual(self._summary("service_groups", "spare"), 1)
        self.assertEqual(self._summary("policy_rules", "r5"), 1)

    def _revision(self):
        plane = ControlPlane(self.tmp)
        try:
            return plane.current_revision()
        finally:
            plane.close()

    def _summary(self, table, name):
        plane = ControlPlane(self.tmp)
        try:
            return plane.conn.execute("SELECT count(*) FROM %s WHERE name=?" % table, (name,)).fetchone()[0]
        finally:
            plane.close()

    def test_a_change_of_something_else_does_not_refuse_the_answer(self):
        self._ai_rule()
        for command in ("set remote-access r1 service svc-b", "unset permission-object rw", "set ai-access r2 destination src-b"):
            rc, err = self._confirmed_while(["set network-object other-%d type ip value 203.0.113.9" % self._revision()], command)
            self.assertEqual(rc, 0, err)

    def test_a_rule_deleted_during_the_question_is_not_created_again(self):
        rc, err = self._confirmed_while(
            ["unset remote-access r1"], "set remote-access r1 source src-b destination dst-c service svc-b disabled")
        self.assertEqual(rc, 1, err)
        self.assertEqual(self._summary("policy_rules", "r1"), 0)

    def test_one_question_shows_every_effect_of_one_command(self):
        self._ai_rule()
        shown = []
        with mock.patch.object(cli, "_confirm_from_stdin", side_effect=lambda text: shown.append(text) and False):
            self._dispatch("set ai-access r1 expires 1h".split())
        self.assertEqual(shown, [])
        self._ok("set ai-access r1 expires 1h")
        with mock.patch.object(cli, "_confirm_from_stdin", side_effect=lambda text: bool(shown.append(text))):
            self._dispatch("set ai-access r1 permission rw destination src-b expires never".split())
        self.assertIn("Rule never expires", shown[0])
        self.assertIn("destination=src-a; permission=ro", shown[0])
        self.assertIn("destination=src-b; permission=rw", shown[0])

    def test_uncontended_confirmed_edit_still_succeeds(self):
        with mock.patch.object(cli, "_confirm_from_stdin", return_value=True):
            rc, _o, err = self._dispatch(
                ["set", "remote-access", "r1", "source", "src-b", "service", "svc-b"]
            )
        self.assertEqual(rc, 0, err)
        src, svc, _ver = self._rule_state()
        self.assertEqual((src, svc), ("src-b", "svc-b"))


if __name__ == "__main__":
    unittest.main()

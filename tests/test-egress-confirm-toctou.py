#!/usr/bin/env python3
"""What the operator confirms is the Internet Access Rule that the question showed.

Another session commits a change while the question is open. The answer then no longer belongs to
the stored Rule, so nothing is applied.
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

import drlink_control_cli as cli  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402


class RuleConfirmToctouTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        config = Path(self.root, "etc/drlink/config.json")
        config.parent.mkdir(parents=True)
        config.write_text('{"role":"server"}\n', encoding="utf-8")
        patcher = mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": self.root})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("DRLINK_CONFIRM", None)
        self.plane = ControlPlane(self.root)
        self.addCleanup(self.plane.close)
        for name, value in (("office", "10.0.0.0/24"), ("lab", "10.1.0.0/16"), ("moved", "10.9.9.0/24")):
            v24.set_network_object(self.plane, name, type="cidr", value=value, oneshot=True)
        v24.set_network_object(self.plane, "vendor", type="fqdn", value="api.example.com", oneshot=True)
        v24.set_service_object(self.plane, "https", type="tcp", port=443, oneshot=True)
        self.add("alpha", self.plane)

    def add(self, name, plane, source="office"):
        v24.set_access_rule(plane, "internet", name, mode="whitelist", source=source, destination="vendor",
                            service="https", enabled=True, oneshot=True, confirm=True)

    def rule(self, name):
        found = [rule for rule in self.plane.list_rules("internet") if rule["name"] == name]
        return (found[0]["id"], found[0]["sources"]) if found else None

    def answer_yes_after(self, change, *words):
        """Run the command; while its question is open, another session runs `change`."""
        asked = []

        def question(text):
            asked.append(text)
            if change is not None:
                other = ControlPlane(self.root)
                try:
                    change(other)
                finally:
                    other.close()
            return True

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), mock.patch.object(cli, "_confirm_from_stdin", question):
            code = cli.dispatch(list(words), root=self.root, plane=self.plane)
        self.assertEqual(len(asked), 1, out.getvalue() + err.getvalue())
        return code, out.getvalue() + err.getvalue()

    def move(self, plane):
        v24.set_access_rule(plane, "internet", "alpha", source="moved", confirm=True)

    def test_without_a_change_the_answer_counts(self):
        code, text = self.answer_yes_after(None, "set", "internet-access", "alpha", "source", "lab")
        self.assertEqual((code, self.rule("alpha")[1]), (0, ["lab"]), text)
        code, text = self.answer_yes_after(None, "unset", "internet-access", "alpha")
        self.assertEqual((code, self.rule("alpha")), (0, None), text)

    def test_an_edit_of_a_rule_that_changed_is_refused(self):
        code, text = self.answer_yes_after(self.move, "set", "internet-access", "alpha", "source", "lab")
        self.assertEqual((code, self.rule("alpha")[1]), (1, ["moved"]), text)

    def test_removing_a_rule_that_is_gone_fails(self):
        code, text = self.answer_yes_after(
            lambda plane: v24.unset_access_rule(plane, "internet", "alpha", confirm=True),
            "unset", "internet-access", "alpha")
        self.assertEqual(code, 1, text)
        self.assertIn("Rule 'alpha' was not found", text)


if __name__ == "__main__":
    unittest.main()

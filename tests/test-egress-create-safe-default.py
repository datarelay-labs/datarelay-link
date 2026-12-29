#!/usr/bin/env python3
"""An Internet Access Rule opens nothing that was not asked for (AUDIT-008).

Whether a new Rule is enabled is the operator's decision, never a default, and a Rule that lacks a
part is refused as a whole. All of it through the public command dispatch and the runtime decision.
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
import drlink_runtime_policy as RP  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

SOURCE, TARGET = "10.20.30.40", "8.8.8.8"
FIELDS = {"mode": "whitelist", "source": "office", "destination": "vendor", "service": "https"}


class InternetRuleSafeDefaultTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        config = Path(tmp.name, "etc/drlink/config.json")
        config.parent.mkdir(parents=True)
        config.write_text('{"role":"server"}\n', encoding="utf-8")
        patcher = mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("DRLINK_CONFIRM", None)
        self.root = tmp.name
        self.plane = ControlPlane(tmp.name)
        self.addCleanup(self.plane.close)
        v24.set_network_object(self.plane, "office", type="ip", value=SOURCE, oneshot=True)
        v24.set_network_object(self.plane, "vendor", type="ip", value=TARGET, oneshot=True)
        v24.set_service_object(self.plane, "https", type="tcp", port=443, oneshot=True)

    def command(self, *words):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), mock.patch("sys.stdin", io.StringIO("")):
            code = cli.dispatch(list(words), root=self.root, plane=self.plane)
        return code, out.getvalue() + err.getvalue()

    def set_rule(self, *state, **changes):
        fields = {**FIELDS, **changes}
        words = [word for name, value in fields.items() if value is not None for word in (name, value)]
        return self.command("set", "internet-access", "vendor-api", *words, *state)

    def decision(self):
        return RP.authorize_internet(self.plane, source_ip=SOURCE, hostname=TARGET, port=443,
                                     protocol="https", candidate_ips=[TARGET])["decision"]

    def rules(self):
        return [(row["name"], row["enabled"]) for row in self.plane.conn.execute("SELECT * FROM policy_rules")]

    def test_a_rule_without_a_state_is_refused_and_nothing_is_stored(self):
        before = self.plane.current_revision()
        code, text = self.set_rule()
        self.assertEqual(code, 2, text)
        self.assertRegex(text, r"Missing:\n  enabled\|disabled\n")
        self.assertIn("No changes were applied.", text)
        self.assertEqual((self.rules(), self.plane.current_revision()), ([], before))

    def test_a_rule_without_a_source_destination_or_service_is_refused(self):
        for part in ("source", "destination", "service"):
            with self.subTest(part=part):
                code, text = self.set_rule("enabled", **{part: None})
                self.assertEqual(code, 2, text)
                self.assertRegex(text, r"Missing:\n  %s\n" % part)
                self.assertEqual(self.rules(), [])

    def test_a_disabled_rule_allows_nothing_until_it_is_enabled(self):
        code, text = self.set_rule("disabled")
        self.assertEqual(code, 0, text)
        self.assertEqual((self.rules(), self.decision()), ([("vendor-api", 0)], RP.DECISION_DENY))
        with mock.patch.object(cli, "_confirm_from_stdin", return_value=True):
            code, text = self.command("set", "internet-access", "vendor-api", "enabled")
        self.assertEqual(code, 0, text)
        self.assertEqual((self.rules(), self.decision()), ([("vendor-api", 1)], RP.DECISION_ALLOW))


if __name__ == "__main__":
    unittest.main()

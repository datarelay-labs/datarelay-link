#!/usr/bin/env python3
"""F-07 / F-09: object and group wizards.

F-07: a Network Group holds Network Objects only, so its Wizard never offers "+ Create
Network Group" (the Rule Wizard selectors still do). F-09: applying an unchanged Network
Object, Network Group, Service Group or Permission Group through the Wizard writes no
revision; a real change still writes exactly one.
"""
from __future__ import annotations

import io as _io
import re
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
import product_fixtures  # noqa: E402,F401
from drlink_v24_wizard import (  # noqa: E402
    ScriptedIO,
    WizardCancelled,
    WizardSession,
    _select_network_selector,
    run_network_group_wizard,
    run_network_object_wizard,
    run_permission_group_wizard,
    run_permission_object_wizard,
    run_service_group_wizard,
    run_service_object_wizard,
    set_wizard_io,
)
import drlink_v24_wizard as wizard  # noqa: E402


class WizardFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-f07-f09-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plane = ControlPlane(self.tmp)
        self.addCleanup(self.plane.close)
        self.addCleanup(set_wizard_io, None)
        v24.ensure_v2_schema(self.plane.conn)
        p = self.plane
        v24.set_network_object(p, "net-a", type="ip", value="198.51.100.1", oneshot=True)
        v24.set_network_object(p, "net-b", type="ip", value="198.51.100.2", oneshot=True)
        v24.set_network_group(p, "grp-net", members=["net-a"], oneshot=True)
        v24.set_service_group(p, "grp-svc", members=["ssh"], oneshot=True)
        v24.set_permission_object(p, "perm-a", permissions=["command-exec"], oneshot=True)
        v24.set_permission_object(p, "perm-b", permissions=["host-info"], oneshot=True)
        v24.set_permission_group(p, "grp-perm", members=["perm-a"], oneshot=True)

    def run_wizard(self, wizard, name, answers):
        out: list = []
        set_wizard_io(ScriptedIO(list(answers), out=out))
        before = self.plane.current_revision()
        buf = _io.StringIO()
        with redirect_stdout(buf):
            code = wizard(self.plane, name)
        text = "".join(out) + buf.getvalue()
        return code, text, self.plane.current_revision() - before

    def index_of(self, wizard, name, member):
        """Menu number of an existing member, read from the first Members menu."""
        _code, text, _delta = self.run_wizard(wizard, name, ["0"])
        for line in text.splitlines():
            m = re.match(r"\s*(\d+)\)\s+(.*?)\s*$", line)
            if m and m.group(2) == member:
                return m.group(1)
        self.fail("%s not offered in:\n%s" % (member, text))


class NetworkGroupWizardOffersObjectsOnly(WizardFixture):
    def test_network_group_wizard_does_not_offer_network_group_creation(self):
        _code, text, _delta = self.run_wizard(run_network_group_wizard, "grp-new", ["0"])
        self.assertIn("+ Create Network Object", text)
        self.assertNotIn("+ Create Network Group", text)

    def test_rule_selectors_still_offer_inline_network_group_creation(self):
        out: list = []
        io = ScriptedIO(["0"], out=out)
        session = WizardSession("remote-access", "r1", "create", before={})
        try:
            _select_network_selector(io, self.plane, session, "Source")
        except WizardCancelled:
            pass
        self.assertIn("+ Create Network Group", "".join(out))


class UnchangedApplyWritesNoRevision(WizardFixture):
    def test_unchanged_network_object(self):
        _c, _t, delta = self.run_wizard(
            run_network_object_wizard, "net-a", ["198.51.100.1", "1"])
        self.assertEqual(delta, 0)

    def test_changed_network_object_is_one_revision(self):
        _c, _t, delta = self.run_wizard(
            run_network_object_wizard, "net-a", ["198.51.100.77", "1"])
        self.assertEqual(delta, 1)
        self.assertEqual(self.plane.get_object("net-a") is not None, True)

    def test_ipv6_objects_can_be_made(self):
        for name, kind, value in (("v6-host", "1", "2001:db8::10"), ("v6-net", "2", "2001:db8:1::/48")):
            _c, text, delta = self.run_wizard(run_network_object_wizard, name, [kind, value, "1"])
            self.assertEqual((delta, {o["name"]: o["value"] for o in v24.list_network_objects(self.plane)}.get(name)), (1, value), text)

    def test_a_wrong_address_is_refused_before_the_review(self):
        _c, text, delta = self.run_wizard(
            run_network_object_wizard, "net-a", ["198.51.100.300", "198.51.100.78", "1"])
        self.assertEqual(delta, 1)
        self.assertIn("Invalid IP address", text)

    def test_unchanged_network_group(self):
        a = self.index_of(run_network_group_wizard, "grp-net", "net-a")
        _c, _t, delta = self.run_wizard(run_network_group_wizard, "grp-net", [a, "n", "1"])
        self.assertEqual(delta, 0)

    def test_changed_network_group_is_one_revision(self):
        b = self.index_of(run_network_group_wizard, "grp-net", "net-b")
        _c, _t, delta = self.run_wizard(run_network_group_wizard, "grp-net", [b, "n", "1"])
        self.assertEqual(delta, 1)

    def test_unchanged_service_group(self):
        s = self.index_of(run_service_group_wizard, "grp-svc", "ssh")
        _c, _t, delta = self.run_wizard(run_service_group_wizard, "grp-svc", [s, "n", "1"])
        self.assertEqual(delta, 0)

    def test_changed_service_group_is_one_revision(self):
        s = self.index_of(run_service_group_wizard, "grp-svc", "https")
        _c, _t, delta = self.run_wizard(run_service_group_wizard, "grp-svc", [s, "n", "1"])
        self.assertEqual(delta, 1)

    def test_unchanged_permission_group(self):
        p = self.index_of(run_permission_group_wizard, "grp-perm", "perm-a")
        _c, _t, delta = self.run_wizard(run_permission_group_wizard, "grp-perm", [p, "n", "1"])
        self.assertEqual(delta, 0)

    def test_changed_permission_group_is_one_revision(self):
        p = self.index_of(run_permission_group_wizard, "grp-perm", "perm-b")
        _c, _t, delta = self.run_wizard(run_permission_group_wizard, "grp-perm", [p, "n", "1"])
        self.assertEqual(delta, 1)

    def test_new_group_with_inline_object_is_still_one_revision(self):
        # + Create Network Object is the entry after every listed object.
        create = str(len(v24.list_network_objects(self.plane)) + 1)
        _c, _t, delta = self.run_wizard(
            run_network_group_wizard, "grp-fresh",
            [create, "net-c", "1", "198.51.100.3", "y", "1", "n", "1"])
        self.assertEqual(delta, 1, _t)
        self.assertIsNotNone(self.plane.get_object_group("grp-fresh"))


class EffectsAreReviewed(WizardFixture):
    """What an enabled Rule covers changes with its objects: the Wizard says so and asks."""

    def setUp(self):
        super().setUp()
        p = self.plane
        v24.set_access_rule(p, "remote", "allow-net", mode="whitelist", source="grp-net", destination="net-b",
                            service="ssh", enabled=True, oneshot=True, confirm=True)
        p.set_ai_principal("bot", enabled=True)
        p.rotate_ai_credential("bot")
        v24.set_ai_access_rule(p, "bot-rule", source="bot", destination="server:self", permission="perm-b",
                               enabled=True, oneshot=True, confirm=True)

    def test_a_changed_group_names_the_rule_and_the_removed_member(self):
        b = self.index_of(run_network_group_wizard, "grp-net", "net-b")
        _c, text, delta = self.run_wizard(run_network_group_wizard, "grp-net", [b, "n", "1", "n"])
        self.assertIn("Current members: net-a", text)
        self.assertIn("Removed members : net-a", text)
        self.assertIn("allow-net", text)
        self.assertIn("No changes were applied.", text)
        self.assertEqual(delta, 0)
        self.assertEqual(wizard._members_of(self.plane, "network", "grp-net"), ["net-a"])
        _c, _t, delta = self.run_wizard(run_network_group_wizard, "grp-net", [b, "n", "1", "y"])
        self.assertEqual(delta, 1)
        self.assertEqual(wizard._members_of(self.plane, "network", "grp-net"), ["net-b"])

    def test_a_used_service_object_can_be_changed(self):
        _c, text, delta = self.run_wizard(run_service_object_wizard, "ssh", ["5", "2222", "1", "n"])
        self.assertEqual((delta, "allow-net" in text), (0, True), text)
        _c, _t, delta = self.run_wizard(run_service_object_wizard, "ssh", ["5", "2222", "1", "y"])
        self.assertEqual((delta, v24.get_service_object(self.plane, "ssh")["port"]), (1, 2222))

    def test_a_used_permission_object_can_be_changed(self):
        answers = [str(sorted(v24.PERMISSIONS).index("command-exec") + 1), "n", "1"]
        _c, text, delta = self.run_wizard(run_permission_object_wizard, "perm-b", answers + ["n"])
        self.assertEqual((delta, "bot-rule" in text), (0, True), text)
        self.assertIn("Removed permissions : host-info", text)
        _c, _t, delta = self.run_wizard(run_permission_object_wizard, "perm-b", answers + ["y"])
        self.assertEqual((delta, v24.expand_permissions(self.plane, "perm-b")), (1, {"command-exec"}))

    def test_an_inline_permission_does_not_replace_a_stored_one(self):
        out: list = []
        session = WizardSession("ai-access", "r", "create", before={})
        name = wizard._inline_permission_object(ScriptedIO(["perm-b", "GRP-PERM", "perm-new", "1", "n"], out=out),
                                                session, self.plane)
        self.assertEqual((name, "".join(out).count("already exists")), ("perm-new", 2))
        session.inline = [wizard.DraftObject("permission-object", "perm-b", {"permissions": ["command-exec"]})]
        with self.assertRaisesRegex(wizard.ControlPlaneError, "does not replace"):
            wizard._apply_inline_then(self.plane, session, lambda: None)
        self.assertEqual(v24.expand_permissions(self.plane, "perm-b"), {"host-info"})


if __name__ == "__main__":
    unittest.main()

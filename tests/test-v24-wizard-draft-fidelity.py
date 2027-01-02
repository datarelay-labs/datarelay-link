#!/usr/bin/env python3
"""Wizard draft fidelity (F-01/F-03/F-04/F-05).

The Remote Access / Internet Access Wizards must apply exactly what the operator reviewed:
the stored or drafted Enabled value is the default (never a silent re-enable), a draft object
that the operator abandoned in Review/Edit is never committed, and an optional Expires field
exists in the Edit path. Real ControlPlane fixtures and the real Wizard are used.
"""
from __future__ import annotations

import io
import itertools
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_cli as cli  # noqa: E402
import drlink_mgmt_sync as mgmt  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_v24_cli  # noqa: E402
import drlink_v24_wizard as wizard  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
from drlink_v24_wizard import ScriptedIO, set_wizard_io  # noqa: E402

_OPTION = re.compile(r"^\s*(\d+)\) (.+)$")


class LabelIO(ScriptedIO):
    """Answers by the label shown in the latest menu; other answers are typed as-is."""

    def __init__(self, answers):
        super().__init__(answers)
        self._menu: dict[str, str] = {}
        self._seen: dict[str, str] = {}

    def write(self, text):
        super().write(text)
        for line in str(text).splitlines():
            found = _OPTION.match(line)
            if found:
                self._seen[found.group(2).strip()] = found.group(1)

    def ask(self, prompt=""):
        self._menu, self._seen = dict(self._seen), {}
        raw = super().ask(prompt)
        return self._menu.get(raw, raw)


def _server_root(tmp: str) -> None:
    for sub in ("etc/frp", "etc/drlink", "var/lib/drlink"):
        Path(tmp, sub).mkdir(parents=True, exist_ok=True)
    Path(tmp, "etc/frp/frps.toml").write_text('bindPort = 7000\n', encoding="utf-8")


class WizardDraftFidelity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-wizfid-")
        _server_root(self.tmp)
        os.environ.update({"FRP_DEPLOY_TEST_ROOT": self.tmp, "DRLINK_CONFIRM": "yes",
                           "DRLINK_SKIP_ACTIVATION": "1"})
        self.plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.plane.conn)
        for name, value in (("ubuntu-prod", "198.51.100.10"), ("lab", "198.51.100.20")):
            self.plane.set_object_type(name, "host")
            self.plane.set_object_value(name, value)
        v24.set_service_object(self.plane, "ssh", type="tcp", port=22, oneshot=True)
        self._rule("base")  # the first Rule fixes the whitelist policy, so the Wizard never asks the mode

    def tearDown(self):
        set_wizard_io(None)
        self.plane.close()
        for key in ("FRP_DEPLOY_TEST_ROOT", "DRLINK_CONFIRM", "DRLINK_SKIP_ACTIVATION"):
            os.environ.pop(key, None)

    def _rule(self, name, **kwargs):
        kwargs.setdefault("enabled", True)
        v24.set_access_rule(self.plane, "remote", name, mode="whitelist", source="ubuntu-prod",
                            destination="lab", service="ssh", oneshot=True, **kwargs)

    def _wizard(self, name, answers, family="remote-access"):
        scripted = LabelIO(answers)
        set_wizard_io(scripted)
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.dispatch(["set", family, name], root=self.tmp, plane=self.plane)
        return rc, out.getvalue() + "".join(scripted.out)

    def _saved(self, name):
        return self.plane._get_rule("remote", name)

    def test_enter_at_enabled_keeps_a_disabled_rule_disabled(self):
        self._rule("keep-off", enabled=False)
        self.assertEqual(self._saved("keep-off")["enabled"], 0)
        rc, text = self._wizard("keep-off", ["ubuntu-prod", "lab", "ssh", "", "", "Apply"])
        self.assertEqual(rc, 0, text)
        self.assertEqual(self._saved("keep-off")["enabled"], 0, text)
        self.assertIn("Enabled     : NO", text)

    def test_edit_after_choosing_no_keeps_the_disabled_draft(self):
        rc, text = self._wizard("draft-off", ["ubuntu-prod", "lab", "ssh", "n", "never", "Edit",
                                              "ubuntu-prod", "lab", "ssh", "", "", "Apply"])
        self.assertEqual(rc, 0, text)
        self.assertEqual(self._saved("draft-off")["enabled"], 0, text)

    def test_new_rule_still_defaults_to_enabled(self):
        rc, text = self._wizard("fresh-on", ["ubuntu-prod", "lab", "ssh", "", "never", "Apply"])
        self.assertEqual(rc, 0, text)
        self.assertEqual(self._saved("fresh-on")["enabled"], 1, text)

    def test_abandoned_inline_object_is_not_committed(self):
        rc, text = self._wizard("abandon", [
            "+ Create Network Object", "tmp-src", "ip", "203.0.113.10", "lab", "ssh", "y", "never", "Edit",
            "ubuntu-prod", "lab", "ssh", "y", "", "Apply"])
        self.assertEqual(rc, 0, text)
        self.assertIsNotNone(self._saved("abandon"), text)
        self.assertIsNone(self.plane.get_object("tmp-src"), "the abandoned draft object was committed")

    def test_a_value_drafted_twice_offers_the_first_draft(self):
        session = wizard.WizardSession("remote-access", "r", "create", before={})
        scripted = LabelIO(["one", "ip", "203.0.113.10", "two", "ip", "203.0.113.10", "y",
                            "web-a", "tcp", "8443", "web-b", "tcp", "8443", "y"])
        network = lambda: wizard._inline_network_object(scripted, session, self.plane)
        service = lambda: wizard._inline_service_object(scripted, session, plane=self.plane)
        self.assertEqual([network(), network(), service(), service()], ["one", "one", "web-a", "web-a"])
        self.assertEqual([d.name for d in session.inline], ["one", "web-a"])

    def test_ctrl_c_after_a_stored_fqdn_service_says_stored(self):
        initial = {"destination": "this-host", "service": "ssh", "enabled": True}
        catalog, out = {"serviceObjects": [{"name": "ssh", "type": "tcp"}]}, io.StringIO()
        with mock.patch.object(v24, "resolve_agent_pending_web_for_edit", return_value=None), \
                mock.patch.object(mgmt, "fetch_server_catalog", return_value=catalog), \
                mock.patch.object(mgmt, "pending_web_catalog_records", return_value=("e", [])), \
                mock.patch.object(mgmt, "preview_web_name_on_server", return_value={}), \
                mock.patch.object(mgmt, "pending_web_selector_review", return_value={}), \
                mock.patch.object(v24, "change_pending_web_agent", return_value={}) as stored, \
                mock.patch.object(drlink_v24_cli, "_connect_pending_web", side_effect=KeyboardInterrupt), \
                redirect_stdout(out):
            rc = wizard._reviewed_web_wizard(self.plane, LabelIO(["http", "Apply"]), "site", initial=initial)
        stored.assert_called_once()
        self.assertEqual(rc, 1)
        self.assertIn("The change is stored", out.getvalue())
        self.assertNotIn("No changes were applied", out.getvalue())

    def test_inline_object_that_stays_selected_is_still_created(self):
        rc, text = self._wizard("keep-inline", [
            "+ Create Network Object", "kept-src", "ip", "203.0.113.11", "lab", "ssh", "y", "never", "Edit",
            "kept-src", "lab", "ssh", "y", "", "Apply"])
        self.assertEqual(rc, 0, text)
        self.assertIsNotNone(self.plane.get_object("kept-src"), text)

    def test_a_new_rule_asks_how_long_it_is_valid_and_assumes_nothing(self):
        """A new Rule was stored as permanent without a word; only Edit in the Review led to the question."""
        import drlink_rule_expiry as rx
        for answer, label, expires in (("never", "permanent", False), ("1h", "", True), ("24h", "", True), ("7d", "", True)):
            for family, name in (("remote-access", "exp-" + answer), ("internet-access", "net-" + answer)):
                destination = "lab" if family == "remote-access" else "out"
                if family == "internet-access" and not self.plane.get_object("out"):
                    self.plane.set_object_type("out", "fqdn")
                    self.plane.set_object_value("out", "example.org")
                rc, text = self._wizard(name, ["ubuntu-prod", destination, "ssh", "y", answer, "Apply"], family)
                self.assertEqual(rc, 0, text)
                self.assertIn("How long should this rule remain active?", text)
                # The Review shows the end that Apply stores.
                saved = self.plane._get_rule("remote" if family == "remote-access" else "internet", name)
                self.assertEqual(rx.row_expires_at(saved) is not None, expires, text)
                self.assertRegex(text, r"Expires     : %s" % (r".*\d{4}-\d\d-" if expires else "permanent"))
        rc, text = self._wizard("exp-enter", ["ubuntu-prod", "lab", "ssh", "y", "", "cancel"])
        self.assertIn("Invalid selection", text, "Enter alone chooses nothing for a new Rule")
        self.assertIsNone(self._saved("exp-enter"))

    def test_an_edit_shows_the_present_end_and_keeps_the_choice_through_the_review(self):
        import drlink_rule_expiry as rx
        self._rule("exp-edit")
        rc, text = self._wizard("exp-edit", ["ubuntu-prod", "lab", "ssh", "y", "Custom duration or expiration", "90m", "Edit",
                                             "ubuntu-prod", "lab", "ssh", "y", "", "Apply"])
        self.assertEqual(rc, 0, text)
        self.assertIn("Keep the present setting: permanent", text)
        self.assertIn("90m (chosen before)", text)
        self.assertIsNotNone(rx.row_expires_at(self._saved("exp-edit")), text)
        rc, text = self._wizard("exp-edit", ["cancel"])
        rc, text = self._wizard("exp-edit", ["ubuntu-prod", "lab", "ssh", "y", "", "cancel"])
        self.assertIn("Keep the present setting: expires 2", text)

    def test_the_review_of_an_edit_shows_a_change_of_the_end_only(self):
        self._rule("exp-after")
        rc, text = self._wizard("exp-after", ["ubuntu-prod", "lab", "ssh", "y", "24 hours", "Apply"])
        self.assertEqual(rc, 0, text)
        self.assertRegex(text, r"Before\n------\n(?:.+\n)*Expires : permanent\n\nAfter\n-----\nExpires : expires 2\S+ \(.* remaining\)\n\n1\) Apply")
        rc, text = self._wizard("exp-after", ["ubuntu-prod", "lab", "ssh", "y", "", "cancel"])
        self.assertRegex(text, r"Expires : expires 2.*\n\nAfter\n-----\n\n1\) Apply")

    def test_every_change_of_the_end_of_a_rule_takes_one_review_and_at_most_one_question(self):
        import drlink_rule_expiry as rx
        os.environ.pop("DRLINK_CONFIRM", None)              # the questions are really asked
        self._rule("ends")
        start, ticks = rx.utcnow(), itertools.count()       # a clock that moves a second with each look at it
        soon, over = (rx._fmt(start + timedelta(hours=hours)) for hours in (1, -1))
        for stored, (choice, days) in itertools.product(
                (None, soon, over), (("", None), ("Permanent (no end)", 0), ("24 hours", 1), ("7 days", 7))):
            with self.subTest(stored=stored, choice=choice):
                self.plane.conn.execute("UPDATE policy_rules SET expires_at=?,expiry_lapsed_for=NULL WHERE name='ends'", (stored,))
                self.plane.conn.commit()
                longer = days is not None and stored is not None
                with mock.patch.object(rx, "utcnow", lambda: start + timedelta(seconds=next(ticks))):
                    rc, text = self._wizard("ends", ["ubuntu-prod", "lab", "ssh", "y", choice, "Apply"] + ["y"] * longer)
                self.assertEqual(rc, 0, text[-1500:])
                self.assertEqual(text.count("Continue?"), int(longer), text[-1500:])
                saved = rx.row_expires_at(self._saved("ends"))
                if days is None:
                    self.assertEqual(saved, stored)
                elif days == 0:
                    self.assertIsNone(saved)
                else:
                    self.assertGreaterEqual(saved, rx._fmt(start + timedelta(days=days)))
                    self.assertIn("Expires     : expires %s (" % saved, text)
                    if longer:
                        self.assertIn("After:\n  Rule expires at %s" % saved, text)

    def test_existing_expiry_is_kept_on_enter_and_cleared_by_never(self):
        import drlink_rule_expiry as rx
        self._rule("exp-keep", expires="24h")
        before = rx.row_expires_at(self._saved("exp-keep"))
        self.assertIsNotNone(before)
        rc, text = self._wizard("exp-keep", ["ubuntu-prod", "lab", "ssh", "y", "", "Apply"])
        self.assertEqual(rc, 0, text)
        self.assertEqual(rx.row_expires_at(self._saved("exp-keep")), before, text)
        rc, text = self._wizard("exp-keep", ["ubuntu-prod", "lab", "ssh", "y", "never", "Apply"])
        self.assertEqual(rc, 0, text)
        self.assertIsNone(rx.row_expires_at(self._saved("exp-keep")), text)

    def test_invalid_expiry_stays_on_the_step_and_changes_nothing(self):
        rc, text = self._wizard("exp-bad", ["ubuntu-prod", "lab", "ssh", "y", "Custom duration or expiration", "tomorrow", "cancel"])
        self.assertEqual(rc, 0, text)
        self.assertIn("expires needs", text)
        self.assertIsNone(self._saved("exp-bad"))


    def test_inline_service_object_never_replaces_an_existing_definition(self):
        rc, text = self._wizard("dup-svc", ["ubuntu-prod", "lab", "+ Create Service Object", "ssh"])
        self.assertEqual(rc, 0, text)
        self.assertIn("already exists", text)
        row = self.plane.conn.execute("SELECT port FROM service_objects WHERE name='ssh'").fetchone()
        self.assertEqual(row["port"], 22, text)

    def test_inline_network_object_never_replaces_an_existing_definition(self):
        before = dict(self.plane.get_object("lab"))
        rc, text = self._wizard("dup-net", ["+ Create Network Object", "lab"])
        self.assertEqual(rc, 0, text)
        self.assertIn("already exists", text)
        self.assertEqual(dict(self.plane.get_object("lab")), before, text)

    def test_concurrent_inline_network_definition_is_create_only(self):
        from drlink_control_plane import ConcurrencyError
        session = wizard.WizardSession("remote-access", "race", "create")
        session.inline.append(wizard.DraftObject("network-object", "race-src",
                                                  {"type": "ip", "value": "203.0.113.10"}))
        self.plane.set_object_type("race-src", "host")
        self.plane.set_object_value("race-src", "203.0.113.99")
        with self.assertRaises(ConcurrencyError):
            wizard._apply_inline_then(self.plane, session, lambda: None, roots=("race-src",))
        self.assertEqual(self.plane._object_values(self.plane.get_object("race-src")["id"]), ["203.0.113.99"])

    def test_reviewed_reference_change_blocks_apply(self):
        from drlink_control_plane import ConcurrencyError
        session = wizard.WizardSession("remote-access", "race-rule", "create")
        reviewed = v24.review_definitions(self.plane, [("network", "lab")])
        self.plane.set_object_value("lab", "198.51.100.99")
        with self.assertRaises(ConcurrencyError):
            wizard._wizard_mutate(self.plane, "set remote-access race-rule", "wizard access rule", session,
                                  lambda: None, io=ScriptedIO([]), reviewed_definitions=reviewed)
        self.assertEqual(set(self.plane._object_values(self.plane.get_object("lab")["id"])),
                         {"198.51.100.20", "198.51.100.99"})

    def test_a_reference_changed_after_the_review_is_not_saved_by_the_wizard(self):
        """The whole public Wizard: another session changes the Object, the Service or the Group while Apply waits."""
        self.plane.set_object_type("spare", "host")
        self.plane.set_object_value("spare", "198.51.100.30")
        v24.set_network_group(self.plane, "labs", members=["lab"], oneshot=True)
        changes = {
            "object": ("lab", lambda: self.plane.set_object_value("lab", "198.51.100.99")),
            "service": ("lab", lambda: v24.set_service_object(self.plane, "ssh", type="tcp", port=2200, oneshot=True, confirm=True)),
            "group": ("labs", lambda: v24.set_network_group(self.plane, "labs", members=["lab", "spare"], oneshot=True, confirm=True)),
        }
        for kind, (destination, change) in changes.items():
            class RacingIO(LabelIO):
                def ask(io_self, *args, **kwargs):
                    answer = super(RacingIO, io_self).ask(*args, **kwargs)
                    if io_self._idx == len(io_self.answers):  # the answer Apply
                        change()
                    return answer
            with self.subTest(kind=kind):
                name = "race-" + kind
                with mock.patch.dict(globals(), {"LabelIO": RacingIO}):
                    rc, text = self._wizard(name, ["ubuntu-prod", destination, "ssh", "y", "never", "Apply"])
                self.assertIn("Review", text)
                self.assertIsNone(self._saved(name), text)
                self.assertNotEqual(rc, 0, text)

    def test_remote_review_says_when_the_rules_do_not_decide(self):
        for state, said, effect in (("disabled", "All remote connections are blocked", "DENY"), ("bypassed", "All connections are allowed and the access rules are ignored", "ALLOW")):
            self.plane.conn.execute("UPDATE access_policies SET mode='whitelist', enforcement=? WHERE plane='remote'", (state,))
            self.plane.conn.commit()
            rc, text = self._wizard("rule-" + state, ["ubuntu-prod", "lab", "ssh", "y", "never", "Apply"])
            self.assertEqual(rc, 0, text)
            self.assertIn(said, text)
            self.assertIn("effective access is " + effect, text)

    def _effect(self, name, answers, family="remote-access"):
        rc, text = self._wizard(name, answers + ["3"], family)
        self.assertEqual(rc, 0, text)
        found = re.search(r"\nEffect[^\n]*:\n((?:  .+\n)+)", text)
        self.assertIsNotNone(found, text)
        return found.group(1)

    def test_the_review_speaks_of_this_rule_and_not_of_all_access(self):
        """It said "All other access remains DENIED" although other Rules allow it."""
        answers = ["ubuntu-prod", "lab", "ssh", "y", "never"]
        for mode, this, rest in (("whitelist", "allows", "denied"), ("blacklist", "blocks", "allowed")):
            with self.subTest(mode=mode):
                self.plane.conn.execute("UPDATE access_policies SET mode=? WHERE plane='remote'", (mode,))
                self.plane.conn.commit()
                effect = self._effect("effect-" + mode, answers[:4 if mode == "blacklist" else 5])
                self.assertIn("This rule %s matching access." % this, effect)
                self.assertIn("Other active rules still apply.", effect)
                self.assertIn("Access that matches no active rule is %s by default." % rest, effect)
                self.assertNotIn("All other access", effect)

    def test_the_review_says_when_this_rule_has_no_effect(self):
        effect = self._effect("effect-off", ["ubuntu-prod", "lab", "ssh", "n", "never"])
        self.assertIn("This rule is disabled, so it has no effect now.", effect)
        self._rule("effect-over", expires="1h")
        self.plane.conn.execute("UPDATE policy_rules SET expires_at='2026-01-01T00:00:00Z' WHERE name='effect-over'")
        self.plane.conn.commit()
        effect = self._effect("effect-over", ["ubuntu-prod", "lab", "ssh", "y", ""])
        self.assertIn("This rule has expired, so it has no effect now.", effect)
        for text in (effect, self._effect("effect-over", ["ubuntu-prod", "lab", "ssh", "y", "24h"])):
            self.assertIn("Other active rules still apply.", text)
        self.assertNotIn("has expired", text, "a new end makes it count again")

    def test_a_stopped_internet_access_is_not_called_remote(self):
        self.plane.set_object_type("out", "fqdn")
        self.plane.set_object_value("out", "example.org")
        answers = ["ubuntu-prod", "out", "ssh", "y", "never"]
        self.assertIn("through this Server", self._wizard("net-on", answers + ["Apply"], "internet-access")[1])
        v24.set_policy_enforcement(self.plane, "internet", "disabled", confirm=True)
        effect = self._effect("net-off", answers, "internet-access")
        self.assertIn("Internet Access is stopped", effect)
        self.assertIn("effective access is DENY", effect)
        self.assertNotIn("remote connections", effect)

    def test_what_is_chosen_shows_what_it_stands_for(self):
        """Only names were shown, and two visits had different Objects under the same number."""
        self.plane.set_object_type("allow-all", "network")
        self.plane.set_object_value("allow-all", "0.0.0.0/0")
        self.plane.set_object_type("net10", "network")
        self.plane.set_object_value("net10", "10.0.0.0/8")
        self.plane.set_object_type("site", "fqdn")
        self.plane.set_object_value("site", "example.org")
        self.plane.upsert_client("e" * 32, label="test01", hostname="drlink-ubuntu22")
        v24.set_network_group(self.plane, "labs", members=["lab", "ubuntu-prod"], oneshot=True)
        v24.set_service_object(self.plane, "https", type="tcp", port=443, oneshot=True)
        v24.set_service_group(self.plane, "admin", members=["ssh", "https"], oneshot=True)
        rc, text = self._wizard("notes", ["allow-all", "test01", "ssh", "y", "never", "Apply"])
        self.assertEqual(rc, 0, text)
        for shown in ("lab \u2014 IP: 198.51.100.20", "allow-all \u2014 All IPv4 addresses (0.0.0.0/0)", "net10 \u2014 CIDR: 10.0.0.0/8",
                      "site \u2014 FQDN: example.org (name only; its address is not looked up here)", "labs \u2014 Network Group, 2 members",
                      "test01 \u2014 Managed Host; OS hostname: drlink-ubuntu22", "ssh \u2014 TCP/22", "admin \u2014 Service Group, 2 members: https, ssh"):
            self.assertRegex(text, r"\n\d+\) %s\n" % re.escape(shown))
        for line in ("Source      : allow-all \u2014 All IPv4 addresses (0.0.0.0/0)", "Destination : test01 \u2014 Managed Host; OS hostname: drlink-ubuntu22",
                     "Service     : ssh \u2014 TCP/22"):
            self.assertIn(line, text)
        view = self.plane._rule_view(self._saved("notes"))
        self.assertEqual((view["sources"], view["destinations"]), (["allow-all"], ["test01"]))

    def test_managed_endpoint_is_not_an_edit_or_delete_candidate(self):
        self.plane.upsert_client("d" * 32, label="managed-lab", hostname="managed-lab")
        self.assertNotIn("managed-lab", wizard._stored_names(self.plane, "network-object"))

    def test_non_ascii_digit_service_port_is_reprompted(self):
        io = ScriptedIO(["unicode-port", "tcp", "²", "8080"])
        session = wizard.WizardSession("service-object", "unicode-port", "create")
        self.assertEqual(wizard._inline_service_object(io, session, plane=self.plane), "unicode-port")
        self.assertIn("Enter a port between 1 and 65535.", "".join(io.out))
        self.assertEqual(session.inline[0].fields["port"], 8080)

    def test_remote_service_wizard_keeps_the_drafted_enabled_value_on_edit(self):
        rc, text = self._wizard("svc-draft", ["this-host", "ssh", "none", "n", "Edit",
                                              "this-host", "ssh", "", "", "Cancel"], family="remote-service")
        self.assertEqual(rc, 0, text)
        self.assertEqual(text.count("Enabled     : NO"), 2, text)
        self.assertNotIn("Enabled     : YES", text)

    def test_internet_destination_rejects_groups_that_include_a_managed_host(self):
        self.plane.upsert_client("d" * 32, label="managed-lab", hostname="managed-lab")
        v24.set_network_group(self.plane, "mixed-targets", members=["managed-lab", "lab"], oneshot=True)
        session = wizard.WizardSession("internet-access", "internet-test", "create")
        scripted = LabelIO(["mixed-targets", "lab"])
        result = wizard._select_network_selector(scripted, self.plane, session, "Destination", internet_dest=True)
        self.assertEqual(result, "lab")
        self.assertIn("directly or through a Network Group", "".join(scripted.out))

    def test_web_apply_binds_the_automatic_hostname_shown_in_review_and_reviews_again(self):
        self.plane.upsert_client("e" * 32, label="web-host", hostname="web-host")
        names = [{"hostname": "web-host-site.web.example.test", "hostname_intent": "auto"},
                 {"hostname": "web-host-site-2.web.example.test", "hostname_intent": "auto"}]
        changed = [v24.WebNameChanged("Name was reserved by another publication", "web-host-site-2.web.example.test"), {}]
        catalog = {"serviceObjects": [{"id": "svc", "name": "ssh", "type": "tcp", "port": 22,
                                      "application": "http", "generation": 1}]}
        with mock.patch.object(mgmt, "build_catalog_payload", return_value=catalog), \
             mock.patch("frp_server_config.load_config", return_value={}), \
             mock.patch("drlink_web_names.preview", side_effect=names), \
             mock.patch.object(mgmt, "pending_web_selector_review", return_value={}), \
             mock.patch.object(v24, "change_pending_web_managed", side_effect=changed) as apply, \
             mock.patch.object(wizard, "is_terminal", return_value=True), \
             mock.patch.object(drlink_v24_cli, "_sync_web"), \
             mock.patch.object(drlink_v24_cli, "_print_pending_web"), \
             redirect_stdout(io.StringIO()):
            rc = wizard._reviewed_web_wizard(self.plane, LabelIO(["1", "1"]), "site",
                client=self.plane.require_client("web-host"), initial={"destination": "this-host", "service": "ssh", "enabled": True})
        self.assertEqual(rc, 0)
        self.assertEqual([call.kwargs["expected_hostname"] for call in apply.call_args_list],
                         ["web-host-site.web.example.test", "web-host-site-2.web.example.test"])

    def test_system_execution_cancel_returns_success_without_mutation(self):
        out = io.StringIO()
        scripted = ScriptedIO([])
        with mock.patch.object(self.plane, "root", "/"), mock.patch.object(wizard.os, "geteuid", return_value=0), \
             mock.patch.object(wizard.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(wizard, "is_terminal", return_value=True), \
             mock.patch.object(wizard, "_local_execution_review", side_effect=wizard.WizardCancelled), \
             redirect_stdout(out):
            rc = wizard.run_local_execution_setup(self.plane, "configure", scripted)
        self.assertEqual(rc, 0)
        self.assertIn("No changes were applied", "".join(scripted.out))

    def test_unchanged_managed_service_review_does_not_show_blank_hostname_as_a_change(self):
        self.plane.upsert_client("f" * 32, label="remote-host", hostname="remote-host")
        existing = {"destination": "this-host", "service": "ssh", "enabled": True}
        answers = LabelIO(["", "ssh", "", "", "Apply"])
        out = io.StringIO()
        with mock.patch.object(v24, "_managed_remote_service_definition", return_value=existing), \
             mock.patch.object(v24, "queue_managed_remote_service", return_value={"id": "req"}), \
             redirect_stdout(out):
            rc = wizard._managed_remote_service(self.plane, "remote-host", "ssh", answers)
        self.assertEqual(rc, 0, out.getvalue())
        shown = "".join(answers.out)
        self.assertIn("Review", shown)
        self.assertNotIn("public_hostname", shown)
        self.assertIn("Before\n------\nDestination : this-host\nService : ssh\nEnabled : YES\nPublic Hostname : -\n\nAfter\n-----\n\n1) Apply", shown)


if __name__ == "__main__":
    unittest.main()

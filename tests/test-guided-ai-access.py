#!/usr/bin/env python3
"""``set ai-access`` for people, and the readiness it shows: always what the real decision says."""
import itertools
import json
import os
import pwd
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "tests")]
import drlink_ai_access_setup as access  # noqa: E402
import drlink_ai_readiness as readiness  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_v24_cli as cli  # noqa: E402
import drlink_v24_wizard as wizard  # noqa: E402
from drlink_control_db import ControlPlaneError  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
import product_fixtures  # noqa: E402,F401

A, B, C = "a" * 32, "b" * 32, "c" * 32
NEW = "New"


def account(name, uid, root=None, admin=False):
    home = root or "/home/" + name
    return {"identity": {"name": name, "uid": uid, "gid": uid, "home": home, "groups": [uid], "shell": "/bin/sh", "source": "a" * 64},
            "administrative": admin, "roots": [home], "cwd": home}


def profile(*accounts):
    return {"version": 1, "generation": "b" * 64, "default": accounts[0]["identity"]["name"],
            "accounts": {a["identity"]["name"]: a for a in accounts}}


class Setup(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="drlink-ai-access-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "etc/drlink").mkdir(parents=True)
        self.registry = self.tmp / "var/lib/drlink/registry.json"
        self.registry.parent.mkdir(parents=True)
        self.registry.write_text(json.dumps({"schema_version": 2, "reserved": [], "groups": {}, "clients": {}}))
        (self.tmp / "etc/drlink/config.json").write_text(json.dumps({
            "role": "server", "registry_file": "/var/lib/drlink/registry.json", "port_start": 6000, "port_end": 6098}))
        patch = mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": str(self.tmp), "DRLINK_TEST_ROOT": str(self.tmp),
                                             "DRLINK_SKIP_ACTIVATION": "1"})
        patch.start()
        self.addCleanup(patch.stop)
        os.environ.pop("DRLINK_CONFIRM", None)
        self.plane = ControlPlane(str(self.tmp))
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        self.identity("codex")

    def identity(self, name, state="verified"):
        self.plane.set_ai_principal(name)
        self.plane.conn.execute("UPDATE ai_principals SET credential_status=?,enabled=1 WHERE name=?", (state, name))
        self.plane.conn.commit()

    def host(self, machine, name, approved=None, platform="linux"):
        self.plane.upsert_client(machine, label=name, hostname=name, connected=True)
        self.plane.refresh_agent_lifecycle(machine)  # the first authenticated heartbeat
        data = json.loads(self.registry.read_text())
        data["clients"][machine] = {"label": name, "hostname": name, "services": {}, "group_ids": []}
        self.registry.write_text(json.dumps(data))
        self.plane.record_agent_platform(machine, platform)
        self.approve(machine, approved)
        if platform == "linux":
            self.report(machine)

    def report(self, machine, state="none", refused=None, **managed):
        """The heartbeat of an Agent that takes decisions about AI execution from this Server."""
        self.plane.record_agent_execution(machine, {"state": state, "refused": refused or {}, "managed": {
            "version": 1, "accounts": [], "blocked": False, **managed}}, enrollment="c" * 64)

    def approve(self, machine, approved):
        self.generation = getattr(self, "generation", 0) + 1
        approved = dict(approved, generation="%064x" % self.generation) if approved else None
        self.plane.record_uei_executor(machine, enrollment="c" * 64, profile=approved,
                                       worker="native-job-v1" if approved else None)

    def guided(self, answers, name=None, run=None):
        shown = StringIO()
        io = wizard.ScriptedIO(list(answers))
        io.out = SimpleNamespace(append=shown.write)
        with redirect_stdout(shown), mock.patch.object(wizard, "_WIZARD_IO", io):
            code = (run or (lambda: wizard.run_wizard(self.plane, "ai-access", name)))()
        self.assertEqual(io._idx, len(io.answers), "answers left over after:\n" + shown.getvalue()[-1800:])
        return code, shown.getvalue()

    def rules(self):
        return [row["name"] for row in self.plane.conn.execute("SELECT name FROM ai_policy_rules ORDER BY name")]

    def rule(self, name):
        return self.plane.conn.execute("SELECT * FROM ai_policy_rules WHERE name=?", (name,)).fetchone()

    def decide(self, identity, host, capability, operand=None, **extra):
        client = next((c for n, c in readiness.managed_hosts(self.plane) if n == host), None)
        approved = readiness.reported_profile(client)
        return v24.resolve_ai_execution_grant(self.plane, identity=identity, destination=host, capability=capability, operand=operand,
                                              local_accounts=list(approved["accounts"]) if approved else [], approved_profile=approved, **extra)


class Flow(Setup):
    def test_one_ordinary_host_account_uses_the_approved_default_without_a_duplicate_choice(self):
        self.host(A, "test01", profile(account("dev", 1000)))
        target = access._target(access.TARGET_HOST, "test01", "test01",
                                ("object", self.plane.get_object("test01")["id"]))
        io = wizard.ScriptedIO([])
        binding = access._run_as_step(self.plane, io, target, {"command-exec"})
        self.assertEqual(binding, dict(access.HOST_DEFAULT))
        self.assertEqual(io.out, [])

    def test_the_target_lists_name_the_platform_and_what_it_cannot_do(self):
        self.host(A, "lin01", profile(account("dev", 1000)))
        code, text = self.guided(["1", "3", "1", "1", "1", "1"])
        self.assertEqual(code, 0, text)
        self.assertIn("lin01 (OS hostname: lin01) \u2014 Linux, connected, runs as dev", text)
        self.assertNotIn("macOS", text)
        self.assertNotIn("Windows runs", text)
        self.host(B, "mac01", platform="macos")
        self.host(C, "win01", platform="windows")
        shown = wizard.ScriptedIO(["3", "1"])
        access._target_step(self.plane, shown)
        text = "".join(shown.out)
        self.assertIn("mac01: macOS does not run AI commands or file operations", text)
        self.assertIn("win01: Windows runs AI commands and file operations only through a Rule of that Individual Managed Host", text)
        self.assertIn("mac01 (OS hostname: mac01) \u2014 macOS, connected, no AI commands or file operations", text)
        self.assertIn("win01 (OS hostname: win01) \u2014 Windows, connected, AI operations only through a Rule of this one host", text)
        code, text = self.guided(["1", "1", "4", "1", "desktops", "1,3", "1", "1", "1"])
        self.assertEqual(code, 0, text)
        shown = wizard.ScriptedIO(["4", "1"])
        self.assertEqual(access._target_step(self.plane, shown)["label"], "Managed Host Group desktops")
        self.assertIn("desktops \u2014 2 host(s) now, 1 Windows", "".join(shown.out))

    def test_a_directory_covers_everything_below_it(self):
        from drlink_control_plane import windows_path_allowed
        self.host(C, "win01", platform="windows")
        target = access._target(access.TARGET_HOST, "win01", "win01", ("object", self.plane.get_object("win01")["id"]))
        step = lambda answer, **kw: access._paths_step(self.plane, wizard.ScriptedIO([answer]), target, {"file-read"}, **kw)
        paths = step("C:\\Data, D:/logs/**")
        self.assertEqual(paths, ["C:\\Data\\**", "D:/logs/**"])
        self.assertTrue(windows_path_allowed("C:\\Data\\a.txt", paths))
        self.assertFalse(windows_path_allowed("C:\\Data2\\a.txt", paths))
        self.assertEqual(step("", ask=True, present=["C:/one.txt"]), ["C:/one.txt"])

    def test_review_of_a_disabled_rule_says_that_it_is_not_in_effect(self):
        self.host(A, "test01", profile(account("dev", 1000)))
        self.guided(["1", "3", "1", "2", "1", "1"])
        existing = self.rule(self.rules()[0])
        values = access._stored_values(self.plane, existing)
        self.assertNotIn("Not in effect", "\n".join(access._review_lines(self.plane, values, existing)))
        text = "\n".join(access._review_lines(self.plane, dict(values, enabled=False), existing))
        self.assertIn("Not in effect: The Rule is disabled. Next on this Server: sudo drlink set ai-access %s enabled" % existing["name"], text)
        self.assertRegex(text, r"test01 +Denied")
        self.assertNotIn("Allowed", text)

    def test_review_warns_when_enforcement_is_off(self):
        self.host(A, "test01", profile(account("dev", 1000)))
        self.plane.conn.execute("UPDATE access_policies SET enforcement='disabled' WHERE plane='ai'")
        self.plane.conn.commit()
        values = {"name": "off-rule", "identity": "codex", "target": access._target(access.TARGET_HOST, "test01", "test01", ("object", self.plane.get_object("test01")["id"])),
                  "permission": {"label": "Run Commands", "capabilities": readiness.READ_ONLY | {"command-exec"}},
                  "execution": dict(access.HOST_DEFAULT), "paths": ["/**"], "job_timeout": None, "enabled": True, "expires": ""}
        text = "\n".join(access._review_lines(self.plane, values, None))
        self.assertIn("Not in effect: AI Access enforcement is off", text)
        # The first Rule of a Server starts AI Access; the Review must not say that it stays off.
        self.plane.conn.execute("DELETE FROM access_policies WHERE plane='ai'")
        text = "\n".join(access._review_lines(self.plane, values, None))
        self.assertNotIn("Not in effect", text)
        self.assertRegex(text, r"test01 +Allowed")

    def test_all_denied_targets_require_a_separate_confirmation(self):
        self.host(A, "mac", platform="macos")
        target = access._target(access.TARGET_ALL, access.TARGET_ALL, v24.TRUSTED_MANAGED_HOSTS_TARGET,
                                (v24.TRUSTED_MANAGED_HOSTS_KIND, v24.TRUSTED_MANAGED_HOSTS_REF_ID))
        values = {"name": "mac-rule", "identity": "codex", "target": target,
                  "permission": {"label": "Run Commands", "capabilities": readiness.READ_ONLY | {"command-exec"}},
                  "execution": dict(access.HOST_DEFAULT), "paths": ["/**"], "job_timeout": None, "enabled": True, "expires": ""}
        text = "\n".join(access._review_lines(self.plane, values, None))
        self.assertIn("No target can run this Rule", text)
        io = wizard.ScriptedIO(["n"])
        with self.assertRaises(wizard.WizardCancelled):
            access._apply(self.plane, io, values, None, None)
        self.assertEqual(self.rules(), [])

    def test_new_rule_asks_run_as_when_host_has_multiple_approved_accounts(self):
        self.host(A, "test01", profile(account("dev", 1000), account("ops", 1001)))
        code, text = self.guided(["1", "3", "1", "2", "3", "n", "1", "1"])
        self.assertEqual(code, 0, text)
        self.assertIn("Run As on test01", text)
        self.assertEqual(len(self.rules()), 1, text)
        self.assertEqual(v24.ai_rule_execution(self.rule(self.rules()[0])), {"default": "ops", "accounts": ["ops"]}, text)

    def test_failed_new_group_apply_keeps_draft_for_same_review_retry(self):
        values = {"name": "retry-rule", "target": {"kind": access.TARGET_GROUP,
                  "label": "Managed Host Group retry-group (new)", "destination": None, "ref": None,
                  "new_group": {"name": "retry-group", "members": []}},
                  "permission": {"new": False, "name": "profile-read-only", "capabilities": readiness.READ_ONLY},
                  "paths": [], "execution": None, "job_timeout": None, "enabled": True, "expires": ""}
        with mock.patch.object(access, "_create_group", side_effect=["gid-1", "gid-2"]), \
                mock.patch.object(access.wizard, "_wizard_mutate",
                                  side_effect=[ControlPlaneError("injected apply failure"), None]), \
                mock.patch.object(access, "_group_tool"):
            with self.assertRaises(ControlPlaneError):
                access._apply(self.plane, wizard.ScriptedIO([]), values, None, None)
            self.assertIsNotNone(values["target"]["new_group"])
            access._apply(self.plane, wizard.ScriptedIO([]), values, None, None)
        self.assertIsNone(values["target"]["new_group"])

    def test_individual_host_with_two_questions_and_a_rule_name_of_its_own(self):
        self.host(A, "test01", profile(account("dev", 1000)))
        self.host(B, "test02", profile(account("ops", 1001)))
        # identity, Individual Managed Host, test01, Run Commands, Apply
        code, text = self.guided(["1", "3", "1", "2", "1", "1"])
        self.assertEqual(code, 0, text)
        self.assertEqual(self.rules(), ["codex-test01-run"])
        self.assertEqual(v24.ai_rule_execution(self.rule("codex-test01-run")), {"mode": "host-default"})
        self.assertRegex(text, r"test01\s+Allowed\s+dev\s+READY")
        self.assertIn("the directories approved on each host", text)
        self.assertEqual(self.decide("codex", "test01", "exec", "/home/dev")["account"], "dev")
        self.assertEqual(self.decide("codex", "test02", "exec", "/home/ops")["action"], "DENY")
        self.assertEqual(self.decide("codex", "test01", "write_file", "/home/dev/x")["action"], "DENY")

    def test_the_directories_stay_those_that_the_host_approved(self):
        self.host(A, "test01", profile(account("dev", 1000)))
        self.guided(["1", "3", "1", "3", "1", "1"])
        self.assertEqual(v24.list_ai_policy_path_scopes(self.plane, "codex-test01-manage"), ["/**"])
        self.assertEqual(self.decide("codex", "test01", "read_file", "/home/dev/x")["action"], "ALLOW")
        for outside in ("/etc/shadow", "/home/other/x", "/home/dev/../other/x"):
            self.assertEqual(self.decide("codex", "test01", "read_file", outside)["action"], "DENY", outside)

    def test_no_verified_identity_leads_to_the_connection_and_creates_no_rule_without_it(self):
        self.identity("codex", "missing")
        self.host(A, "test01", profile(account("dev", 1000)))
        with mock.patch.object(wizard, "run_ai_identity_wizard", return_value=0) as connect:
            code, text = self.guided(["1", "2", "claude-a"])
        connect.assert_called_once()
        self.assertEqual((code, self.rules()), (0, []))
        self.assertIn("None is verified yet", text)
        self.assertIn("Finish the sign-in in the AI client, then: sudo drlink set ai-access", text)

        def sign_in(plane, name, **_kw):
            self.identity(name)
            return 0
        with mock.patch.object(wizard, "run_ai_identity_wizard", side_effect=sign_in):
            code, text = self.guided(["1", "2", "claude-a", "2", "1", "1", "1"])
        self.assertEqual(self.rules(), ["claude-a-all-hosts-read"], text)

    def test_group_made_in_the_flow_and_membership_decides_without_a_rule_change(self):
        for machine, name in ((A, "test01"), (B, "test02")):
            self.host(machine, name, profile(account("dev", 1000)))
        self.identity("claude")
        # codex: group A with test01; claude: group B with test02
        self.guided(["2", "4", "1", "group-a", "1", "2", "1", "1"])
        self.guided(["1", "4", "2", "group-b", "2", "2", "1", "1"])
        self.assertEqual(self.rules(), ["claude-group-b-run", "codex-group-a-run"])
        want = {("codex", "test01"): "ALLOW", ("codex", "test02"): "DENY", ("claude", "test01"): "DENY", ("claude", "test02"): "ALLOW"}
        for (who, host), action in want.items():
            self.assertEqual(self.decide(who, host, "exec", "/home/dev")["action"], action, (who, host))
        version = self.rule("codex-group-a-run")["row_version"]
        group = next(gid for gid, name in v24.list_ai_managed_host_groups(self.plane).items() if name == "group-a")
        access._group_tool(self.plane, "add-member", "--yes", B, group)
        self.assertEqual(self.decide("codex", "test02", "exec", "/home/dev")["action"], "ALLOW")
        access._group_tool(self.plane, "remove-member", B, group)
        self.assertEqual(self.decide("codex", "test02", "exec", "/home/dev")["action"], "DENY")
        self.assertIn("It is not in the group of Rule codex-group-a-run", readiness.explain_denial(self.plane, "codex", "test02"))
        self.assertEqual(self.rule("codex-group-a-run")["row_version"], version)

    def test_cancel_and_back_store_nothing(self):
        self.host(A, "test01", profile(account("dev", 1000)))
        code, text = self.guided(["1", "4", "1", "new-group", "1", "2", "1", "3"])
        self.assertEqual((code, self.rules(), v24.list_ai_managed_host_groups(self.plane)), (0, [], {}))
        # Back from the permissions to another target
        self.guided(["1", "2", "0", "3", "1", "1", "1", "1"])
        self.assertEqual(self.rules(), ["codex-test01-read"])

    def test_an_administrator_is_never_chosen_without_being_named(self):
        self.host(A, "test01", profile(account("root", 0, "/root", admin=True), account("dev", 1000)))
        code, text = self.guided(["1", "2", "2", "1", "1", "y"])     # all hosts, Run Commands, stored although every host refuses it
        self.assertIn("DEFAULT ACCOUNT IS AN ADMINISTRATOR", text)
        self.assertEqual(self.decide("codex", "test01", "exec", "/root")["action"], "DENY")
        code, text = self.guided(["1", "1", "3", "1", "2", "root", "n", "1", "1"])
        self.assertIn("ADMINISTRATOR: this Rule names an account with full rights", text)
        self.assertEqual(self.decide("codex", "test01", "exec", "/root", run_as="root")["action"], "ALLOW")

    def test_change_an_existing_rule_shows_before_and_after_and_keeps_its_own_permission_object(self):
        self.host(A, "test01", profile(account("dev", 1000)))
        v24.set_permission_object(self.plane, "profile-read-only", permissions=["host-info"], oneshot=True)
        self.guided(["1", "3", "1", "1", "1", "1"])
        self.assertEqual(sorted(v24.expand_permissions(self.plane, "profile-read-only")), ["host-info"])
        self.assertEqual(sorted(v24.expand_permissions(self.plane, "profile-read-only-2")), sorted(readiness.READ_ONLY))
        # What broadens access asks once more after the Review
        code, text = self.guided(["2", "3", "2", "1", "y"], name="codex-test01-read")
        self.assertEqual(code, 0, text)
        self.assertIn("run commands", text)
        self.assertEqual(self.decide("codex", "test01", "exec", "/home/dev")["action"], "ALLOW", text)

    def test_every_change_of_the_end_of_a_rule_takes_one_review_and_at_most_one_question(self):
        import drlink_rule_expiry as rx
        self.host(A, "test01", profile(account("dev", 1000)))
        self.guided(["1", "3", "1", "1", "1", "1"])
        name = "codex-test01-read"
        start, ticks = rx.utcnow(), itertools.count()       # a clock that moves a second with each look at it
        soon, over = (rx._fmt(start + timedelta(hours=hours)) for hours in (1, -1))
        for stored, (choice, days) in itertools.product((None, soon, over), (("1", None), ("2", 0), ("4", 1), ("5", 7))):
            with self.subTest(stored=stored, choice=choice):
                self.plane.conn.execute("UPDATE ai_policy_rules SET expires_at=?,expiry_lapsed_for=NULL", (stored,))
                self.plane.conn.commit()
                longer = days is not None and stored is not None
                with mock.patch.object(rx, "utcnow", lambda: start + timedelta(seconds=next(ticks))):
                    code, text = self.guided(["2", "6", choice, "1"] + ["y"] * longer, name=name)
                self.assertEqual(code, 0, text)
                self.assertEqual(text.count("Continue?"), int(longer), text)
                saved = self.rule(name)["expires_at"]
                if days is None:
                    self.assertEqual(saved, stored)
                elif days == 0:
                    self.assertIsNone(saved)
                else:
                    self.assertGreaterEqual(saved, rx._fmt(start + timedelta(days=days)))
                    self.assertRegex(text, r"\nAfter\n-----\nExpires : expires %s \(.*\)\n\n1\) Apply" % saved)
                    if longer:
                        self.assertIn("After:\n  Rule expires at %s" % saved, text)


class Readiness(Setup):
    def test_it_agrees_with_the_real_decision_in_every_combination(self):
        profiles = {"ordinary": profile(account("dev", 1000)), "admin": profile(account("root", 0, "/root", admin=True)), "none": None}
        permissions = {"read": readiness.READ_ONLY, "run": readiness.READ_ONLY | {"command-exec"}, "info": {"host-info"}}
        for key, wanted in permissions.items():
            v24.set_permission_object(self.plane, "p-" + key, permissions=sorted(wanted), oneshot=True)
        self.host(A, "test01")
        checked = 0
        for (kind, approved), key, execution, paths in itertools.product(
                profiles.items(), permissions, ({"mode": "host-default"}, {"accounts": ["dev"], "default": "dev"},
                                                {"accounts": ["root"], "default": "root"}), (["/**"], ["/srv/**"], ["/home/dev/**"])):
            if key == "info" and execution != {"mode": "host-default"} or key == "read" and execution.get("default") == "root":
                continue        # such a Rule cannot be stored
            self.approve(A, profile(account("dev", 1000), account("root", 0, "/root", admin=True)))
            v24.set_ai_access_rule(self.plane, "matrix", mode="whitelist", source="codex", destination="test01", permission="p-" + key,
                                   paths=paths, execution=execution, enabled=True, oneshot=True, confirm=True)
            self.approve(A, approved)
            entry, = readiness.rule_readiness(self.plane, self.rule("matrix"))
            if key == "info":       # needs no account; the inventory answers it
                self.assertEqual(entry["state"], readiness.READY)
                v24.unset_ai_access_rule(self.plane, "matrix", confirm=True)
                continue
            capability, operand = ("exec", None) if key == "run" else ("list_processes", None)
            if key == "run" and approved:
                operand = approved["accounts"].get(entry["run_as"], {}).get("cwd") or "/nonexistent"
            decision = self.decide("codex", "test01", capability, operand)
            action = decision["action"]
            with self.subTest(kind=kind, permission=key, execution=execution, paths=paths, state=entry["state"]):
                if entry["state"] == readiness.READY:
                    self.assertEqual(action, "ALLOW", decision)
                elif not (key == "read" and entry["state"] == "NO COMMON DIRECTORY"):   # processes need no directory
                    self.assertEqual(action, "DENY")
            checked += 1
            v24.unset_ai_access_rule(self.plane, "matrix", confirm=True)
        self.assertGreater(checked, 40)

    def test_each_reason_has_its_own_words_and_one_next_step(self):
        self.host(A, "test01", profile(account("dev", 1000)))
        self.host(B, "win", None, platform="windows")
        self.host(C, "mac", None, platform="macos")
        self.guided(["1", "2", "2", "1", "1"])
        name = self.rules()[0]

        def shown():
            return readiness.show_rule_readiness(self.plane, self.rule(name))
        self.assertRegex(shown(), r"test01\s+Allowed\s+dev\s+READY")
        self.assertRegex(shown(), r"mac\s+Denied\s+-\s+NOT SUPPORTED ON MACOS")
        self.assertRegex(shown(), r"win\s+Denied\s+-\s+WINDOWS NEEDS ITS OWN RULE")
        self.approve(A, None)
        self.assertRegex(shown(), r"test01\s+Allowed\s+-\s+NOT APPROVED")
        self.assertIn("Next on this Server: sudo drlink set managed-host test01", shown())
        self.report(A, "withdrawn", blocked=True)
        self.assertRegex(shown(), r"test01\s+Allowed\s+-\s+BLOCKED ON THE HOST")
        self.assertIn("Next on test01: sudo drlink system execution configure", shown())
        self.report(A)
        self.approve(A, profile(account("dev", 1000)))
        self.plane.upsert_client(A, label="test01", hostname="test01", connected=False)
        self.assertIn("HOST OFFLINE", shown())
        for sql, words in (("UPDATE ai_principals SET credential_status='missing'", "not authenticated"),
                           ("UPDATE ai_principals SET credential_status='verified'", ""),
                           ("UPDATE ai_policy_rules SET enabled=0", "The Rule is disabled")):
            self.plane.conn.execute(sql)
            self.assertIn(words, shown())

    def test_a_changed_account_is_told_from_a_missing_approval(self):
        self.host(A, "test01", profile(account("dev", 1000)))
        self.guided(["1", "3", "1", "2", "1", "1"])
        row = self.rule("codex-test01-run")
        reason = "the account changed after its approval (UID)"
        self.report(A, "approved", {"dev": reason})
        text = readiness.show_rule_readiness(self.plane, row)
        self.assertRegex(text, r"test01\s+Allowed\s+dev\s+ACCOUNT CHANGED")
        self.assertIn("Next on this Server: sudo drlink set managed-host test01\ndev: %s." % reason, text)
        self.approve(A, None)
        self.assertIn("ACCOUNT CHANGED", readiness.show_rule_readiness(self.plane, row))
        self.report(A)
        self.assertIn("NOT APPROVED", readiness.show_rule_readiness(self.plane, row))
        self.approve(A, profile(account("dev", 1000)))
        self.report(A, "approved")
        self.assertRegex(readiness.show_rule_readiness(self.plane, row), r"test01\s+Allowed\s+dev\s+READY")

    def test_the_report_of_an_agent_is_bounded_text(self):
        self.host(A, "test01")
        self.plane.record_agent_execution(A, {"state": "approved", "refused": {"a\x1b[31m" * 40: "x\x07" * 900}})
        stored = self.plane.conn.execute("SELECT value FROM system_meta WHERE key=?", ("agent_execution:" + A,)).fetchone()[0]
        self.assertLess(len(stored), 700)
        self.assertNotIn("\\u0007", stored)
        for wrong in (None, [], {"state": "root"}, "approved"):
            self.plane.record_agent_execution(B, wrong)
        self.assertIsNone(self.plane.conn.execute("SELECT 1 FROM system_meta WHERE key=?", ("agent_execution:" + B,)).fetchone())

    def test_ready_is_told_from_an_operation_that_really_ran(self):
        self.host(A, "test01", profile(account("dev", 1000)))
        self.guided(["1", "3", "1", "2", "1", "1"])
        row = self.rule("codex-test01-run")
        self.assertRegex(readiness.show_rule_readiness(self.plane, row), r"Last real operation .*\n  test01: none yet")
        self.plane.record_ai_activity(principal="codex", endpoint="test01", capability="exec", result="DISPATCHING")
        self.plane.record_ai_activity(principal="codex", endpoint="test01", capability="exec", result="ALLOW")
        self.assertRegex(readiness.show_rule_readiness(self.plane, row), r"  test01: \S+ exec allowed \(result not recorded\)")
        # What `system diagnostics mcp` really prints
        import frp_doctor
        self.plane.conn.commit()
        text = frp_doctor.run_doctor(str(self.tmp), {}, skip_network=True, scope="mcp")[0]
        self.assertRegex(text, r"mcp_ai_access +INFO \S+ 1 of 1 AI Access target\(s\) ready")
        self.assertRegex(text, r"Rule codex-test01-run\n(.*\n)*? +test01 +Allowed +dev +READY")

    def test_shown_by_the_commands_people_use(self):
        self.host(A, "test01", profile(account("dev", 1000)))
        self.guided(["1", "3", "1", "2", "1", "1"])
        for words in (["ai-access", "codex-test01-run"], ["ai-identity", "codex"], ["managed-host", "test01"]):
            out = StringIO()
            with redirect_stdout(out):
                cli.handle_show(self.plane, words)
            self.assertIn("READY", out.getvalue(), words)
            self.assertIn("codex-test01-run", out.getvalue(), words)

    def test_managed_host_policy_test_says_live_os_execution_was_not_run(self):
        self.plane.get_principal = lambda _name: {"name": "codex"}
        self.plane.get_object = lambda _name: {"name": "managed-hosts:trusted"}
        output = StringIO()
        with mock.patch.object(v24, "test_ai_access_v24", return_value={}), \
                mock.patch.object(v24, "get_permission_object", return_value={"name": "command-exec"}), \
                mock.patch.object(v24, "format_policy_test", return_value="Effective Result: ALLOW\n"), \
                mock.patch("drlink_ai_readiness.explain_denial", return_value=""), \
                redirect_stdout(output):
            self.assertEqual(cli.handle_test(self.plane, ["ai-access", "source", "codex",
                "destination", "managed-hosts:trusted", "permission", "command-exec"]), 0)
        self.assertIn("Live OS execution: NOT TESTED", output.getvalue())
        self.assertIn("does not run an OS operation", output.getvalue())


class LocalApproval(unittest.TestCase):
    ME = pwd.struct_passwd(("installer", "x", 1500, 1500, "", "/home/installer", "/bin/bash"))
    OTHER = pwd.struct_passwd(("other", "x", 1501, 1501, "", "/home/other", "/bin/bash"))

    def choose(self, answers, old=None, me=ME):
        io = wizard.ScriptedIO(answers)
        with mock.patch.object(wizard, "_calling_account", return_value=me), \
                mock.patch.object(wizard, "_login_accounts", return_value=[self.ME, self.OTHER]), \
                mock.patch.object(wizard, "_home_settings", side_effect=lambda user: ("home of", user.pw_name)):
            return wizard._choose_execution_settings(io, old), "".join(io.out)

    def test_the_account_of_the_installation_comes_first_and_root_only_under_advanced(self):
        chosen, text = self.choose(["1"])
        self.assertEqual(chosen, ("home of", "installer"))
        self.assertIn("1) installer", text)
        self.assertIn("recommended", text)
        self.assertNotIn("0) root", text)
        self.assertEqual([line for line in text.splitlines() if "root" in line and "Advanced" not in line], [])
        self.assertEqual(self.choose(["2", "1"])[0], ("home of", "other"))
        self.assertIsNone(self.choose(["4"])[0])

    def test_a_direct_root_login_recommends_nobody(self):
        chosen, text = self.choose(["3"], me=None)
        self.assertIsNone(chosen)
        self.assertNotIn("recommended", text)

    def test_keep_or_withdraw_what_is_approved(self):
        old = {"default": "installer", "accounts": {"installer": {}}}
        self.assertIsNone(self.choose(["1"], old)[0])
        self.assertEqual(self.choose(["5"], old)[0], "withdraw")

    def test_sudo_names_the_account_only_when_name_and_number_agree(self):
        with mock.patch.object(wizard, "_login_accounts", return_value=[self.ME]), \
                mock.patch("pwd.getpwnam", return_value=self.ME):
            for uid, found in (("1500", self.ME), ("1", None), ("", None)):
                with mock.patch.dict(os.environ, {"SUDO_USER": "installer", "SUDO_UID": uid}):
                    self.assertEqual(wizard._calling_account(), found, uid)


if __name__ == "__main__":
    unittest.main()

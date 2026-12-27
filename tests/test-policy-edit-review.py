#!/usr/bin/env python3
"""Edits of rules and shared objects show what they open, fit the rules that use them and keep a concurrent change."""
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_v24 as v24  # noqa: E402
import drlink_v24_cli as cli  # noqa: E402
from drlink_control_plane import ConcurrencyError, ConfirmationRequired, ControlPlane, ControlPlaneError  # noqa: E402
import product_fixtures  # noqa: E402,F401


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="policy-edits-")
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        (Path(self.root) / "etc/drlink").mkdir(parents=True)
        (Path(self.root) / "etc/drlink/config.json").write_text('{"role":"server"}\n')
        env = mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": self.root, "DRLINK_SKIP_ACTIVATION": "1"})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("DRLINK_CONFIRM", None)
        self.plane = ControlPlane(self.root)
        self.addCleanup(lambda: self.plane.close())
        for name, kind, value in (("lan", "cidr", "10.0.0.0/8"), ("office", "cidr", "10.0.0.0/30"),
                                  ("site", "fqdn", "example.com"), ("private", "ip", "10.9.9.9"),
                                  ("target", "ip", "198.51.100.20")):
            v24.set_network_object(self.plane, name, type=kind, value=value, oneshot=True)


class PolicyEdits(Base):
    def rule(self, plane, name, mode="whitelist", **fields):
        chosen = dict(source="office", destination="target" if plane == "remote" else "site", service="ssh")
        chosen.update(fields)
        v24.set_access_rule(self.plane, plane, name, mode=mode, enabled=True, oneshot=True, confirm=True, **chosen)

    def test_an_emptied_service_catalog_stays_empty(self):
        for name in ("ssh", "http", "https", "rdp", "postgres"):
            v24.unset_service_object(self.plane, name, confirm=True)
        self.plane.close()
        self.plane = ControlPlane(self.root)
        self.assertEqual(self.plane.conn.execute("SELECT count(*) FROM service_objects").fetchone()[0], 0)

    def test_a_longer_time_needs_the_decision_of_a_new_rule(self):
        self.rule("internet", "visit", expires="1h")
        change = lambda token, **more: v24.set_access_rule(self.plane, "internet", "visit", expires=token, oneshot=True, **more)
        with self.assertRaisesRegex(ConfirmationRequired, "extending the time"):
            change("2h")
        change("30m")
        self.plane.conn.execute("UPDATE policy_rules SET expires_at='2020-01-01T00:00:00Z' WHERE name='visit'")
        self.plane.conn.commit()
        with self.assertRaisesRegex(ConfirmationRequired, "bringing back the expired"):
            change("never")
        change("never", confirm=True)

    def test_every_block_that_goes_opens_something(self):
        self.rule("remote", "a", mode="blacklist")
        self.rule("remote", "b", mode="blacklist", source="private")
        with self.assertRaisesRegex(ConfirmationRequired, "a BLACKLIST blocking Rule"):
            v24.unset_access_rule(self.plane, "remote", "a")
        with self.assertRaisesRegex(ConfirmationRequired, "a BLACKLIST blocking Rule"):
            v24.set_access_rule(self.plane, "remote", "a", enabled=False, oneshot=True)
        v24.unset_access_rule(self.plane, "remote", "a", confirm=True)
        with self.assertRaisesRegex(ConfirmationRequired, "the last BLACKLIST"):
            v24.unset_access_rule(self.plane, "remote", "b")

    def test_a_group_takes_no_member_that_its_rule_refuses(self):
        v24.set_network_group(self.plane, "sites", members=["site"], oneshot=True)
        v24.set_service_group(self.plane, "web", members=["https"], oneshot=True)
        self.rule("internet", "out", destination="sites", service="web")
        v24.set_service_object(self.plane, "dns", type="udp", port=53, oneshot=True)
        with self.assertRaisesRegex(ControlPlaneError, "Rule 'out' uses this group as its destination"):
            v24.set_network_group(self.plane, "sites", members=["site", "private"], confirm=True)
        with self.assertRaisesRegex(ControlPlaneError, "Rule 'out' uses this group"):
            v24.set_service_group(self.plane, "web", members=["https", "dns"], confirm=True)
        self.assertEqual([m["name"] for m in self.plane._expand_group_members(
            self.plane.get_object_group("sites")["id"], set())], ["site"])

    def test_a_port_change_names_the_services_that_follow(self):
        plane = self.plane
        plane.conn.execute("INSERT INTO agent_remote_services(name,destination,service_object,enabled,pool_class,status,"
                           "updated_at) VALUES ('shell','this-host','ssh',1,'normal','HEALTHY','2026-01-01T00:00:00Z')")
        plane.conn.commit()
        with self.assertRaisesRegex(ConfirmationRequired, "port 2222 instead of 22:\n  .*shell"):
            v24.set_service_object(plane, "ssh", port=2222)
        v24.set_service_object(plane, "ssh", port=2222, confirm=True)

    def test_a_change_made_meanwhile_is_not_overwritten(self):
        v24.set_permission_object(self.plane, "look", permissions=["host-info"], oneshot=True)
        v24.set_permission_group(self.plane, "all", members=["look"], oneshot=True)
        v24.set_permission_object(self.plane, "run", permissions=["command-exec"], oneshot=True)
        v24.set_network_group(self.plane, "g", members=["site"], oneshot=True)
        v24.set_service_group(self.plane, "s", members=["ssh"], oneshot=True)
        impact = v24.referenced_selector_mutation_security_impact
        for table, name, edit in (
                ("permission_objects", "look", lambda: v24.set_permission_object(self.plane, "look", permissions=["file-read"])),
                ("permission_groups", "all", lambda: v24.set_permission_group(self.plane, "all", members=["run"])),
                ("object_groups", "g", lambda: v24.set_network_group(self.plane, "g", members=["target"])),
                ("service_groups", "s", lambda: v24.set_service_group(self.plane, "s", members=["http"])),
                ("service_objects", "ssh", lambda: v24.set_service_object(self.plane, "ssh", port=2222))):
            def meanwhile(plane, **args):
                result = impact(plane, **args)
                plane.conn.execute("UPDATE %s SET row_version=row_version+1 WHERE name=?" % table, (name,))
                plane.conn.commit()
                return result
            with self.subTest(table), mock.patch.object(v24, "referenced_selector_mutation_security_impact", meanwhile), \
                    self.assertRaises(ConcurrencyError):
                edit()

    def test_a_tested_range_has_the_result_of_all_its_parts(self):
        self.rule("remote", "office-only")
        view = lambda source: v24.evaluate_selector_policy(
            self.plane, "remote", source_name=source, destination_name="target", service_name="ssh")
        self.assertEqual(view("office")["result"], "ALLOW")
        self.assertNotIn("member_results", view("office"))
        wide = view("lan")
        self.assertEqual(wide["result"], "DENY")
        self.assertIn("parts of the tested range", wide["reason"])
        results = {item["source"]: item["result"] for item in wide["member_results"]}
        self.assertEqual(results["lan from 10.0.0.0"], "ALLOW")
        self.assertEqual(results["lan from 10.0.0.4"], "DENY")

    def test_references_name_the_host_of_a_service(self):
        refs = [{"kind": "remote-service", "name": "ssh", "section": "Remote Services", "display": "%s / ssh" % host}
                for host in ("alpha", "beta")]
        shown = v24.format_references_view(refs)
        self.assertIn("alpha / ssh", shown)
        self.assertIn("beta / ssh", shown)


class AiEdits(Base):
    def setUp(self):
        super().setUp()
        self.plane.set_ai_principal("bot", enabled=True)
        self.plane.conn.execute("UPDATE ai_principals SET credential_status='verified'")
        self.plane.conn.commit()
        v24.set_permission_object(self.plane, "ops", permissions=["host-info", "command-exec"], oneshot=True)
        v24.set_permission_object(self.plane, "info", permissions=["host-info"], oneshot=True)
        v24.set_permission_object(self.plane, "files", permissions=["file-read"], oneshot=True)

    def allow(self, name, **fields):
        v24.set_ai_access_rule(self.plane, name, **dict(
            dict(source="bot", destination="server:self", permission="info", enabled=True, oneshot=True, confirm=True), **fields))

    def test_letters_of_a_path_count(self):
        self.allow("read", permission="files", paths=["/srv/App/**", "/srv/app/**"])
        rows = self.plane.conn.execute("SELECT * FROM ai_policy_rules WHERE name='read'").fetchall()
        self.assertEqual(sorted(v24._path_scopes_for_rules(self.plane, rows)), ["/srv/App/**", "/srv/app/**"])
        impact = v24.ai_access_rule_update_security_impact(self.plane, "read", paths=["/SRV/App/**", "/srv/app/**"])
        self.assertIsNotNone(impact)

    def test_a_linked_folder_of_a_macos_host_names_the_real_path(self):
        for client, host, platform in (("a" * 32, "mac", "macos"), ("b" * 32, "box", "linux")):
            self.plane.upsert_client(client, label=host, hostname=host)
            self.plane.record_agent_platform(client, platform)
            self.allow("on-" + host, permission="files", destination=host, paths=["/etc/**", "/srv/**"])
        note = v24.ai_rule_macos_link_note(self.plane, "on-mac")
        self.assertIn("use /private/etc/**.", note)
        self.assertEqual(v24.ai_rule_macos_link_note(self.plane, "on-box"), "")
        out = io.StringIO()
        with redirect_stdout(out):
            cli.handle_test(self.plane, ["ai-access", "source", "bot", "destination", "mac", "permission", "file-read",
                                         "path", "/etc/hosts"])
        self.assertIn("use /private/etc/hosts.", out.getvalue())

    def test_ai_access_test_accepts_every_name_a_rule_accepts(self):
        self.plane.upsert_client("a" * 32, label="box", hostname="box")
        v24.set_permission_object(self.plane, "look-only", permissions=["host-info"], oneshot=True)
        v24.set_permission_group(self.plane, "look-group", members=["look-only"], oneshot=True)
        v24.set_network_group(self.plane, "boxes", members=["box"], oneshot=True)
        for destination in ("server:self", "box", "boxes"):
            for permission in ("host-info", "look-only", "look-group"):
                with self.subTest(destination=destination, permission=permission):
                    out = io.StringIO()
                    with redirect_stdout(out):
                        self.assertEqual(cli.handle_test(self.plane, [
                            "ai-access", "source", "bot", "destination", destination, "permission", permission]), 0)
                    self.assertIn("Result:", out.getvalue())
        import frp_ctl_grammar as grammar
        import re
        for destination, permission in (("no-such-host", "host-info"), ("box", "no-such-permission")):
            with self.subTest(destination=destination, permission=permission):
                with self.assertRaisesRegex(Exception, "was not found") as caught:
                    cli.handle_test(self.plane, ["ai-access", "source", "bot", "destination", destination,
                                                 "permission", permission])
                named = re.findall(r"show ([a-z-]+)", str(caught.exception))
                self.assertTrue(named)
                for resource in named:
                    self.assertEqual(grammar.match(["show", resource], "server").get("status"), "ok", resource)

    def test_an_object_is_allowed_with_all_its_permissions(self):
        self.allow("look")
        test = lambda permission: v24.test_ai_access_v24(
            self.plane, identity="bot", destination="server:self", permission=permission)
        self.assertEqual(test("info")["result"], "ALLOW")
        mixed = test("ops")
        self.assertEqual(mixed["result"], "DENY")
        self.assertEqual({m["permission"]: m["result"] for m in mixed["member_results"]},
                         {"host-info": "ALLOW", "command-exec": "DENY"})

    def test_two_rules_with_different_accounts_need_a_choice(self):
        v24.set_permission_object(self.plane, "shell", permissions=["command-exec"], oneshot=True)
        for account in ("dev", "ops"):
            self.allow("as-" + account, permission="shell", paths=["/srv/**"],
                       execution={"default": account, "accounts": [account]})
        ask = lambda **more: v24.resolve_ai_execution_grant(
            self.plane, identity="bot", destination="server:self", capability="exec",
            local_accounts=["dev", "ops"], operand="/srv/x", **more)
        self.assertEqual({k: ask()[k] for k in ("action", "reason_code", "accounts")},
                         {"action": "DENY", "reason_code": "AMBIGUOUS_DEFAULT", "accounts": ["dev", "ops"]})
        self.assertEqual(ask(run_as="ops")["account"], "ops")


if __name__ == "__main__":
    unittest.main()

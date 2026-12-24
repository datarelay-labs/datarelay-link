#!/usr/bin/env python3
"""3.0 management without the optional Web: the CLI does it through the same Core."""
from __future__ import annotations

import contextlib
import io
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_cli as CLI  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_v30_cli as V30  # noqa: E402
import frp_cli_catalog as CATALOG  # noqa: E402
import frp_ctl_grammar as GRAMMAR  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-v30-cli-")
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        for patcher in (
            mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": self.root, "DRLINK_CONFIRM": "yes"}),
            mock.patch.object(v24, "detect_cli_role", return_value="server"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.plane = ControlPlane(self.root)
        self.addCleanup(self.plane.close)
        v24.set_network_object(self.plane, "office", type="ip", value="10.0.0.5", oneshot=True)
        v24.set_network_object(self.plane, "web-1", type="ip", value="10.0.0.9", oneshot=True)
        v24.set_service_object(self.plane, "ssh", type="tcp", port=22, oneshot=True)
        v24.set_access_rule(
            self.plane, "remote", "office-ssh", mode="whitelist", source="office",
            destination="web-1", service="ssh", enabled=True, oneshot=True,
        )

    def run_cli(self, *args, stdin="", tty=False, confirm="yes"):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"DRLINK_CONFIRM": confirm}), \
                mock.patch.object(sys, "stdin", io.StringIO(stdin)), \
                mock.patch.object(CLI, "_stdin_is_interactive", return_value=tty), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                code = CLI.main(list(args))
            except SystemExit as exc:
                code = exc.code
        return (0 if code is None else code), out.getvalue()

    def ok(self, *args, **kw):
        code, text = self.run_cli(*args, **kw)
        self.assertEqual(code, 0, text)
        return text

    def fails(self, *args, **kw):
        code, text = self.run_cli(*args, **kw)
        self.assertNotEqual(code, 0, text)
        return text

    def decision(self):
        return v24.evaluate_selector_policy(
            self.plane, "remote", source_name="office", destination_name="web-1", service_name="ssh"
        )["result"]

    def audits(self, where, *args):
        return [dict(row) for row in self.plane.conn.execute("SELECT * FROM audit_events WHERE " + where, args)]


class TemporaryAccessTests(Fixture):
    def expiry(self):
        return self.plane.conn.execute(
            "SELECT expires_at FROM policy_rules WHERE name = 'office-ssh'"
        ).fetchone()[0]

    def test_set_change_clear(self):
        self.assertIn("No rule has an end time", self.ok("show", "temporary-access"))
        text = self.ok("set", "temporary-access", "remote", "office-ssh", "for", "2h")
        self.assertIn("no end ->", text)
        self.assertRegex(self.expiry(), r"^20\d\d-.*Z$")
        text = self.ok("show", "temporary-access")
        self.assertIn("office-ssh", text)
        self.assertIn("ACTIVE", text)
        self.ok("set", "temporary-access", "remote", "office-ssh", "until", "2099-01-01T00:00:00Z")
        self.assertEqual(self.expiry(), "2099-01-01T00:00:00Z")
        self.assertIn("No change", self.ok(
            "set", "temporary-access", "remote", "office-ssh", "until", "2099-01-01T09:00:00+09:00"))
        self.ok("unset", "temporary-access", "remote", "office-ssh")
        self.assertFalse(self.expiry())

    def test_nothing_changes_without_a_yes(self):
        text = self.fails("set", "temporary-access", "remote", "office-ssh", "for", "1d", confirm="")
        self.assertIn("No changes were applied", text)
        self.fails("set", "temporary-access", "remote", "office-ssh", "for", "1d", confirm="", tty=True, stdin="n\n")
        self.assertFalse(self.expiry())
        self.ok("set", "temporary-access", "remote", "office-ssh", "for", "1d", confirm="", tty=True, stdin="y\n")
        self.assertTrue(self.expiry())

    def test_bad_input(self):
        for tail in ((), ("for", "0h"), ("for", "2w"), ("until", "2020-01-01T00:00:00Z"), ("until", "2099-01-01")):
            with self.subTest(tail=tail):
                self.fails("set", "temporary-access", "remote", "office-ssh", *tail)
        self.fails("set", "temporary-access", "vpn", "office-ssh", "for", "1h")
        self.fails("set", "temporary-access", "remote", "missing", "for", "1h")

    def test_a_required_policy_test_guards_the_change(self):
        self.ok("set", "policy-test", "office-in", "plane", "remote", "source", "office", "destination",
                "web-1", "service", "ssh", "expect", "deny", "optional")
        self.assertIn("FAIL", self.fails("test", "policy-tests"))
        self.ok("set", "policy-test", "office-in", "plane", "remote", "source", "office", "destination",
                "web-1", "service", "ssh", "expect", "allow")
        self.assertIn("1 passed, 0 failed", self.ok("test", "policy-tests"))
        self.assertIn("office-in", self.ok("show", "policy-tests"))
        self.ok("unset", "policy-test", "office-in")
        self.assertIn("No saved policy tests", self.ok("show", "policy-tests"))
        self.fails("set", "policy-test", "x", "plane", "remote", "source", "office", "expect", "allow")


class CutoffTests(Fixture):
    def test_cutoff_denies_and_clears_without_touching_rules(self):
        self.assertEqual(self.decision(), "ALLOW")
        revision = self.plane.current_revision()
        text = self.ok("set", "emergency-cutoff", "remote", "all", "reason", "stolen", "laptop")
        self.assertIn("Open connections are not closed", text)
        self.assertEqual(self.decision(), "DENY")
        text = self.ok("show", "emergency-cutoffs")
        self.assertIn("stolen laptop", text)
        self.assertIn("No change", self.ok("set", "emergency-cutoff", "remote", "all", "reason", "stolen", "laptop"))
        diagnosis = self.fails(
            "test", "connection", "remote", "source", "office", "destination", "web-1", "service", "ssh")
        self.assertRegex(diagnosis, r"Blocked by: .*cutoff")
        self.ok("unset", "emergency-cutoff", "remote", "all")
        self.assertEqual(self.decision(), "ALLOW")
        self.assertIn("No Emergency Cutoff is active", self.ok("show", "emergency-cutoffs"))
        self.assertEqual(self.plane.current_revision(), revision + 2)
        rows = self.audits("entity_type = 'emergency-cutoff'")
        self.assertEqual({(row["actor"], row["interface"]) for row in rows}, {("cli:local-admin", "CLI")})

    def test_the_phrase_must_match(self):
        for answer in ("y\n", "confirm cutoff\n", "\n"):
            self.fails("set", "emergency-cutoff", "remote", "all", confirm="", tty=True, stdin=answer)
        self.assertEqual(self.decision(), "ALLOW")
        self.ok("set", "emergency-cutoff", "remote", "all", confirm="", tty=True, stdin="CONFIRM CUTOFF\n")
        self.assertEqual(self.decision(), "DENY")

    def test_scopes(self):
        self.plane.set_ai_principal("bot", enabled=True)
        self.ok("set", "emergency-cutoff", "ai", "ai-identity", "bot")
        self.assertIn("bot", self.ok("show", "emergency-cutoffs"))
        for bad in (("remote",), ("remote", "ai-identity", "bot"), ("ai", "ai-identity"),
                    ("ai", "ai-identity", "nobody"), ("remote", "all", "because"), ("mail", "all")):
            with self.subTest(bad=bad):
                self.fails("set", "emergency-cutoff", *bad)


class AttributionTests(Fixture):
    def test_a_change_is_recorded_for_who_made_it_and_where(self):
        from drlink_management_change import CONFIRM_CHANGE, CONFIRM_CUTOFF, ManagementChangeService

        for actor, surface in (("web:wop_1", "WEB"), ("msa_1", "AUTOMATION"), ("ai:aipr_1", "MCP"), ("cli:x", "CLI")):
            with self.subTest(actor=actor), ManagementChangeService(self.root) as service:
                before = self.plane.current_revision()
                plan = service.preview_temporary_access(
                    actor_id=actor, plane="remote", rule="office-ssh", operation="set",
                    expires_at="2099-01-01T00:00:%02dZ" % (before % 60))
                service.apply_temporary_access(
                    actor_id=actor, change_plan_id=plan["change_plan_id"], confirmation=CONFIRM_CHANGE)
                plan = service.preview_emergency_cutoff(
                    actor_id=actor, plane="internet", scope_kind="plane", reason=actor)
                service.apply_emergency_cutoff(
                    actor_id=actor, change_plan_id=plan["change_plan_id"], confirmation=CONFIRM_CUTOFF)
                rows = self.audits("revision > ?", before)
                self.assertEqual(len(rows), 2)
                self.assertEqual({(row["actor"], row["actor_id"], row["interface"]) for row in rows}, {(actor, actor, surface)})
                actors = self.plane.conn.execute(
                    "SELECT DISTINCT actor FROM config_revisions WHERE revision > ?", (before,)).fetchall()
                self.assertEqual([row[0] for row in actors], [actor])

    def test_an_ordinary_cli_change_says_cli(self):
        self.ok("set", "network-object", "db", "type", "ip", "value", "10.0.0.7")
        self.assertEqual({row["interface"] for row in self.audits("entity_id <> '' AND after_summary <> '' AND action LIKE '%db%'")}, {"CLI"})


class ObserveTests(Fixture):
    def test_live_access_states_how_accurate_it_is(self):
        self.assertIn("UNKNOWN", self.ok("show", "live-access", "remote"))
        text = self.ok("show", "live-access", "ai")
        self.assertIn("EXACT", text)
        self.assertRegex(text, r"Active +: 0")
        self.fails("show", "live-access")
        self.fails("show", "live-access", "vpn")

    def test_diagnosis_says_what_it_did_not_check(self):
        _, text = self.run_cli(
            "test", "connection", "remote", "source", "office", "destination", "web-1", "service", "ssh")
        self.assertIn("It opens no connection", text)
        self.assertRegex(text, r"Blocked by|Not checked")
        self.fails("test", "connection", "remote", "source", "office")
        self.fails("test", "connection", "ai", "source", "a", "destination", "b", "service", "ssh")


class AutomationTests(Fixture):
    def test_service_account_lifecycle(self):
        text = self.ok("set", "service-account", "ci", "permissions", "management-read")
        secret = re.search(r"drlink_sa_\S+", text).group(0)
        self.assertIn("not shown again", text)
        self.assertNotIn(secret, self.ok("show", "service-accounts"))
        self.assertIn("already in use", self.fails("set", "service-account", "ci", "permissions", "management-read"))
        self.fails("set", "service-account", "x", "permissions", "root")
        text = self.ok("set", "service-account", "CI", "rotate")
        self.assertNotIn(secret, text)
        self.assertRegex(text, r"drlink_sa_\S+")
        self.fails("set", "service-account", "nobody", "rotate")
        self.ok("unset", "service-account", "ci")
        self.assertIn("REVOKED", self.ok("show", "service-accounts"))
        events = self.audits("entity_type = 'service-account'")
        self.assertEqual({(row["actor"], row["interface"]) for row in events}, {("cli:local-admin", "CLI")})
        self.assertNotIn(secret, str(events))

    def test_webhook_lifecycle(self):
        with mock.patch("socket.getaddrinfo", side_effect=OSError("no DNS in this test")):
            text = self.ok("set", "webhook", "ops", "url", "https://hooks.example.com/drlink", "events", "attention")
            secret = re.search(r"drlink_wh_\S+", text).group(0)
            self.assertIn("already exists", self.fails(
                "set", "webhook", "OPS", "url", "https://hooks.example.com/b", "events", "attention"))
            self.assertIn("queued", self.ok("set", "webhook", "ops", "test"))
            self.assertRegex(self.ok("show", "webhooks"), r"ops +ENABLED")
            self.assertNotIn(secret, self.ok("set", "webhook", "ops", "rotate"))
            self.ok("set", "webhook", "ops", "disabled")
            self.assertRegex(self.ok("show", "webhooks"), r"ops +DISABLED")
            self.ok("set", "webhook", "ops", "enabled")
            for bad in (("ops", "url", "http://hooks.example.com"), ("two", "url", "http://h.example.com", "events", "attention"),
                        ("two", "url", "https://h.example.com", "events", "everything"), ("none", "test")):
                with self.subTest(bad=bad):
                    self.fails("set", "webhook", *bad)
        events = self.audits("entity_type = 'management-webhook'")
        self.assertEqual({row["interface"] for row in events}, {"CLI"})


class SurfaceTests(Fixture):
    def test_every_command_is_public_described_and_server_only(self):
        paths = {" ".join(item["path"]) for item in CATALOG.COMMANDS}
        for verb, names in (("show", V30.SHOW), ("set", V30.SET), ("unset", V30.UNSET), ("test", V30.TEST)):
            for name in sorted(names):
                with self.subTest(command="%s %s" % (verb, name)):
                    self.assertIn("%s %s" % (verb, name), paths)
                    self.assertIn(name, V30.USAGE)
                    accepted = {
                        "show": GRAMMAR.CONTROL_PLANE_SHOW, "test": GRAMMAR.CONTROL_PLANE_TEST,
                    }.get(verb, GRAMMAR.CONTROL_PLANE_MUTATE)
                    self.assertIn(name, accepted)
                    with mock.patch.object(v24, "detect_cli_role", return_value="agent"):
                        self.fails(verb, name, "remote")
        for topic in ("temporary-access", "emergency-cutoff", "live-access", "automation", "service-accounts",
                      "webhooks", "policy-tests", "connection"):
            self.assertIn("Commands:", CATALOG.domain_help(topic, "server"))

    def test_every_ready_capability_has_a_cli_command(self):
        """The contract forbids an operation that only the Web, API or MCP has."""
        from drlink_v30_capability import capability_parity_ledger

        commands = {
            "drlink_inventory_list": "show managed-hosts",
            "drlink_inventory_get": "show managed-host",
            "drlink_health": "system diagnostics",
            "drlink_access_hygiene": "show access-hygiene",
            "drlink_diagnose_connection": "test connection",
            "drlink_policy_test": "test remote-access",
            "drlink_audit_query": "system audit",
            "drlink_guided_change_preview": "set remote-access",
            "drlink_guided_change_apply": "set remote-access",
            "drlink_remote_service_preview": "set remote-service",
            "drlink_remote_service_apply": "set remote-service",
            "drlink_temporary_access_preview": "set temporary-access",
            "drlink_temporary_access_apply": "set temporary-access",
            "drlink_live_access": "show live-access",
            "drlink_emergency_cutoff_preview": "set emergency-cutoff",
            "drlink_emergency_cutoff_apply": "set emergency-cutoff",
            "drlink_emergency_cutoff_clear": "unset emergency-cutoff",
            "drlink_job_list": "system jobs",
            "drlink_job_get": "system job",
            # Runs the same checks on the Host itself; the Web queues them as a Job.
            "drlink_diagnostic_job_start": "system diagnostics",
        }
        paths = {" ".join(item["path"]) for item in CATALOG.COMMANDS}
        ready = {row["name"] for row in capability_parity_ledger()["capabilities"] if row["core_status"] == "READY"}
        self.assertEqual(ready, set(commands))
        self.assertEqual({command for command in commands.values()} - paths, set())


if __name__ == "__main__":
    unittest.main(verbosity=2)

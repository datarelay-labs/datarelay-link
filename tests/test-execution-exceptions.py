#!/usr/bin/env python3
"""AI operations run on a Managed Host only with an approval, before and after an upgrade.

An upgrade from a release without approvals carries nobody's execution over by
itself. An administrator may approve an exception for one host, with the account,
the permissions and the days named; everything else is refused with the next step.
"""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_db as db  # noqa: E402
import drlink_execution_exceptions as exceptions  # noqa: E402
import drlink_mgmt_sync as mgmt  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_v24_wizard as wizard  # noqa: E402
from drlink_control_plane import ControlPlane, ControlPlaneError  # noqa: E402
import product_fixtures  # noqa: E402,F401

OLD, OTHER, WINDOWS = "a" * 32, "b" * 32, "c" * 32


class Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="drlink-exceptions-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.open()
        for machine, label in ((OLD, "old-host"), (OTHER, "other-host"), (WINDOWS, "win-host")):
            self.plane.upsert_client(machine, label=label, hostname=label)
        self.plane.set_ai_principal("ops", enabled=True)
        self.plane.conn.execute("UPDATE ai_principals SET credential_status='active'")
        self.plane.conn.execute("UPDATE clients SET ai_executor_platform='windows' WHERE id=?", (WINDOWS,))
        self.plane.commit_if_autonomous()
        v24.set_permission_object(self.plane, "all", permissions=["command-exec", "file-read"], oneshot=True)
        self.rule("everyone", "managed-hosts:trusted")

    def open(self):
        self.plane = ControlPlane(self.root)
        self.addCleanup(self.plane.close)

    def restart(self):
        self.plane.close()
        self.open()

    def rule(self, name, destination, **kwargs):
        v24.set_ai_access_rule(self.plane, name, mode="whitelist", source="ops", destination=destination,
                               permission="all", paths=["/srv/**"], enabled=True, oneshot=True, **kwargs)

    def cutover(self):
        with self.plane.batch():
            db.activate_uei_global_cutover(self.plane.conn)

    def approve(self, host="old-host", permissions=("command-exec",), days=3, account="root"):
        return exceptions.approve(self.plane, host, account=account, permissions=list(permissions), days=days, approved_by="rick")

    def enqueue(self, client=OLD, capability="exec", **arguments):
        decision = v24.authorize_ai_capability_v24(
            self.plane, identity="ops", destination=self.plane.get_client(client)["label"], capability=capability,
            operand="/srv/x" if capability == "read_file" else "true")
        self.assertEqual(decision["result"], "ALLOW", decision)
        return self.plane.enqueue_ai_job(
            principal_id=self.plane.get_principal("ops")["id"], endpoint_object_id=decision["endpoint_row"]["id"],
            client_id=client, capability=capability, arguments=arguments or {"command": "true"},
            patterns=list(decision.get("patterns") or []), timeout=30,
            authz_context={"operand": "/srv/x" if capability == "read_file" else "true",
                           "references": v24.ai_authorization_references(self.plane, decision)})

    def claim(self, client=OLD, **body):
        return mgmt.server_claim_ai_jobs(self.plane, mock.Mock(machine_id=client, client={}), body)["jobs"]

    def job(self, job_id):
        row = self.plane.conn.execute("SELECT status,result_json,deadline_at FROM ai_jobs WHERE id=?", (job_id,)).fetchone()
        return row["status"], json.loads(row["result_json"] or "{}").get("error")

    def later(self, **delta):
        moment = (datetime.now(timezone.utc) + timedelta(**delta)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        for module in ("drlink_control_db", "drlink_control_plane"):
            patch = mock.patch(module + ".utc_now_iso", return_value=moment)
            patch.start()
            self.addCleanup(patch.stop)

    def state(self, host="old-host"):
        return {item["host"]: item for item in exceptions.review(self.plane.conn, db.utc_now_iso())}[host]


class UpgradeTests(Base):
    def test_approve_accepts_unique_short_host_id(self):
        result = self.approve(host="aaaaaaaa")
        self.assertEqual(result["host"], "old-host")

    def test_nothing_runs_unapproved_after_the_upgrade(self):
        self.assertTrue(self.enqueue())  # the older release's way, until the cutover
        waiting = self.enqueue()
        self.cutover()
        self.assertEqual(self.job(waiting), ("expired", "This host has no execution approval"))
        with self.assertRaisesRegex(ControlPlaneError, "no execution approval.*update product.*execution configure"):
            self.enqueue()
        with self.assertRaisesRegex(ControlPlaneError, "account-bound"):
            self.claim()
        self.assertFalse(self.plane.ai_executor_ready(self.plane.get_client(OLD)))
        self.restart()
        with self.assertRaisesRegex(ControlPlaneError, "no execution approval"):
            self.enqueue()

    def beat(self, client, **body):
        auth = mock.Mock(machine_id=client, client={})
        return mgmt.server_report_agent_lifecycle(self.plane, auth, {"state": "connected", **body})

    def test_a_host_that_may_not_run_ai_operations_is_still_in_touch(self):
        self.cutover()
        self.plane.conn.execute("UPDATE clients SET last_seen='2026-01-01T00:00:00Z'")
        self.plane.commit_if_autonomous()
        self.beat(OLD)  # an Agent from before the platform report
        self.assertGreater(self.state()["last_seen"], "2026-12-01")
        self.assertEqual(self.state("other-host")["last_seen"], "2026-01-01T00:00:00Z")
        self.assertIn("update product", self.state()["remedy"])
        self.assertEqual(self.plane.get_client(OLD)["last_seen"], "2026-01-01T00:00:00Z", "the AI executor did not call")
        import drlink_cli_json
        hosts = {h["name"]: h for h in drlink_cli_json.managed_hosts(self.plane)}
        self.assertGreater(hosts["old-host"]["last_seen"], "2026-12-01")

    def test_each_platform_gets_the_advice_that_works_there(self):
        self.cutover()
        self.beat(OLD, platform="macos")
        self.beat(OTHER, platform="windows")
        self.assertEqual((self.state()["state"], self.state()["remedy"]), ("none", ""))
        self.assertIn("NONE", exceptions.format_review(exceptions.review(self.plane.conn)))
        with self.assertRaisesRegex(ControlPlaneError, "do not run on macOS"):
            self.approve()
        self.assertEqual(self.state("other-host")["state"], "local")
        for unknown in ("beos", None, ["macos"], {"a": 1}):
            self.beat(OLD, platform=unknown)
        self.assertEqual(self.state()["state"], "none")
        revision = self.plane.conn.execute("SELECT count(*) FROM config_revisions").fetchone()[0]
        self.beat(OLD, platform="linux")
        self.assertEqual(self.state()["state"], "missing")
        self.assertEqual(self.plane.conn.execute("SELECT count(*) FROM config_revisions").fetchone()[0], revision)
        with self.assertRaisesRegex(ControlPlaneError, "account-bound"):
            self.claim()  # what a host says it is decides no operation

    def test_a_job_that_already_runs_reports_its_result(self):
        job = self.enqueue()
        self.assertEqual([item["id"] for item in self.claim()], [job])
        self.cutover()
        self.assertEqual(self.job(job)[0], "running")

    def test_a_windows_host_keeps_its_own_approval(self):
        self.cutover()
        job = self.enqueue(WINDOWS)
        self.assertEqual([item["id"] for item in self.claim(WINDOWS, platform="windows")], [job])
        self.assertEqual(self.state("win-host")["state"], "local")

    def test_a_windows_host_enrolled_after_the_upgrade_works_from_its_first_claim(self):
        self.cutover()
        self.plane.upsert_client("d" * 32, label="new-win", hostname="new-win")
        self.assertEqual(self.claim("d" * 32, platform="windows"), [])
        job = self.enqueue("d" * 32)
        self.assertEqual([item["id"] for item in self.claim("d" * 32, platform="windows")], [job])

    def test_the_way_back_stays_open_until_an_owner_decision_would_be_lost(self):
        self.cutover()
        self.assertTrue(db.uei_floor_unused(self.plane.conn))
        self.approve()
        self.assertTrue(db.uei_floor_unused(self.plane.conn), "an exception allows less than the older release does")
        exceptions.withdraw(self.plane, "old-host")
        self.assertFalse(db.uei_floor_unused(self.plane.conn), "the older release would run it again")

    def test_an_expired_exception_closes_the_way_back_too(self):
        self.cutover()
        self.approve(days=1)
        self.later(days=1, seconds=1)
        self.assertFalse(db.uei_floor_unused(self.plane.conn))
        self.assertFalse(db.undo_unused_uei_cutover(self.plane.conn))

    def test_going_back_and_upgrading_again(self):
        self.cutover()
        self.assertTrue(db.undo_unused_uei_cutover(self.plane.conn))
        self.assertTrue(self.enqueue())
        self.cutover()
        with self.assertRaisesRegex(ControlPlaneError, "no execution approval"):
            self.enqueue()


class CarriedRuleTests(Base):
    """A Rule keeps its grant: on a host with approved accounts it means the host's normal default account."""

    PROFILE = {"version": 1, "generation": "1" * 64, "default": "dev", "accounts": {
        "dev": {"identity": {"name": "dev", "uid": 1000, "gid": 1000, "home": "/home/dev", "groups": [1000],
                             "shell": "/bin/sh", "source": "a" * 64},
                "administrative": False, "roots": ["/srv"], "cwd": "/srv"}}}

    def decision(self, profile=None, name="old-host"):
        return v24.resolve_ai_execution_grant(
            self.plane, identity="ops", destination=name, capability="exec", local_accounts=["dev"], operand="/srv",
            approved_profile=profile or self.PROFILE)

    def test_only_rules_from_before_and_never_as_root(self):
        self.assertEqual(self.decision()["action"], "DENY")
        self.cutover()
        granted = self.decision()
        self.assertEqual((granted["action"], granted.get("account")), ("ALLOW", "dev"))
        administrative = json.loads(json.dumps(self.PROFILE))
        administrative["accounts"]["dev"]["administrative"] = True
        self.assertEqual(self.decision(administrative)["action"], "DENY")

    def test_an_edit_of_the_grant_needs_an_account(self):
        self.cutover()
        v24.set_ai_access_rule(self.plane, "everyone", enabled=False, oneshot=True, confirm=True)
        v24.set_ai_access_rule(self.plane, "everyone", enabled=True, oneshot=True, confirm=True)
        self.assertEqual(self.decision()["action"], "ALLOW")
        v24.set_ai_access_rule(self.plane, "everyone", destination="old-host", oneshot=True, confirm=True)
        self.assertEqual(self.decision()["action"], "DENY")

    def test_a_new_rule_needs_an_account(self):
        v24.set_ai_access_rule(self.plane, "everyone", enabled=False, oneshot=True, confirm=True)
        self.cutover()
        self.rule("later", "old-host")
        self.assertEqual(self.decision()["action"], "DENY")


class ExceptionTests(Base):
    def setUp(self):
        super().setUp()
        self.cutover()

    def test_it_allows_exactly_what_was_approved(self):
        self.approve()
        job = self.enqueue()
        self.assertEqual([item["id"] for item in self.claim()], [job])
        with self.assertRaisesRegex(ControlPlaneError, "does not include file-read"):
            self.enqueue(capability="read_file", path="/srv/x")
        with self.assertRaisesRegex(ControlPlaneError, "no long jobs"):
            self.enqueue(op="job_start", argv=["sleep"])
        with self.assertRaisesRegex(ControlPlaneError, "no execution approval"):
            self.enqueue(OTHER)

    def test_everything_is_named_and_limited(self):
        for changes, reason in (({"account": ""}, "only as root"), ({"account": "nobody"}, "only as root"),
                                ({"permissions": []}, "Choose permissions"), ({"permissions": ["everything"]}, "Choose permissions"),
                                ({"days": 0}, "1 to 14"), ({"days": 15}, "1 to 14"), ({"host": "nowhere"}, "No Managed Host"),
                                ({"host": "win-host"}, "own protected profile")):
            with self.subTest(changes), self.assertRaisesRegex(ControlPlaneError, reason):
                self.approve(**changes)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM ai_execution_exceptions").fetchone()[0], 0)

    def test_it_survives_a_restart_and_ends_by_itself(self):
        self.approve(days=2)
        waiting = self.enqueue()
        self.restart()
        self.assertEqual(self.state()["state"], "exception")
        self.later(days=2, seconds=1)
        self.assertFalse(self.plane.ai_executor_ready(self.plane.get_client(OLD)))
        with self.assertRaisesRegex(ControlPlaneError, "account-bound"):
            self.claim()
        with self.assertRaisesRegex(ControlPlaneError, "no execution approval"):
            self.enqueue()
        self.assertNotEqual(self.job(waiting)[0], "running")
        self.assertEqual(self.state()["state"], "missing")
        self.assertIn("its exception ended", self.state()["detail"])

    def test_a_job_does_not_outlive_the_exception_in_the_queue(self):
        until = self.approve(days=1)["expires_at"]
        job = self.enqueue()
        payload = json.loads(self.plane.conn.execute("SELECT payload_json FROM ai_jobs WHERE id=?", (job,)).fetchone()[0])
        self.assertEqual(payload["authz_valid_until"], until)

    def test_a_withdrawal_ends_it_at_once(self):
        self.approve()
        waiting, started = self.enqueue(), None
        self.assertEqual(len(self.claim(limit=1)), 1)
        started, waiting = waiting, self.enqueue()
        result = exceptions.withdraw(self.plane, "old-host")
        self.assertEqual(result["running"], 1)
        self.assertEqual((self.job(started)[0], self.job(waiting)), ("running", ("expired", "The execution exception was withdrawn")))
        self.restart()
        with self.assertRaisesRegex(ControlPlaneError, "no execution approval"):
            self.enqueue()
        with self.assertRaisesRegex(ControlPlaneError, "No exception is in force"):
            exceptions.withdraw(self.plane, "old-host")

    def test_the_update_of_the_agent_ends_it_for_good(self):
        self.approve()
        self.plane.record_uei_executor(OLD, enrollment="e" * 64, profile=None)
        with self.assertRaisesRegex(ControlPlaneError, "no execution approval|account-bound"):
            self.enqueue()
        with self.assertRaisesRegex(ControlPlaneError, "supports approvals"):
            self.approve()

    def test_another_enrollment_of_the_host_does_not_inherit_it(self):
        self.approve()
        self.plane.conn.execute("UPDATE clients SET created_at='2999-01-01T00:00:00Z' WHERE id=?", (OLD,))
        self.assertIsNone(db.execution_exception(self.plane.conn, OLD))

    def test_a_restore_ends_every_exception_and_leaves_windows_to_its_host(self):
        self.approve()
        backup = Path(self.root) / "extracted/payload"
        (backup / "etc/drlink").mkdir(parents=True)
        (backup / "etc/drlink/config.json").write_text("{}")
        (backup / "var/lib/drlink").mkdir(parents=True)
        self.plane.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        shutil.copy(Path(self.root) / "var/lib/drlink/drlink.db", backup / "var/lib/drlink/drlink.db")
        loader = SourceFileLoader("frp_restore_exceptions", str(ROOT / "tools/frp-restore"))
        restore = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(restore)
        target = restore._prepare_withdrawn_execution_payload(backup.parent, Path(self.root) / "restored", "9" * 64)
        restored = ControlPlane(str(target))
        self.addCleanup(restored.close)
        self.assertIsNone(db.execution_exception(restored.conn, OLD))
        self.assertTrue(db.uei_legacy_disabled(restored.conn, OLD))
        self.assertFalse(db.uei_legacy_disabled(restored.conn, WINDOWS))
        self.assertEqual(restored.conn.execute("SELECT COUNT(*) FROM ai_policy_rules WHERE enabled=1").fetchone()[0], 0)

    def test_it_is_recorded(self):
        self.approve()
        text = json.dumps([list(row) for row in self.plane.conn.execute("SELECT * FROM config_revisions")], default=str)
        self.assertIn("approve execution exception: account root, command-exec", text)


class ReviewTests(Base):
    def before(self, check=False, answer=None, tty=False):
        out = io.StringIO()
        asked = []

        def ask(prompt):
            asked.append(prompt)
            return answer
        with contextlib.redirect_stdout(out), mock.patch.object(sys, "stdin", mock.Mock(isatty=lambda: tty)):
            go = exceptions.before_upgrade(Path(self.root) / "var/lib/drlink/drlink.db", check=check,
                                           ask=ask if answer is not None else None)
        return go, out.getvalue(), asked

    def test_the_administrator_decides_before_anything_changes(self):
        go, text, _ = self.before(check=True)
        self.assertTrue(go)
        self.assertRegex(text, r"MISSING\s+old-host: the Agent is from before execution approvals")
        self.assertIn("sudo drlink system update product", text)
        self.assertRegex(text, r"LOCAL\s+win-host")
        self.assertIn("2 host(s) refuse them (old-host, other-host)", text)
        self.assertEqual([self.before(answer=a)[0] for a in ("", "n", "y")], [False, False, True])

    def test_nobody_there_to_answer_means_no(self):
        go, text, _ = self.before()
        self.assertFalse(go)
        self.assertIn("DRLINK_ACCEPT_EXECUTION_APPROVALS=1", text)
        with mock.patch.dict(os.environ, {"DRLINK_ACCEPT_EXECUTION_APPROVALS": "1"}):
            self.assertTrue(self.before()[0])

    def test_it_asks_only_when_something_would_stop(self):
        self.cutover()
        self.assertEqual(self.before(answer="n")[::2], (True, []), "an update of a Server that already works this way")

    def test_hosts_no_rule_names_do_not_stop_it(self):
        v24.set_ai_access_rule(self.plane, "everyone", enabled=False, oneshot=True, confirm=True)
        go, text, _ = self.before()
        self.assertTrue(go)
        self.assertIn("no AI Access Rule names it", text)

    def test_the_database_of_an_older_release(self):
        path = Path(self.root) / "older.db"
        conn = sqlite3.connect(path)
        self.assertEqual(exceptions.review(conn), [])
        conn.execute("CREATE TABLE clients (id TEXT, label TEXT, last_seen TEXT, trust_status TEXT, status TEXT)")
        conn.execute("INSERT INTO clients VALUES ('x','h',NULL,'trusted','connected')")
        self.assertEqual([(h["host"], h["named_by_rule"]) for h in exceptions.review(conn)], [("h", False)])
        conn.close()

    def test_a_terminal_and_root_are_needed(self):
        with self.assertRaisesRegex(ControlPlaneError, "interactive administrator"):
            wizard.run_execution_exception(self.plane, ["approve", "old-host"], wizard.ScriptedIO(["root"]))
        with self.assertRaisesRegex(ControlPlaneError, "Usage"):
            wizard.run_execution_exception(self.plane, ["approve"])

    def test_the_dialog_takes_no_silent_answer(self):
        self.cutover()
        for answers in (["root", "command-exec", "2", "n"], ["root", "command-exec", "2", ""]):
            with self.assertRaises(wizard.WizardCancelled):
                wizard._approve_execution_exception(self.plane, "old-host", wizard.ScriptedIO(answers))
        with self.assertRaisesRegex(ControlPlaneError, "only as root"):
            wizard._approve_execution_exception(self.plane, "old-host", wizard.ScriptedIO(["admin", "command-exec", "2", "y"]))
        self.assertIsNone(db.execution_exception(self.plane.conn, OLD))
        wizard._approve_execution_exception(self.plane, "old-host", wizard.ScriptedIO(["root", "command-exec", "2", "y"]))
        self.assertEqual(db.execution_exception(self.plane.conn, OLD)["permissions"], ["command-exec"])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""The accounts that AI commands use on a Managed Host are decided on the Server and enforced on the host.

The real signed management channel runs between a Server and two Agents here. Only the OS account
database of the hosts is a stand-in, because a test must not create or change accounts.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import logging
import os
import pwd
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "tests")]
import drlink_agent_lifecycle as lifecycle  # noqa: E402
import drlink_ai_agent as agent  # noqa: E402
import drlink_ai_readiness as readiness  # noqa: E402
import drlink_execution_accounts as accounts  # noqa: E402
import drlink_mcp_full_control as full  # noqa: E402
import drlink_mgmt_sync as mgmt  # noqa: E402
import drlink_server_setup as setup  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_v24_runtime as runtime  # noqa: E402
import drlink_v24_wizard as wizard  # noqa: E402
import frp_mgmt_auth as MGMT  # noqa: E402
import product_fixtures  # noqa: E402,F401
from drlink_control_db import ControlPlaneError, execution_policy, execution_policy_message  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

A, B, W = "a" * 32, "b" * 32, "c" * 32


class Host:
    """One Agent with its enrollment and its accounts."""

    def __init__(self, case, machine, name):
        self.case, self.machine, self.name = case, machine, name
        self.root = tempfile.mkdtemp(prefix="drlink-central-%s-" % name)
        case.addCleanup(shutil.rmtree, self.root, True)
        self.users = {}
        for user, uid in (("root", 0), ("alice", 1000), ("bob", 1001)):
            self.user(user, uid)
        Path(self.root, "etc/frp").mkdir(parents=True, mode=0o755)
        self.state = Path(self.root, "etc/frp/client-state.json")
        self.state.write_text(json.dumps({"machine_id": machine, "hostname": name, "label": name}))
        self.enroll()

    def user(self, name, uid, shell="/bin/bash"):
        home = Path(self.root, "home", name)
        home.mkdir(parents=True, exist_ok=True)
        self.users[name] = {"name": name, "uid": uid, "gid": uid, "home": str(home), "groups": [uid], "shell": shell,
                            "source": hashlib.sha256(("%s %s" % (name, uid)).encode()).hexdigest()}

    def enroll(self):
        folder = Path(self.root, "etc/frp")
        for name in ("client-identity.key", "client-identity.pub"):
            (folder / name).unlink(missing_ok=True)
        MGMT.generate_keypair(folder / "client-identity.key", folder / "client-identity.pub")
        key = MGMT.new_mac_key()
        (folder / "client-identity.mac").write_text(key)
        for name in ("client-identity.key", "client-identity.mac"):
            os.chmod(folder / name, 0o600)
        self.case.verifier.enroll(self.machine, (folder / "client-identity.pub").read_text(), mac_key=key, hostname=self.name)

    @contextlib.contextmanager
    def here(self):
        """Code of the Agent runs as root of this host."""
        def identity(name, *, earlier=False):
            if name not in self.users:
                raise full.FullControlDenied("Local execution account identity unavailable")
            return dict(self.users[name])
        people = [SimpleNamespace(pw_name=u["name"], pw_uid=u["uid"], pw_dir=u["home"], pw_shell=u["shell"]) for u in self.users.values()]

        def state(root=None):
            data = json.loads(self.state.read_text())
            return self.state, data, data["machine_id"]
        with mock.patch.object(full, "_local_account_identity", identity), mock.patch.object(pwd, "getpwall", lambda: people), \
                mock.patch.object(runtime, "_read_protected_execution_state", state), mock.patch("os.geteuid", return_value=0), \
                mock.patch.dict(os.environ, {"DRLINK_HOST_ROLE_LOCK_FILE": str(Path(self.root, "role.lock"))}):
            yield

    def heartbeat(self, claim=True):
        """One round of the lifecycle worker, and what the AI worker reports after it."""
        with self.here():
            lifecycle._execution_decision = lifecycle.heartbeat_once(self.root).get("execution_policy")
            received = lifecycle._execution_decision
            lifecycle.follow_execution_policy(self.root)
        if claim:
            self.claim()
        return received

    def claim(self):
        profile = self.profile()
        with self.here():
            accepted = profile if profile and not full.approved_accounts(profile)[1] else None
            return mgmt.claim_ai_jobs_on_server(root=self.root, limit=1, wait_ms=0, execution={
                "version": 1, "profile": accepted, "worker": "native-job-v1"})["jobs"]

    def profile(self):
        record = json.loads(self.state.read_text()).get("execution_identity")
        return record["profile"] if record else None

    def receipt(self):
        with self.here():
            return runtime.execution_policy_receipt(self.root)

    def apply(self, message):
        with self.here():
            return runtime.apply_execution_policy(message, self.root)


class Base(unittest.TestCase):
    def setUp(self):
        self.server = tempfile.mkdtemp(prefix="drlink-central-server-")
        self.addCleanup(shutil.rmtree, self.server, True)
        Path(self.server, "etc/drlink").mkdir(parents=True)
        registry = Path(self.server, "var/lib/drlink/registry.json")
        registry.parent.mkdir(parents=True)
        registry.write_text(json.dumps({"schema_version": 2, "reserved": [], "groups": {}, "clients": {
            m: {"label": n, "hostname": n, "services": {}, "group_ids": []} for m, n in ((A, "one"), (B, "two"))}}))
        Path(self.server, "etc/drlink/config.json").write_text(json.dumps({
            "role": "server", "registry_file": "/var/lib/drlink/registry.json", "port_start": 6000, "port_end": 6098}))
        environment = mock.patch.dict(os.environ, {"DRLINK_TEST_ROOT": self.server, "FRP_DEPLOY_TEST_ROOT": self.server,
                                                   "DRLINK_SKIP_ACTIVATION": "1"})
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop("DRLINK_CONFIRM", None)
        self.plane = ControlPlane(self.server)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        self.verifier = mgmt.InMemoryMgmtVerifier()
        httpd, os.environ["DRLINK_MGMT_URL"], _ = mgmt.start_mgmt_server(self.plane, verifier=self.verifier)
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.one, self.two = Host(self, A, "one"), Host(self, B, "two")
        for host in (self.one, self.two):
            self.plane.upsert_client(host.machine, label=host.name, hostname=host.name, connected=True)
        self.plane.set_ai_principal("claude", enabled=True)
        self.plane.conn.execute("UPDATE ai_principals SET credential_status='active'")
        self.plane.conn.commit()
        v24.set_permission_object(self.plane, "all", permissions=list(v24.PERMISSIONS), oneshot=True)
        with mock.patch.dict(os.environ, {"DRLINK_CONFIRM": "yes"}):
            for host in (self.one, self.two):
                v24.set_ai_access_rule(self.plane, "claude-" + host.name, mode="whitelist", source="claude", destination=host.name,
                                       permission="all", paths=["/**"], execution={"mode": "host-default"}, enabled=True, oneshot=True)

    def client(self, host):
        return self.plane.get_client(host.machine)

    def policy(self, host, *names, administrative=()):
        return {"default": names[0], "accounts": {name: {
            "administrative": name in administrative, "roots": [host.users[name]["home"]], "cwd": host.users[name]["home"]} for name in names}}

    def decide(self, host, policy):
        return accounts.decide(self.plane, host.machine, policy, seen=execution_policy(self.plane.conn, host.machine))

    def approve(self, host, *names, **options):
        return self.decide(host, self.policy(host, *(names or ("alice",)), **options))

    def state(self, host):
        return readiness.host_execution(self.plane, self.client(host))["state"]

    def ready(self, host):
        row = self.plane.conn.execute("SELECT * FROM ai_policy_rules WHERE name=?", ("claude-" + host.name,)).fetchone()
        return readiness.rule_readiness(self.plane, row)[0]

    def refusal(self, host, command="id"):
        """What the Server says to a command of the AI Identity for this host; None when it would start it."""
        endpoint = self.plane.get_object(host.name)["id"]
        try:
            self.plane._uei_job_authority(self.plane.get_principal("claude")["id"], endpoint, host.machine, "exec", {"command": command})
        except ControlPlaneError as exc:
            return str(exc)
        return None


class OnlyTheServerApproves(Base):
    def test_nothing_runs_until_the_server_approves_and_then_only_on_that_host(self):
        for host in (self.one, self.two):
            self.assertIsNone(host.heartbeat())
            self.assertEqual((self.state(host), self.ready(host)["state"]), ("none", "NOT APPROVED"))
            self.assertEqual(self.ready(host)["command"], "sudo drlink set managed-host " + host.name)
            self.assertIsNotNone(self.refusal(host))
        decision = self.approve(self.one)
        self.assertEqual((self.state(self.one), self.ready(self.one)["state"]), ("pending", "WAITING FOR THE AGENT"))
        self.assertIsNotNone(self.refusal(self.one), "the Agent has not applied it yet")
        self.assertEqual(self.one.heartbeat()["id"], decision["id"])
        self.assertEqual((self.one.profile()["generation"], self.one.profile()["default"]), (decision["id"], "alice"))
        self.assertEqual((self.state(self.one), self.ready(self.one)["state"]), ("approved", "READY"))
        self.assertIsNone(self.refusal(self.one))
        # The result was reported at once, so nothing is sent again.
        self.assertIsNone(self.one.heartbeat())
        # The other host heard nothing of it.
        self.assertIsNone(self.two.heartbeat())
        self.assertEqual((self.two.profile(), self.state(self.two)), (None, "none"))
        self.assertIsNotNone(self.refusal(self.two))

    def test_a_withdrawal_counts_before_the_agent_has_heard_of_it(self):
        self.one.heartbeat()
        self.approve(self.one)
        self.one.heartbeat()
        self.assertIsNone(self.refusal(self.one))
        running = self.plane.conn.execute("SELECT ai_execution_epoch FROM clients WHERE id=?", (A,)).fetchone()[0]
        self.decide(self.one, None)
        self.assertIn("withdrawn on this Server", self.refusal(self.one))
        self.assertEqual(self.ready(self.one)["state"], "APPROVAL WITHDRAWN")
        self.assertNotEqual(self.plane.ai_executor_status(self.client(self.one)), "ready")
        # A lease of a job that runs is compared with a grant that carries this number.
        self.assertGreater(self.plane.conn.execute("SELECT ai_execution_epoch FROM clients WHERE id=?", (A,)).fetchone()[0], running)
        self.assertIsNotNone(self.one.profile(), "the host still has it")
        self.one.heartbeat()
        self.assertIsNone(self.one.profile())
        self.assertEqual(self.one.receipt()["state"], "withdrawn")
        self.assertFalse(self.one.receipt()["blocked"], "a withdrawal by the Server is no block of the host")
        self.approve(self.one)
        self.one.heartbeat()
        self.assertEqual(self.ready(self.one)["state"], "READY")

    def test_a_withdrawal_ends_waiting_and_running_commands(self):
        self.one.heartbeat()
        self.approve(self.one)
        self.one.heartbeat()

        def queue():
            return self.plane.enqueue_uei_job(
                principal_id=self.plane.get_principal("claude")["id"], endpoint_object_id=self.plane.get_object("one")["id"],
                client_id=A, capability="exec", arguments={"command": "sleep 60"})
        queue()
        job, = self.one.claim()
        waiting = queue()
        grant = dict(job["execution"])
        digest = hashlib.sha256(json.dumps(grant, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()

        def renew(sequence):
            return self.plane.renew_uei_running_job(A, enrollment=grant["enrollment"], request={
                "job_id": job["id"], "attempt_id": job["attempt_id"], "claim_token": job["claim_token"], "grant_digest": digest,
                "sequence": sequence, "profile": self.one.profile()})["state"]
        self.assertEqual(renew(1), "active")
        self.decide(self.one, None)
        self.assertEqual(renew(2), "revoked")
        row = self.plane.conn.execute("SELECT status,result_json FROM ai_jobs WHERE id=?", (waiting,)).fetchone()
        self.assertEqual(row["status"], "expired")
        self.assertIn("withdrawn", row["result_json"])

    def test_a_change_ends_the_earlier_approval_at_once(self):
        self.one.heartbeat()
        self.approve(self.one)
        self.one.heartbeat()
        self.approve(self.one, "bob")
        self.assertIn("has not applied the present approval", self.refusal(self.one))
        self.one.heartbeat()
        self.assertEqual(list(self.one.profile()["accounts"]), ["bob"])
        self.assertIsNone(self.refusal(self.one))

    def test_an_administrator_needs_an_approval_as_one(self):
        self.one.heartbeat()
        with self.assertRaisesRegex(ControlPlaneError, "root is an administrator"):
            self.approve(self.one, "root")
        self.assertIsNone(execution_policy(self.plane.conn, A))
        self.approve(self.one, "alice", "root", administrative=("root",))
        self.one.heartbeat()
        profile = self.one.profile()
        self.assertEqual((profile["default"], profile["accounts"]["root"]["administrative"],
                          profile["accounts"]["alice"]["administrative"]), ("alice", True, False))

    def test_only_accounts_that_the_host_reported_can_be_chosen(self):
        self.one.heartbeat()
        self.two.user("carol", 1002)
        with self.assertRaisesRegex(ControlPlaneError, "carol is no account"):
            self.decide(self.one, self.policy(self.two, "carol"))
        for change, reason in (({"roots": ["relative"]}, "absolute"), ({"roots": ["/srv/../etc"]}, "absolute"),
                               ({"cwd": "/"}, "outside"), ({"roots": []}, "absolute")):
            policy = self.policy(self.one, "alice")
            policy["accounts"]["alice"].update(change)
            with self.subTest(change=change), self.assertRaisesRegex(ControlPlaneError, reason):
                self.decide(self.one, policy)

    def test_an_account_that_changed_after_the_review_is_not_approved(self):
        self.one.heartbeat()
        managed = readiness.host_execution(self.plane, self.client(self.one))["managed"]
        reviewed = accounts.checked_policy(self.policy(self.one, "alice"), managed, windows=False)
        self.one.user("alice", 1777)
        self.one.heartbeat()
        with self.assertRaisesRegex(ControlPlaneError, "changed since the Review"):
            self.decide(self.one, reviewed)
        self.assertIsNone(execution_policy(self.plane.conn, A))

    def test_a_home_with_a_slash_at_the_end(self):
        self.assertEqual(accounts._home({"home": "//srv/app/"}), {"administrative": False, "roots": ["/srv/app"], "cwd": "/srv/app"})

    def test_a_decision_about_a_state_that_is_gone_is_refused(self):
        self.one.heartbeat()
        seen = execution_policy(self.plane.conn, A)
        self.approve(self.one)
        with self.assertRaisesRegex(ControlPlaneError, "changed meanwhile"):
            accounts.decide(self.plane, A, None, seen=seen)

    def test_it_is_on_record(self):
        self.one.heartbeat()
        self.approve(self.one, "root", administrative=("root",))
        self.decide(self.one, None)
        rows = [row[0] for row in self.plane.conn.execute("SELECT summary FROM config_revisions ORDER BY revision DESC LIMIT 2")]
        self.assertEqual(rows, ["withdraw AI execution", "approve AI execution as root (administrator)"])


class TheAgentTakesOnlyItsOwnPresentDecision(Base):
    def setUp(self):
        super().setUp()
        self.one.heartbeat()
        self.two.heartbeat()

    def refused(self, host, message, reason):
        before = (host.state.read_bytes(), host.receipt())
        with self.assertRaisesRegex(ControlPlaneError, reason):
            host.apply(message)
        self.assertEqual((host.state.read_bytes(), host.receipt()), before)

    def test_a_decision_for_another_host_or_enrollment(self):
        self.approve(self.one)
        message = execution_policy_message(self.plane.conn, A)
        self.refused(self.two, message, "another host")
        self.refused(self.two, dict(message, host=B), "earlier enrollment")
        self.refused(self.one, dict(message, enrollment="0" * 64), "earlier enrollment")
        for broken in (dict(message, extra=1), dict(message, serial="1"), dict(message, version=2), dict(message, id="x"),
                       dict(message, policy=dict(message["policy"], default="bob")), dict(message, policy={}), None):
            self.refused(self.one, broken, "unknown form")
        self.assertEqual(self.one.apply(message)["state"], "applied")

    def test_an_earlier_approval_does_not_come_back(self):
        self.approve(self.one)
        approved = execution_policy_message(self.plane.conn, A)
        self.one.heartbeat()
        self.decide(self.one, None)
        withdrawn = execution_policy_message(self.plane.conn, A)
        self.one.heartbeat()
        self.refused(self.one, approved, "later one has replaced")
        self.refused(self.one, dict(approved, serial=withdrawn["serial"]), "later one has replaced")
        self.assertIsNone(self.one.profile())

    def test_an_account_that_changed_after_the_choice(self):
        self.approve(self.one)
        self.one.users["alice"]["source"] = "f" * 64
        self.one.heartbeat()
        self.assertIsNone(self.one.profile())
        self.assertEqual(self.state(self.one), "refused")
        entry = self.ready(self.one)
        self.assertEqual((entry["state"], entry["where"]), ("REFUSED BY THE HOST", "this Server"))
        self.assertIn("alice is not the one that was chosen", entry["detail"])
        self.assertIsNotNone(self.refusal(self.one))

    def test_an_account_that_is_gone_or_changes_later(self):
        self.approve(self.one)
        self.one.heartbeat()
        self.one.users["alice"]["source"] = "e" * 64
        self.one.heartbeat()
        self.assertEqual((self.state(self.one), self.ready(self.one)["state"]), ("changed", "ACCOUNT CHANGED"))
        self.assertIsNotNone(self.refusal(self.one))
        self.approve(self.one, "bob")
        del self.one.users["bob"]
        self.one.heartbeat()
        self.assertEqual(self.state(self.one), "refused")
        self.assertIsNone(self.one.profile(), "the later decision replaced the earlier approval all the same")

    def test_a_host_never_makes_an_administrator_of_an_ordinary_approval(self):
        self.approve(self.one)
        message = execution_policy_message(self.plane.conn, A)
        self.one.users["alice"]["uid"] = 0
        message["policy"]["accounts"]["alice"]["identity"] = full.identity_digest(self.one.users["alice"])
        receipt = self.one.apply(message)
        self.assertEqual((receipt["state"], self.one.profile()), ("refused", None))
        self.assertIn("administrator", receipt["reason"])

    def test_a_missing_directory_is_reported(self):
        policy = self.policy(self.one, "alice")
        policy["accounts"]["alice"].update(roots=["/does/not/exist"], cwd="/does/not/exist")
        self.decide(self.one, policy)
        self.one.heartbeat()
        self.assertEqual(self.state(self.one), "refused")
        self.assertIn("directories cannot be used", self.ready(self.one)["detail"])

    def test_an_answer_that_nothing_authenticates_carries_no_decision(self):
        self.approve(self.one)
        Path(self.one.root, "etc/frp/client-identity.mac").unlink()
        with mock.patch.object(mgmt, "_verify_response_mac", lambda data, *a, **k: data):
            self.assertIsNone(self.one.heartbeat(claim=False))
        self.assertIsNone(self.one.profile())

    def test_another_enrollment_starts_without_an_approval(self):
        self.approve(self.one)
        self.one.heartbeat()
        self.one.enroll()
        self.one.heartbeat()
        self.assertEqual((self.state(self.one), self.ready(self.one)["state"]), ("reenrolled", "NOT APPROVED"))
        self.assertIsNotNone(self.refusal(self.one))
        self.approve(self.one)
        self.one.heartbeat()
        self.assertEqual(self.ready(self.one)["state"], "READY")

    def test_a_server_that_went_back_to_an_older_database(self):
        saved = self.approve(self.one)
        self.one.heartbeat()
        self.approve(self.one, "bob")
        self.one.heartbeat()
        row = ("UPDATE ai_execution_policies SET serial=?,policy_id=?,policy_json=? WHERE client_id=?",
               (saved["serial"], saved["id"], json.dumps(saved["policy"]), A))
        self.plane.conn.execute(*row)
        self.plane.conn.commit()
        self.one.heartbeat()
        self.assertEqual(list(self.one.profile()["accounts"]), ["bob"], "the host keeps the later decision")
        self.assertIsNotNone(self.refusal(self.one), "and this Server does not accept what it has no record of")
        again = self.approve(self.one)
        self.assertGreater(again["serial"], saved["serial"] + 1)
        self.one.heartbeat()
        self.assertIsNone(self.refusal(self.one))
        self.plane.conn.execute("DELETE FROM ai_execution_policies")
        self.plane.conn.commit()
        self.assertEqual(self.state(self.one), "unknown")
        self.assertIsNotNone(self.refusal(self.one))

    def test_a_retired_host_leaves_no_decision_behind(self):
        self.approve(self.one)
        with self.plane.batch():
            self.plane._retire_client_owned_state(A)
        self.assertIsNone(execution_policy(self.plane.conn, A))


class TheHostCanStopIt(Base):
    def block(self, host, on):
        with host.here():
            runtime.set_execution_block(on, host.root)

    def test_a_block_ends_the_approval_and_the_server_cannot_lift_it(self):
        self.one.heartbeat()
        self.approve(self.one)
        self.one.heartbeat()
        self.block(self.one, True)
        self.assertIsNone(self.one.profile())
        self.one.heartbeat()
        self.assertEqual((self.state(self.one), self.ready(self.one)["state"], self.ready(self.one)["where"]),
                         ("blocked", "BLOCKED ON THE HOST", "one"))
        self.assertIsNotNone(self.refusal(self.one))
        self.approve(self.one, "bob")
        self.one.heartbeat()
        self.assertIsNone(self.one.profile())
        self.assertEqual(self.state(self.one), "blocked")
        self.block(self.one, False)
        self.assertIsNone(self.one.profile(), "lifting a block approves nothing by itself")
        self.one.heartbeat()
        self.assertEqual(list(self.one.profile()["accounts"]), ["bob"])
        self.assertEqual(self.ready(self.one)["state"], "READY")

    def test_a_block_survives_another_enrollment_and_a_withdrawal_during_it_counts(self):
        self.one.heartbeat()
        self.block(self.one, True)
        self.one.enroll()
        self.one.heartbeat()
        self.assertEqual(self.state(self.one), "blocked")
        self.approve(self.one)
        self.one.heartbeat()
        self.decide(self.one, None)
        self.block(self.one, False)
        self.one.heartbeat()
        self.assertEqual((self.one.profile(), self.state(self.one)), (None, "withdrawn"))


class WhenSomethingFailsOnTheHost(Base):
    def block(self, host, blocked=True):
        with host.here():
            return runtime.set_execution_block(blocked, host.root)

    def usable(self, host):
        with host.here():
            return runtime.load_approved_agent_execution(host.root)

    def approved(self, host):
        host.heartbeat()
        self.approve(host)
        host.heartbeat()
        self.assertIsNotNone(self.usable(host))

    def test_a_stop_counts_although_the_stored_approval_cannot_be_removed_yet(self):
        """An update holds the state of the Agent longer than a stop can wait for it."""
        self.approved(self.one)
        with mock.patch.object(runtime, "persist_approved_agent_execution", side_effect=TimeoutError("locked")):
            self.block(self.one)
        self.assertIsNotNone(self.one.profile())        # still stored
        self.assertIsNone(self.usable(self.one))        # and of no use, before any heartbeat
        with self.one.here():
            mgmt_report = runtime.agent_execution_report(self.one.root)
        self.assertEqual((mgmt_report["state"], mgmt_report["managed"]["generation"], mgmt_report["managed"]["blocked"]), ("withdrawn", None, True))
        with mock.patch.object(runtime, "persist_approved_agent_execution", side_effect=TimeoutError("locked")):
            lifecycle_error = self.one.heartbeat()
        self.assertIsNotNone(lifecycle_error)
        self.assertIn("blocked on this host", self.refusal(self.one))
        # Asking for the stop once more completes it, and its end does not bring the old approval back.
        with self.one.here():
            plane = SimpleNamespace(root=self.one.root)
            record = runtime.load_agent_execution_record(self.one.root)
            wizard._agent_execution(plane, wizard.ScriptedIO([]), "withdraw", record, record["profile"], {})
        self.assertIsNone(self.one.profile())
        self.block(self.one, False)
        self.assertIsNone(self.one.profile())

    def test_a_stop_needs_neither_a_readable_record_nor_the_identity_of_the_host(self):
        for damage in (lambda root: (root / "client-execution-policy.json").write_text("{"),
                       lambda root: (root / "client-identity.key").unlink()):
            with self.subTest():
                self.setUp()
                self.approved(self.one)
                damage(Path(self.one.root, "etc/frp"))
                self.block(self.one)
                self.assertIsNone(self.one.profile())
                with self.one.here():
                    self.assertTrue(runtime.execution_blocked(self.one.root))

    def test_a_damaged_record_refuses_commands(self):
        self.approved(self.one)
        Path(self.one.root, "etc/frp/client-execution-policy.json").write_text("{")
        self.assertIsNone(self.usable(self.one))

    def test_an_interrupted_decision_is_not_a_stop_of_this_host(self):
        self.one.heartbeat()
        with self.one.here():
            runtime.persist_approved_agent_execution(self.one.root, full.approve_execution_profile(
                "alice", self.policy(self.one, "alice")["accounts"]), expected_generation=None)
        self.one.heartbeat()
        self.decide(self.one, None)
        real, calls = runtime._store_execution_receipt, []

        def full_disk(root, receipt):
            calls.append(receipt)
            if len(calls) > 1:
                raise OSError(28, "No space left on device")
            return real(root, receipt)
        with mock.patch.object(runtime, "_store_execution_receipt", full_disk):
            self.one.heartbeat()
        self.assertFalse(self.one.receipt()["blocked"])
        self.one.heartbeat()
        self.approve(self.one)
        self.one.heartbeat()
        self.assertEqual(self.state(self.one), "approved")

    def test_a_lost_approval_is_sent_again(self):
        self.approved(self.one)
        data = json.loads(self.one.state.read_text())
        del data["execution_identity"]
        self.one.state.write_text(json.dumps(data))
        self.one.heartbeat()
        self.one.heartbeat()
        self.assertIsNotNone(self.one.profile())
        self.assertEqual(self.state(self.one), "approved")

    def test_a_home_that_cannot_be_read_never_stops_the_heartbeat(self):
        self.approved(self.one)
        with mock.patch.object(runtime, "reportable_accounts", side_effect=OSError(116, "Stale file handle")):
            self.one.heartbeat()
        self.assertEqual(self.state(self.one), "approved")

        def identity(name, *, earlier=False):
            if name == "bob":
                raise PermissionError(13, "Permission denied")
            return dict(self.one.users[name])
        with self.one.here(), mock.patch.object(full, "_local_account_identity", identity):
            self.assertEqual([item["name"] for item in runtime.reportable_accounts()], ["root", "alice"])

    def test_a_heartbeat_does_not_wait_for_a_home_on_another_machine(self):
        import threading
        import time
        home, answer = self.one.users["bob"]["home"], threading.Event()
        self.addCleanup(answer.set)

        def identity(name, *, earlier=False):
            if name == "bob":
                answer.wait(30)
            return dict(self.one.users[name])

        def names():
            return [item["name"] for item in runtime.reportable_accounts()]
        with self.one.here(), mock.patch.object(full, "_local_account_identity", identity), \
                mock.patch.object(runtime, "_remote_mounts", lambda: {"/": False, home: True}), \
                mock.patch.dict(runtime._remote_homes, {"thread": None, "due": 0.0, "known": {}}):
            started = time.monotonic()
            self.assertEqual(names(), ["root", "alice"])
            self.assertEqual(names(), ["root", "alice"])
            self.assertLess(time.monotonic() - started, 5)
            answer.set()
            runtime._remote_homes["thread"].join(5)
            self.assertEqual(names(), ["root", "alice", "bob"])

    def test_an_open_decision_is_reported_once_and_not_with_every_heartbeat(self):
        self.approved(self.one)
        self.block(self.one)
        self.one.heartbeat()
        with mock.patch.object(lifecycle, "heartbeat_once", wraps=lifecycle.heartbeat_once) as beats, \
                mock.patch.object(logging.getLogger("drlink_agent_lifecycle"), "warning") as warned:
            self.assertIsNotNone(self.one.heartbeat())
        warned.assert_not_called()
        self.assertEqual(beats.call_count, 1)


class HostsFromBefore(Base):
    """An approval or a withdrawal that was made on a host by an earlier release."""

    def local(self, host, profile):
        with host.here():
            record = runtime.load_agent_execution_record(host.root)
            runtime.persist_approved_agent_execution(host.root, profile and full.approve_execution_profile("alice", {"alice": {
                "administrative": False, "roots": [host.users["alice"]["home"]], "cwd": host.users["alice"]["home"]}}),
                expected_generation=record["generation"] if record else None)

    def test_an_approval_of_the_host_goes_on_until_the_server_decides(self):
        self.local(self.one, True)
        before = self.one.profile()
        self.one.heartbeat()
        self.assertEqual((self.state(self.one), self.ready(self.one)["state"]), ("local", "READY"))
        self.assertIsNone(self.refusal(self.one))
        self.assertEqual(self.one.profile(), before, "an update changes nothing by itself")
        self.assertIn("approved on the host itself (alice)", accounts.short_state(self.plane, self.client(self.one)))
        self.decide(self.one, None)
        self.assertIsNotNone(self.refusal(self.one))
        self.one.heartbeat()
        self.assertIsNone(self.one.profile())

    def test_a_withdrawal_of_the_host_stays_its_own(self):
        self.local(self.one, True)
        self.local(self.one, None)
        self.one.heartbeat()
        self.assertEqual(self.state(self.one), "blocked")
        self.approve(self.one)
        self.one.heartbeat()
        self.assertIsNone(self.one.profile())

    def test_an_agent_that_takes_no_decision_is_named(self):
        self.one.claim()
        entry = self.ready(self.one)
        self.assertEqual((entry["state"], entry["where"], entry["command"]),
                         ("AGENT UPDATE REQUIRED", "one", "sudo drlink system update product"))
        with self.assertRaisesRegex(ControlPlaneError, "takes no decision from this Server yet"):
            self.approve(self.one)

    def test_an_earlier_release_keeps_working_with_what_the_server_approved(self):
        self.one.heartbeat()
        self.approve(self.one)
        self.one.heartbeat()
        record = json.loads(self.one.state.read_text())["execution_identity"]
        self.assertEqual(set(record), {"machine_id", "generation", "profile"}, "the record has the form that it knows")


class GoingBackToAnEarlierRelease(Base):
    def test_an_approval_can_be_withdrawn_although_the_agent_went_back(self):
        self.one.heartbeat()
        self.approve(self.one)
        self.one.heartbeat()
        report = runtime.agent_execution_report

        def earlier(root=None):
            return {key: value for key, value in report(root).items() if key != "managed"}
        with mock.patch.object(runtime, "agent_execution_report", earlier):
            self.one.heartbeat()
            self.assertIsNone(self.refusal(self.one))           # it enforces the approval it still has
            shown = io.StringIO()
            script = wizard.ScriptedIO(["Withdraw the approval", "y", "Done"])
            script.out = SimpleNamespace(append=shown.write)
            accounts.menu(self.plane, script, self.client(self.one))
            self.assertIn("does not hear of it", shown.getvalue())
            self.assertIn("withdrawn", self.refusal(self.one))
            self.one.heartbeat()
            self.assertIn("withdrawn", self.refusal(self.one))
            self.assertEqual(self.state(self.one), "withdrawn")
            with self.assertRaisesRegex(ControlPlaneError, "takes no decision"):
                self.approve(self.one)

    def test_only_when_every_host_has_the_present_decision(self):
        """An earlier Server knows no decisions: it would accept the approval that a host still holds after a withdrawal."""
        import frp_server_config as config
        earlier, this = Path(self.server, "earlier"), Path(self.server, "this")
        for payload, text in ((earlier, "UEI_SECURITY_FLOOR = 2\n"), (this, (ROOT / "lib/drlink_control_db.py").read_text())):
            lib = payload / "usr/local/lib/drlink"
            lib.mkdir(parents=True)
            (lib / "drlink_control_db.py").write_text(text)
        self.one.heartbeat()

        def allowed(payload):
            self.plane.conn.commit()
            with mock.patch("drlink_web_publication.assert_payload_serves_web"), \
                    mock.patch.object(config, "server_execution_floor_required", return_value=False):
                try:
                    config.assert_server_execution_payload_compatible(self.server, payload)
                except config.ConfigError as exc:
                    return str(exc)
            return None
        self.assertIsNone(allowed(earlier))
        for policy in (self.policy(self.one, "alice"), None):
            self.decide(self.one, policy)
            self.assertIn("is not carried out on one,", allowed(earlier))
            self.assertIsNone(allowed(this))
            self.one.heartbeat()
            self.assertIsNone(allowed(earlier))

    def test_the_list_before_an_upgrade_knows_the_decisions(self):
        import drlink_execution_exceptions as exceptions
        self.one.heartbeat()
        self.approve(self.one)
        self.one.heartbeat()

        def listed():
            return {item["host"]: item for item in exceptions.review(self.plane.conn)}["one"]
        self.assertEqual(listed()["state"], "missing" if self.refusal(self.one) else "approved")
        self.decide(self.one, None)
        self.assertEqual((listed()["state"], listed()["remedy"]), ("missing", "on this Server: sudo drlink set managed-host"))


class WindowsHosts(Base):
    def report(self, state="none", **managed):
        self.plane.record_agent_platform(W, "windows")
        self.plane.record_agent_execution(W, {"state": state, "managed": {"version": 1, "accounts": [], "blocked": False, **managed}},
                                          enrollment="9" * 64)

    def setUp(self):
        super().setUp()
        self.plane.upsert_client(W, label="win", hostname="win", connected=True)
        self.plane.refresh_agent_lifecycle(W)
        self.plane.refresh_managed_host_liveness(W)

    def claimable(self):
        try:
            self.plane.assert_legacy_ai_claim_allowed(W)
        except ControlPlaneError as exc:
            return str(exc)
        return None

    def test_a_command_for_a_windows_host_has_no_sudo(self):
        self.report(blocked=True)
        shown = "\n".join(accounts.status_lines(self.plane, self.plane.conn.execute("SELECT * FROM clients WHERE id=?", (W,)).fetchone()))
        self.assertIn("on the host: drlink system execution configure", shown)
        self.assertNotIn("on the host: sudo", shown)

    def test_the_server_decides_for_windows_too(self):
        self.report()
        spec = {"administrative": False, "roots": ["c:\\Data\\"], "commands": True}
        with self.assertRaisesRegex(ControlPlaneError, "administrator"):
            accounts.decide(self.plane, W, {"default": "SYSTEM", "accounts": {"SYSTEM": spec}}, seen=None)
        decision = accounts.decide(self.plane, W, {"default": "SYSTEM", "accounts": {"SYSTEM": dict(spec, administrative=True)}}, seen=None)
        self.assertEqual(decision["policy"]["accounts"]["SYSTEM"]["roots"], ["C:/Data"])
        self.assertIn("not applied", self.claimable())
        self.assertEqual(execution_policy_message(self.plane.conn, W)["id"], decision["id"])
        self.report("approved", generation=decision["id"], policy={"serial": 1, "id": decision["id"], "state": "applied", "reason": ""})
        self.assertIsNone(self.claimable())
        self.assertIsNone(execution_policy_message(self.plane.conn, W))
        self.assertEqual(self.plane.ai_executor_status(self.plane.get_client(W)), "ready")
        accounts.decide(self.plane, W, None, seen=decision)
        self.assertIn("withdrawn", self.claimable())
        self.assertIn("withdrawn", self.plane.unapproved_execution_refusal(W, "exec"))
        self.assertEqual(self.plane.ai_executor_status(self.plane.get_client(W)), "not_ready")

    def test_an_approval_from_before_goes_on(self):
        self.report("approved", generation="1" * 64, scope={"commands": True, "roots": ["C:/Data"]})
        self.assertIsNone(self.claimable())
        found = readiness.host_execution(self.plane, self.plane.get_client(W))
        self.assertEqual(found["state"], "local")
        self.assertIn("C:/Data", "\n".join(accounts.status_lines(self.plane, self.plane.get_client(W))))

    def test_folders(self):
        for text, expected in (("c:\\", "C:/"), ("D:/Reports/2027/", "D:/Reports/2027"), ("C:/a/../b", None), ("/srv", None),
                               ("C:Data", None), ("C:/a*", None), ("C:/trail. ", None)):
            self.assertEqual(accounts.windows_folder(text), expected, text)


class Screens(Base):
    def setUp(self):
        super().setUp()
        for host in (self.one, self.two):
            host.heartbeat()

    def run_wizard(self, answers, run):
        shown = io.StringIO()
        script = wizard.ScriptedIO(list(answers))
        script.out = SimpleNamespace(append=shown.write)
        with contextlib.redirect_stdout(shown), mock.patch.object(wizard, "_WIZARD_IO", script):
            run()
        self.assertEqual(script._idx, len(script.answers), "answers left over after:\n" + shown.getvalue()[-2500:])
        return shown.getvalue()

    def test_approve_and_withdraw_in_the_menu_of_the_host(self):
        shown = self.run_wizard(["AI execution accounts", "Approve an account", "alice", "1", "Done"],
                                lambda: setup.run_managed_host_wizard(self.plane, "one"))
        self.assertIn("AI execution: not approved", shown)
        self.assertIn("Commands have all rights of that account", shown)
        self.assertIn("AI execution: approved, not applied yet (alice)", shown, "the menu of the host shows it afterwards")
        self.assertEqual(execution_policy(self.plane.conn, A)["policy"]["default"], "alice")
        self.one.heartbeat()
        shown = self.run_wizard(["AI execution accounts", "Withdraw the approval", "y", "Done"],
                                lambda: setup.run_managed_host_wizard(self.plane, "one"))
        self.assertIn("This Server refuses AI operations on one from now on", shown)
        self.assertIsNone(execution_policy(self.plane.conn, A)["policy"])

    def test_cancel_stores_nothing_and_root_is_asked_by_name(self):
        for answers in (["AI execution accounts", "Approve an account", "alice", "3", "Done", "Done"],
                        ["AI execution accounts", "Approve an account", "0", "Done", "Done"]):
            self.run_wizard(answers, lambda: setup.run_managed_host_wizard(self.plane, "one"))
            self.assertIsNone(execution_policy(self.plane.conn, A))
        advanced = "Advanced (several accounts, an administrator such as root, other directories)"
        shown = self.run_wizard(["AI execution accounts", "Approve an account", advanced, "1,2", "alice", "n", "", "", "1", "Done"],
                                lambda: setup.run_managed_host_wizard(self.plane, "one"))
        self.assertIn("Approve root as an ADMINISTRATOR?", shown)
        self.assertEqual(list(execution_policy(self.plane.conn, A)["policy"]["accounts"]), ["alice"])

    def test_the_access_wizard_approves_in_passing_for_one_host_or_several(self):
        self.run_wizard(["Add access to another target", "Individual Managed Host", "one", "Run Commands", "y", "alice", "1",
                         "Permanent (no end)", "1"],
                        lambda: self.answer_identity(lambda: wizard.run_wizard(self.plane, "ai-access", None)))
        self.assertEqual(execution_policy(self.plane.conn, A)["policy"]["default"], "alice")
        self.assertIsNone(execution_policy(self.plane.conn, B))
        self.one.heartbeat()
        self.decide(self.one, None)
        self.run_wizard(["Add access to another target", "All Trusted Managed Hosts", "Run Commands", "y", "bob", "1", "24h", "1"],
                        lambda: self.answer_identity(lambda: wizard.run_wizard(self.plane, "ai-access", None)))
        for machine in (A, B):
            self.assertEqual(execution_policy(self.plane.conn, machine)["policy"]["default"], "bob")
        # Saying no goes on without an approval and says so.
        self.decide(self.one, None)
        shown = self.run_wizard(["Add access to another target", "Individual Managed Host", "one", "Run Commands", "n", "1h", "3"],
                                lambda: self.answer_identity(lambda: wizard.run_wizard(self.plane, "ai-access", None)))
        self.assertIn("Nothing was approved", shown)

    def answer_identity(self, run):
        import drlink_ai_access_setup as access
        with mock.patch.object(access, "_identity_step", lambda plane, io, given: "claude"):
            return run()

    def test_the_host_shows_what_the_server_decided_and_offers_only_its_own_stop(self):
        self.approve(self.one)
        self.one.heartbeat()
        plane = SimpleNamespace(root=self.one.root)

        on_host = lambda action: self.on_host(plane, action, "y")[0]
        shown = on_host("status")
        self.assertIn("approved on the DRLink Server: sudo drlink set managed-host", shown)
        self.assertIn("Default: alice", shown)
        self.assertIn("Blocked on this host: no", shown)
        self.assertIn("refused on this host now", on_host("withdraw"))
        self.assertIsNone(self.one.profile())
        self.assertIn("The block is lifted", on_host("configure"))
        self.assertIsNone(self.one.profile())
        self.one.heartbeat()
        self.assertEqual(self.one.profile()["default"], "alice")

    def on_host(self, plane, action, *answers):
        """``system execution [action]`` at a terminal of this Agent. Returns what was shown and how many answers were asked for."""
        with self.one.here(), mock.patch.object(v24, "detect_cli_role", lambda root: "agent"), \
                mock.patch.object(wizard, "is_terminal", lambda io: True):
            shown = io.StringIO()
            script = wizard.ScriptedIO(list(answers))
            script.out = SimpleNamespace(append=shown.write)
            try:
                wizard._local_execution_review(plane, script, action)
            except wizard.WizardCancelled:
                shown.write("CANCELLED")
            return shown.getvalue(), script._idx

    def test_configure_on_the_host_only_ever_lifts_its_own_stop(self):
        """Without a stop it asked "Stop AI commands on this host now?", the opposite of what it is for."""
        plane = SimpleNamespace(root=self.one.root)
        for approved in (False, True):
            if approved:
                self.approve(self.one)
                self.one.heartbeat()
            before = self.one.state.read_text()
            for action in ("configure", "configure", "overview"):
                with self.subTest(approved=approved, action=action):
                    shown, asked = self.on_host(plane, action)
                    self.assertEqual(asked, 0, shown)
                    self.assertNotIn("Stop AI commands on this host now?", shown)
                    self.assertIn("Blocked on this host: no", shown)
                    self.assertEqual(self.one.state.read_text(), before)
            self.assertIn("nothing to lift", self.on_host(plane, "configure")[0])
        shown = self.on_host(plane, "overview")[0]
        for command in ("system execution withdraw", "system execution configure"):
            self.assertIn("sudo drlink " + command, shown)

    def test_a_stop_and_its_end_are_confirmed_and_repeating_them_changes_nothing(self):
        plane = SimpleNamespace(root=self.one.root)
        self.approve(self.one)
        self.one.heartbeat()
        shown, asked = self.on_host(plane, "withdraw", "n")
        self.assertIn("CANCELLED", shown)
        self.assertEqual(self.one.profile()["default"], "alice")
        self.on_host(plane, "withdraw", "y")
        self.assertTrue(self.one.receipt()["blocked"])
        shown, asked = self.on_host(plane, "withdraw")
        self.assertEqual((asked, "blocked on this host already" in shown), (0, True), shown)
        shown, asked = self.on_host(plane, "overview")
        self.assertEqual((asked, "Blocked on this host: YES" in shown), (0, True), shown)
        self.assertIn("Stored approval only; live OS execution: NOT TESTED", shown)
        shown, asked = self.on_host(plane, "configure", "n")
        self.assertIn("CANCELLED", shown)
        self.assertTrue(self.one.receipt()["blocked"])
        self.on_host(plane, "configure", "y")
        self.assertFalse(self.one.receipt()["blocked"])

    def test_the_account_question_says_who_reported_the_accounts(self):
        # ``last_seen`` is the clock of the AI executor and stands still on a host without an approval.
        self.plane.conn.execute("UPDATE clients SET hostname='drlink-ubuntu22', last_seen='2026-01-01T00:00:00Z', agent_heartbeat_at=NULL WHERE id=?", (A,))
        self.plane.conn.commit()
        shown = self.run_wizard(["AI execution accounts", "Approve an account", "alice", "3", "Done", "Done"],
                                lambda: setup.run_managed_host_wizard(self.plane, "one"))
        self.assertIn("Accounts reported by the Agent of one (OS hostname: drlink-ubuntu22)\n", shown + "\n")
        self.assertNotIn("last heartbeat", shown)
        self.plane.conn.execute("UPDATE clients SET agent_heartbeat_at='2027-01-02T17:05:49Z' WHERE id=?", (A,))
        self.plane.conn.commit()
        shown = self.run_wizard(["AI execution accounts", "Approve an account", "alice", "3", "Done", "Done"],
                                lambda: setup.run_managed_host_wizard(self.plane, "one"))
        self.assertIn("Which OS account should AI commands run as on one?", shown)
        self.assertRegex(shown, r"Accounts reported by the Agent of one \(OS hostname: drlink-ubuntu22\), last heartbeat 2027-01-02T17:05:49Z")
        self.assertRegex(shown, r"1\) alice \u2014 home /")
        self.assertIn("Managed Host: one (OS hostname: drlink-ubuntu22)", shown)

    def test_the_example_of_the_help_is_carried_out(self):
        """The steps of ``help workflows`` as they stand there. Without an account and a path the last one was refused."""
        import shlex
        import drlink_control_cli as cli
        import frp_cli_catalog as catalog
        steps = next(row[1] for row in catalog.WORKFLOWS if row[0] == "AI Access lifecycle")
        self.assertEqual(steps[0], "set managed-host ubuntu-prod")
        self.approve(self.one)                                                  # that step, AI execution accounts
        self.plane.set_ai_principal("automation-bot", enabled=True)             # set ai-identity, signed in
        self.plane.conn.execute("UPDATE ai_principals SET credential_status='active'")
        self.plane.conn.commit()
        self.one.heartbeat()
        said = ""
        for step in steps:
            if step.startswith(("set managed-host", "set ai-identity")):
                continue
            with contextlib.redirect_stdout(io.StringIO()) as out, mock.patch.dict(os.environ, {"DRLINK_CONFIRM": "yes"}):
                self.assertIn(cli.dispatch(shlex.split(step.replace("ubuntu-prod", "one")), root=self.server, plane=self.plane), (0, None), step)
            said += out.getvalue()
        self.assertRegex(said, r"Result *: *\n? *ALLOW")
        self.plane._uei_job_authority(self.plane.get_principal("automation-bot")["id"], self.plane.get_object("one")["id"], A, "exec", {"command": "id"})

    def test_full_access_is_the_former_profile_with_a_plain_name(self):
        import drlink_ai_access_setup as access
        offered = {label: (name, permissions) for label, name, permissions, _text in access.PROFILES}
        self.assertEqual(offered["Full Access"], ("profile-full-management", frozenset(v24.PERMISSIONS)))
        self.assertEqual(len(v24.PERMISSIONS), 7)
        for typed in ("Full Access", "Run Commands & Manage Files", "run commands & manage files", "3"):
            with self.subTest(typed=typed):
                script = wizard.ScriptedIO([typed])
                chosen = access._permission_step(self.plane, script)
                self.assertEqual((chosen["name"], chosen["capabilities"]), ("profile-full-management", frozenset(v24.PERMISSIONS)))
        shown = "".join(script.out)
        for line in ("1) Read Only \u2014 view host information, processes and files",
                     "2) Run Commands \u2014 read and run commands as the approved OS account",
                     "3) Full Access \u2014 all available permissions, including file management",
                     "4) Custom (Advanced) \u2014 choose individual permissions or an existing permission set"):
            self.assertIn(line, shown)


if __name__ == "__main__":
    unittest.main()

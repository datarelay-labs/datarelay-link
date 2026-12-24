#!/usr/bin/env python3
"""Proxy Users: lifecycle, secrecy, rule binding, export, restore and migration."""
from __future__ import annotations

import json
import re
import sqlite3
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_db as DB
import drlink_proxy_users as PU
import drlink_v24 as v24
from drlink_control_plane import ConfirmationRequired, ControlPlane
from drlink_v24_bundle import (
    BundleError,
    apply_v24_plan,
    build_v24_rollback_bundle,
    export_configuration_v24,
    prepare_v24_plan,
)

SECRET = "correct horse battery"
OTHER_SECRET = "another long password"
SOURCE = "10.0.0.5"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-proxy-users-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.plane = ControlPlane(str(self.root))
        self.addCleanup(lambda: self.plane.close())
        # Real iterations are covered once; the rest of the suite stays fast.
        for name in ("KDF_ITERATIONS", "KDF_MIN_ITERATIONS"):
            patcher = mock.patch.object(PU, name, 1000)
            patcher.start()
            self.addCleanup(patcher.stop)
        v24.set_network_object(self.plane, "office", type="ip", value=SOURCE, oneshot=True)
        v24.set_network_object(self.plane, "github", type="fqdn", value="github.com", oneshot=True)
        v24.set_network_object(
            self.plane, "vendor-net", type="cidr", value="185.199.108.0/22", oneshot=True
        )
        v24.set_service_object(self.plane, "https", type="tcp", port=443, oneshot=True)

    def user(self, name="alice", password=SECRET):
        return PU.create_proxy_user(self.plane, name, password)

    def user_id(self, name):
        return PU.get_proxy_user(self.plane, name)["id"]

    def rule(self, name="allow", **kw):
        args = dict(
            mode="whitelist",
            source="office",
            destination="github",
            service="https",
            enabled=True,
            oneshot=True,
            confirm=True,
        )
        args.update(kw)
        return v24.set_access_rule(self.plane, "internet", name, **args)

    def evaluate(self, user=None, host="github.com", ips=("140.82.112.3",), source=SOURCE):
        return self.plane.evaluate_internet_access(
            source,
            host,
            443,
            "https",
            candidate_ips=None if ips is None else list(ips),
            proxy_user_id=self.user_id(user) if user else None,
        )


class Verifiers(unittest.TestCase):
    def test_real_cost_salted_and_unreadable(self):
        self.assertGreaterEqual(PU.KDF_ITERATIONS, 600_000)
        one, two = PU.make_verifier(SECRET), PU.make_verifier(SECRET)
        self.assertNotEqual(one, two)
        self.assertNotIn(SECRET, one)
        iterations, salt, key = PU.parse_verifier(one)
        self.assertEqual(iterations, PU.KDF_ITERATIONS)
        self.assertEqual(PU._derive(SECRET, salt, iterations), key)

    def test_untrusted_verifiers_are_refused(self):
        good = PU.make_verifier(SECRET).split("$")
        for bad in (
            "",
            "x",
            "$".join(["md5"] + good[1:]),
            "$".join([good[0], "1000"] + good[2:]),
            "$".join([good[0], "999999999"] + good[2:]),
            "$".join(good[:2] + ["zz", good[3]]),
            "$".join(good[:3] + [good[3][:10]]),
        ):
            self.assertIsNone(PU.parse_verifier(bad), bad)

    def test_basic_header_parsing(self):
        import base64

        def header(text):
            return "Basic " + base64.b64encode(text.encode("utf-8")).decode("ascii")

        self.assertEqual(
            PU.parse_basic_authorization(header("alice:a:b c")), ("alice", "a:b c")
        )
        self.assertEqual(
            PU.parse_basic_authorization(header("alice:pässwörd").replace("Basic", "bAsIc")),
            ("alice", "pässwörd"),
        )
        for bad in (
            None,
            "",
            "Bearer abc",
            "Basic",
            "Basic !!!!",
            header("alice"),
            header(":pw"),
            header("alice:"),
            header("no spaces:pw"),
            header("alice:" + "x" * 300),
            "Basic " + "A" * 2000,
        ):
            self.assertIsNone(PU.parse_basic_authorization(bad), bad)


class Lifecycle(Base):
    def test_create_list_and_no_readback(self):
        before = self.plane.current_revision()
        self.user()
        self.assertEqual(self.plane.current_revision(), before + 1)
        listed = PU.list_proxy_users(self.plane)
        self.assertEqual([u["name"] for u in listed], ["alice"])
        self.assertEqual(listed[0]["status"], "active")
        text = json.dumps(listed)
        for word in (SECRET, "verifier", "pbkdf2", "salt"):
            self.assertNotIn(word, text)

    def test_names_are_unique_ignoring_case_and_validated(self):
        self.user()
        with self.assertRaisesRegex(DB.ControlPlaneError, "already exists"):
            self.user("ALICE")
        for bad in ("", "a:b", "-x", "1abc", "none", "Password", "x" * 65, "a b"):
            with self.assertRaises(DB.ControlPlaneError):
                self.user(bad)

    def test_password_rules_never_echo_the_password(self):
        for bad in ("", "short", "x" * 300, "control\nchars-here"):
            with self.assertRaises(DB.ControlPlaneError) as caught:
                self.user("bob", bad)
            if bad:
                self.assertNotIn(bad, str(caught.exception))
        self.assertEqual(PU.list_proxy_users(self.plane), [])

    def test_password_change_replaces_the_verifier(self):
        self.user()
        old = self.plane.conn.execute("SELECT * FROM proxy_users").fetchone()
        PU.set_proxy_user_password(self.plane, "alice", OTHER_SECRET)
        new = self.plane.conn.execute("SELECT * FROM proxy_users").fetchone()
        self.assertNotEqual(old["password_verifier"], new["password_verifier"])
        self.assertEqual(new["credential_version"], old["credential_version"] + 1)

    def test_revoke_is_final_and_erases_the_verifier(self):
        self.user()
        with self.assertRaises(ConfirmationRequired):
            PU.set_proxy_user_status(self.plane, "alice", "revoked")
        PU.set_proxy_user_status(self.plane, "alice", "revoked", confirm=True)
        row = self.plane.conn.execute("SELECT * FROM proxy_users").fetchone()
        self.assertEqual((row["status"], row["password_verifier"]), ("revoked", ""))
        for call in (
            lambda: PU.set_proxy_user_status(self.plane, "alice", "active", confirm=True),
            lambda: PU.set_proxy_user_password(self.plane, "alice", OTHER_SECRET),
        ):
            with self.assertRaisesRegex(DB.ControlPlaneError, "revoked"):
                call()

    def test_enabling_a_bound_user_needs_confirmation(self):
        self.user()
        self.rule(proxy_users="alice")
        PU.set_proxy_user_status(self.plane, "alice", "disabled")
        with self.assertRaises(ConfirmationRequired):
            PU.set_proxy_user_status(self.plane, "alice", "active")
        PU.set_proxy_user_status(self.plane, "alice", "active", confirm=True)

    def test_delete_is_refused_while_a_rule_names_the_user(self):
        self.user()
        self.rule(proxy_users="alice")
        with self.assertRaisesRegex(DB.ControlPlaneError, "rule\\(s\\): allow"):
            PU.delete_proxy_user(self.plane, "alice")
        with self.assertRaises(sqlite3.IntegrityError):
            self.plane.conn.execute("DELETE FROM proxy_users")
        v24.unset_access_rule(self.plane, "internet", "allow", confirm=True)
        PU.delete_proxy_user(self.plane, "alice")
        self.assertEqual(PU.list_proxy_users(self.plane), [])

    def test_no_password_reaches_disk_audit_history_export_or_backup(self):
        self.user()
        PU.set_proxy_user_password(self.plane, "alice", OTHER_SECRET)
        self.rule(proxy_users="alice")
        PU.set_proxy_user_status(self.plane, "alice", "disabled")
        archive = self.root / "backup.tar.gz"
        self.plane.backup(str(archive))
        exported = export_configuration_v24(self.plane)
        self.assertIn("alice", exported)
        self.assertNotIn("pbkdf2", exported)
        dump = "\n".join(self.plane.conn.iterdump())
        self.plane.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        blobs = [dump.encode("utf-8"), exported.encode("utf-8")]
        for path in self.root.rglob("*"):
            if path.is_file():
                blobs.append(path.read_bytes())
        with tarfile.open(archive) as tar:
            for member in tar.getmembers():
                handle = tar.extractfile(member)
                if handle:
                    blobs.append(handle.read())
        for secret in (SECRET, OTHER_SECRET):
            for blob in blobs:
                self.assertNotIn(secret.encode("utf-8"), blob)
        # The verifier itself lives only in the account table.
        snapshots = "\n".join(
            str(row[0]) for row in self.plane.conn.execute("SELECT snapshot_json FROM revision_snapshots")
        )
        audit = "\n".join(str(tuple(row)) for row in self.plane.conn.execute("SELECT * FROM audit_events"))
        self.assertNotIn("pbkdf2", snapshots + audit)
        self.assertIn("proxy-user", audit)
        self.assertIn("proxy user alice: password-change", audit)


class RuleBinding(Base):
    def test_user_source_and_destination_are_all_required(self):
        self.user()
        self.user("bob")
        self.rule(proxy_users="alice")
        self.assertEqual(self.evaluate("alice")["action"], "ALLOW")
        missing = self.evaluate()
        self.assertEqual(missing["action"], "DENY")
        self.assertTrue(missing["proxy_auth_required"])
        self.assertEqual(missing["authorized_candidates"], [])
        self.assertEqual(self.evaluate("bob")["action"], "DENY")
        self.assertEqual(self.evaluate("alice", source="10.0.0.9")["action"], "DENY")
        self.assertEqual(self.evaluate("alice", host="example.com")["action"], "DENY")
        self.assertFalse(self.evaluate("alice", source="10.0.0.9")["proxy_auth_required"])

    def test_disabled_and_revoked_users_are_denied(self):
        self.user()
        self.rule(proxy_users="alice")
        PU.set_proxy_user_status(self.plane, "alice", "disabled")
        self.assertEqual(self.evaluate("alice")["action"], "DENY")
        PU.set_proxy_user_status(self.plane, "alice", "active", confirm=True)
        self.assertEqual(self.evaluate("alice")["action"], "ALLOW")
        PU.set_proxy_user_status(self.plane, "alice", "revoked", confirm=True)
        self.assertEqual(self.evaluate("alice")["action"], "DENY")

    def test_missing_binding_rows_fail_closed(self):
        self.user()
        self.rule(proxy_users="alice")
        self.plane.conn.execute("DELETE FROM rule_proxy_users")
        self.assertEqual(self.evaluate()["action"], "DENY")
        self.assertEqual(self.evaluate("alice")["action"], "DENY")
        for corrupt in ("x", 7, ""):
            self.plane.conn.execute("UPDATE policy_rules SET proxy_auth = ?", (corrupt,))
            self.assertEqual(self.evaluate()["action"], "DENY", repr(corrupt))
            self.assertTrue(PU.any_enabled_proxy_auth_rule(self.plane.conn))

    def test_overlapping_source_only_rule_does_not_bypass_the_user(self):
        self.user()
        self.rule(proxy_users="alice")
        self.rule("broad")
        self.assertEqual(self.evaluate()["action"], "DENY")
        self.assertEqual(self.evaluate("alice")["action"], "ALLOW")

    def test_source_only_scope_is_unchanged(self):
        self.rule()
        result = self.evaluate()
        self.assertEqual(result["action"], "ALLOW")
        self.assertFalse(result["proxy_auth_required"])

    def test_address_scopes_are_decided_per_address(self):
        self.user()
        self.rule("vendor", destination="vendor-net", proxy_users="alice")
        self.rule("name")
        mixed = ("140.82.112.3", "185.199.108.7")
        self.assertEqual(self.evaluate(ips=mixed)["authorized_candidates"], ["140.82.112.3"])
        self.assertEqual(self.evaluate("alice", ips=mixed)["authorized_candidates"], list(mixed))
        self.assertEqual(self.evaluate(ips=("185.199.108.7",))["action"], "DENY")
        before_dns = self.evaluate(ips=None)
        self.assertTrue(before_dns["proxy_auth_after_dns"])
        self.assertEqual(before_dns["matched_rules"], ["name"])

    def test_enforcement_disabled_and_quarantine_do_not_ask_for_a_password(self):
        self.user()
        self.rule(proxy_users="alice")
        self.plane.upsert_client(
            "host-a", hostname="host-a", addresses=[{"address": SOURCE, "active": True}]
        )
        self.plane.conn.execute("UPDATE clients SET admission_state='QUARANTINED'")
        for user in (None, "alice"):
            blocked = self.evaluate(user)
            self.assertEqual(blocked["action"], "DENY")
            self.assertFalse(blocked["proxy_auth_required"])

    def test_binding_validation(self):
        self.user()
        for value, text in (
            ("ghost", "does not exist"),
            ("", "at least one"),
            ("alice,", "at least one"),
            ([], "at least one"),
            ("alice bob", "must start with"),
        ):
            with self.assertRaisesRegex(DB.ControlPlaneError, text):
                self.rule(proxy_users=value)
            self.assertIsNone(self.plane._get_rule("internet", "allow"))
        with self.assertRaisesRegex(DB.ControlPlaneError, "Internet Access rules only"):
            v24.set_access_rule(
                self.plane, "remote", "r", mode="whitelist", source="office",
                destination="office", service="https", enabled=True, oneshot=True,
                proxy_users="alice",
            )
        with self.assertRaisesRegex(DB.ControlPlaneError, "WHITELIST"):
            self.rule(mode="blacklist", proxy_users="alice")

    def test_changes_that_loosen_or_tighten_need_confirmation(self):
        self.user()
        self.user("bob")
        self.rule(proxy_users="alice")
        for value in ("none", "alice,bob", "bob"):
            with self.assertRaises(ConfirmationRequired) as caught:
                self.rule(proxy_users=value, confirm=None)
            self.assertTrue(caught.exception.impact["access_broadened"], value)
        self.rule(proxy_users="alice,bob")
        with self.assertRaises(ConfirmationRequired) as caught:
            self.rule(proxy_users="alice", confirm=None)
        self.assertTrue(caught.exception.impact["access_narrowed"])
        # An edit that does not mention Proxy Users keeps the requirement.
        self.rule(source="office", confirm=None)
        self.assertEqual(self.evaluate()["action"], "DENY")
        self.rule(proxy_users="none")
        self.assertEqual(self.evaluate()["action"], "ALLOW")

    def test_policy_test_takes_an_assumed_user(self):
        self.user()
        self.rule(proxy_users="alice")
        kw = dict(
            source_name="office",
            destination_name="github",
            service_name="https",
            resolve_fn=lambda _host: ["140.82.112.3"],
        )
        denied = v24.evaluate_selector_policy(self.plane, "internet", **kw)
        self.assertEqual(denied["result"], "DENY")
        self.assertIn("Proxy User authentication is required", denied["reason"])
        allowed = v24.evaluate_selector_policy(self.plane, "internet", proxy_user="alice", **kw)
        self.assertEqual(allowed["result"], "ALLOW")
        with self.assertRaisesRegex(DB.ControlPlaneError, "not found"):
            v24.evaluate_selector_policy(self.plane, "internet", proxy_user="ghost", **kw)


class BundlesAndRollback(Base):
    def apply(self, text):
        # Reapplied on purpose at a later revision, as an import elsewhere would be.
        text = re.sub(r"\n +sourceRevision: \d+", "", text)
        plan = prepare_v24_plan(self.plane, text)
        apply_v24_plan(self.plane, plan, confirm=True)
        return plan

    def rule_view(self, name="allow"):
        return self.plane._rule_view(self.plane._get_rule("internet", name))

    def test_export_reapply_is_no_change_and_import_restores_the_requirement(self):
        self.user()
        self.rule(proxy_users="alice", expires_at="2099-01-01T00:00:00Z")
        text = export_configuration_v24(self.plane)
        plan = prepare_v24_plan(self.plane, text)
        self.assertEqual({c["op"] for c in plan.changes if c["kind"].endswith("rule")}, {"NO_CHANGE"})
        v24.unset_access_rule(self.plane, "internet", "allow", confirm=True)
        self.apply(text)
        view = self.rule_view()
        self.assertEqual(view["proxy_users"], ["alice"])
        self.assertTrue(view["proxy_auth_required"])
        self.assertEqual(view["expires_at"], "2099-01-01T00:00:00Z")

    def test_import_without_the_user_is_refused(self):
        self.user()
        self.rule(proxy_users="alice")
        text = export_configuration_v24(self.plane)
        v24.unset_access_rule(self.plane, "internet", "allow", confirm=True)
        PU.delete_proxy_user(self.plane, "alice")
        with self.assertRaisesRegex(DB.ControlPlaneError, "does not exist"):
            self.apply(text)
        self.assertIsNone(self.plane._get_rule("internet", "allow"))

    def test_older_bundle_keeps_the_requirement(self):
        self.user()
        self.rule()
        text = export_configuration_v24(self.plane)
        self.assertNotIn("proxyUsers", text)
        self.rule(proxy_users="alice", expires_at="2099-01-01T00:00:00Z")
        self.apply(text)
        view = self.rule_view()
        self.assertEqual(view["proxy_users"], ["alice"])
        self.assertEqual(view["expires_at"], "2099-01-01T00:00:00Z")

    def test_rollback_restores_temporary_access_as_temporary(self):
        self.rule(expires_at="2099-01-01T00:00:00Z")
        text = export_configuration_v24(self.plane)
        v24.unset_access_rule(self.plane, "internet", "allow", confirm=True)
        self.apply(build_v24_rollback_bundle(self.plane, text))
        self.assertEqual(self.rule_view()["expires_at"], "2099-01-01T00:00:00Z")

    def test_rollback_to_source_only_is_exact_and_announced(self):
        self.user()
        self.rule()
        text = export_configuration_v24(self.plane)
        self.rule(proxy_users="alice")
        plan = prepare_v24_plan(self.plane, build_v24_rollback_bundle(self.plane, text))
        self.assertTrue(any("no longer require" in item for item in plan.security_impact))
        apply_v24_plan(self.plane, plan, confirm=True)
        self.assertFalse(self.rule_view()["proxy_auth_required"])

    def test_bad_values_are_refused(self):
        self.user()
        self.rule(proxy_users="alice")
        text = export_configuration_v24(self.plane)
        for old, new in (
            ("proxyUsers:\n      - alice", "proxyUsers: null"),
            ("proxyUsers:\n      - alice", "proxyUsers: []"),
            ("proxyUsers:\n      - alice", "proxyUsers: 5"),
            ("proxyUsers:\n      - alice", "expiresAt: tomorrow"),
        ):
            self.assertIn(old, text)
            with self.assertRaises((BundleError, DB.ControlPlaneError)):
                prepare_v24_plan(self.plane, text.replace(old, new))


class RestoreAndMigration(Base):
    def test_restore_brings_back_users_and_requirement(self):
        self.user()
        self.rule(proxy_users="alice")
        archive = self.root / "backup.tar.gz"
        self.plane.backup(str(archive))
        self.rule(proxy_users="none")
        self.plane.restore(str(archive))
        self.assertEqual(self.evaluate()["action"], "DENY")
        self.assertEqual(self.evaluate("alice")["action"], "ALLOW")

    def test_restore_that_drops_the_requirement_is_reported(self):
        self.user()
        self.rule()
        loose = self.root / "loose.db"
        target = sqlite3.connect(str(loose))
        self.plane.conn.backup(target)
        target.close()
        self.rule(proxy_users="alice")
        candidate = sqlite3.connect(str(loose))
        candidate.row_factory = sqlite3.Row
        self.addCleanup(candidate.close)
        impact = v24.restore_access_security_impact(self.plane.conn, candidate)
        self.assertIsNotNone(impact)
        self.assertTrue(impact["access_broadened"])

    def test_restore_that_revives_a_revoked_user_is_reported(self):
        self.user()
        self.rule(proxy_users="alice")
        old = self.root / "old.db"
        target = sqlite3.connect(str(old))
        self.plane.conn.backup(target)
        target.close()
        PU.set_proxy_user_status(self.plane, "alice", "revoked", confirm=True)
        candidate = sqlite3.connect(str(old))
        candidate.row_factory = sqlite3.Row
        self.addCleanup(candidate.close)
        self.assertTrue(
            v24.restore_access_security_impact(self.plane.conn, candidate)["access_broadened"]
        )

    def _downgrade_to_v4(self):
        self.plane.conn.execute("DELETE FROM schema_migrations WHERE version = 5")
        self.plane.conn.execute("UPDATE system_meta SET value='4' WHERE key='schema_version'")
        self.plane.conn.execute("DROP TABLE rule_proxy_users")
        self.plane.conn.execute("DROP TABLE proxy_users")
        self.plane.conn.execute("ALTER TABLE policy_rules DROP COLUMN proxy_auth")

    @unittest.skipIf(sqlite3.sqlite_version_info < (3, 35), "needs DROP COLUMN")
    def test_v4_database_migrates_without_changing_existing_rules(self):
        self.rule()
        self._downgrade_to_v4()
        self.assertEqual(DB.current_schema_version(self.plane.conn), 4)
        DB.initialize(self.plane.conn)
        self.assertEqual(DB.current_schema_version(self.plane.conn), 5)
        self.assertEqual(DB.SCHEMA_VERSION, 5)
        self.assertEqual(self.evaluate()["action"], "ALLOW")

    @unittest.skipIf(sqlite3.sqlite_version_info < (3, 35), "needs DROP COLUMN")
    def test_failed_migration_leaves_v4(self):
        self._downgrade_to_v4()
        with mock.patch.object(DB, "integrity_check", side_effect=DB.ControlPlaneError("x")):
            with self.assertRaises(DB.ControlPlaneError):
                DB.initialize(self.plane.conn)
        self.assertEqual(DB.current_schema_version(self.plane.conn), 4)
        columns = {row[1] for row in self.plane.conn.execute("PRAGMA table_info(policy_rules)")}
        self.assertNotIn("proxy_auth", columns)

    def test_an_older_core_refuses_the_new_schema(self):
        with mock.patch.object(DB, "SCHEMA_VERSION", 4):
            with self.assertRaises(DB.SchemaTooNewError):
                DB.initialize(self.plane.conn)


class Authenticator(Base):
    def setUp(self):
        super().setUp()
        self.now = 1000.0
        self.auth = PU.ProxyAuthenticator(clock=lambda: self.now)
        self.user()

    def verify(self, name="alice", password=SECRET, source=SOURCE):
        return self.auth.verify(
            PU.load_account(self.plane.conn, name), source, name, password
        )["state"]

    def test_verification_and_name_case(self):
        self.assertEqual(self.verify(), "ok")
        self.assertEqual(self.verify("ALICE"), "ok")
        self.assertEqual(self.verify(password="wrong password"), "invalid")
        self.assertEqual(self.verify("ghost"), "invalid")

    def test_unknown_and_disabled_accounts_cost_a_kdf_run(self):
        PU.set_proxy_user_status(self.plane, "alice", "disabled")
        with mock.patch.object(PU, "_derive", wraps=PU._derive) as derive:
            self.assertEqual(self.verify(), "invalid")
            self.assertEqual(self.verify("ghost"), "invalid")
        self.assertEqual(derive.call_count, 2)

    def test_success_is_remembered_until_the_credential_changes(self):
        self.verify()
        with mock.patch.object(PU, "_derive", wraps=PU._derive) as derive:
            self.assertEqual(self.verify(), "ok")
            self.assertEqual(derive.call_count, 0)
            PU.set_proxy_user_password(self.plane, "alice", OTHER_SECRET)
            derive.reset_mock()
            self.assertEqual(self.verify(), "invalid")
            self.assertEqual(self.verify(password=OTHER_SECRET), "ok")
            self.assertEqual(derive.call_count, 2)
            self.now += 301
            self.assertEqual(self.verify(password=OTHER_SECRET), "ok")
            self.assertEqual(derive.call_count, 3)
        PU.set_proxy_user_status(self.plane, "alice", "disabled")
        self.assertEqual(self.verify(password=OTHER_SECRET), "invalid")

    def test_no_password_is_kept_in_memory_state(self):
        self.verify()
        self.assertNotIn(SECRET.encode(), b"".join(self.auth._cache))
        self.assertNotIn(SECRET, repr(vars(self.auth)))

    def test_account_failures_are_limited_per_source(self):
        for _ in range(5):
            self.assertEqual(self.verify(password="wrong password"), "invalid")
        self.assertEqual(self.verify(), "throttled")
        self.assertEqual(self.verify(source="10.0.0.6"), "ok")
        self.now += 301
        self.assertEqual(self.verify(), "ok")

    def test_shared_address_does_not_lock_out_a_signed_in_neighbour(self):
        self.user("bob", OTHER_SECRET)
        self.assertEqual(self.verify("bob", OTHER_SECRET), "ok")
        for index in range(30):
            self.assertEqual(self.verify("guess%d" % index), "invalid")
        self.assertEqual(self.verify(), "throttled")
        self.assertEqual(self.verify("bob", OTHER_SECRET), "ok")

    def test_failure_memory_is_bounded(self):
        window = PU._FailureWindow(5, 60.0, 10)
        for index in range(100):
            window.record(index, 0.0)
        self.assertEqual(len(window._events), 10)

    def test_parallel_verification_is_bounded(self):
        auth = PU.ProxyAuthenticator(max_parallel=1, wait_seconds=0.01)
        auth._slots.acquire()
        try:
            state = auth.verify(PU.load_account(self.plane.conn, "alice"), SOURCE, "alice", SECRET)
        finally:
            auth._slots.release()
        self.assertEqual(state["state"], "busy")

    def test_corrupt_verifier_never_authenticates_and_is_shown(self):
        self.plane.conn.execute("UPDATE proxy_users SET password_verifier='broken'")
        self.assertEqual(self.verify(), "invalid")
        self.assertEqual(PU.get_proxy_user(self.plane, "alice")["status"], "invalid")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Independent software rollback after a successful upgrade (operator CLI core).

Covers: read-only pre-check, refusal before any change, cancel/EOF without
change, recovery to the verified current version on failure, and that a
withdrawn/changed execution approval is never revived by an older snapshot.
Real systemd is never touched (FRP_SERVER_TEST_ROOT fixture root).
"""
import hashlib
import io
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))
os.environ["FRP_SERVER_TEST_ROOT"] = "/nonexistent-test-root"

import frp_install_txn  # noqa: E402
import frp_server_config  # noqa: E402
import frp_software_rollback as rb  # noqa: E402

MACHINE_ID = Path("/etc/machine-id").read_text().strip()
GEN1 = "1" * 64
GEN2 = "2" * 64
OLD_HEAD = "a" * 40
NEW_HEAD = "b" * 40
SW_REL = "usr/local/lib/drlink/frp-common.sh"
LIB = "usr/local/lib/drlink"
UNIT = "etc/systemd/system/drlink-mcp-bridge.service"


def _fake_read_config(root):
    path = Path(root or "/") / "etc/drlink/config.json"
    config = json.loads(path.read_text())
    st = path.stat()
    return path, config, (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def version_text(head, version):
    return ("PROJECT_VERSION=%s\nFRP_VERSION=0.72.1\nRELEASE_CHANNEL=dev\n"
            "SOURCE_REF=%s\nSOURCE_HEAD=%s\n" % (version, head, head))


def write(path, text, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    os.chmod(path, mode)


def digest(root):
    out = {}
    for p in sorted(Path(root).rglob("*")):
        if p.is_file():
            out[str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


class Fixture:
    """A host whose current state is the result of a successful upgrade."""

    def __init__(self, floor_in_snapshot=2, identity=GEN1, before_update=lambda fx: None):
        self.tmp = Path(tempfile.mkdtemp(prefix="frp-sw-rollback."))
        self.root = self.tmp / "root"
        self.backups = self.root / "var/lib/drlink/backups"
        self.backups.mkdir(parents=True)
        self.identity = identity
        self._payload(floor_in_snapshot)
        write(self.root / "etc/drlink/version", version_text(OLD_HEAD, "2.4.0"))
        self._config(identity)
        write(self.root / SW_REL, "previous release\n")
        # Protected state that no software rollback may touch.
        db = self.root / "var/lib/drlink/drlink.db"
        db.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE system_meta (key TEXT PRIMARY KEY, value TEXT)")
        conn.commit()
        conn.close()
        write(self.root / "var/lib/drlink/access-control.json", '{"rules":["kept"]}\n', 0o600)
        write(self.root / "var/lib/drlink/registry.json", '{"clients":{}}\n', 0o600)
        before_update(self)
        self.snap = self.backups / "project-update-20261221T000000Z"
        self.snap.mkdir()
        frp_install_txn.snapshot(self.root, self.snap)
        # The upgrade's own mutation: new software + new version.
        self._payload(2)
        write(self.root / SW_REL, "current release\n")
        write(self.root / "etc/drlink/version", version_text(NEW_HEAD, "2.4.1"))

    def _payload(self, floor):
        for name in ("drlink_control_db.py", "drlink_mcp_control.py", "frp_frontend.py"):
            text = (ROOT / "lib" / name).read_text()
            if name == "drlink_control_db.py":
                text = text.replace("UEI_SECURITY_FLOOR = 2", "UEI_SECURITY_FLOOR = %d" % floor, 1)
            write(self.root / LIB / name, text)
        write(self.root / UNIT, (ROOT / "server/drlink-mcp-bridge.service").read_text())

    def _config(self, generation):
        write(self.root / "etc/drlink/config.json", json.dumps({
            "public_host": "h.example",
            "server_execution_identity": {
                "machine_id": MACHINE_ID, "generation": generation, "profile": None},
        }, sort_keys=True) + "\n")

    def config_bytes(self):
        return (self.root / "etc/drlink/config.json").read_bytes()

    def record(self):
        rb.record_point(self.root, self.snap)

    def live_identity(self):
        return json.loads((self.root / "etc/drlink/config.json").read_text())["server_execution_identity"]

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class SoftwareRollbackTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(frp_server_config, "_read_server_execution_config", _fake_read_config)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.fx = Fixture()
        self.addCleanup(self.fx.cleanup)
        self.fx.record()

    def plan(self):
        return rb.rollback_plan(self.fx.root, self.fx.backups)

    # -- read-only pre-check ------------------------------------------------
    def test_precheck_reports_shas_snapshot_services_and_scope_without_change(self):
        before = digest(self.fx.root)
        plan = self.plan()
        self.assertEqual(plan["current_ref"], NEW_HEAD)
        self.assertEqual(plan["return_ref"], OLD_HEAD)
        self.assertTrue(plan["snapshot"].endswith("project-update-20261221T000000Z"))
        self.assertIn("drlink-mcp-bridge.service", plan["services"])
        # The configuration is not replaced as a file: its settings are named one by one.
        self.assertNotIn("etc/drlink/config.json", plan["config_scope"])
        self.assertEqual((plan["settings_kept"], plan["settings_returned"]), ([], []))
        self.assertIn("var/lib/drlink/drlink.db", plan["state_preserved"])
        self.assertEqual(digest(self.fx.root), before)

    def test_a_return_to_a_release_that_reads_the_policy_otherwise_says_what_remote_access_becomes(self):
        db = self.fx.root / "var/lib/drlink/drlink.db"
        lib = self.fx.snap / "files" / LIB / "drlink_v24.py"

        def told(mode, enforcement):
            with sqlite3.connect(db) as conn:
                conn.execute("CREATE TABLE IF NOT EXISTS access_policies (plane TEXT PRIMARY KEY, mode TEXT, enforcement TEXT)")
                conn.execute("INSERT OR REPLACE INTO access_policies VALUES('remote',?,?)", (mode, enforcement))
            conn.close()
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                rb._print_plan(self.plan())
            return next((line for line in out.getvalue().splitlines() if line.startswith("REMOTE_ACCESS_AFTER_ROLLBACK")), None)

        # The earlier release: no policy, and "disabled", let everybody in.
        for state in ((None, "enabled"), ("whitelist", "disabled")):
            self.assertIn("ALLOW ALL", told(*state) or "", state)
        self.assertIsNone(told("whitelist", "enabled"))
        self.assertIn("Rules decide", told("whitelist", "bypassed") or "", "that release does not know the word and applies them")
        self.assertIsNone(told(None, "bypassed"), "it is open now as well")
        # A release that knows the present meaning changes nothing.
        fresh = Fixture(before_update=lambda fx: write(fx.root / LIB / "drlink_v24.py", "remote_access_denies_by_default\n"))
        self.addCleanup(fresh.cleanup)
        fresh.record()
        self.fx = fresh
        db = fresh.root / "var/lib/drlink/drlink.db"
        self.assertIsNone(told(None, "enabled"))

    # -- refusals: nothing may change --------------------------------------
    def assert_refused_without_change(self, expect):
        before = digest(self.fx.root)
        with self.assertRaises(rb.RollbackRefused) as ctx:
            self.plan()
        self.assertIn(expect, str(ctx.exception))
        result = rb.rollback_apply(self.fx.root, self.fx.backups, approved=True, skip_services=True)
        self.assertEqual(result["status"], "REFUSED")
        self.assertEqual(digest(self.fx.root), before)

    def test_refuses_snapshot_without_rollback_point(self):
        (self.fx.snap / "rollback-point.json").unlink()
        self.assert_refused_without_change("rollback point")

    def test_an_update_that_was_undone_does_not_hide_the_rollback_point(self):
        failed = self.fx.backups / "project-update-20261222T000000Z"
        failed.mkdir()
        frp_install_txn.snapshot(self.fx.root, failed)
        self.assertEqual(self.plan()["return_ref"], OLD_HEAD)
        pending = self.fx.root / rb.PENDING_REL
        write(pending, "{}")
        self.assert_refused_without_change("unfinished update")
        pending.unlink()
        # The release of that newer snapshot is not the installed one: it was installed and not completed.
        write(failed / "files/etc/drlink/version", version_text(OLD_HEAD, "2.4.0"))
        self.assert_refused_without_change("not sealed")

    def test_the_agent_packages_return_with_their_release(self):
        dest = self.fx.root / rb.packages.INSTALLED_ARTIFACT_ROOT.lstrip("/")
        write(dest / "manifest.json", "new")
        result = rb.rollback_apply(self.fx.root, self.fx.backups, approved=True, skip_services=True)
        self.assertIn("Agent packages", result["packages_warning"])
        self.fx.cleanup()
        self.fx = Fixture()
        self.addCleanup(self.fx.cleanup)
        self.fx.record()
        dest = self.fx.root / rb.packages.INSTALLED_ARTIFACT_ROOT.lstrip("/")
        write(dest / "manifest.json", "new")
        write(rb.packages.previous_dir(dest, self.fx.snap) / "manifest.json", "old")
        result = rb.rollback_apply(self.fx.root, self.fx.backups, approved=True, skip_services=True)
        self.assertNotIn("packages_warning", result)
        self.assertEqual((dest / "manifest.json").read_text(), "old")
        self.assertEqual([p.name for p in dest.parent.iterdir()], [dest.name])

    def test_refuses_tampered_snapshot_file(self):
        (self.fx.snap / "files" / SW_REL).write_text("tampered\n")
        self.assert_refused_without_change("integrity")

    def test_refuses_snapshot_from_another_host(self):
        marker = self.fx.snap / "rollback-point.json"
        data = json.loads(marker.read_text())
        data["machine_id"] = "f" * 32
        marker.write_text(json.dumps(data))
        self.assert_refused_without_change("host")

    def test_refuses_when_installed_release_is_not_the_upgrade_result(self):
        write(self.fx.root / "etc/drlink/version", version_text("c" * 40, "2.4.2"))
        self.assert_refused_without_change("installed release")

    def test_refuses_snapshot_below_uei_security_floor(self):
        self.fx.cleanup()
        self.fx = Fixture(floor_in_snapshot=1)
        self.addCleanup(self.fx.cleanup)
        self.fx.record()
        self.assert_refused_without_change("UEI_SECURITY_FLOOR")

    def test_refuses_when_approval_generation_changed_since_upgrade(self):
        self.fx._config(GEN2)  # operator withdrew / re-approved after the upgrade
        self.assert_refused_without_change("approval generation")
        self.assertEqual(self.fx.live_identity()["generation"], GEN2)

    def test_refuses_when_snapshot_config_is_a_different_approval_generation(self):
        cfg = self.fx.snap / "files/etc/drlink/config.json"
        data = json.loads(cfg.read_text())
        data["server_execution_identity"]["generation"] = GEN2
        cfg.write_text(json.dumps(data))
        marker = self.fx.snap / "rollback-point.json"
        # Re-seal so that only the approval comparison can refuse.
        self.fx.record()
        self.assert_refused_without_change("approval generation")
        self.assertEqual(marker.exists(), True)

    def test_refuses_when_the_live_approval_record_is_invalid(self):
        # An unreadable record is never read as "no approval": rollback refuses.
        live = self.fx.root / "etc/drlink/config.json"
        data = json.loads(live.read_text())
        data["server_execution_identity"]["generation"] = "not-a-generation"
        live.write_text(json.dumps(data))
        self.assert_refused_without_change("approval generation cannot be read")

    def test_withdrawn_approval_of_the_same_generation_does_not_block_rollback(self):
        # Same approval generation on both sides: a plain rollback is not blocked.
        plan = self.plan()
        self.assertTrue(plan["approval"]["withdrawn"])
        self.assertEqual(plan["approval"]["generation"], self.fx.live_identity()["generation"])

    # -- apply ---------------------------------------------------------------
    def test_apply_returns_to_previous_release_and_preserves_state_and_approval(self):
        config_before = self.fx.config_bytes()
        access_before = (self.fx.root / "var/lib/drlink/access-control.json").read_bytes()
        result = rb.rollback_apply(self.fx.root, self.fx.backups, approved=True, skip_services=True)
        self.assertEqual(result["status"], "ROLLED_BACK")
        self.assertEqual((self.fx.root / SW_REL).read_text(), "previous release\n")
        self.assertIn(OLD_HEAD, (self.fx.root / "etc/drlink/version").read_text())
        self.assertEqual(self.fx.config_bytes(), config_before)
        self.assertEqual((self.fx.root / "var/lib/drlink/access-control.json").read_bytes(), access_before)

    def _owner_calls(self, mutate_meta=None):
        """Restore as root would; return {relative path: (uid, gid)} set before each replace."""
        meta_path = self.fx.snap / "metadata.json"
        meta = json.loads(meta_path.read_text())
        for item in meta["present"]:
            if item["path"] == "etc/drlink/config.json":
                item.update(uid=0, gid=4242)
            if mutate_meta:
                mutate_meta(item)
        meta_path.write_text(json.dumps(meta))
        calls = {}
        def chown(path, uid, gid):
            name = str(Path(path).relative_to(self.fx.root))
            self.assertTrue(name.endswith(".restore.tmp"), "ownership must be right before the file goes live")
            calls[name[:-len(".restore.tmp")]] = (uid, gid)
        with mock.patch.object(frp_install_txn.os, "chown", chown):
            frp_install_txn.restore(self.fx.root, self.fx.snap)
        return calls

    def test_restore_keeps_the_owner_and_group_a_service_account_needs(self):
        # Without the group, drlink-egress cannot read config.json and denies all Internet Access.
        self.assertEqual(self._owner_calls()["etc/drlink/config.json"], (0, 4242))

    def test_snapshot_records_owner_and_group(self):
        meta = json.loads((self.fx.snap / "metadata.json").read_text())
        config = self.fx.root / "etc/drlink/config.json"
        item = next(i for i in meta["present"] if i["path"] == "etc/drlink/config.json")
        self.assertEqual((item["uid"], item["gid"]), (config.stat().st_uid, config.stat().st_gid))

    def test_older_snapshot_without_owner_keeps_the_live_owner(self):
        live = (self.fx.root / "etc/drlink/config.json").stat()
        calls = self._owner_calls(lambda item: (item.pop("uid", None), item.pop("gid", None)))
        self.assertEqual(calls["etc/drlink/config.json"], (live.st_uid, live.st_gid))

    def test_rollback_point_is_single_use(self):
        rb.rollback_apply(self.fx.root, self.fx.backups, approved=True, skip_services=True)
        with self.assertRaises(rb.RollbackRefused):
            self.plan()

    def test_unwritable_consumed_marker_is_reported_not_swallowed(self):
        real = rb._atomic_json

        def fail_for_point(path, data):
            if Path(path).name == rb.POINT_NAME:
                raise OSError("read-only snapshot store")
            return real(path, data)

        with mock.patch.object(rb, "_atomic_json", side_effect=fail_for_point):
            result = rb.rollback_apply(self.fx.root, self.fx.backups, approved=True, skip_services=True)
        self.assertEqual(result["status"], "ROLLED_BACK")
        self.assertIn("read-only snapshot store", result["warning"])
        self.assertEqual((self.fx.root / SW_REL).read_text(), "previous release\n")

    def test_cli_prints_warning_when_consumed_marker_cannot_be_written(self):
        real = rb._atomic_json

        def fail_for_point(path, data):
            if Path(path).name == rb.POINT_NAME:
                raise OSError("read-only snapshot store")
            return real(path, data)

        with mock.patch.object(rb, "_atomic_json", side_effect=fail_for_point):
            code, out, _ = self.run_cli(["--yes"])
        self.assertEqual(code, 0)
        self.assertIn("SOFTWARE_ROLLBACK=PASS", out)
        self.assertIn("WARNING=", out)

    def test_check_mode_does_not_apply_even_when_not_approved(self):
        before = digest(self.fx.root)
        result = rb.rollback_apply(self.fx.root, self.fx.backups, approved=False, skip_services=True)
        self.assertEqual(result["status"], "CHECK")
        self.assertEqual(digest(self.fx.root), before)

    def test_already_withdrawn_approval_stays_withdrawn_after_rollback(self):
        self.assertIsNone(self.fx.live_identity()["profile"])
        rb.rollback_apply(self.fx.root, self.fx.backups, approved=True, skip_services=True)
        self.assertIsNone(self.fx.live_identity()["profile"])
        self.assertEqual(self.fx.live_identity()["generation"], GEN1)

    # -- failure and recovery -------------------------------------------------
    def test_apply_failure_recovers_to_verified_current_release(self):
        with mock.patch.dict(os.environ, {"FRP_SOFTWARE_ROLLBACK_HOOK_FAIL": "apply"}):
            result = rb.rollback_apply(self.fx.root, self.fx.backups, approved=True, skip_services=True)
        self.assertEqual(result["status"], "RECOVERED")
        self.assertNotEqual(result["status"], "ROLLED_BACK")
        self.assertEqual((self.fx.root / SW_REL).read_text(), "current release\n")
        self.assertIn(NEW_HEAD, (self.fx.root / "etc/drlink/version").read_text())
        self.assertEqual(self.fx.live_identity()["generation"], GEN1)

    def test_recovery_failure_reports_actual_state_and_never_success(self):
        with mock.patch.dict(os.environ, {"FRP_SOFTWARE_ROLLBACK_HOOK_FAIL": "apply,recovery"}):
            result = rb.rollback_apply(self.fx.root, self.fx.backups, approved=True, skip_services=True)
        self.assertEqual(result["status"], "RECOVERY_FAILED")
        self.assertIn("next_action", result)
        self.assertTrue(result["next_action"])

    # -- operator command ----------------------------------------------------
    def run_cli(self, argv, stdin_text="", terminal=True):
        out, err, answer = io.StringIO(), io.StringIO(), io.StringIO(stdin_text)
        answer.isatty = lambda: terminal
        with mock.patch.object(sys, "stdin", answer), \
                mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            code = rb.main(["--root", str(self.fx.root), "--backups", str(self.fx.backups),
                            ] + argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_takes_no_answer_from_a_pipe(self):
        code, out, err = self.run_cli([], stdin_text="y\n", terminal=False)
        self.assertEqual(code, rb.EXIT_REFUSED)
        self.assertIn("terminal only", err)
        self.assertNotIn("SOFTWARE_ROLLBACK=PASS", out)

    def test_cli_check_prints_plan_and_changes_nothing(self):
        before = digest(self.fx.root)
        code, out, _ = self.run_cli(["--check"])
        self.assertEqual(code, 0)
        self.assertIn(OLD_HEAD, out)
        self.assertIn(NEW_HEAD, out)
        self.assertEqual(digest(self.fx.root), before)

    def test_cli_eof_cancels_without_change(self):
        before = digest(self.fx.root)
        code, out, err = self.run_cli([], stdin_text="")
        self.assertNotEqual(code, 0)
        self.assertEqual(digest(self.fx.root), before)
        self.assertNotIn("ROLLBACK=PASS", out)

    def test_cli_answer_no_cancels_without_change(self):
        before = digest(self.fx.root)
        code, _, _ = self.run_cli([], stdin_text="n\n")
        self.assertNotEqual(code, 0)
        self.assertEqual(digest(self.fx.root), before)

    def test_cli_answer_yes_applies(self):
        code, out, _ = self.run_cli([], stdin_text="y\n")
        self.assertEqual(code, 0)
        self.assertIn("SOFTWARE_ROLLBACK=PASS", out)
        self.assertEqual((self.fx.root / SW_REL).read_text(), "previous release\n")

    def test_cli_refusal_exits_nonzero_before_prompting(self):
        (self.fx.snap / "rollback-point.json").unlink()
        before = digest(self.fx.root)
        code, out, err = self.run_cli(["--yes"])
        self.assertEqual(code, 1)
        self.assertEqual(digest(self.fx.root), before)
        self.assertNotIn("SOFTWARE_ROLLBACK=PASS", out)

    def test_cli_recovery_exit_codes_are_distinct_and_not_success(self):
        with mock.patch.dict(os.environ, {"FRP_SOFTWARE_ROLLBACK_HOOK_FAIL": "apply"}):
            code, out, _ = self.run_cli(["--yes"])
        self.assertEqual(code, 3)
        self.assertIn("SOFTWARE_ROLLBACK=FAIL", out)
        self.assertIn("RECOVERED_TO_CURRENT=YES", out)

    def test_cli_recovery_failure_exit_code(self):
        with mock.patch.dict(os.environ, {"FRP_SOFTWARE_ROLLBACK_HOOK_FAIL": "apply,recovery"}):
            code, out, _ = self.run_cli(["--yes"])
        self.assertEqual(code, 4)
        self.assertIn("RECOVERY_REQUIRED=YES", out)
        self.assertNotIn("SOFTWARE_ROLLBACK=PASS", out)

    def test_cli_unknown_option_changes_nothing(self):
        before = digest(self.fx.root)
        with self.assertRaises(SystemExit) as ctx:
            self.run_cli(["--frobnicate"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertEqual(digest(self.fx.root), before)


    def test_record_point_subcommand_seals_the_snapshot_for_rollback(self):
        marker = self.fx.snap / "rollback-point.json"
        marker.unlink()
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            code = rb.main(["record-point", "--root", str(self.fx.root),
                            "--snapshot", str(self.fx.snap)])
        self.assertEqual(code, 0, out.getvalue() + err.getvalue())
        self.assertTrue(marker.is_file())
        plan = rb.rollback_plan(self.fx.root, self.fx.backups)
        self.assertEqual(plan["return_ref"], OLD_HEAD)
        self.assertEqual(plan["current_ref"], NEW_HEAD)

    def test_record_point_failure_exits_nonzero_without_marker(self):
        marker = self.fx.snap / "rollback-point.json"
        marker.unlink()
        (self.fx.snap / "metadata.json").unlink()
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            code = rb.main(["record-point", "--root", str(self.fx.root),
                            "--snapshot", str(self.fx.snap)])
        self.assertNotEqual(code, 0)
        self.assertFalse(marker.exists())


    def test_apply_refused_while_another_lifecycle_operation_holds_the_host_lock(self):
        import fcntl
        lock = Path(tempfile.mkdtemp(prefix="rb-lock-")) / "host-role.lock"
        lock.write_text("")
        before = digest(self.fx.root)
        with open(lock, "a") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with mock.patch.dict(os.environ, {"DRLINK_HOST_ROLE_LOCK_FILE": str(lock)}):
                result = rb.rollback_apply(self.fx.root, self.fx.backups, approved=True)
        self.assertEqual(result["status"], "REFUSED")
        self.assertIn("already running", result["reason"])
        self.assertEqual(digest(self.fx.root), before)
        self.assertEqual(json.loads((self.fx.snap / "rollback-point.json").read_text())["state"],
                         "available")

    def test_apply_proceeds_when_the_host_lock_is_free(self):
        lock = Path(tempfile.mkdtemp(prefix="rb-lock-")) / "host-role.lock"
        with mock.patch.dict(os.environ, {"DRLINK_HOST_ROLE_LOCK_FILE": str(lock)}):
            result = rb.rollback_apply(self.fx.root, self.fx.backups, approved=True)
        self.assertEqual(result["status"], "ROLLED_BACK")


RENDERER = '''
from pathlib import Path
def _render_current_frontend_config(base):
    cert = sorted((base / "var/lib/drlink/web/certs").glob("*.pem"))[-1]
    return "# %s\\nssl_certificate %%s;\\n" %% cert, 443
def _validate_frontend_candidate(path, rendered):
    pass
def _write_public_file(path, data, mode):
    Path(path).write_bytes(data)
'''


class RollbackTransactionTest(unittest.TestCase):
    """One transaction: what stays is reviewed, and a stop at any point leaves one whole release."""

    def setUp(self):
        patcher = mock.patch.object(frp_server_config, "_read_server_execution_config", _fake_read_config)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fixture(self, before_update=lambda fx: None):
        self.fx = Fixture(before_update=before_update)
        self.addCleanup(self.fx.cleanup)
        return self.fx

    def config(self):
        return json.loads((self.fx.root / "etc/drlink/config.json").read_text())

    def set_config(self, **changes):
        write(self.fx.root / "etc/drlink/config.json", json.dumps(dict(self.config(), **changes)))

    def apply(self):
        return rb.rollback_apply(self.fx.root, self.fx.backups, approved=True, skip_services=True)

    def assert_current_release(self):
        self.assertEqual((self.fx.root / SW_REL).read_text(), "current release\n")
        self.assertIn(NEW_HEAD, (self.fx.root / "etc/drlink/version").read_text())
        self.assertFalse((self.fx.root / rb.PENDING_REL).exists())
        self.assertEqual(list(self.fx.backups.glob("rollback-pre-*")), [])

    def test_a_signal_during_the_switch_returns_to_the_current_release(self):
        for number in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=number):
                self.fixture().record()
                before, calls = signal.getsignal(number), []

                def interrupted(*_args, **_kwargs):
                    calls.append((self.fx.root / rb.PENDING_REL).is_file())
                    if len(calls) == 1:
                        os.kill(os.getpid(), number)
                    return True

                with mock.patch.object(frp_install_txn, "apply_service_states", interrupted):
                    result = self.apply()
                self.assertEqual(result["status"], "RECOVERED")
                self.assertIn(signal.Signals(number).name, result["failure"])
                self.assertEqual(calls, [True, True], "the record exists while files or services change")
                self.assert_current_release()
                self.assertEqual(signal.getsignal(number), before)
                self.assertEqual(rb.rollback_plan(self.fx.root, self.fx.backups)["return_ref"], OLD_HEAD)

    def killed(self, where):
        """The process ends without a chance to clean up, as in a power failure."""
        pid = os.fork()
        if not pid:
            try:
                with mock.patch.object(*where, side_effect=lambda *_a, **_k: os._exit(9)):
                    self.apply()
            finally:
                os._exit(1)
        self.assertEqual(os.WEXITSTATUS(os.waitpid(pid, 0)[1]), 9)

    def test_after_a_kill_the_next_rollback_returns_to_the_current_release(self):
        def whole_release(fx):
            for name in ("tools/frp-project-update", *("lib/" + p.name for p in (ROOT / "lib").glob("*.py")),
                         "lib/server-project-files.manifest"):
                shutil.copy2(ROOT / name, fx.root / LIB / Path(name).name)
        self.fixture(whole_release)
        whole_release(self.fx)
        self.fx._payload(2)
        self.fx.record()
        self.killed((frp_install_txn, "apply_service_states"))
        self.assertEqual((self.fx.root / SW_REL).read_text(), "previous release\n")
        record = json.loads((self.fx.root / rb.PENDING_REL).read_text())
        self.assertEqual((record["operation"], record["phase"]), ("software-rollback", "commit"))
        env = dict(os.environ, FRP_SERVER_TEST_ROOT=str(self.fx.root), PYTHONDONTWRITEBYTECODE="1")

        def driver(*args):
            return subprocess.run(["bash", str(self.fx.root / LIB / "frp-project-update"), *args], env=env,
                                  stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        update = driver()
        self.assertEqual(update.returncode, 1)
        self.assertIn("drlink system update rollback", update.stderr)
        check = driver("--rollback", "--check")
        self.assertEqual(check.returncode, 1)
        self.assertIn("SOFTWARE_ROLLBACK_INTERRUPTED=YES", check.stdout)
        self.assertEqual((self.fx.root / SW_REL).read_text(), "previous release\n")
        # The stored release runs with its own reader of the configuration, which needs root ownership.
        copy = Path(record["snapshot_path"]) / "files" / LIB / "frp_server_config.py"
        copy.write_text(copy.read_text().replace("info.st_uid!=0", "False").replace("info.st_mode&0o022", "False"))
        done = driver("--rollback")
        self.assertIn("RECOVERED_TO_CURRENT=YES", done.stdout, done.stdout + done.stderr)
        self.assertEqual(done.returncode, rb.EXIT_FAILED_RECOVERED)
        self.assert_current_release()

    def test_after_the_switch_an_interruption_only_goes_forward(self):
        self.fixture().record()
        dest = self.fx.root / rb.packages.INSTALLED_ARTIFACT_ROOT.lstrip("/")
        write(dest / "manifest.json", "new")
        write(rb.packages.previous_dir(dest, self.fx.snap) / "manifest.json", "old")
        self.killed((rb, "_clear_journal"))
        result = rb.resume(self.fx.root, skip_services=True)
        self.assertEqual(result["status"], "ROLLED_BACK")
        self.assertNotIn("packages_warning", result)
        self.assertEqual((dest / "manifest.json").read_text(), "old")
        self.assertEqual((self.fx.root / SW_REL).read_text(), "previous release\n")
        self.assertFalse((self.fx.root / rb.PENDING_REL).exists())
        self.assertEqual(json.loads((self.fx.snap / rb.POINT_NAME).read_text())["state"], "consumed")

    def test_settings_changed_after_the_update_stay_and_are_reviewed(self):
        self.fixture()
        self.set_config(egress_listen_port=6102)            # written by the update itself
        self.fx.record()
        self.set_config(publication_domain="apps.example.com", public_host="new.example")
        frps = self.fx.root / "etc/frp/frps.toml"
        write(frps, "allowPorts = 'changed after the update'\n")
        plan = rb.rollback_plan(self.fx.root, self.fx.backups)
        self.assertEqual(plan["settings_kept"], ["public_host", "publication_domain"])
        self.assertEqual(plan["settings_returned"], ["egress_listen_port"])
        self.assertEqual(self.apply()["status"], "ROLLED_BACK")
        config = self.config()
        self.assertEqual((config["publication_domain"], config["public_host"]), ("apps.example.com", "new.example"))
        self.assertNotIn("egress_listen_port", config)
        self.assertEqual(config["server_execution_identity"]["generation"], GEN1)
        self.assertIn("changed after the update", frps.read_text())

    def test_a_setting_changed_after_the_review_refuses(self):
        self.fixture().record()
        plan = rb.rollback_plan(self.fx.root, self.fx.backups)
        self.set_config(publication_domain="apps.example.com")
        before = digest(self.fx.root)
        result = rb.rollback_apply(self.fx.root, self.fx.backups, approved=True, skip_services=True, reviewed=plan)
        self.assertEqual(result["status"], "REFUSED")
        self.assertIn("review the rollback again", result["reason"])
        self.assertEqual(digest(self.fx.root), before)

    def test_the_approval_that_the_update_carried_over_returns_with_it_and_survives_a_failure(self):
        def no_record(fx):
            write(fx.root / "etc/drlink/config.json", json.dumps({"public_host": "h.example"}))
        owns = mock.patch.object(frp_server_config, "snapshot_owns_execution_migration",
                                 lambda _root, snapshot: "project-update" in str(snapshot))
        owns.start()
        self.addCleanup(owns.stop)
        self.fixture(no_record)
        self.fx._config(GEN1)
        self.fx.record()
        with mock.patch.dict(os.environ, {"FRP_SOFTWARE_ROLLBACK_HOOK_FAIL": "apply"}):
            result = self.apply()
        self.assertEqual(result["status"], "RECOVERED", result)
        self.assertEqual(self.fx.live_identity()["generation"], GEN1)
        self.assertEqual(self.apply()["status"], "ROLLED_BACK")
        self.assertNotIn("server_execution_identity", self.config())

    def with_frontend(self, renderer):
        certs = "var/lib/drlink/web/certs"

        def published(fx):
            write(fx.root / certs / "a-old.pem", "old")
            write(fx.root / rb.txn.FRONTEND_REL, "ssl_certificate %s;\n" % (fx.root / certs / "a-old.pem"), 0o600)
            write(fx.root / LIB / "drlink_mcp_tls.py", renderer)
        self.fixture(published)
        write(self.fx.root / LIB / "drlink_mcp_tls.py", "# newer release\n" + RENDERER % "newer")
        self.fx.record()
        # The certificate is renewed: its file has a new name and the old one is deleted.
        (self.fx.root / certs / "a-old.pem").unlink()
        write(self.fx.root / certs / "b-new.pem", "new")
        write(self.fx.root / rb.txn.FRONTEND_REL, "ssl_certificate %s;\n" % (self.fx.root / certs / "b-new.pem"), 0o600)

    def test_the_frontend_is_written_for_the_present_certificate_before_it_restarts(self):
        self.with_frontend(RENDERER % "returned release")
        seen = []
        with mock.patch.object(frp_install_txn, "apply_service_states", lambda *_a, **_k: seen.append(
                (self.fx.root / rb.txn.FRONTEND_REL).read_text()) or True):
            self.assertEqual(self.apply()["status"], "ROLLED_BACK")
        self.assertIn("b-new.pem", seen[0])
        self.assertIn("# returned release", seen[0])

    def test_a_release_that_cannot_write_its_frontend_is_refused_when_files_are_gone(self):
        self.with_frontend("# an early release\n")
        before = digest(self.fx.root)
        result = self.apply()
        self.assertEqual(result["status"], "REFUSED")
        self.assertIn("a-old.pem", result["reason"])
        self.assertEqual(digest(self.fx.root), before)

    def test_services_stay_as_the_operator_has_them_now(self):
        def unit(name, enabled, active, existed=True):
            return {"unit": name, "enabled": enabled, "active": active, "existed": existed}
        stored = {"units": [unit("bridge", "disabled", "inactive"), unit("relay", "enabled", "active"),
                            unit("broken", "enabled", "active"), unit("new", None, "inactive", False)],
                  "nginx": unit("nginx.service", "enabled", "active")}
        live = {"units": [unit("bridge", "enabled", "active"), unit("relay", "disabled", "inactive"),
                          unit("broken", "enabled", "failed"), unit("new", "enabled", "active")],
                "nginx": unit("nginx.service", "disabled", "inactive")}
        got = rb._service_states(stored, live)
        self.assertEqual([(u["unit"], u["enabled"], u["active"]) for u in got["units"]], [
            ("bridge", "enabled", "active"), ("relay", "disabled", "inactive"),
            ("broken", "enabled", "active"), ("new", None, "inactive")])
        self.assertEqual(got["nginx"]["active"], "inactive")


class OlderReleaseStateTests(unittest.TestCase):
    """A release that comes back must be able to read what the newer one left behind."""

    def setUp(self):
        patcher = mock.patch.object(frp_server_config, "_read_server_execution_config", _fake_read_config)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.fx = Fixture()
        self.addCleanup(self.fx.cleanup)
        self.intent = self.fx.root / "etc/drlink/frontend-external-vhosts.json"
        self.older = self.fx.snap / "files" / LIB / "frp_frontend.py"

    def leave(self, **doc):
        write(self.intent, json.dumps(dict({"schema_version": 2, "includes": ["/etc/app/nginx.conf"],
                                            "health_checks": {}, "vhosts": []}, **doc)), 0o600)

    def restore(self):
        frp_install_txn.restore(self.fx.root, self.fx.snap)

    def test_an_intent_the_older_release_cannot_read_is_set_aside(self):
        write(self.older, "# knows schema 1 only\n")
        self.leave()
        self.restore()
        self.assertFalse(self.intent.exists())
        kept = json.loads(self.intent.with_name(self.intent.name + ".newer-release").read_text())
        self.assertEqual(kept["includes"], ["/etc/app/nginx.conf"])

    def test_the_running_program_survives_the_replacement_of_its_own_modules(self):
        # As installed: the rollback runs from the directory whose files it replaces.
        live = self.fx.root / LIB
        for source in [*(ROOT / "lib").glob("*.py"), ROOT / "lib/server-project-files.manifest"]:
            shutil.copy2(source, live / source.name)
        config = json.loads((self.fx.root / "etc/drlink/config.json").read_text())
        del config["server_execution_identity"]
        meta_path = self.fx.snap / "metadata.json"
        meta = json.loads(meta_path.read_text())
        for base in (self.fx.root, self.fx.snap / "files"):
            write(base / "etc/drlink/config.json", json.dumps(config))
        for source in live.glob("*.py"):
            name = "%s/%s" % (LIB, source.name)
            write(self.fx.snap / "files" / name, "# an older release without the later functions\n")
            meta["present"].append({"path": name, "mode": 0o644})
        meta_path.write_text(json.dumps(meta))
        conn = sqlite3.connect(self.fx.root / "var/lib/drlink/drlink.db")
        conn.execute("CREATE TABLE clients (id TEXT)")
        conn.executemany("INSERT INTO system_meta VALUES (?,?)", [
            ("uei_security_floor", "2"), ("uei_global_cutover", "2"), ("uei_floor_unused", "1")])
        for table, columns in (("ai_jobs", "id TEXT"), ("ai_policy_rules", "id TEXT")):
            conn.execute("CREATE TABLE %s (%s)" % (table, columns))
        conn.commit()
        conn.close()
        self.leave()
        program = ("import sys; sys.path[:0] = [sys.argv[1]]; import frp_server_config, frp_install_txn, json; "
                   "from pathlib import Path; root = Path(sys.argv[2]); "
                   "frp_server_config._read_server_execution_config = lambda _r: "
                   "(None, json.loads((root / 'etc/drlink/config.json').read_text()), None); "
                   "frp_install_txn.restore(root, sys.argv[3])")
        result = subprocess.run([sys.executable, "-B", "-c", program, str(live), str(self.fx.root), str(self.fx.snap)],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertFalse(self.intent.exists())
        conn = sqlite3.connect(self.fx.root / "var/lib/drlink/drlink.db")
        self.addCleanup(conn.close)
        self.assertEqual(conn.execute("SELECT count(*) FROM system_meta").fetchone(), (0,))

    def test_its_virtual_hosts_stay(self):
        write(self.older, "# knows schema 1 only\n")
        host = {"hostname": "app.example.com", "backend_port": 18544}
        self.leave(vhosts=[host])
        self.restore()
        self.assertEqual(json.loads(self.intent.read_text()), {"schema_version": 1, "vhosts": [host]})
        self.assertEqual(self.intent.stat().st_mode & 0o777, 0o600)

    def test_a_release_that_reads_it_keeps_it(self):
        self.leave()
        before = self.intent.read_bytes()
        self.restore()
        self.assertEqual(self.intent.read_bytes(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)

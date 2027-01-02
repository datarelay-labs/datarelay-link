#!/usr/bin/env python3
"""Exercise the native restore approval boundary; every restore helper is a stub.

Only the current confirmation function and restore dispatcher arm are extracted.
No installed CLI, archive, backup tool, or real restore helper can run here.
"""
from pathlib import Path
import contextlib
import importlib.util
import io
import json
import os
import pty
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_ctl_grammar as grammar  # noqa: E402


def load_tool():
    loader = SourceFileLoader("frp_restore_tool", str(ROOT / "tools/frp-restore"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def extract_function(source, name):
    """Return the real shell function `name` from tools/frpctl (not a stub)."""
    head = name + "() {"
    return head + source.split(head, 1)[1].split("\n}\n", 1)[0] + "\n}\n"


class SourcedMenu(unittest.TestCase):
    """The menu itself, with a recorded dispatcher instead of the commands."""

    def menu(self, script, *answers, files=(), enrollments=None):
        with tempfile.TemporaryDirectory(prefix="drlink-menu-") as tmp:
            backups = Path(tmp) / "var/lib/drlink/backups"
            backups.mkdir(parents=True)
            for name in files:
                (backups / name).write_bytes(b"x")
            if enrollments is not None:
                store = Path(tmp) / "var/lib/drlink/enrollments"
                store.mkdir()
                (Path(tmp) / "etc/drlink").mkdir(parents=True)
                (Path(tmp) / "etc/drlink/config.json").write_text(json.dumps({"role": "server", "enrollments_dir": "/var/lib/drlink/enrollments"}))
                for number, (key, record) in enumerate(enrollments.items()):
                    (store / (key + ".json")).write_text(json.dumps({"id": key, "expires_at": 4102444800, "created_at": "2026-12-0%dT00:00:00Z" % (number + 1), **record}))
            env = dict(os.environ, FRP_CTL_BIN_DIR=str(ROOT / "tools"), FRP_DEPLOY_TEST_ROOT=tmp, FRP_CTL_SOURCED="1", FRP_CTL_TEST_ROOT=tmp, TMPDIR=tmp, FRP_CTL_CMD_NAME="drlink",
                       FRP_CTL_TEST_INPUT="".join(a + "\n" for a in answers))
            done = subprocess.run(["bash", "-c", ". '%s/tools/frpctl'\n"
                                   "frpctl_dispatch() { printf 'RUN'; printf ' <%%s>' \"$@\"; echo; }\n%s" % (ROOT, script)],
                                  env=env, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
            return done, str(backups)

    def test_the_chosen_backup_is_restored_and_the_list_is_seen(self):
        names = ["server-backup-1.tar.gz", "server-backup-2.tar.gz"]
        done, folder = self.menu("frpctl_nav_workflow restore_backup", "1", files=names)
        self.assertIn(done.stdout.strip(), ["RUN <system> <restore> <%s/%s>" % (folder, n) for n in names], done.stderr)
        for name in names:
            self.assertIn(name, done.stderr)
        done, folder = self.menu("frpctl_nav_workflow restore_backup", "3", "/srv/other.tar.gz", files=names)
        self.assertEqual(done.stdout.strip(), "RUN <system> <restore> </srv/other.tar.gz>", done.stderr)

    def test_going_back_restores_nothing(self):
        for answers in (("4",), ("0",), ("3", "0")):
            with self.subTest(answers=answers):
                done, _ = self.menu("frpctl_nav_workflow restore_backup", *answers, files=["a.tar.gz", "b.tar.gz"])
                self.assertEqual((done.returncode, "RUN" in done.stdout), (0, False), done.stdout + done.stderr)
                self.assertIn("No changes were applied", done.stdout)
                self.assertNotIn("ERROR", done.stderr)

    ENROLLMENTS = {"00000000000000a1": {"label": "waits"}, "00000000000000a2": {"label": "bound-host", "bound_machine_id": "m"},
                   "00000000000000b1": {"label": "late", "expires_at": 1000}, "00000000000000b2": {"label": "done", "used_at": "2026-12-01T00:00:00Z"},
                   "00000000000000b3": {"label": "gone", "revoked_at": "2026-12-01T00:00:00Z"}}

    def test_an_enrollment_question_can_be_cancelled(self):
        for workflow in ("revoke_enrollment", "delete_enrollment"):
            for answer in ("0", ""):
                with self.subTest(workflow=workflow, answer=answer):
                    done, _ = self.menu("frpctl_nav_workflow " + workflow, answer, enrollments=self.ENROLLMENTS)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertIn("Cancelled", done.stdout)
                    self.assertNotIn("RUN", done.stdout)
                    self.assertNotIn("ERROR", done.stderr)

    def test_an_enrollment_action_offers_only_what_it_is_about(self):
        """Revoke and Delete asked for any ID, and the same command then did whichever of the two its state called for."""
        for workflow, mine, others in (("revoke_enrollment", ("a1", "a2"), ("b1", "b2", "b3")), ("delete_enrollment", ("b1", "b2", "b3"), ("a1", "a2"))):
            full = lambda short: "00000000000000" + short
            for answer, chosen in (("1", mine[0]), (full(mine[-1]), mine[-1]), (full(mine[-1]).upper(), mine[-1])):
                with self.subTest(workflow=workflow, answer=answer):
                    done, _ = self.menu("frpctl_nav_workflow " + workflow, answer, enrollments=self.ENROLLMENTS)
                    self.assertEqual(done.stdout.strip(), "RUN <unset> <enrollment> <%s>" % full(chosen), done.stderr)
                    for short in mine:
                        self.assertIn(full(short), done.stderr)
                    for short in others:
                        self.assertNotIn(full(short), done.stderr)
            done, _ = self.menu("frpctl_nav_workflow " + workflow, full(others[0]), "77", "0", enrollments=self.ENROLLMENTS)
            self.assertEqual(done.stderr.count("is not in this list"), 2, done.stderr)
            self.assertNotIn("RUN", done.stdout)
            done, _ = self.menu("frpctl_nav_workflow " + workflow, enrollments={})
            self.assertEqual((done.returncode, "RUN" in done.stdout), (0, False), done.stderr)
            self.assertIn("There is no %s enrollment" % ("active" if workflow.startswith("revoke") else "finished"), done.stdout + done.stderr)

    def test_an_enrollment_that_changed_meanwhile_is_left_alone(self):
        """Chosen as active and expired before the answer: the menu said Revoke, and the record would have been deleted."""
        unset = 'frpctl_invoke() { echo "INVOKED $*"; }\n_FRPCTL_ENROLLMENT_KIND=%s FRP_ENROLLMENT_STATE=%s _FRPCTL_APPROVED=1 frpctl_unset_enrollment 00000000000000a1'
        for kind, state, acts in (("active", "expired", False), ("terminal", "pending", False), ("active", "pending", True), ("terminal", "expired", True), ("", "expired", True)):
            with self.subTest(kind=kind, state=state):
                done, _ = self.menu(unset % (kind, state))
                self.assertEqual("INVOKED" in done.stdout, acts, done.stdout + done.stderr)
                self.assertEqual("No changes were applied" in done.stdout + done.stderr, not acts)

    def test_an_empty_name_is_not_the_command_without_a_name(self):
        script = ("frpctl_require_server() { return 0; }\nfrpctl_invoke() { echo LISTED; }\n"
                  "frpctl_dispatch_canonical show_%s '{\"status\":\"ok\",\"action\":\"show_%s\"}' || true\necho \"rc=$_FRP_CTL_RC\"")
        source = (ROOT / "tools/frpctl").read_text()
        for action in ("group", "enrollment"):
            with self.subTest(action=action):
                arm = source.split("\n    show_%s)" % action, 1)[1].split(";;", 1)[0]
                done, _ = self.menu("frpctl_require_server() { return 0; }\nfrpctl_invoke() { echo LISTED; }\n"
                                    "arm() { local result='{}'\n%s\n}\narm; echo \"rc=$_FRP_CTL_RC\"" % arm)
                self.assertNotIn("LISTED", done.stdout)
                self.assertIn("rc=2", done.stdout)
                self.assertIn("is empty", done.stderr)

    def test_ctrl_c_ends_a_command_with_a_sentence(self):
        for action, said in (("client_pause", True), ("support_bundle", False)):
            with self.subTest(action=action):
                done, _ = self.menu("frpctl_dispatch() { kill -INT $$; sleep 1; }\n"
                                    "frpctl_main --matched client ok %s '{}' system x" % action)
                self.assertEqual(done.returncode, 130, done.stderr)
                self.assertEqual("Interrupted. The command may have done a part of its work" in done.stderr, said)

    def test_only_names_of_tools_are_replaced_in_an_error(self):
        done, _ = self.menu("printf '%s\\n' 'ERROR: group frp-gw1 not found' 'frp-backup: failed for frp-backup-host' "
                            "| frpctl_sanitize_backend_stream")
        self.assertEqual(done.stdout.splitlines(), ["ERROR: group frp-gw1 not found",
                                                    "backend tool: failed for frp-backup-host"], done.stderr)


class RestoreTool(unittest.TestCase):
    """tools/frp-restore: what it asks, keeps and leaves behind."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-restore-tool-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "root"
        (self.root / "var/lib/drlink").mkdir(parents=True)
        (self.root / "etc/drlink").mkdir(parents=True)
        self.tool = load_tool()

    def extracted(self, files):
        base = self.tmp / "extracted"
        base.mkdir()
        for rel, text in files.items():
            path = base / "payload" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        (base / "manifest.json").write_text("{}")
        return base

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def test_the_records_since_the_backup_stay(self):
        audit, rotated = self.write("var/log/drlink/audit.jsonl", "now\n"), self.write("var/log/drlink/audit.jsonl.1", "a day ago\n")
        backup = self.extracted({"var/log/drlink/audit.jsonl": "backup\n", "var/log/drlink/audit.jsonl.1": "old\n",
                                 "var/log/drlink/access/connections.jsonl": "kept from the backup\n"})
        egress = self.write("var/log/drlink/egress/connections.jsonl", "since\n")
        with mock.patch.object(self.tool, "assert_execution_restore_floor", return_value=False):
            self.tool.apply_payload(self.root, backup)
        self.assertEqual((audit.read_text(), rotated.read_text(), egress.read_text()), ("now\n", "a day ago\n", "since\n"))
        self.assertEqual((self.root / "var/log/drlink/access/connections.jsonl").read_text(), "kept from the backup\n")

    def test_a_power_failure_while_the_database_is_replaced_loses_no_confirmed_change(self):
        live, target = sqlite3.connect(self.tmp / "live.db"), self.root / "var/lib/drlink/drlink.db"
        self.addCleanup(live.close)
        live.execute("PRAGMA journal_mode=WAL")
        live.execute("CREATE TABLE t (v)")
        live.commit()
        live.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        live.execute("INSERT INTO t VALUES ('confirmed')")
        live.commit()
        for suffix in ("", "-wal"):
            shutil.copy2(str(self.tmp / "live.db") + suffix, str(target) + suffix)
        with mock.patch.object(self.tool, "atomic_file", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.tool._atomic_restore_sqlite(self.tmp / "live.db", target, "drlink.db")
        with contextlib.closing(sqlite3.connect(target)) as left:
            self.assertEqual(left.execute("SELECT v FROM t").fetchall(), [("confirmed",)])

    def test_another_impact_than_the_reviewed_one_is_shown_and_refused(self):
        shown = {"warning": "This restore broadens Remote Access.", "access_broadened": True}
        now = dict(shown, warning="This restore broadens AI Access.")
        for impact, reviewed, expected in ((shown, shown, "ok"), (now, shown, "cancelled"), (now, None, "cancelled"),
                                           (None, None, "ok")):
            out = io.StringIO()
            with self.subTest(impact=impact, reviewed=reviewed), contextlib.redirect_stdout(out), \
                    mock.patch.object(self.tool, "calculate_restore_access_security_impact", return_value=impact):
                self.assertEqual(self.tool.enforce_restore_access_security_impact(
                    self.root, self.tmp, confirmed=True, reviewed=self.tool.impact_digest(reviewed)), expected)
                if expected == "cancelled":
                    self.assertIn("broadens AI Access", out.getvalue())
                    self.assertIn("No changes were applied", out.getvalue())

    def test_an_unreadable_current_database_has_no_known_hosts(self):
        self.write("var/lib/drlink/drlink.db", "not a database")
        seen = []
        candidate = self.extracted({"var/lib/drlink/drlink.db": ""})
        with mock.patch("drlink_v24.restore_access_security_impact",
                        lambda live, _candidate: seen.append(live.execute(
                            "SELECT id,label,hostname,status,trust_status FROM clients").fetchall())):
            self.tool.calculate_restore_access_security_impact(self.root, candidate)
        self.assertEqual(seen, [[]])

    def run_main(self, **changed):
        """main() with everything outside its own order replaced."""
        archive = self.tmp / "backup.tar.gz"
        archive.write_bytes(b"x")
        extracted = self.extracted({})
        steps = []
        stubs = dict({
            "validate_to_temp": lambda *_a, **_k: (tempfile.TemporaryDirectory(dir=self.tmp), extracted),
            "require_single_server_role": lambda _r: "server", "assert_same_version_restore": lambda *_a: None,
            "assert_execution_restore_floor": lambda *_a, **_k: False,
            "enforce_restore_access_security_impact": lambda *_a, **_k: "ok",
            "validate_restore_external_frontend": lambda *_a: None, "_read_restore_revision_floor": lambda _r: 0,
            "make_snapshot": lambda _r: self.tmp / "snapshot.tar.gz", "classify_rollback_snapshot": lambda _s: ("RAW_CORRUPT", None, None),
            "_stop_db_writers": lambda _r: steps.append("stop"), "apply_payload": lambda *_a, **_k: steps.append("apply"),
            "post_restore_reconcile": lambda *_a, **_k: None, "_reapply_egress_permissions_after_restore": lambda _r: None,
            "restart_services": lambda *_a, **_k: steps.append("restart"), "verify_restored_control_state": lambda *_a, **_k: None,
            "_audit_emit": lambda *_a, **_k: None,
        }, **changed)
        out = io.StringIO()
        with contextlib.ExitStack() as stack:
            for name, value in stubs.items():
                stack.enter_context(mock.patch.object(self.tool, name, value, create=name == "_stop_db_writers"))
            stack.enter_context(mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": str(self.root)}))
            stack.enter_context(mock.patch.object(sys, "argv", ["frp-restore", "--yes", str(archive)]))
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(out))
            for number in (signal.SIGTERM, signal.SIGHUP):
                self.addCleanup(signal.signal, number, signal.getsignal(number))
            return self.tool.main(), steps, out.getvalue()

    def test_the_database_is_replaced_only_while_nobody_writes_it(self):
        code, steps, out = self.run_main()
        self.assertEqual((code, steps), (0, ["stop", "apply", "restart"]), out)

    def test_the_service_that_an_interrupted_restore_stopped_runs_again(self):
        for enabled, earlier, starts in ((True, True, 1), (False, True, 0), (True, False, 0)):
            calls = []

            def run(command, **_kw):
                calls.append(" ".join(map(str, command)))
                if "drlink-mcp-bridge.service" in command and _kw.get("check"):
                    raise subprocess.CalledProcessError(1, command)
                return subprocess.CompletedProcess(command, 1, "", "")
            marker = self.root / "var/lib/drlink/server-update-pending.json"
            marker.unlink(missing_ok=True)
            shutil.rmtree(self.tmp / "extracted", ignore_errors=True)
            if earlier:
                self.write("var/lib/drlink/server-update-pending.json",
                           '{"operation": "restore", "phase": "commit", "snapshot_path": "/earlier"}')
            with mock.patch.object(self.tool.subprocess, "run", run), \
                    mock.patch.object(self.tool, "_unit_is_enabled", lambda _unit: enabled, create=True):
                code, _steps, out = self.run_main(_stop_db_writers=lambda _r: False)
            self.assertEqual(code, 0, "a service that was not running before cannot undo the restore:\n" + out)
            self.assertEqual(calls.count("timeout 40 systemctl start drlink-mcp-bridge.service"), starts, (enabled, earlier, calls))
            self.assertEqual("did not start" in out, bool(starts), out)

    def test_a_restore_that_cannot_start_keeps_the_record_of_an_earlier_one(self):
        earlier = '{"operation": "restore", "phase": "commit", "snapshot_path": "/earlier"}'
        marker = self.write("var/lib/drlink/server-update-pending.json", earlier)
        code, steps, out = self.run_main(_write_txn=mock.Mock(side_effect=OSError("no space left")))
        self.assertEqual((code, steps), (1, []), out)
        self.assertEqual(marker.read_text(), earlier)

    def test_a_software_rollback_has_to_be_completed_first(self):
        self.write("var/lib/drlink/server-update-pending.json", '{"operation": "software-rollback"}')
        code, steps, out = self.run_main()
        self.assertEqual((code, steps), (1, []))
        self.assertIn("drlink system update rollback", out)

    def test_a_lost_session_leaves_no_opened_backup(self):
        folder = self.tmp / "scratch"
        folder.mkdir()
        old = folder / "frp-restore-killed"
        old.mkdir()
        (old / "ca.key").write_text("secret")
        os.utime(old, (1, 1))
        archive = self.tmp / "backup.tar.gz"
        archive.write_bytes(b"x")
        program = ("import os, runpy, signal, sys, tarfile\n"
                   "tarfile.open = lambda *_a, **_k: os.kill(os.getpid(), signal.SIGTERM)\n"
                   "sys.argv = ['frp-restore', '--validate', %r]\n"
                   "runpy.run_path(%r, run_name='__main__')" % (str(archive), str(ROOT / "tools/frp-restore")))
        done = subprocess.run([sys.executable, "-B", "-c", program], capture_output=True, text=True, timeout=60,
                              env=dict(os.environ, TMPDIR=str(folder), FRP_DEPLOY_TEST_ROOT=str(self.root)))
        self.assertEqual(done.returncode, 128 + signal.SIGTERM, done.stderr)
        self.assertEqual(list(folder.iterdir()), [])

    def test_the_frontend_is_written_for_the_present_certificates_before_it_starts(self):
        import drlink_web_manager
        import frp_frontend
        import frp_install_txn
        self.write("etc/drlink/frontend.conf", "old")
        steps = []
        env = {k: v for k, v in os.environ.items() if k not in ("FRP_SKIP_SYSTEMD", "FRP_DEPLOY_TEST_ROOT")}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(drlink_web_manager, "Manager", lambda _r: mock.Mock(prepare_frontend=lambda: steps.append("prepare"))), \
                mock.patch.object(frp_install_txn, "render_frontend", lambda _r: steps.append("render"), create=True), \
                mock.patch.object(frp_frontend, "external_ingress_for_root", return_value={"digest": "ABSENT"}), \
                mock.patch.object(self.tool.subprocess, "run", lambda args, **_k: steps.append(args[1])):
            for allow_hook in (True, False):  # the restored state, and the return to the earlier one
                steps.clear()
                self.tool.restart_services(self.root, allow_hook=allow_hook)
                self.assertEqual(steps[:4], ["prepare", "render", "daemon-reload", "restart"])

    def test_a_path_that_cannot_exist_is_one_sentence(self):
        for tool, words in (("frp-restore", ["--validate", "/" + "x" * 300]), ("frp-backup", ["/tmp/" + "x" * 300])):
            done = subprocess.run([sys.executable, "-B", str(ROOT / "tools" / tool), *words], capture_output=True, text=True,
                                  env=dict(os.environ, FRP_DEPLOY_TEST_ROOT=str(self.root)), timeout=60)
            self.assertEqual(done.returncode, 1, done.stderr)
            self.assertRegex(done.stderr, r"^ERROR: .*too long")
            self.assertEqual(len(done.stderr.splitlines()), 1)

    def test_the_usage_names_the_public_command(self):
        for tool, words in (("frp-backup", ["a", "b"]), ("frp-restore", ["--help"])):
            done = subprocess.run([sys.executable, "-B", str(ROOT / "tools" / tool), *words], capture_output=True, text=True,
                                  env=dict(os.environ, FRP_DEPLOY_TEST_ROOT=str(self.root)), timeout=60)
            self.assertIn("Usage: drlink system ", done.stdout)


class NativeRestoreConfirmation(unittest.TestCase):
    def run_boundary(self, answer="", *, tty=False, preflight=0, bypass=False, withdraw=False,
                     action="restore_backup", read_fail=False, eof=False):
        source = (ROOT / "tools/frpctl").read_text()
        function = "frpctl_confirm_restore() {" + source.split(
            "frpctl_confirm_restore() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
        # U-013: the confirmation now reads through the Wizard step helpers. Extract the
        # real helpers so this boundary test exercises production `?`/`0`/EOF handling
        # on top of the stubbed raw reader below.
        helpers = "".join(extract_function(source, name) for name in (
            "frpctl_step_label", "frpctl_step_help", "frpctl_read_step",
            "frpctl_read_abort"))
        # Select the canonical dispatch arm, not the guided-menu workflow arm.
        dispatch = source.split("\nfrpctl_dispatch_canonical() {", 1)[1]
        arm = dispatch.split("    restore_backup)\n", 1)[1].split(
            "    doctor)\n", 1)[0]
        self.assertTrue(arm.rstrip().endswith(";;"))
        with tempfile.TemporaryDirectory(prefix="drlink-restore-gate-") as tmp:
            marker = Path(tmp) / "calls"
            script = Path(tmp) / "boundary.sh"
            script.write_text("""#!/bin/bash
frpctl_restore_preflight() { printf 'preflight\\n' >> "$CALLS"; echo "summary for the operator"; printf REVIEWED >&3; return "$PREFLIGHT_RC"; }
frpctl_require_server() { return 0; }
frpctl_load_passthrough() { :; }
frpctl_json_get() {
  if [[ "$2" == withdraw_execution ]]; then printf '%s' "$WITHDRAW"; else printf '/fixture/not-an-archive'; fi
}
frpctl_read() {
  printf '%s' "$1" >&2
  if [[ "${READ_FAIL:-0}" == 1 ]]; then return 5; fi
  if [[ -n "${FRP_CTL_TEST_INPUT:-}" ]]; then printf y; return 0; fi
  # Like the real frpctl_read: end of input is a failure (status 1), never the default answer.
  local answer; IFS= read -r answer || return 1; printf '%s' "${answer:-$2}"
}
# This invoker records arguments; it never resolves or executes any tool.
frpctl_run() { printf 'mock-invocation:%s\\n' "$*" >> "$CALLS"; return 0; }
_frpctl_pt=()
if [[ "$BYPASS" == 1 ]]; then _frpctl_pt=(--yes); fi
""" + helpers + function + """
boundary_dispatch() {
  local result='fixture'
  _FRP_CTL_RC=0
  case "$ACTION" in
    restore_backup)
""" + arm + """    *) printf 'not-restore:%s\\n' "$ACTION" >> "$CALLS" ;;
  esac
}
boundary_dispatch
dispatch_rc=$?
if [[ "$dispatch_rc" != 0 ]]; then exit "$dispatch_rc"; fi
exit "$_FRP_CTL_RC"
""")
            env = dict(os.environ, CALLS=str(marker), PREFLIGHT_RC=str(preflight),
                       BYPASS="1" if bypass else "0",WITHDRAW="1" if withdraw else "0",
                       ACTION=action, READ_FAIL="1" if read_fail else "0")
            # Test-only automation knobs must not substitute for an actual TTY.
            if bypass:
                env.update(FRP_CTL_TEST_INPUT="y", FRP_RESTORE_YES="1",
                           DRLINK_CONFIRM="yes")
            if tty:
                master, slave = pty.openpty()
                try:
                    proc = subprocess.Popen(["bash", str(script)], stdin=slave,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                            env=env, text=True)
                    os.close(slave)
                    slave = None
                    # eof: type the answer (if any) and then Ctrl-D at the start of a line.
                    payload = (answer + "\n").encode() if (answer or not eof) else b""
                    os.write(master, payload + (b"\x04" if eof else b""))
                    stdout, stderr = proc.communicate(timeout=10)
                    result = subprocess.CompletedProcess(proc.args, proc.returncode,
                                                         stdout, stderr)
                finally:
                    os.close(master)
                    if slave is not None:
                        os.close(slave)
            else:
                result = subprocess.run(["bash", str(script)], input=answer + "\n",
                                        env=env, capture_output=True, text=True, timeout=10)
            calls = marker.read_text().splitlines() if marker.exists() else []
            return result, calls

    def test_non_tty_refuses_before_preflight_or_mock_invocation(self):
        for bypass in (False, True):
            with self.subTest(automation_knobs=bypass):
                result, calls = self.run_boundary("y", bypass=bypass)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(calls, [])
                self.assertIn("confirmation", result.stdout + result.stderr)
                self.assertIn("No changes were applied", result.stdout + result.stderr)

    def test_actual_tty_yes_invokes_only_stub_once_after_preflight(self):
        result, calls = self.run_boundary("yes", tty=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls, ["preflight",
                                "mock-invocation:frp-restore --yes --reviewed-impact=REVIEWED /fixture/not-an-archive"])

    def test_execution_withdrawal_requires_same_interactive_boundary(self):
        result,calls=self.run_boundary("yes",tty=True,withdraw=True)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertEqual(calls,["preflight","mock-invocation:frp-restore --yes --reviewed-impact=REVIEWED --withdraw-execution /fixture/not-an-archive"])
        result,calls=self.run_boundary("yes",withdraw=True,bypass=True)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(calls,[])

    def test_actual_tty_no_and_default_cancel_without_mock_invocation(self):
        for answer in ("n", ""):
            with self.subTest(answer=answer):
                result, calls = self.run_boundary(answer, tty=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(calls, ["preflight"])
                self.assertIn("Cancelled", result.stdout + result.stderr)

    def test_preflight_failures_preserve_exit_status_without_mock_invocation(self):
        for code in (1, 2):
            with self.subTest(code=code):
                result, calls = self.run_boundary("y", tty=True, preflight=code)
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                self.assertEqual(calls, ["preflight"])

    def test_actual_tty_no_cannot_be_overridden_by_automation_knobs(self):
        result, calls = self.run_boundary("n", tty=True, bypass=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls, ["preflight"])
        self.assertIn("Cancelled", result.stdout + result.stderr)

    @staticmethod
    def restore_invocations(calls):
        """Calls that reached the (recording stub of the) restore handler."""
        return [c for c in calls if c.startswith("mock-invocation:frp-restore")]

    def test_only_an_explicit_yes_restores_and_only_once(self):
        expected = ["preflight", "mock-invocation:frp-restore --yes --reviewed-impact=REVIEWED /fixture/not-an-archive"]
        for answer in ("y", "Y", "yes", "YES", "?\ny", "maybe\nyes"):
            with self.subTest(answer=answer):
                result, calls = self.run_boundary(answer, tty=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.restore_invocations(calls),
                                 expected[1:], result.stdout + result.stderr)
                self.assertEqual(calls, expected)

    def test_cancel_zero_is_not_approval(self):
        # The shared frpctl_read_abort reports a user cancel (step status 3) as 0 so wizards can
        # `return $?`. The restore boundary must not hand that 0 to its caller as consent.
        for answer in ("0", "?\n0", "maybe\n0"):
            with self.subTest(answer=answer):
                result, calls = self.run_boundary(answer, tty=True)
                self.assertEqual(self.restore_invocations(calls), [], result.stdout + result.stderr)
                self.assertEqual(calls, ["preflight"])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("Cancelled", result.stdout + result.stderr)
                self.assertIn("No changes were applied", result.stdout + result.stderr)

    def test_refusal_is_not_approval(self):
        for answer in ("n", "N", "no", "NO", "", "?\nn", "maybe\nn"):
            with self.subTest(answer=answer):
                result, calls = self.run_boundary(answer, tty=True)
                self.assertEqual(self.restore_invocations(calls), [], result.stdout + result.stderr)
                self.assertEqual(calls, ["preflight"])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("Cancelled", result.stdout + result.stderr)

    def test_end_of_input_and_read_errors_are_not_approval(self):
        cases = (
            ("end of input", "", {"eof": True}),
            ("invalid answer then end of input", "maybe", {"eof": True}),
            ("read error", "", {"read_fail": True}),
        )
        for label, answer, kwargs in cases:
            with self.subTest(case=label):
                result, calls = self.run_boundary(answer, tty=True, **kwargs)
                self.assertEqual(self.restore_invocations(calls), [], result.stdout + result.stderr)
                self.assertEqual(calls, ["preflight"])
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("no changes were applied",
                              (result.stdout + result.stderr).lower())

    def test_withdraw_execution_follows_the_same_cancel_and_eof_rules(self):
        for label, answer, kwargs in (("cancel", "0", {}), ("end of input", "", {"eof": True})):
            with self.subTest(case=label):
                result, calls = self.run_boundary(answer, tty=True, withdraw=True, **kwargs)
                self.assertEqual(self.restore_invocations(calls), [], result.stdout + result.stderr)
                self.assertEqual(calls, ["preflight"])

    def test_help_forms_never_reach_the_restore_handler(self):
        # The real grammar picks the action; the real dispatcher arm runs only for restore_backup.
        for tokens in (["--help"], ["-h"], ["?"], ["/var/tmp/x.tar.gz", "--help"]):
            with self.subTest(tokens=tokens):
                parsed = grammar.match(["system", "restore"] + tokens, role="server")
                self.assertEqual(parsed.get("status"), "ok", parsed)
                self.assertNotEqual(parsed.get("action"), "restore_backup", parsed)
                for answer in ("y", "yes"):
                    result, calls = self.run_boundary(answer, tty=True, action=parsed.get("action"))
                    self.assertEqual(self.restore_invocations(calls), [])
                    self.assertEqual(calls, ["not-restore:%s" % parsed.get("action")])

    def test_grammar_routes_a_real_restore_to_the_guarded_arm(self):
        parsed = grammar.match(["system", "restore", "/var/tmp/x.tar.gz"], role="server")
        self.assertEqual(parsed.get("action"), "restore_backup", parsed)
        self.assertEqual(parsed.get("path"), "/var/tmp/x.tar.gz")


if __name__ == "__main__":
    unittest.main()

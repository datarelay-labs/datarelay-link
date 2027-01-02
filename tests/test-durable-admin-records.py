#!/usr/bin/env python3
"""What an operation says and leaves behind when a disk, a lock or a service fails in the middle of it."""
import contextlib
import errno
import fcntl
import importlib.util
import io
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_cli as cli  # noqa: E402
import drlink_upgrade_reconcile as reconcile  # noqa: E402
import frp_doctor as doctor  # noqa: E402
import frp_software_rollback as rollback  # noqa: E402


def load(name, path):
    loader = SourceFileLoader(name, str(ROOT / path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-records-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": str(self.root)})
        env.start()
        self.addCleanup(env.stop)
        for name in ("FRP_AUDIT_LOG", "FRP_SERVER_TEST_ROOT"):
            os.environ.pop(name, None)

    def write(self, rel, data):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        return path


class Audit(Base):
    def setUp(self):
        super().setUp()
        self.audit = load("frp_audit_under_test", "lib/frp_audit.py")
        self.log = self.audit.audit_path()

    def emit(self, event, **details):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            return self.audit.emit(event, details=details), err.getvalue()

    def events(self):
        return [json.loads(line)["event"] for line in self.log.read_text().splitlines()]

    def warned(self):
        found = []
        report = mock.Mock(add=lambda *a: found.append(a))
        doctor.check_audit_log(report, doctor.Paths(str(self.root)), {}, {})
        return [a for a in found if a[0] == "AUDIT_PENDING"]

    def test_a_record_that_cannot_be_written_is_late_and_not_lost(self):
        self.assertEqual(self.emit("one"), (True, ""))
        with mock.patch.object(self.audit, "_atomic_append", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            for event in ("two", "three"):
                written, said = self.emit(event, ticket="bt1.0123456789abcdef." + "ab" * 32)
                self.assertFalse(written)
                self.assertIn("stays in effect", said)
                self.assertIn("is kept in", said)
        self.assertEqual(self.events(), ["one"])
        waiting = self.audit.pending_records()
        self.assertEqual([p.stat().st_mode & 0o777 for p in waiting], [0o600, 0o600])
        self.assertNotIn("abababab", "".join(p.read_text() for p in waiting))
        self.assertIn("2", self.warned()[0][2])
        self.assertTrue(self.emit("four")[0])
        self.assertEqual(self.events(), ["one", "two", "three", "four"])
        self.assertEqual((self.audit.pending_records(), self.warned()), ([], []))

    def test_half_a_line_is_never_left_in_the_log(self):
        self.emit("one")
        write = os.write
        with mock.patch.object(self.audit.os, "write", lambda fd, data: write(fd, data[:20])):
            self.assertFalse(self.emit("two")[0])
        self.assertEqual(self.events(), ["one"])

    def test_a_held_lock_delays_the_answer_for_a_limited_time(self):
        self.emit("one")
        self.audit.LOCK_SECONDS = 0.3
        with open(self.audit.audit_lock_path(), "r+") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            began = time.monotonic()
            written, said = self.emit("two")
            self.assertLess(time.monotonic() - began, 5)
        self.assertFalse(written)
        self.assertIn("holds", said)
        self.assertTrue(self.emit("three")[0])
        self.assertEqual(self.events(), ["one", "two", "three"])

    def test_without_any_disk_the_system_log_gets_it(self):
        sent = []
        with mock.patch.object(self.audit, "_atomic_append", side_effect=OSError("full")), \
                mock.patch.object(self.audit, "_keep_pending", side_effect=OSError("full")), \
                mock.patch("syslog.syslog", lambda *a: sent.append(a[-1])):
            self.assertIn("system log", self.emit("one")[1])
        self.assertIn('"event":"one"', sent[0])

    def test_a_record_that_is_too_large_or_damaged_blocks_no_other(self):
        self.assertTrue(self.emit("large", text="x" * 40000)[0])
        folder = self.audit.pending_dirs()[0]
        folder.mkdir(parents=True)
        (folder / "0-damaged.json").write_text("{")
        (folder / "0-binary.json").write_bytes(b"\xff\xfe\x00")
        self.assertTrue(self.emit("next")[0])
        self.assertEqual(self.events(), ["large", "next"])
        self.assertTrue(self.warned())

    def test_a_revocation_stays_and_says_that_its_record_waits(self):
        folder = self.root / "var/lib/drlink/enrollments"
        self.write("var/lib/drlink/enrollments/0123456789abcdef.json", json.dumps({"id": "0123456789abcdef", "hostname": "h", "expires_at": time.time() + 900}))
        self.write("etc/drlink/config.json", json.dumps({"enrollments_dir": "/var/lib/drlink/enrollments"}))
        self.log.mkdir(parents=True)  # a log that cannot be written
        done = subprocess.run([sys.executable, str(ROOT / "tools/frp-enrollment-revoke"), "0123456789abcdef"], capture_output=True,
                              text=True, env=dict(os.environ), timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(json.loads((folder / "0123456789abcdef.json").read_text())["revoked_at"])
        self.assertIn("is kept in", done.stderr)


class Inventory(Base):
    def database(self, *clients):
        path = self.root / "var/lib/drlink/drlink.db"
        path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE clients (id TEXT)")
            db.executemany("INSERT INTO clients VALUES (?)", [(c,) for c in clients])
            db.commit()
        return path

    def test_not_known_is_not_none(self):
        reconcile.require_inventory(self.root)  # a new Server
        self.write("var/lib/drlink/drlink.db", b"")
        reconcile.require_inventory(self.root)
        (self.root / "var/lib/drlink/drlink.db").unlink()
        path = self.database()
        reconcile.require_inventory(self.root)
        with contextlib.closing(sqlite3.connect(path)) as db:
            db.execute("INSERT INTO clients VALUES ('a')")
            db.commit()
        with self.assertRaisesRegex(reconcile.InventoryUnverified, "has Managed Hosts"):
            reconcile.require_inventory(self.root)

    def test_a_database_that_cannot_be_read_now_stops_the_installation(self):
        path = self.database("a")
        self.write("var/lib/drlink/registry.json", '{"clients": {"old": {}}}')
        real = sqlite3.connect
        with contextlib.closing(real(path)) as lock:
            lock.execute("PRAGMA locking_mode=EXCLUSIVE")
            lock.execute("BEGIN EXCLUSIVE")
            with mock.patch.object(reconcile.sqlite3, "connect", lambda *a, **k: real(*a, **dict(k, timeout=0))):
                for call in (reconcile.require_inventory, reconcile.take_over_legacy_inventory):
                    with self.assertRaisesRegex(reconcile.InventoryUnverified, "not known"):
                        call(self.root)
                state, _path, problem = reconcile.load_authoritative_registry(str(self.root))
                self.assertIsNone(state)
                self.assertIn("not known", problem)
        self.assertFalse((self.root / "var/lib/drlink/runtime/client-inventory.json").exists())
        path.write_bytes(b"not a database" * 100)
        with self.assertRaises(reconcile.InventoryUnverified):
            reconcile.require_inventory(self.root)

    def test_the_installer_creates_no_inventory_then(self):
        self.write("var/lib/drlink/drlink.db", b"not a database" * 100)
        text = (ROOT / "install-server.sh").read_text()
        start = text.index("  # The registry.json of 2.3 becomes the inventory once")
        code = text[start:text.index("  while IFS= read -r line; do", start)]
        done = subprocess.run(
            ["bash", "-c", "frp_server_fs() { echo '%s'; }\nfrp_server_fail_after_mutation() { echo \"FAIL $*\"; }\n"
             "registry_file='%s/var/lib/drlink/runtime/client-inventory.json'\nACTIVE_PORTS= FRP_PORT_START=6000 "
             "FRP_PORT_END=6100 FRP_ALLOCATOR_PORT=6099\nf() {\n%s}\nf || echo STOPPED" % (self.root, self.root, code)],
            capture_output=True, text=True, timeout=60, env=dict(os.environ, BASE_DIR=str(ROOT)))
        self.assertIn("STOPPED", done.stdout, done.stderr)
        self.assertIn("cannot be read", done.stderr)
        self.assertNotIn("Traceback", done.stderr)
        self.assertFalse((self.root / "var/lib/drlink/runtime/client-inventory.json").exists())


class Files(Base):
    def test_an_export_is_whole_or_absent_and_replaces_nothing(self):
        target = self.root / "export.yaml"
        with mock.patch.object(os, "fsync", side_effect=OSError(errno.ENOSPC, "full")), self.assertRaises(OSError):
            cli._publish_new_file(str(target), "text")
        self.assertEqual(list(self.root.iterdir()), [])
        cli._publish_new_file(str(target), "text")
        self.assertEqual((target.read_text(), target.stat().st_mode & 0o777), ("text", 0o600))
        with self.assertRaises(FileExistsError):
            cli._publish_new_file(str(target), "other")
        link = self.root / "link"
        link.symlink_to(self.root / "elsewhere")
        with self.assertRaises(FileExistsError):
            cli._publish_new_file(str(link), "other")
        with mock.patch.object(os, "link", side_effect=OSError(errno.EPERM, "no links here")):
            cli._publish_new_file(str(self.root / "second"), "two")
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["export.yaml", "link", "second"])
        self.assertEqual((target.read_text(), (self.root / "second").read_text()), ("text", "two"))

    def test_an_interrupted_backup_says_whether_it_exists(self):
        """Ctrl+C right before and right after the archive takes its place."""
        tool = load("frp_backup_under_test", "tools/frp-backup")
        output = self.root / "mine.tar.gz"

        def create(written):
            def run(_root, path, **_options):
                if written:
                    (self.root / "new").write_bytes(b"archive")
                    os.replace(self.root / "new", path)
                raise written if isinstance(written, Exception) else KeyboardInterrupt
            return run

        for there in (False, True):  # an older backup of this name is not the one of this run
            for written, code, said in ((None, 130, "No backup was created"), (True, 130, "after the backup was complete"),
                                        (OSError("lost disk"), 1, "was written completely, but the disk did not confirm it")):
                output.unlink(missing_ok=True)
                if there:
                    output.write_bytes(b"older")
                err = io.StringIO()
                with self.subTest(there=there, written=written), mock.patch.object(tool, "create_backup", create(written)), \
                        mock.patch.object(tool, "_end_on_signal"), mock.patch.object(sys, "argv", ["frp-backup", str(output)]), \
                        contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    try:
                        got = tool.run()
                    except SystemExit as exc:
                        got = exc.code if isinstance(exc.code, int) else 1
                        err.write(str(exc.code))
                    self.assertEqual(got, code)
                    self.assertIn(said, err.getvalue())


class Restore(Base):
    def setUp(self):
        super().setUp()
        self.tool = load("frp_restore_under_test", "tools/frp-restore")

    def test_a_database_in_use_is_not_replaced(self):
        target, source = self.root / "drlink.db", self.write("new.db", b"new")
        with contextlib.closing(sqlite3.connect(target)) as other:
            other.execute("PRAGMA journal_mode=WAL")
            other.execute("CREATE TABLE t (v)")
            other.commit()
            with contextlib.closing(sqlite3.connect(target)) as reader:
                reader.execute("BEGIN")
                reader.execute("SELECT * FROM t").fetchall()
                other.execute("INSERT INTO t VALUES (1)")
                other.commit()
                connect = sqlite3.connect
                with mock.patch("sqlite3.connect", lambda *a, **k: connect(*a, **dict(k, timeout=0.2))):
                    with self.assertRaisesRegex(self.tool.RestoreError, "still uses"):
                        self.tool._atomic_restore_sqlite(source, target, "drlink.db")
            self.assertEqual(other.execute("SELECT v FROM t").fetchall(), [(1,)])
        self.tool._atomic_restore_sqlite(source, target, "drlink.db")
        self.assertEqual(target.read_bytes(), b"new")

    def test_a_service_that_does_not_stop_is_noticed(self):
        for after, stops in (("ActiveState=inactive\nMainPID=0\n", True), ("ActiveState=active\nMainPID=7\n", False)):
            answers = ["ActiveState=active\nMainPID=7\n", "", after]
            with mock.patch.object(self.tool.subprocess, "run",
                                   side_effect=lambda *a, **k: mock.Mock(stdout=answers.pop(0), returncode=0)):
                if stops:
                    self.assertTrue(self.tool._stop_unit("x.service", "x did not stop"))
                else:
                    with self.assertRaisesRegex(self.tool.RestoreError, "x did not stop"):
                        self.tool._stop_unit("x.service", "x did not stop")

    def test_the_rollback_replaces_no_file_beside_a_running_web_manager(self):
        self.write("etc/systemd/system/" + rollback.WEB_MANAGER, "")
        restore = mock.Mock(return_value={})
        with mock.patch.object(rollback.txn, "_systemctl", return_value=False), \
                mock.patch.object(rollback.txn, "restore", restore), \
                mock.patch.object(rollback, "_settings", return_value={}), \
                mock.patch.object(rollback, "_verify_files"), mock.patch.object(rollback, "_renew_frontend"):
            with self.assertRaisesRegex(RuntimeError, "could not be stopped"):
                rollback._switch_files(self.root, self.root, {}, False, "")
            restore.assert_not_called()
            rollback._switch_files(self.root, self.root, {}, False, "", recovery=True)  # the way back goes on
            restore.assert_called_once()

    def test_the_services_are_looked_at_after_the_last_step(self):
        self.write("usr/local/lib/drlink/drlink_web_manager.py", "")
        steps = []
        with mock.patch.object(rollback.txn, "apply_service_states", return_value=True), \
                mock.patch.object(rollback.txn, "verify_service_states",
                                  side_effect=lambda *a, **k: steps.append("verify") or len(steps) < 3), \
                mock.patch.object(rollback.subprocess, "run",
                                  side_effect=lambda *a, **k: steps.append("converge") or mock.Mock(returncode=0)), \
                self.assertRaisesRegex(RuntimeError, "after web publishing"):
            rollback._switch_services(self.root, {}, False, None)
        self.assertEqual(steps, ["verify", "converge", "verify"])


class AgentSnapshot(Base):
    def test_only_a_complete_manifest_removes_a_file(self):
        def agent(script):
            return subprocess.run(["bash", "-c", "source ./lib/frp-common.sh\nsource ./lib/frp-client-common.sh\n" + script],
                                  cwd=ROOT, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL,
                                  env=dict(os.environ, FRP_CLIENT_TEST_ROOT=str(self.root)))

        for name in ("etc/frp", "etc/drlink", "var/lib/drlink"):
            (self.root / name).mkdir(parents=True)
        done = agent('frp_client_install_management_files "$PWD" && frp_client_write_version_file && frp_client_upgrade_backup_tools')
        self.assertEqual(done.returncode, 0, done.stderr)
        backup = Path(done.stdout.splitlines()[-1])
        manifest, tool = backup / "manifest", self.root / "usr/local/bin/frp-client"
        whole, before = manifest.read_text(), tool.read_bytes()
        lines = whole.splitlines(keepends=True)
        line = "present usr/local/bin/frp-client\n"
        for name, text in (("left out", whole.replace(line, "")), ("cut", "".join(lines[:len(lines) // 2])),
                           ("cut in a line", whole[:-3]), ("empty", ""), ("no state", whole.replace(line, "maybe usr/local/bin/frp-client\n")),
                           ("turned", whole.replace(line, line.replace("present", "absent"))), ("twice", whole + line),
                           ("foreign", whole + "present etc/passwd\n")):
            with self.subTest(name):
                manifest.write_text(text)
                done = agent('frp_client_upgrade_restore_tools "%s" && echo RESTORED' % backup)
                self.assertNotIn("RESTORED", done.stdout)
                self.assertIn("installed files were not changed", done.stderr)
                self.assertEqual(tool.read_bytes(), before)
        manifest.write_text(whole)
        tool.write_text("changed")
        done = agent('frp_client_upgrade_restore_tools "%s" && echo RESTORED' % backup)
        self.assertIn("RESTORED", done.stdout, done.stderr)
        self.assertEqual(tool.read_bytes(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
